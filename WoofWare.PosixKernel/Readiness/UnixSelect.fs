namespace WoofWare.PosixKernel

open System.Collections.Immutable

/// A `struct timeval *` argument, as the kernel's copy-in finds it.
///
/// The client classifies the pointer and reads the fields, because only the
/// client holds the process's memory (see "What every client does" in the
/// README). The kernel validates the fields: a `Readable` timeval may hold any
/// pair of numbers.
[<RequireQualifiedAccess>]
type TimevalArgument =
    /// A null pointer.
    | Null
    /// The pointer names a readable `struct timeval` whose `tv_sec` is `seconds`
    /// and whose `tv_usec`, an `int` on Darwin, is `microseconds`.
    | Readable of seconds : int64 * microseconds : int
    /// The pointer is not null, and names no readable `struct timeval`.
    | Unreadable

/// The three sets of a `select(2)`, each the bytes of a `struct fd_set` from its
/// start: the descriptor `n` is in a set if bit `n % 8` of byte `n / 8` is set, the
/// lowest bit of a byte being bit 0. A set whose pointer is null is empty.
[<NoComparison>]
type SelectSets =
    {
        /// `readfds`.
        ReadSet : ImmutableArray<byte>
        /// `writefds`.
        WriteSet : ImmutableArray<byte>
        /// `errorfds`.
        ErrorSet : ImmutableArray<byte>
    }

/// What a `select(2)` answered.
[<RequireQualifiedAccess ; NoComparison>]
type SelectAnswer =
    /// The process's call returns `count`, how many bits are set in the three sets
    /// together: 0 if it timed out. This library has stored nothing: the client
    /// stores each of `sets` over the start of the process's own, first `ReadSet`,
    /// then `WriteSet` and then `ErrorSet`, so that where they overlap the last
    /// wins.
    | Reported of count : int * sets : SelectSets
    /// The process's call returns -1 and sets errno to `error`. Its sets stay as
    /// they were.
    | Failed of error : UnixError

/// What became of a `select(2)` this kernel could answer.
[<RequireQualifiedAccess>]
type SelectOutcome =
    /// The call has returned.
    | Answered of answer : SelectAnswer
    /// Nothing was ready, and the caller is asleep in the call until `condition`
    /// holds.
    | WouldBlock of condition : WakeCondition
    /// A signal ended the call, which the thread's return to user mode fails with
    /// `EINTR` (see `ReturnsToUser`). Its sets stay as they were.
    | Interrupted

/// Why this kernel will not answer a `select(2)`.
[<RequireQualifiedAccess>]
type internal SelectRefusal =
    /// This kernel is Linux-flavoured, whose `select` this library does not model.
    | UnmodelledFlavour of flavour : SimulatedUnixFlavour
    /// One of the sets has no answer at the step the call reached.
    | Buffer of BufferRefusal
    /// The words of the sets that hold their first `nfds` descriptors may be past the
    /// end of the process's descriptor table, whose size this library does not model.
    /// A real kernel reads and writes only those within it.
    | CopyPerhapsBeyondTable of nfds : int
    /// The descriptor `fd` is not open, and may be past the end of the process's
    /// descriptor table. A real kernel ignores one that is, and otherwise answers
    /// `EBADF`.
    | ClosedPerhapsBeyondTable of fd : int
    /// The deadline `nanoseconds` from now is past what the machine's monotonic
    /// clock (`UnixSystem.nanosecondsSinceBoot`, an `int64` of nanoseconds) can
    /// represent.
    | DeadlineBeyondClock of nanosecondsSinceBoot : int64 * nanoseconds : int64
    /// The descriptor `fd` names an object whose readiness this library does not
    /// model for a select: a kqueue, or a Unix-domain socket.
    | UnmodelledTarget of fd : int
    /// A signal, or the deadline, beside something else.
    | Interruption of SyscallInterruptionRefusal

[<RequireQualifiedAccess>]
module internal SelectRefusal =
    /// What this kernel knows about why it cannot answer. The client supplies
    /// its own half: which entry point asked.
    let describe (refusal : SelectRefusal) : string =
        match refusal with
        | SelectRefusal.UnmodelledFlavour flavour ->
            $"this kernel is %O{flavour}-flavoured, and only Darwin's select(2) is modelled. A Linux program that can call poll(2) instead gets an answer."
        | SelectRefusal.Buffer refusal -> BufferRefusal.describe refusal
        | SelectRefusal.CopyPerhapsBeyondTable nfds ->
            $"nfds is %d{nfds}. A real kernel reads and writes the 32-bit words of its sets that the process's descriptor table reaches, and leaves the rest alone (measured, docs/probes/darwin-select section K), and this library does not model the table's size beyond being at least 25 and enough for what is open. An nfds of one more than the highest descriptor in the sets is never refused so, if that descriptor is open."
        | SelectRefusal.ClosedPerhapsBeyondTable fd ->
            $"fd %d{fd} is not open. A real kernel answers EBADF for a closed descriptor within the process's descriptor table, and ignores one past its end (measured, docs/probes/darwin-select), and this library does not model the table's size beyond being at least 25 and enough for what is open."
        | SelectRefusal.DeadlineBeyondClock (now, nanoseconds) ->
            $"the machine has been up for %d{now} ns and the timeout is %d{nanoseconds} ns, which ends past the last nanosecond the monotonic clock can represent."
        | SelectRefusal.UnmodelledTarget fd ->
            $"fd %d{fd} names a kqueue or a Unix-domain socket, whose readiness this library does not model for a select."
        | SelectRefusal.Interruption refusal -> SyscallInterruptionRefusal.describe refusal

    /// Which exception a public entry point raises this refusal as.
    let kind (refusal : SelectRefusal) : RefusalKind =
        match refusal with
        | SelectRefusal.Buffer refusal -> BufferRefusal.kind refusal
        | SelectRefusal.Interruption refusal -> SyscallInterruptionRefusal.kind refusal
        | SelectRefusal.UnmodelledFlavour _
        | SelectRefusal.CopyPerhapsBeyondTable _
        | SelectRefusal.ClosedPerhapsBeyondTable _
        | SelectRefusal.DeadlineBeyondClock _
        | SelectRefusal.UnmodelledTarget _ -> RefusalKind.Unmodelled

/// A `select(2)` stopped where the kernel copies the process's sets in.
/// `UnixSelect.select` answers one.
///
/// To finish the call, the client reads the first `PausedSelect.setBytes` bytes of
/// each set whose pointer is not null, and passes them to
/// `UnixSelect.selectWithSets`.
///
/// This value holds the whole system as it stood when the call stopped, and
/// `selectWithSets` answers a system built from that one. So the client resumes the
/// call before it does anything else to the system: anything done in between is
/// lost (see "What every client does" in the README).
[<NoEquality ; NoComparison>]
type PausedSelect<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
    =
    private
        {
            Thread : 'Thread
            Count : int
            Given : struct (bool * bool * bool)
            Timeout : int64 option
            /// The view of the caller's process the call was made in: everything a
            /// `select` does before the copy is a question.
            System : ProcessView<'Thread, 'Handler, 'Address>
            /// The kernel `System` is a view of, handed back whole by a resumption
            /// that changes nothing.
            Origin : UnixSystem<'Thread, 'Handler, 'Address>
        }

[<RequireQualifiedAccess>]
module PausedSelect =
    /// `sizeof(int32_t)`, the word an `fd_set` is made of: a kernel copies whole
    /// ones.
    [<Literal>]
    let private WordBytes : int = 4

    let internal bytesFor (nfds : int) : int =
        (nfds + 8 * WordBytes - 1) / (8 * WordBytes) * WordBytes

    /// How many bytes the kernel copies of each set whose pointer is not null, from
    /// its start: whole 32-bit words, enough for the call's `nfds` descriptors.
    let setBytes<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (paused : PausedSelect<'Thread, 'Handler, 'Address>)
        : int
        =
        bytesFor paused.Count

/// `select(2)`, under Darwin.
[<RequireQualifiedAccess>]
module UnixSelect =

    let private nanosecondsPerSecond : int64 = 1_000_000_000L

    /// The longest `tv_sec` that Darwin takes (measured, `docs/probes/darwin-select`
    /// section N).
    let private longestSeconds : int64 = 100_000_000L

    /// How many descriptors a process's table has room for at the least: 25 to begin
    /// with (measured, `docs/probes/darwin-select` section M), and enough for every
    /// one that is open.
    let private tableFloor (system : ProcessView<'Thread, 'Handler, 'Address>) : int =
        match UnixSystemState.fileDescriptors system |> FileDescriptorRegistry.highest with
        | None -> 25
        | Some highest -> max 25 (highest + 1)

    /// The sets of `scanned`, `bytes` long where `given` says the call has one.
    let private setsOf (struct (read, write, error)) (bytes : int) (scanned : SelectedDescriptor list) : SelectSets =
        let set (given : bool) (isIn : SelectedDescriptor -> bool) : ImmutableArray<byte> =
            if not given then
                ImmutableArray.Empty
            else

            let set = Array.zeroCreate<byte> bytes

            for descriptor in scanned do
                if isIn descriptor then
                    set.[descriptor.Fd / 8] <- set.[descriptor.Fd / 8] ||| (1uy <<< (descriptor.Fd % 8))

            ImmutableArray.Create<byte> set

        {
            ReadSet = set read _.ForReading
            WriteSet = set write _.ForWriting
            ErrorSet = set error _.ForErrors
        }

    /// The `select` of the first `nfds` descriptors of `sets`, once the kernel holds
    /// them.
    let private selected<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (nfds : int)
        (given : struct (bool * bool * bool))
        (timeout : int64 option)
        (sets : SelectSets)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<SelectOutcome * ProcessView<'Thread, 'Handler, 'Address>, SelectRefusal>
        =
        let holds (set : ImmutableArray<byte>) (fd : int) : bool =
            fd / 8 < set.Length && (set.[fd / 8] >>> (fd % 8)) &&& 1uy = 1uy

        let descriptors = UnixSystemState.fileDescriptors system

        let asked =
            [
                for fd in 0 .. nfds - 1 do
                    let read, write, error =
                        holds sets.ReadSet fd, holds sets.WriteSet fd, holds sets.ErrorSet fd

                    if read || write || error then
                        fd, struct (read, write, error), FileDescriptorRegistry.tryFindWithId fd descriptors
            ]

        // Darwin looks every descriptor up before it asks whether any is ready
        // (measured, `docs/probes/darwin-select`, N!: a closed one is EBADF beside a
        // ready one, whichever is lower).
        let closed =
            asked
            |> List.choose (fun (fd, _, found) -> if found.IsNone then Some fd else None)

        let floor = tableFloor system

        match closed with
        | _ when closed |> List.exists (fun fd -> fd < floor) ->
            Ok (SelectOutcome.Answered (SelectAnswer.Failed UnixError.EBADF), system)
        | fd :: _ -> Error (SelectRefusal.ClosedPerhapsBeyondTable fd)
        | [] ->

        let found =
            asked
            |> List.choose (fun (fd, asked, found) -> found |> Option.map (fun (id, found) -> fd, asked, id, found))

        match
            found
            |> List.tryFind (fun (_, _, _, found) -> not (DarwinSelect.models found.Target system.Machine))
        with
        | Some (fd, _, _, _) -> Error (SelectRefusal.UnmodelledTarget fd)
        | None ->

        let watched : SelectedDescriptor list =
            found
            |> List.map (fun (fd, struct (read, write, error), id, _) ->
                {
                    Fd = fd
                    Description = id
                    ForReading = read
                    ForWriting = write
                    ForErrors = error
                }
            )

        let bytes = PausedSelect.bytesFor nfds
        let scanned = DarwinSelect.scan watched system.Machine
        let count = DarwinSelect.count scanned

        if count > 0 || timeout = Some 0L then
            Ok (SelectOutcome.Answered (SelectAnswer.Reported (count, setsOf given bytes scanned)), system)
        else

        let now = system.Scheduling.NanosecondsSinceBoot

        match timeout with
        | Some timeout when now > System.Int64.MaxValue - timeout ->
            Error (SelectRefusal.DeadlineBeyondClock (now, timeout))
        | _ ->

        let parked : ParkedSyscall<'Address> =
            ParkedSyscall.Select
                {
                    Selected = watched
                    Given = given
                    SetBytes = bytes
                    Ended = false
                    Deadline = timeout |> Option.map (fun timeout -> now + timeout)
                }

        Ok (SelectOutcome.WouldBlock (WakeCondition.ofPark parked), Parking.parkWaiting thread parked system)

    /// `trySelect` once `Entry` has admitted its caller.
    let private trySelectIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (origin : UnixSystem<'Thread, 'Handler, 'Address>)
        (nfds : int)
        (read : UserBuffer<'Address>)
        (write : UserBuffer<'Address>)
        (error : UserBuffer<'Address>)
        (timeout : TimevalArgument)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedSelect<'Thread, 'Handler, 'Address>,
                  SelectOutcome * ProcessView<'Thread, 'Handler, 'Address>
               >,
              SelectRefusal
           >
        =
        match SimulatedUnixPlatform.flavour system.Machine.UnixPlatform with
        | SimulatedUnixFlavour.Linux -> Error (SelectRefusal.UnmodelledFlavour SimulatedUnixFlavour.Linux)
        | SimulatedUnixFlavour.Darwin ->

        let failed (error : UnixError) =
            Ok (CallProgress.Answered (SelectOutcome.Answered (SelectAnswer.Failed error), system))

        // In the order of `docs/probes/darwin-select`, N!: the timeout's copy, its
        // fields, `nfds`, then the sets.
        let invalidTimeout =
            match timeout with
            | TimevalArgument.Readable (seconds, microseconds) ->
                seconds < 0L
                || seconds > longestSeconds
                || microseconds < 0
                || microseconds >= 1_000_000
            | TimevalArgument.Null
            | TimevalArgument.Unreadable -> false

        if timeout = TimevalArgument.Unreadable then
            failed UnixError.EFAULT
        elif invalidTimeout || nfds < 0 then
            failed UnixError.EINVAL
        else

        let timeout =
            match timeout with
            | TimevalArgument.Readable (seconds, microseconds) ->
                Some (seconds * nanosecondsPerSecond + int64 microseconds * 1000L)
            | TimevalArgument.Null
            | TimevalArgument.Unreadable -> None

        let nothing : SelectSets =
            {
                ReadSet = ImmutableArray.Empty
                WriteSet = ImmutableArray.Empty
                ErrorSet = ImmutableArray.Empty
            }

        // A copy of no bytes touches no memory, whatever the pointers.
        if nfds = 0 then
            selected thread 0 (struct (false, false, false)) timeout nothing system
            |> Result.map CallProgress.Answered
        else

        let isGiven (set : UserBuffer<'Address>) : bool = set <> UserBuffer.Unmapped 0UL
        let sets = [ read ; write ; error ] |> List.filter isGiven

        let faults =
            sets
            |> List.exists (fun set ->
                match set with
                | UserBuffer.Unmapped _ -> true
                | UserBuffer.Mapped _
                | UserBuffer.Opaque
                | UserBuffer.Addressless -> false
            )

        // One set that faults decides the call, whatever the others are.
        if faults then
            failed UnixError.EFAULT
        elif List.contains UserBuffer.Addressless sets then
            Error (SelectRefusal.Buffer BufferRefusal.AddresslessAtScreen)
        elif List.contains UserBuffer.Opaque sets then
            Error (SelectRefusal.Buffer BufferRefusal.OpaqueAtTransfer)
        else

        let given = struct (isGiven read, isGiven write, isGiven error)

        // With no set there is nothing to look at, however large `nfds` is.
        if sets.IsEmpty then
            selected thread 0 given timeout nothing system
            |> Result.map CallProgress.Answered
        elif
            PausedSelect.bytesFor (min nfds (tableFloor system))
            <> PausedSelect.bytesFor nfds
        then
            Error (SelectRefusal.CopyPerhapsBeyondTable nfds)
        else

        ({
            Thread = thread
            Count = nfds
            Given = given
            Timeout = timeout
            System = system
            Origin = origin
        }
        : PausedSelect<'Thread, 'Handler, 'Address>)
        |> CallProgress.NeedsCopyIn
        |> Ok

    /// `select`, with a refusal answered as the `Error` rather than raised.
    let internal trySelect<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (nfds : int)
        (read : UserBuffer<'Address>)
        (write : UserBuffer<'Address>)
        (error : UserBuffer<'Address>)
        (timeout : TimevalArgument)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedSelect<'Thread, 'Handler, 'Address>,
                  SelectOutcome * UnixSystem<'Thread, 'Handler, 'Address>
               >,
              SelectRefusal
           >
        =
        Entry.call
            "UnixSelect.select"
            CallerRequirement.Running
            caller
            (Shape.result (Shape.progress Shape.withSystem))
            (trySelectIn (Caller.thread caller) system nfds read write error timeout)
            system

    /// Darwin's `select(2)`: wait until one of the descriptors below `nfds` in the
    /// sets at `read`, `write` and `error` is ready, and say which are.
    ///
    /// The three pointers are the client's descriptions of the process's sets (see
    /// `UserBuffer`), a null one being `UserBuffer.Unmapped 0UL`, and `timeout` is
    /// its `struct timeval`, which the call never writes.
    ///
    /// The call answers, or stops where the kernel copies the sets in
    /// (`CallProgress.NeedsCopyIn`): the client reads them and passes them to
    /// `selectWithSets`, which finishes the call. A `timeout` that cannot be read is
    /// `EFAULT`; one with negative fields, with a million microseconds or more, or
    /// with more than 100,000,000 seconds is `EINVAL`, and so, after that, is a
    /// negative `nfds`; and a set that cannot be read is `EFAULT`. No set is read for
    /// an `nfds` of 0.
    ///
    /// A descriptor in any set that is not open is `EBADF`, whether or not another
    /// is ready. Otherwise, what is ready, measured by `docs/probes/darwin-select`:
    ///
    /// - a socket or a pipe's end is ready for reading when kqueue's read filter
    ///   would report it, end of file and a pending error included, and for writing
    ///   when the write filter would. But a pipe's read end is always ready for
    ///   writing, and so is a UDP socket.
    /// - a regular file, a directory or a device is ready in all three sets.
    /// - nothing else is ever in the error set, which on a socket is for out-of-band
    ///   data, and none can be sent here.
    ///
    /// With something ready, or a timeout of zero, the call answers at once, and
    /// otherwise puts the caller to sleep until something is, or until the timeout
    /// has passed on the machine's monotonic clock; for a null timeout, for ever. The
    /// client finishes a woken caller's call with `finishSelect` (see "What every
    /// client does" in the README). A close of a descriptor the call watches, by the
    /// number it was given, ends it with `EBADF`, and drains a socket as a close under
    /// a sleeping receive does; a close of a duplicate does neither. Once something
    /// the call waits for has happened, or the call has been woken, such a close is
    /// refused until the client has finished the call.
    ///
    /// Refused: a Linux kernel; a kqueue or a Unix-domain socket in any set; a closed
    /// descriptor numbered 25 or more and above every open one, which a real kernel
    /// may ignore; and sets whose first `nfds` descriptors take more 32-bit words than
    /// the process's descriptor table is sure to reach, which is at least 25
    /// descriptors and every open one.
    let select<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (nfds : int)
        (read : UserBuffer<'Address>)
        (write : UserBuffer<'Address>)
        (error : UserBuffer<'Address>)
        (timeout : TimevalArgument)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : CallProgress<
              PausedSelect<'Thread, 'Handler, 'Address>,
              SelectOutcome * UnixSystem<'Thread, 'Handler, 'Address>
           >
        =
        trySelect caller nfds read write error timeout system
        |> Refusal.orRaise "UnixSelect.select" SelectRefusal.kind SelectRefusal.describe

    /// `trySelectWithSets` before `Entry.resume` hands back the system it answers in.
    let private trySelectWithSetsIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (sets : SelectSets)
        (paused : PausedSelect<'Thread, 'Handler, 'Address>)
        : Result<SelectOutcome * ProcessView<'Thread, 'Handler, 'Address>, SelectRefusal>
        =
        CallProgress.requirePaused "UnixSelect.selectWithSets" "UnixSelect.select" paused

        let bytes = PausedSelect.setBytes paused
        let struct (read, write, error) = paused.Given

        for name, given, set in
            [
                "ReadSet", read, sets.ReadSet
                "WriteSet", write, sets.WriteSet
                "ErrorSet", error, sets.ErrorSet
            ] do
            let expected = if given then bytes else 0

            if set.IsDefault || set.Length <> expected then
                let supplied = if set.IsDefault then 0 else set.Length

                invalidOp
                    $"UnixSelect.selectWithSets: the call copies %d{expected} bytes of its %s{name}, but %d{supplied} were supplied (this is a bug in the caller)."

        selected paused.Thread paused.Count paused.Given paused.Timeout sets paused.System

    /// `selectWithSets`, with a refusal answered as the `Error` rather than raised.
    let internal trySelectWithSets<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (sets : SelectSets)
        (paused : PausedSelect<'Thread, 'Handler, 'Address>)
        : Result<SelectOutcome * UnixSystem<'Thread, 'Handler, 'Address>, SelectRefusal>
        =
        // Before either field is read.
        CallProgress.requirePaused "UnixSelect.selectWithSets" "UnixSelect.select" paused

        Entry.resumeFrom paused.Origin paused.System (Shape.result Shape.withSystem) (trySelectWithSetsIn sets paused)

    /// Finish the `select` that `paused` holds. `sets` are the first
    /// `PausedSelect.setBytes` bytes of each of the process's sets, as the client
    /// read them, and empty for a null one. See `select`.
    ///
    /// The answer's system is built from the one `paused` holds, so the client calls
    /// this before doing anything else to the system (see `PausedSelect`).
    ///
    /// Fails with `InvalidOperationException` if a set is not the length it should
    /// be.
    let selectWithSets<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (sets : SelectSets)
        (paused : PausedSelect<'Thread, 'Handler, 'Address>)
        : SelectOutcome * UnixSystem<'Thread, 'Handler, 'Address>
        =
        trySelectWithSets sets paused
        |> Refusal.orRaise "UnixSelect.selectWithSets" SelectRefusal.kind SelectRefusal.describe

    /// What the woken `select` `parked`, which `thread` is asleep in, answers.
    let private finishParked<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (parked : ParkedSelect)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<SelectOutcome * ProcessView<'Thread, 'Handler, 'Address>, SelectRefusal>
        =
        let finished = UnixParkState.unpark thread system

        let answered (answer : SelectAnswer) =
            Ok (SelectOutcome.Answered answer, finished)

        let interrupted (interruption : Interruption) =
            Ok (SelectOutcome.Interrupted, OwedReturns.interrupt thread interruption finished)

        if parked.Ended then
            answered (SelectAnswer.Failed UnixError.EBADF)
        else

        // Measured on Darwin 27.3.0 (`docs/probes/first-wake`, the select rows): one
        // its deadline woke answers 0 whatever comes before it runs, and one that
        // something else woke first does not, however late it runs. Where one wake
        // found both, which came first is not known.
        let fired = SyscallInterruption.wokenBy thread system

        let byDeadline =
            match parked.Deadline with
            | Some deadline -> Set.contains (WakePrimitive.DeadlinePassed deadline) fired
            | None -> false

        if byDeadline && Set.count fired > 1 then
            Error (SelectRefusal.Interruption SyscallInterruptionRefusal.DeadlineBesideWake)
        elif byDeadline then
            answered (SelectAnswer.Reported (0, setsOf parked.Given parked.SetBytes []))
        else

        // Measured likewise: a signal beats what is ready, whichever came first. One
        // that woke the call and has gone since is unmeasured, ready or not.
        let bySignal =
            if Set.contains WakePrimitive.SignalDeliverable fired then
                match SyscallInterruption.ofPark thread system with
                | Error refusal -> Error refusal
                | Ok (Some interruption) -> Ok (Some interruption)
                | Ok None -> Error SyscallInterruptionRefusal.WakingSignalGone
            else
                Ok None

        match bySignal with
        | Error refusal -> Error (SelectRefusal.Interruption refusal)
        | Ok (Some interruption) -> interrupted interruption
        | Ok None ->

        let scanned = DarwinSelect.scan parked.Selected system.Machine
        let count = DarwinSelect.count scanned

        if count > 0 then
            match SyscallInterruption.beforeCompleting thread system with
            | Error refusal -> Error (SelectRefusal.Interruption refusal)
            | Ok (SyscallInterruption.Completion.Interrupted interruption) -> interrupted interruption
            | Ok SyscallInterruption.Completion.Completes ->
                answered (SelectAnswer.Reported (count, setsOf parked.Given parked.SetBytes scanned))
        else

        // What woke it has gone again (measured, `docs/probes/darwin-select`
        // section W: a byte written to a pipe and taken at once).
        match SyscallInterruption.ofPark thread system with
        | Error refusal -> Error (SelectRefusal.Interruption refusal)
        | Ok (Some interruption) -> interrupted interruption
        | Ok None when WakeCondition.deadlinePassed parked.Deadline system.Scheduling ->
            answered (SelectAnswer.Reported (0, setsOf parked.Given parked.SetBytes []))
        | Ok None ->
            let parkedAgain : ParkedSyscall<'Address> = ParkedSyscall.Select parked

            Ok (
                SelectOutcome.WouldBlock (WakeCondition.ofPark parkedAgain),
                Parking.parkWaiting thread parkedAgain system
            )

    let private finishHolding<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<SelectOutcome * ProcessView<'Thread, 'Handler, 'Address>, SelectRefusal>
        =
        UnixThreadTable.expectParked
            "UnixSelect.finishSelect"
            (fun parked ->
                match parked with
                | ParkedSyscall.Select parked -> Some (finishParked thread parked system)
                | _ -> None
            )
            thread
            system.Threads

    /// `tryFinishSelect` once `Entry` has admitted its caller.
    let internal tryFinishSelectIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<SelectOutcome * ProcessView<'Thread, 'Handler, 'Address>, SelectRefusal>
        =
        ObjectLifetime.finishReleasingPark "UnixSelect.finishSelect" thread (finishHolding thread) system

    /// `finishSelect`, with a refusal answered as the `Error` rather than raised.
    let internal tryFinishSelect<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<SelectOutcome * UnixSystem<'Thread, 'Handler, 'Address>, SelectRefusal>
        =
        Entry.call
            "UnixSelect.finishSelect"
            CallerRequirement.Woken
            caller
            (Shape.result Shape.withSystem)
            (tryFinishSelectIn (Caller.thread caller))
            system

    /// Finish the `select` `caller` parked in, as a woken real one does.
    ///
    /// One that a close ended is `EBADF`, and one that its deadline woke answers 0,
    /// whatever has become ready since. Otherwise it looks at every descriptor again:
    /// with one ready it answers which are, or is `Interrupted` if the thread would
    /// take a signal as it returned to user mode; and with none, it is `Interrupted`
    /// by a signal, or, what woke it having gone, answers 0 if its deadline has passed
    /// since, and otherwise sleeps on until then.
    ///
    /// Refused: a wake that found the deadline passed and something else, since
    /// Darwin answers whichever reached the sleeping thread first; and one by a
    /// signal that has gone, which is unmeasured.
    ///
    /// `caller` must be parked in a `select`, and woken (`UnixWait.wake`).
    let finishSelect<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : SelectOutcome * UnixSystem<'Thread, 'Handler, 'Address>
        =
        tryFinishSelect caller system
        |> Refusal.orRaise "UnixSelect.finishSelect" SelectRefusal.kind SelectRefusal.describe
