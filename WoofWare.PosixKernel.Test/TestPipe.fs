namespace WoofWare.PosixKernel.Test

open System.Collections.Immutable
open FsCheck
open FsCheck.FSharp
open FsUnitTyped
open NUnit.Framework
open WoofWare.PosixKernel

/// One step of the reference-model property below, on a descriptor from 0 to
/// 9, which may name either end of the pipe, a `dup` of one, or nothing.
[<RequireQualifiedAccess>]
type PipeOp =
    /// A call made through `UnixSystem.step`.
    | Call of Syscall<int, string, unit>
    /// `UnixDescriptor.setNonBlocking`: `fcntl(F_GETFL)`, then `fcntl(F_SETFL)`.
    | SetNonBlocking of fd : int * value : bool
    /// The readiness Linux's `poll(2)` reports for the description `fd` names.
    | Poll of fd : int

/// `UnixPipe.pipe2`, and every syscall on a pipe's ends.
///
/// The property at the heart of it holds the syscalls to a naive reference: a
/// pipe as `PipeBufferReference` states each flavour's buffer, with each end open
/// while some descriptor names it, and the measured rule for each call written
/// out again in a different shape. `TestPipeAgainstHost` holds both to the
/// kernel running the suite.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestPipe =

    let private platforms : SimulatedUnixPlatform list =
        [
            SimulatedUnixPlatform.linuxX64
            SimulatedUnixPlatform.linuxArm64
            SimulatedUnixPlatform.macOsArm64
        ]

    let private imageOn (platform : SimulatedUnixPlatform) : UnixBootImage = UnixSystem.initial platform

    let private systemOn (platform : SimulatedUnixPlatform) : UnixSystem<int, string, unit> =
        imageOn platform |> (Launched.boot UnixSystem.pipedStandardStreams 0 (CpuId 0))

    let private flavourOf (system : UnixSystem<int, string, unit>) : SimulatedUnixFlavour =
        SimulatedUnixPlatform.flavour (UnixSystem.platform system)

    let private pipeOrFail
        (flags : int)
        (system : UnixSystem<int, string, unit>)
        : (int * int) * UnixSystem<int, string, unit>
        =
        match UnixPipe.tryPipe2 (Callers.leader system) flags (UserBuffer.Mapped ()) system with
        | Ok (Pipe2Answer.Created (readFd, writeFd), system) -> (readFd, writeFd), system
        | other -> failwith $"pipe2 0x%x{flags} did not make a pipe: %A{other}"

    /// The pipes the process made, leaving out the ones it was launched with.
    let private madePipes (system : UnixSystem<int, string, unit>) : Map<PipeId, PipeState> =
        UnixSystem.pipes system
        |> Map.filter (fun _ pipe ->
            match pipe.Origin with
            | PipeOrigin.Made _ -> true
            | PipeOrigin.Launched _ -> false
        )

    /// The pipe descriptor `fd` names an end of.
    let private pipeOf (fd : int) (system : UnixSystem<int, string, unit>) : PipeId =
        match FileDescriptorRegistry.tryFindTarget fd (Lone.fileDescriptors system) with
        | Some (OpenFileTarget.Pipe (pipeId, _)) -> pipeId
        | other -> failwith $"fd %d{fd} is %A{other}, not a pipe end"

    /// `pipe` reporting `inodes`. Only a pipe the process made reports any.
    let private withInodes (inodes : PipeInodes) (pipe : PipeState) : PipeState =
        match pipe.Origin with
        | PipeOrigin.Made status ->
            { pipe with
                Origin =
                    PipeOrigin.Made
                        { status with
                            Inodes = inodes
                        }
            }
        | PipeOrigin.Launched _ -> failwith "a launched pipe reports no inodes"

    let private assertSound (context : unit -> string) (system : UnixSystem<int, string, unit>) : unit =
        match UnixSystem.checkInvariants system with
        | [] -> ()
        | defects -> failwith $"%s{context ()}: %A{defects}"

        FileDescriptorRegistry.checkInvariants (Lone.fileDescriptors system)
        |> Expect.empty context

    let private payload (start : int) (count : int) : ImmutableArray<byte> =
        ImmutableArray.Create<byte> (Array.init count (fun i -> byte ((start + i) % 251)))

    let private writeOrFail
        (fd : int)
        (bytes : ImmutableArray<byte>)
        (system : UnixSystem<int, string, unit>)
        : WriteAnswer * UnixSystem<int, string, unit>
        =
        match WriteOutcomes.admitWrite fd (UserBuffer.Mapped ()) (uint64 bytes.Length) system with
        | Error refusal -> failwith $"admitWrite refused: %A{refusal}"
        | Ok (WriteAdmission.Answered answer, system) -> answer, system
        | Ok (WriteAdmission.Transfer (count, into), admitted) ->
            if count > bytes.Length then
                failwith $"admitWrite asked for %d{count} of %d{bytes.Length} bytes"

            match
                WriteOutcomes.applyWrite fd into (ImmutableArray.Create (bytes, 0, count)) admitted
                |> WriteOutcomes.returned
            with
            | Error refusal -> failwith $"write refused: %A{refusal}"
            | Ok result -> result
        | Ok (WriteAdmission.TransferThenSleep _ as admission, _) -> failwith $"the write would sleep: %A{admission}"

    let private readOrFail
        (fd : int)
        (count : int)
        (system : UnixSystem<int, string, unit>)
        : ReadAnswer * UnixSystem<int, string, unit>
        =
        match ReadOutcomes.read fd (UserBuffer.Mapped ()) (uint64 count) system with
        | Error refusal -> failwith $"read refused: %A{refusal}"
        | Ok result -> result

    let private fstatOrFail (fd : int) (system : UnixSystem<int, string, unit>) : FileStatus =
        match UnixPathResolution.tryFstat (Callers.leader system) fd (UserBuffer.Mapped ()) system with
        | Ok (FileStatusAnswer.Reported status) -> status
        | other -> failwith $"fstat of fd %d{fd}: %A{other}"

    // --- the reference ---

    /// A pipe's buffer under either flavour's reference rule.
    type private BufferModel =
        | Linux of PipeBufferReference.Linux
        | Darwin of PipeBufferReference.Darwin

    let private bufferModelFor (platform : SimulatedUnixPlatform) : BufferModel =
        match SimulatedUnixPlatform.flavour platform with
        | SimulatedUnixFlavour.Linux ->
            BufferModel.Linux (
                PipeBufferReference.linuxEmpty (SimulatedPageSize.bytes (SimulatedUnixPlatform.pageSize platform))
            )
        | SimulatedUnixFlavour.Darwin -> BufferModel.Darwin PipeBufferReference.darwinEmpty

    let private modelWrite (bytes : byte list) (model : BufferModel) : int * BufferModel =
        match model with
        | BufferModel.Linux s ->
            let n, s = PipeBufferReference.linuxWrite bytes s
            n, BufferModel.Linux s
        | BufferModel.Darwin s ->
            let n, s = PipeBufferReference.darwinWrite bytes s
            n, BufferModel.Darwin s

    let private modelRead (count : int) (model : BufferModel) : byte list * BufferModel =
        match model with
        | BufferModel.Linux s ->
            let b, s = PipeBufferReference.linuxRead count s
            b, BufferModel.Linux s
        | BufferModel.Darwin s ->
            let b, s = PipeBufferReference.darwinRead count s
            b, BufferModel.Darwin s

    /// `model` as a write that took none of its bytes leaves it, given `grown`,
    /// the model after that write had taken what it could: the size `grown`
    /// reached, and the bytes `model` held.
    let private modelWithoutTaking (grown : BufferModel) (model : BufferModel) : BufferModel =
        match grown, model with
        | BufferModel.Darwin grown, BufferModel.Darwin model ->
            BufferModel.Darwin
                { model with
                    Size = grown.Size
                }
        | _, model -> model

    let private modelHeld (model : BufferModel) : int =
        match model with
        | BufferModel.Linux s -> List.length s.Bytes
        | BufferModel.Darwin s -> List.length s.Bytes

    let private modelWritable (model : BufferModel) : bool =
        match model with
        | BufferModel.Linux s -> PipeBufferReference.linuxWritable s
        | BufferModel.Darwin s -> PipeBufferReference.darwinWritable s

    /// What the property expects of one pipe: its buffer, which open descriptor
    /// names which end and which shared description, each description's
    /// `O_NONBLOCK`, and the timestamps each flavour moves.
    type private Reference =
        {
            Buffer : BufferModel
            /// Open descriptor to (end, description group).
            Fds : Map<int, PipeEnd * int>
            NonBlocking : Map<int, bool>
            ReadAccess : UnixTimestamp
            Modified : UnixTimestamp
            Created : UnixTimestamp
        }

    let private endOpen (pipeEnd : PipeEnd) (r : Reference) : bool =
        r.Fds |> Map.exists (fun _ (e, _) -> e = pipeEnd)

    let private opGen : Gen<PipeOp> =
        let fd = Gen.choose (0, 9)

        let count =
            Gen.frequency
                [
                    3, Gen.choose (0, 20)
                    2, Gen.elements [ 511 ; 512 ; 513 ; 4095 ; 4096 ; 4097 ; 16384 ; 65536 ; 70000 ]
                    2, Gen.choose (1, 9000)
                ]

        let mapped = Gen.frequency [ 5, Gen.constant true ; 1, Gen.constant false ]

        Gen.frequency
            [
                5,
                gen {
                    let! fd = fd
                    let! count = count
                    let! mapped = mapped
                    // Where in `payload`'s cycle the bytes start, so that two
                    // writes seldom offer the same bytes.
                    let! start = Gen.choose (0, 250)

                    let buffer =
                        if mapped then
                            CopiedArgument.Readable ((), payload start count)
                        else
                            CopiedArgument.Unmapped 8UL

                    return PipeOp.Call (Syscall.Write (fd, buffer, uint64 count))
                }
                4,
                Gen.map3
                    (fun fd count mapped ->
                        let buffer =
                            if mapped then
                                (UserBuffer.Mapped ())
                            else
                                UserBuffer.Unmapped 8UL

                        PipeOp.Call (Syscall.Read (fd, buffer, uint64 count))
                    )
                    fd
                    count
                    mapped
                2, Gen.map2 (fun fd value -> PipeOp.SetNonBlocking (fd, value)) fd (Gen.elements [ true ; false ])
                1, Gen.map (fun fd -> PipeOp.Call (Syscall.Dup fd)) fd
                1, Gen.map (fun fd -> PipeOp.Call (Syscall.Close fd)) fd
                1, Gen.map PipeOp.Poll fd
                1, Gen.map (fun fd -> PipeOp.Call (Syscall.BytesAvailable (fd, UserBuffer.Mapped ()))) fd
                1, Gen.map (fun fd -> PipeOp.Call (Syscall.FStat (fd, UserBuffer.Mapped ()))) fd
            ]

    /// `system` with `SIGPIPE`'s disposition `disposition`.
    let private withSigPipe
        (disposition : SignalDisposition<string>)
        (system : UnixSystem<int, string, unit>)
        : UnixSystem<int, string, unit>
        =
        system
        |> Lone.mapProc (fun proc ->
            { proc with
                Signals =
                    SignalState.setDisposition (Kernel.signalNumbering system) Signal.SIGPIPE disposition proc.Signals
            }
        )

    /// `system` with `signals` in place of its own.
    let private withSignals
        (signals : SignalState<int, string>)
        (system : UnixSystem<int, string, unit>)
        : UnixSystem<int, string, unit>
        =
        system
        |> Lone.mapProc (fun proc ->
            { proc with
                Signals = signals
            }
        )

    /// The `SIGPIPE` a write by `thread` into a pipe with no reader raises: the
    /// writing thread's own on Linux, and the process's on Darwin.
    let private sigPipeFrom (flavour : SimulatedUnixFlavour) (thread : int) : PendingSignal<int> =
        {
            Signal = Signal.SIGPIPE
            Target =
                match flavour with
                | SimulatedUnixFlavour.Linux -> ValueSome thread
                | SimulatedUnixFlavour.Darwin -> ValueNone
        }

    let private sigPipeDispositions : SignalDisposition<string> list =
        [
            SignalDisposition.Default
            SignalDisposition.Ignore
            SignalDisposition.Catch (SignalCatch.ofHandler "on SIGPIPE")
        ]

    /// What `UnixSystem.tryStep` of `call` by the only process's leader
    /// answered, as `pick` reads the `SteppedCall` case that names the call;
    /// the test fails if `pick` reads nothing of it.
    let private stepAs<'Answer>
        (pick : SteppedCall<int, string, unit> -> 'Answer option)
        (call : Syscall<int, string, unit>)
        (system : UnixSystem<int, string, unit>)
        : Result<'Answer, SyscallRefusal<int, unit>>
        =
        UnixSystem.tryStep (Callers.leader system) call system
        |> Result.map (fun stepped ->
            match pick stepped with
            | Some answer -> answer
            | None ->
                failwith
                    $"Syscall.%s{UnionCaseName.ofValue call} answered SteppedCall.%s{UnionCaseName.ofValue stepped}"
        )

    /// What the `write(2)` of `bytes` from `buffer` through `fd` by the only
    /// process's leader answers through the call's own functions, held to the
    /// same write made a step at a time (`WriteOutcomes.admitThenWrite`), in
    /// the shape `UnixSystem.step` answers it.
    let private writtenThroughSteps
        (fd : int)
        (buffer : UserBuffer<unit>)
        (bytes : ImmutableArray<byte>)
        (system : UnixSystem<int, string, unit>)
        : Result<ProcessFate<WriteOutcome<int>, int, string, unit>, WriteRefusal>
        =
        WriteOutcomes.admitThenWrite (Lone.leader system) fd buffer bytes system
        |> Result.map (fun step ->
            match step with
            | WriteStep.Returns (answer, after) -> ProcessFate.Continues (WriteOutcome.Returns answer, after)
            | WriteStep.ReturnsRaising (answer, signal, after) ->
                ProcessFate.Continues (WriteOutcome.ReturnsRaising (answer, signal), after)
            | WriteStep.ProcessEnded (ended, after) -> ProcessFate.ProcessEnded (ended, after)
            | WriteStep.WouldBlock (condition, after) ->
                ProcessFate.Continues (WriteOutcome.WouldBlock condition, after)
            | WriteStep.Interrupted after -> ProcessFate.Continues (WriteOutcome.Interrupted, after)
        )

    /// What a write's `fate` says, without the system it holds.
    let private outcomeOf
        (fate : ProcessFate<WriteOutcome<int>, int, string, unit>)
        : Choice<WriteOutcome<int>, EndedProcess>
        =
        match fate with
        | ProcessFate.Continues (outcome, _) -> Choice1Of2 outcome
        | ProcessFate.ProcessEnded (ended, _) -> Choice2Of2 ended

    /// How many bytes the `write(2)` of `count` bytes from `buffer` through
    /// `fd` by the only process's leader stops to copy through the call's own
    /// paused protocol (`UnixReadWrite.write`), from the buffer's start; `None`
    /// for one that answers without stopping to copy.
    let private copyAskedFor
        (fd : int)
        (buffer : UserBuffer<unit>)
        (count : int)
        (system : UnixSystem<int, string, unit>)
        : int option
        =
        match UnixReadWrite.tryWrite (Callers.leader system) fd buffer (uint64 count) system with
        | Ok (CallProgress.NeedsCopyIn paused) ->
            let range = PausedWrite.copyRange paused

            if range.FirstByte <> 0 then
                failwith $"write stopped to copy %A{range}, which does not start at the buffer's start"

            Some range.ByteCount
        | Ok (CallProgress.Answered _)
        | Error _ -> None

    /// `buffer` holding only its first `count` bytes, if it is readable: a
    /// step that copies more from it than that fails.
    let private holdingOnly
        (count : int)
        (buffer : CopiedArgument<unit, ImmutableArray<byte>>)
        : CopiedArgument<unit, ImmutableArray<byte>>
        =
        match buffer with
        | CopiedArgument.Readable (_, bytes) -> CopiedArgument.Readable ((), ImmutableArray.Create (bytes, 0, count))
        | CopiedArgument.Unmapped _
        | CopiedArgument.Opaque
        | CopiedArgument.Addressless -> buffer

    [<Test>]
    let ``every call on a pipe answers as the reference says`` () : unit =
        let property
            (
                platform : SimulatedUnixPlatform,
                startNonBlocking : bool,
                sigPipe : SignalDisposition<string>,
                ops : PipeOp list
            )
            : unit
            =
            let flavour = SimulatedUnixPlatform.flavour platform
            let darwin = flavour = SimulatedUnixFlavour.Darwin

            let flags =
                if startNonBlocking then
                    OpenFlagWords.nonBlock platform
                else
                    0

            // Without the standard streams, so that every descriptor the
            // property can name is one of the pipe's or a dup of one.
            let bare =
                (systemOn platform, [ 0 ; 1 ; 2 ])
                ||> List.fold (fun system fd ->
                    match UnixDescriptor.tryClose (Callers.leader system) fd system with
                    | Ok (_, system) -> system
                    | Error refusal -> failwith $"%A{refusal}"
                )
                |> withSigPipe sigPipe

            let (readFd, writeFd), system = pipeOrFail flags bare
            let created = UnixSystem.realtime system
            let mutable system = system
            let mutable nextGroup = 2
            // Set once a write's SIGPIPE has ended the process, after which
            // there is nothing left to call.
            let mutable ended = false
            // How many reads have taken bytes from the pipe.
            let mutable reads = 0L

            let mutable reference =
                {
                    Buffer = bufferModelFor platform
                    Fds = Map.ofList [ readFd, (PipeEnd.Read, 0) ; writeFd, (PipeEnd.Write, 1) ]
                    NonBlocking = Map.ofList [ 0, startNonBlocking ; 1, startNonBlocking ]
                    ReadAccess = created
                    Modified = created
                    Created = created
                }

            for i, op in List.indexed ops |> Seq.takeWhile (fun _ -> not ended) do
                // Each call at its own instant, so that a timestamp that moves is
                // seen to.
                system <- UnixSystem.advanceClock 1000L system

                let now = UnixSystem.realtime system
                let where () : string = $"%O{platform}, call %d{i} (%A{op})"

                let nonBlockingOf (fd : int) =
                    reference.NonBlocking.[snd reference.Fds.[fd]]

                match op with
                | PipeOp.Call (Syscall.Write (fd, buffer, count)) ->
                    let count = int count

                    // Whether the buffer is mapped, where the call's own
                    // functions and a write that sleeps hold it, and what it
                    // offers: its bytes, or, where the write cannot copy them,
                    // as many zeros, since what the reference takes of those
                    // depends only on their count.
                    let mapped, userBuffer, contents =
                        match buffer with
                        | CopiedArgument.Readable (_, bytes) -> true, UserBuffer.Mapped (), bytes
                        | CopiedArgument.Unmapped address ->
                            false, UserBuffer.Unmapped address, ImmutableArray.Create<byte> (Array.zeroCreate count)
                        | CopiedArgument.Opaque
                        | CopiedArgument.Addressless -> failwith $"%s{where ()}: the property makes no such buffer"

                    let takes, grown = modelWrite (List.ofSeq contents) reference.Buffer
                    let readerOpen = endOpen PipeEnd.Read reference

                    // A write copies only the bytes the pipe takes, through the
                    // write end while a reader is open: one that sleeps reads
                    // only the bytes it puts in, and the rest only once it can
                    // put them in. The step is handed a buffer holding no more,
                    // so a write that copies more fails.
                    let copies =
                        match Map.tryFind fd reference.Fds with
                        | Some (PipeEnd.Write, _) when readerOpen -> takes
                        | Some _
                        | None -> 0

                    let actual =
                        stepAs
                            (fun stepped ->
                                match stepped with
                                | SteppedCall.Write (fate, None) -> Some fate
                                | _ -> None
                            )
                            (Syscall.Write (fd, holdingOnly copies buffer, uint64 count))
                            system

                    // The same write through the call's own functions, held to
                    // it made a step at a time, answers alike and leaves the
                    // same system.
                    let throughSteps = writtenThroughSteps fd userBuffer contents system

                    match actual, throughSteps with
                    | Ok stepped, Ok steps when stepped = steps -> ()
                    | Error (SyscallRefusal.Write refusal), Error steps when refusal = steps -> ()
                    | _ ->
                        failwith
                            $"%s{where ()}: UnixSystem.tryStep answered %A{Result.map outcomeOf actual}, and the call's own functions %A{Result.map outcomeOf throughSteps}, or left another system"

                    match Map.tryFind fd reference.Fds with
                    | None ->
                        match actual with
                        | Ok (ProcessFate.Continues (WriteOutcome.Returns (WriteAnswer.Failed UnixError.EBADF), after)) ->
                            after |> shouldEqual system
                        | other -> failwith $"%s{where ()}: expected EBADF, got %A{other}"
                    | Some (PipeEnd.Read, _) ->
                        match actual with
                        | Ok (ProcessFate.Continues (WriteOutcome.Returns (WriteAnswer.Failed UnixError.EBADF), after)) ->
                            after |> shouldEqual system
                        | other -> failwith $"%s{where ()}: expected EBADF on the read end, got %A{other}"
                    | Some (PipeEnd.Write, _) ->

                    let nonBlocking = nonBlockingOf fd

                    // A write with no reader answers EPIPE and raises SIGPIPE,
                    // except Linux's zero-length one; it takes nothing and moves
                    // no timestamp, so all it changes is the signal state.
                    if not readerOpen && not (flavour = SimulatedUnixFlavour.Linux && count = 0) then
                        let raised = sigPipeFrom flavour (Lone.leader system)

                        let epipe = WriteOutcome.ReturnsRaising (WriteAnswer.Failed UnixError.EPIPE, raised)

                        match sigPipe, actual with
                        | SignalDisposition.Default, Ok (ProcessFate.ProcessEnded (endedProcess, after)) ->
                            EndedProcess.termination endedProcess
                            |> shouldEqual (ProcessTermination.Signaled (Signal.SIGPIPE, false))

                            EndedMachine.assertAsExit (Callers.leader system) system after
                            ended <- true
                        | SignalDisposition.Ignore, Ok (ProcessFate.Continues (outcome, after)) when outcome = epipe ->
                            after |> shouldEqual system
                        | SignalDisposition.Catch _, Ok (ProcessFate.Continues (outcome, after)) when outcome = epipe ->
                            // Pending as the write answers, once.
                            SignalState.pending (Lone.proc after).Signals |> shouldEqual [ raised ]

                            withSignals (Lone.proc system).Signals after
                            |> ForgedThread.settled (Callers.leader system)
                            |> shouldEqual system

                            // The writer takes it as it returns to user mode,
                            // where its handler runs and returns.
                            system <- ReturnsToUser.untilResumed (Callers.leader after) after
                        | _ -> failwith $"%s{where ()}: expected EPIPE and SIGPIPE under %A{sigPipe}, got %A{actual}"
                    else

                    // What the reference expects: an answer (and whether it reached
                    // the pipe), or a refusal.
                    let expected : Result<WriteAnswer * bool, unit> =
                        if flavour = SimulatedUnixFlavour.Linux && count = 0 then
                            Ok (WriteAnswer.Completed 0L, false)
                        elif count = 0 then
                            Ok (WriteAnswer.Completed 0L, true)
                        elif takes = 0 then
                            if nonBlocking then
                                Ok (WriteAnswer.Failed UnixError.EAGAIN, true)
                            else
                                Error ()
                        elif not mapped then
                            Ok (WriteAnswer.Failed UnixError.EFAULT, true)
                        elif takes < count && not nonBlocking then
                            Error ()
                        else
                            Ok (WriteAnswer.Completed (int64 takes), true)

                    match expected, actual with
                    | Error (), Ok (ProcessFate.Continues (WriteOutcome.WouldBlock condition, after)) when readerOpen ->
                        // The write sleeps, having put in what fits. The
                        // property's one thread is then asleep, so the call is
                        // checked here and not kept: the sequence carries on
                        // from the system it was made in.
                        let writer =
                            FileDescriptorRegistry.tryFindId fd (Lone.fileDescriptors system) |> Option.get

                        let parked =
                            {
                                Writer = SleepTarget.Waiting (writer, fd)
                                Buffer = TransferBuffer.Single userBuffer
                                Count = count
                                Written = takes
                                ReadsSeen = reads
                            }

                        Lone.parkedIn (Lone.leader system) after
                        |> shouldEqual (Some (ParkedSyscall.PipeWrite parked))

                        condition |> shouldEqual (WakeCondition.ofPark (ParkedSyscall.PipeWrite parked))

                        let pipe = UnixMachineState.pipe (pipeOf fd system) (Kernel.machine after)
                        PipeBuffer.held pipe.Buffer |> shouldEqual (modelHeld reference.Buffer + takes)
                        // A write that sleeps reads only the bytes it puts in,
                        // and the rest only once it can put them in.
                        copyAskedFor fd userBuffer count system
                        |> shouldEqual (if takes = 0 then None else Some takes)
                    | Ok (answer, _), Ok (ProcessFate.Continues (WriteOutcome.Returns actualAnswer, after)) when
                        answer = actualAnswer
                        ->
                        match answer with
                        | WriteAnswer.Completed n when n > 0L ->
                            // The caller extracts only what the pipe takes.
                            copyAskedFor fd userBuffer count system |> shouldEqual (Some takes)

                            reference <-
                                { reference with
                                    Buffer = grown
                                }
                        | WriteAnswer.Failed UnixError.EAGAIN
                        | WriteAnswer.Failed UnixError.EFAULT ->
                            // Nothing taken, but Darwin's buffer grows as the
                            // write would have grown it.
                            reference <-
                                { reference with
                                    Buffer = modelWithoutTaking grown reference.Buffer
                                }
                        | _ -> ()

                        if darwin then
                            reference <-
                                { reference with
                                    Modified = now
                                }

                        system <- after
                    | _ -> failwith $"%s{where ()}: expected %A{expected}, got %A{actual}"
                | PipeOp.Call (Syscall.Read (fd, buffer, count) as call) ->
                    let count = int count

                    let mapped =
                        match buffer with
                        | UserBuffer.Mapped _ -> true
                        | UserBuffer.Unmapped _ -> false
                        | UserBuffer.Opaque
                        | UserBuffer.Addressless -> failwith $"%s{where ()}: the property makes no such buffer"

                    let actual =
                        stepAs
                            (fun stepped ->
                                match stepped with
                                | SteppedCall.Read (outcome, after) -> Some (outcome, after)
                                | _ -> None
                            )
                            call
                            system

                    match Map.tryFind fd reference.Fds with
                    | None
                    | Some (PipeEnd.Write, _) ->
                        match actual with
                        | Ok (ReadOutcome.Answered (ReadAnswer.Failed UnixError.EBADF), after) ->
                            after |> shouldEqual system
                        | other -> failwith $"%s{where ()}: expected EBADF, got %A{other}"
                    | Some (PipeEnd.Read, _) ->

                    let held = modelHeld reference.Buffer

                    let expected : Result<ReadAnswer, unit> =
                        if count = 0 then
                            Ok (ReadAnswer.Completed CopyOutBytes.empty)
                        elif held = 0 then
                            if not (endOpen PipeEnd.Write reference) then
                                Ok (ReadAnswer.Completed CopyOutBytes.empty)
                            elif nonBlockingOf fd then
                                Ok (ReadAnswer.Failed UnixError.EAGAIN)
                            else
                                Error ()
                        elif not mapped then
                            Ok (ReadAnswer.Failed UnixError.EFAULT)
                        else
                            let bytes, _ = modelRead count reference.Buffer
                            Ok (ReadAnswer.Completed (CopyOutBytes.ofImmutableArray (ImmutableArray.CreateRange bytes)))

                    match expected, actual with
                    | Error (), Ok (ReadOutcome.WouldBlock condition, after) ->
                        // The read sleeps, having touched nothing but the
                        // timestamps it moves on Darwin. Checked here and not
                        // kept, as a sleeping write is.
                        let parked =
                            {
                                Reader =
                                    SleepTarget.Waiting (
                                        FileDescriptorRegistry.tryFindId fd (Lone.fileDescriptors system) |> Option.get,
                                        fd
                                    )
                                Buffer = TransferBuffer.Single buffer
                                Count = count
                            }

                        Lone.parkedIn (Lone.leader system) after
                        |> shouldEqual (Some (ParkedSyscall.PipeRead parked))

                        condition |> shouldEqual (WakeCondition.ofPark (ParkedSyscall.PipeRead parked))

                        let pipe = UnixMachineState.pipe (pipeOf fd system) (Kernel.machine after)
                        PipeBuffer.held pipe.Buffer |> shouldEqual 0
                    | Ok (ReadAnswer.Completed expectedBytes),
                      Ok (ReadOutcome.Answered (ReadAnswer.Completed bytes), after) ->
                        bytes |> shouldEqual expectedBytes
                        let _, drained = modelRead bytes.Length reference.Buffer

                        if not bytes.IsEmpty then
                            reads <- reads + 1L

                        reference <-
                            { reference with
                                Buffer = drained
                                ReadAccess = if darwin then now else reference.ReadAccess
                            }

                        system <- after
                    | Ok (ReadAnswer.Failed error), Ok (ReadOutcome.Answered (ReadAnswer.Failed actualError), after) when
                        error = actualError
                        ->
                        reference <-
                            { reference with
                                ReadAccess = if darwin then now else reference.ReadAccess
                            }

                        system <- after
                    | _ -> failwith $"%s{where ()}: expected %A{expected}, got %A{actual}"
                | PipeOp.SetNonBlocking (fd, value) ->
                    let answer, after =
                        UnixDescriptor.setNonBlocking (Callers.leader system) fd value system

                    match Map.tryFind fd reference.Fds with
                    | None -> answer |> shouldEqual (SetNonBlockingAnswer.Failed UnixError.EBADF)
                    | Some (_, group) ->
                        answer |> shouldEqual SetNonBlockingAnswer.Set

                        reference <-
                            { reference with
                                NonBlocking = Map.add group value reference.NonBlocking
                            }

                    system <- after
                | PipeOp.Call (Syscall.Dup fd as call) ->
                    let answer, after =
                        match
                            stepAs
                                (fun stepped ->
                                    match stepped with
                                    | SteppedCall.Dup (answer, after) -> Some (answer, after)
                                    | _ -> None
                                )
                                call
                                system
                        with
                        | Ok answered -> answered
                        | Error refusal -> failwith $"%s{where ()}: refused: %s{SyscallRefusal.describe refusal}"

                    match Map.tryFind fd reference.Fds, answer with
                    | None, DescriptorAnswer.Failed UnixError.EBADF -> ()
                    | Some shared, DescriptorAnswer.Returned newFd ->
                        reference <-
                            { reference with
                                Fds = Map.add newFd shared reference.Fds
                            }
                    | other -> failwith $"%s{where ()}: %A{other}"

                    system <- after
                | PipeOp.Call (Syscall.Close fd as call) ->
                    let actual =
                        stepAs
                            (fun stepped ->
                                match stepped with
                                | SteppedCall.Close (answer, after) -> Some (answer, after)
                                | _ -> None
                            )
                            call
                            system

                    match actual, Map.tryFind fd reference.Fds with
                    | Ok (SyscallAnswer.Failed UnixError.EBADF, _), None -> ()
                    | Ok (SyscallAnswer.Completed 0L, after), Some _ ->
                        reference <-
                            { reference with
                                Fds = Map.remove fd reference.Fds
                            }

                        system <- after
                    | other -> failwith $"%s{where ()}: %A{other}"
                | PipeOp.Poll fd ->
                    match flavour with
                    | SimulatedUnixFlavour.Darwin -> ()
                    | SimulatedUnixFlavour.Linux ->

                    match Map.tryFind fd reference.Fds with
                    | None -> ()
                    | Some (pipeEnd, _) ->

                    let id =
                        FileDescriptorRegistry.tryFindId fd (Lone.fileDescriptors system) |> Option.get

                    let expected =
                        match pipeEnd with
                        | PipeEnd.Read ->
                            (if modelHeld reference.Buffer > 0 then 0x41u else 0u)
                            ||| (if endOpen PipeEnd.Write reference then 0u else 0x10u)
                        | PipeEnd.Write ->
                            (if modelWritable reference.Buffer then 0x104u else 0u)
                            ||| (if endOpen PipeEnd.Read reference then 0u else 0x8u)

                    Lone.LinuxReadiness.ofDescription id system |> shouldEqual expected
                | PipeOp.Call (Syscall.BytesAvailable (fd, _) as call) ->
                    let actual =
                        stepAs
                            (fun stepped ->
                                match stepped with
                                | SteppedCall.BytesAvailable (answer, _) -> Some answer
                                | _ -> None
                            )
                            call
                            system

                    match Map.tryFind fd reference.Fds with
                    | None -> actual |> shouldEqual (Ok (BytesAvailableAnswer.Failed UnixError.EBADF))
                    | Some (pipeEnd, _) ->
                        let expected =
                            match flavour, pipeEnd with
                            | SimulatedUnixFlavour.Darwin, PipeEnd.Write -> 0
                            | _ -> modelHeld reference.Buffer

                        actual |> shouldEqual (Ok (BytesAvailableAnswer.Reported expected))
                | PipeOp.Call (Syscall.FStat (fd, _) as call) ->
                    let actual =
                        stepAs
                            (fun stepped ->
                                match stepped with
                                | SteppedCall.FStat answer -> Some answer
                                | _ -> None
                            )
                            call
                            system

                    match Map.tryFind fd reference.Fds with
                    | None -> actual |> shouldEqual (Ok (FileStatusAnswer.Failed UnixError.EBADF))
                    | Some (pipeEnd, _) ->
                        let status =
                            match actual with
                            | Ok (FileStatusAnswer.Reported status) -> status
                            | other -> failwith $"%s{where ()}: %A{other}"

                        status.Mode &&& 0o170000 |> shouldEqual 0o010000

                        let expectedSize =
                            match flavour, pipeEnd with
                            | SimulatedUnixFlavour.Linux, _ -> 0L
                            | SimulatedUnixFlavour.Darwin, PipeEnd.Read -> int64 (modelHeld reference.Buffer)
                            | SimulatedUnixFlavour.Darwin, PipeEnd.Write ->
                                if endOpen PipeEnd.Read reference then
                                    int64 (modelHeld reference.Buffer)
                                else
                                    0L

                        status.Size |> shouldEqual expectedSize

                        let expectedAccess =
                            match pipeEnd with
                            | PipeEnd.Read -> reference.ReadAccess
                            | PipeEnd.Write -> reference.Created

                        (status.AccessTime, status.ModificationTime, status.StatusChangeTime)
                        |> shouldEqual (expectedAccess, reference.Modified, reference.Modified)
                | PipeOp.Call other ->
                    failwith
                        $"Syscall.%s{UnionCaseName.ofValue other} is not generated by the pipe's reference property"

                assertSound where system

                // The pipe lives exactly while some descriptor names an end.
                Map.count (madePipes system)
                |> shouldEqual (if Map.isEmpty reference.Fds then 0 else 1)

        let gen =
            gen {
                let! platform = Gen.elements platforms
                let! startNonBlocking = Gen.elements [ true ; false ]
                let! sigPipe = Gen.elements sigPipeDispositions
                let! ops = Gen.listOf opGen |> Gen.map (List.truncate 50)
                return platform, startNonBlocking, sigPipe, ops
            }

        Check.One (Config.QuickThrowOnFailure.WithMaxTest 400, Prop.forAll (Arb.fromGen gen) property)

    // --- pipe2's flags ---

    /// What each single bit of `pipe2`'s flag word answered, as
    /// `pipe-syscalls.c` measured it: `None` for EINVAL, `Some true` for a pipe
    /// whose ends carry `O_NONBLOCK`, `Some false` for one whose do not, and the
    /// rest refused. The x86-64 Linux column differs from aarch64's in
    /// `O_DIRECT` alone, which the uapi header numbers 0x4000 there.
    let private singleBitAnswer (platform : SimulatedUnixPlatform) (bit : int) : Result<bool option, unit> =
        let flag = 1 <<< bit

        match SimulatedUnixPlatform.flavour platform, SimulatedUnixPlatform.architecture platform with
        | SimulatedUnixFlavour.Linux, architecture ->
            let direct =
                match architecture with
                | SimulatedUnixArchitecture.Arm64 -> 0x10000
                | SimulatedUnixArchitecture.X64 -> 0x4000

            if flag = 0x800 then Ok (Some true)
            elif flag = 0x80000 then Ok (Some false)
            elif flag = direct || flag = 0x80 then Error ()
            else Ok None
        | SimulatedUnixFlavour.Darwin, _ ->
            if flag = 0x4 then
                Ok (Some true)
            elif flag = 0x1000000 || flag = 0x8000000 then
                Ok (Some false)
            else
                Ok None

    [<Test>]
    let ``pipe2 answers each single flag bit as measured`` () : unit =
        for platform in platforms do
            for bit in 0..31 do
                let flags = 1 <<< bit
                let initial = systemOn platform

                match
                    singleBitAnswer platform bit,
                    UnixPipe.tryPipe2 (Callers.leader initial) flags (UserBuffer.Mapped ()) initial
                with
                | Ok None, Ok (Pipe2Answer.Failed UnixError.EINVAL, after) -> after |> shouldEqual initial
                | Ok (Some nonBlocking), Ok (Pipe2Answer.Created (readFd, writeFd), after) ->
                    (readFd, writeFd) |> shouldEqual (3, 4)

                    UnixDescriptor.isNonBlocking (Callers.leader after) readFd after
                    |> shouldEqual (Some nonBlocking)

                    UnixDescriptor.isNonBlocking (Callers.leader after) writeFd after
                    |> shouldEqual (Some nonBlocking)

                    assertSound (fun () -> $"%O{platform} bit %d{bit}") after
                | Error (), Error (Pipe2Refusal.PacketMode _)
                | Error (), Error (Pipe2Refusal.NotificationPipe _) -> ()
                | expected, actual -> failwith $"%O{platform}, bit %d{bit}: expected %A{expected}, got %A{actual}"

    [<Test>]
    let ``pipe2 rejects a flag word exactly when some bit in it is rejected alone`` () : unit =
        let property (platform : SimulatedUnixPlatform, flags : int) : unit =
            let rejected =
                [ 0..31 ]
                |> List.exists (fun bit -> flags &&& (1 <<< bit) <> 0 && singleBitAnswer platform bit = Ok None)

            let system = systemOn platform

            match UnixPipe.tryPipe2 (Callers.leader system) flags (UserBuffer.Mapped ()) system with
            | Ok (Pipe2Answer.Failed UnixError.EINVAL, _) when rejected -> ()
            | Ok (Pipe2Answer.Created _, _)
            | Error _ when not rejected -> ()
            | other -> failwith $"%O{platform}, flags 0x%x{flags}: %A{other}"

        let flagsGen =
            Gen.oneof
                [
                    ArbMap.defaults |> ArbMap.generate<int>
                    Gen.subListOf [ 0x4 ; 0x80 ; 0x800 ; 0x4000 ; 0x10000 ; 0x80000 ; 0x1000000 ; 0x8000000 ]
                    |> Gen.map (List.fold (|||) 0)
                ]

        Check.One (
            Config.QuickThrowOnFailure.WithMaxTest 500,
            Prop.forAll (Arb.fromGen (Gen.zip (Gen.elements platforms) flagsGen)) property
        )

    [<Test>]
    let ``pipe2 through a bad destination: EFAULT on Linux, leaving nothing behind, and refused on Darwin`` () : unit =
        let linux = systemOn SimulatedUnixPlatform.linuxArm64

        UnixPipe.tryPipe2 (Callers.leader linux) 0 (UserBuffer.Unmapped 8UL) linux
        |> shouldEqual (Ok (Pipe2Answer.Failed UnixError.EFAULT, linux))

        // The flags first, on both: measured, an invalid flag word is EINVAL
        // through NULL as through a good array.
        UnixPipe.tryPipe2 (Callers.leader linux) 1 (UserBuffer.Unmapped 0UL) linux
        |> shouldEqual (Ok (Pipe2Answer.Failed UnixError.EINVAL, linux))

        let darwin = systemOn SimulatedUnixPlatform.macOsArm64

        UnixPipe.tryPipe2 (Callers.leader darwin) 0 (UserBuffer.Unmapped 0UL) darwin
        |> shouldEqual (Error Pipe2Refusal.FatalToTheProcess)

        UnixPipe.tryPipe2 (Callers.leader darwin) 1 (UserBuffer.Unmapped 0UL) darwin
        |> shouldEqual (Ok (Pipe2Answer.Failed UnixError.EINVAL, darwin))

        UnixPipe.tryPipe2 (Callers.leader linux) 0 UserBuffer.Opaque linux
        |> shouldEqual (Error (Pipe2Refusal.Buffer BufferRefusal.OpaqueAtTransfer))

    [<Test>]
    let ``pipe2 takes the lowest free descriptor for the read end and the next for the write end`` () : unit =
        for platform in platforms do
            let (r, w), system = pipeOrFail 0 (systemOn platform)
            (r, w) |> shouldEqual (3, 4)

            let system =
                match UnixDescriptor.tryClose (Callers.leader system) r system with
                | Ok (_, system) -> system
                | Error refusal -> failwith $"%A{refusal}"

            let (r, w), _ = pipeOrFail 0 system
            (r, w) |> shouldEqual (3, 5)

    // --- fstat ---

    [<Test>]
    let ``fstat of a Linux pipe: 0600 FIFO, one inode for both ends, the pipe device, and nothing moves`` () : unit =
        let system =
            imageOn SimulatedUnixPlatform.linuxX64
            |> (Launched.bootWith
                    (Launched.credentials (
                        Credentials.ofIds (UserId.parseOrFail "test" 1234u) (GroupId.parseOrFail "test" 99u) []
                    ))
                    UnixSystem.pipedStandardStreams
                    0
                    (CpuId 0))

        let (r, w), system = pipeOrFail 0 system
        let (r2, w2), system = pipeOrFail 0 system

        let system = UnixSystem.advanceClock 5_000_000L system

        let _, system = writeOrFail w (payload 0 10) system
        let _, system = readOrFail r 3 system

        let read = fstatOrFail r system
        let write = fstatOrFail w system
        read.Mode |> shouldEqual 0o010600
        write.Mode |> shouldEqual 0o010600
        read.Inode |> shouldEqual write.Inode
        (fstatOrFail r2 system).Inode |> shouldEqual (fstatOrFail w2 system).Inode
        (fstatOrFail r2 system).Inode |> shouldNotEqual read.Inode
        read.DeviceId |> shouldEqual 0xcL
        (read.Size, write.Size) |> shouldEqual (0L, 0L)

        (read.UserId, read.GroupId)
        |> shouldEqual (UserId.parseOrFail "test" 1234u, GroupId.parseOrFail "test" 99u)

        read.BirthTime |> shouldEqual None

        for status in [ read ; write ] do
            (status.AccessTime, status.ModificationTime, status.StatusChangeTime)
            |> shouldEqual (UnixTimestamp.epoch, UnixTimestamp.epoch, UnixTimestamp.epoch)

    [<Test>]
    let ``fstat of a Darwin pipe: 0660 FIFO, an inode per end, device 0, the bytes held, and birth at the epoch``
        ()
        : unit
        =
        // Made a second after boot, so that a birth time of the pipe's creation
        // would not read as the epoch.
        let booted = systemOn SimulatedUnixPlatform.macOsArm64

        let (r, w), system = pipeOrFail 0 (UnixSystem.advanceClock 1_000_000_000L booted)

        let _, system = writeOrFail w (payload 0 10) system
        let _, system = readOrFail r 3 system
        let read = fstatOrFail r system
        let write = fstatOrFail w system
        (read.Mode, write.Mode) |> shouldEqual (0o010660, 0o010660)
        read.Inode |> shouldNotEqual write.Inode
        (read.DeviceId, write.DeviceId) |> shouldEqual (0L, 0L)
        (read.Size, write.Size) |> shouldEqual (7L, 7L)
        read.BirthTime |> shouldEqual (Some UnixTimestamp.epoch)

        // Once the read end has gone, the write end reports nothing held.
        let system =
            match UnixDescriptor.tryClose (Callers.leader system) r system with
            | Ok (_, system) -> system
            | Error refusal -> failwith $"%A{refusal}"

        (fstatOrFail w system).Size |> shouldEqual 0L

    [<Test>]
    let ``on Darwin a read moves the read end's atime and a write both ends' mtime and ctime, whatever they answer``
        ()
        : unit
        =
        let (r, w), system = pipeOrFail 0 (systemOn SimulatedUnixPlatform.macOsArm64)

        let tick (system : UnixSystem<int, string, unit>) =
            UnixSystem.advanceClock 1_000_000L system

        let times fd system =
            let status = fstatOrFail fd system
            status.AccessTime, status.ModificationTime, status.StatusChangeTime

        let start = UnixSystem.realtime system

        // A blocking read of 0 bytes: answered 0, and the read end's atime moves.
        let system = tick system
        let t1 = UnixSystem.realtime system
        let answer, system = readOrFail r 0 system
        answer |> shouldEqual (ReadAnswer.Completed CopyOutBytes.empty)
        times r system |> shouldEqual (t1, start, start)
        times w system |> shouldEqual (start, start, start)

        // A write of 0 bytes moves both ends' mtime and ctime.
        let system = tick system
        let t2 = UnixSystem.realtime system
        let answer, system = writeOrFail w ImmutableArray.Empty system
        answer |> shouldEqual (WriteAnswer.Completed 0L)
        times r system |> shouldEqual (t1, t2, t2)
        times w system |> shouldEqual (start, t2, t2)

        // An EFAULT write moves them too, and changes nothing else.
        let system = tick system
        let t3 = UnixSystem.realtime system

        match WriteOutcomes.admitWrite w (UserBuffer.Unmapped 8UL) 5UL system with
        | Ok (WriteAdmission.Answered (WriteAnswer.Failed UnixError.EFAULT), after) ->
            times w after |> shouldEqual (start, t3, t3)
            (fstatOrFail r after).Size |> shouldEqual 0L
        | other -> failwith $"%A{other}"

    [<Test>]
    let ``on Linux no call moves a pipe's timestamps`` () : unit =
        let platform = SimulatedUnixPlatform.linuxArm64

        let (r, w), system =
            pipeOrFail (OpenFlagWords.nonBlock platform) (systemOn platform)

        let before = fstatOrFail r system

        let system = UnixSystem.advanceClock 1_000_000L system

        let _, system = readOrFail r 5 system
        let _, system = writeOrFail w (payload 0 10) system
        let _, system = readOrFail r 5 system
        let _, system = writeOrFail w ImmutableArray.Empty system

        for fd in [ r ; w ] do
            let after = fstatOrFail fd system

            (after.AccessTime, after.ModificationTime, after.StatusChangeTime)
            |> shouldEqual (before.AccessTime, before.ModificationTime, before.StatusChangeTime)

    // --- EPIPE, blocking, and what else a transfer answers ---

    /// Every row of `pipe-epipe-sweep.c` the model can be asked: a write into a
    /// pipe whose reader has closed, from the leader, for each fill, flag,
    /// count, buffer and disposition the probe swept.
    [<Test>]
    let ``a write with no reader answers EPIPE and raises SIGPIPE, except Linux's zero-length write`` () : unit =
        for platform in platforms do
            let flavour = SimulatedUnixPlatform.flavour platform
            let pipeBuf = PipeBuffer.atomicWriteLimit (PipeBuffer.empty platform)

            for fill in [ 0 ; 1000 ; -1 ] do
                for nonBlocking in [ false ; true ] do
                    for count in [ 0 ; 1 ; pipeBuf ; pipeBuf + 1 ; 65536 ; 100000 ] do
                        for buffer in [ UserBuffer.Mapped () ; UserBuffer.Unmapped 0UL ; UserBuffer.Unmapped 8UL ] do
                            for disposition in sigPipeDispositions do
                                let where () : string =
                                    $"%O{platform}, fill %d{fill}, O_NONBLOCK %b{nonBlocking}, count %d{count}, %A{buffer}, %A{disposition}"

                                let (r, w), system =
                                    pipeOrFail (OpenFlagWords.nonBlock platform) (systemOn platform)

                                // Filled through the non-blocking write end, then
                                // the flag set as the row asks.
                                let system =
                                    match fill with
                                    | 0 -> system
                                    | -1 ->
                                        let rec fillUp (system : UnixSystem<int, string, unit>) =
                                            match writeOrFail w (payload 0 4096) system with
                                            | WriteAnswer.Completed _, system -> fillUp system
                                            | WriteAnswer.Failed UnixError.EAGAIN, system ->
                                                match writeOrFail w (payload 0 1) system with
                                                | WriteAnswer.Completed _, system -> fillUp system
                                                | _, system -> system
                                            | other -> failwith $"%s{where ()}: filling: %A{other}"

                                        fillUp system
                                    | n -> writeOrFail w (payload 0 n) system |> snd

                                let system =
                                    UnixDescriptor.setNonBlocking (Callers.leader system) w nonBlocking system
                                    |> snd

                                let system =
                                    match UnixDescriptor.tryClose (Callers.leader system) r system with
                                    | Ok (_, system) -> system
                                    | Error refusal -> failwith $"%A{refusal}"
                                    |> withSigPipe disposition
                                    |> fun system -> UnixSystem.advanceClock 1000L system

                                let actual =
                                    WriteOutcomes.admitThenWrite (Lone.leader system) w buffer (payload 0 count) system

                                let raised = sigPipeFrom flavour (Lone.leader system)

                                // Every row but Linux's zero-length one raises.
                                let raises = not (flavour = SimulatedUnixFlavour.Linux && count = 0)

                                match raises, disposition, actual with
                                | false, _, Ok (WriteStep.Returns (answer, after)) ->
                                    // Nothing raised, nothing changed.
                                    answer |> shouldEqual (WriteAnswer.Completed 0L)
                                    after |> shouldEqual system
                                | true, SignalDisposition.Default, Ok (WriteStep.ProcessEnded (endedProcess, after)) ->
                                    EndedProcess.termination endedProcess
                                    |> shouldEqual (ProcessTermination.Signaled (Signal.SIGPIPE, false))

                                    EndedMachine.assertAsExit (Callers.leader system) system after
                                | true, SignalDisposition.Ignore, Ok (WriteStep.ReturnsRaising (answer, signal, after)) ->
                                    (answer, signal) |> shouldEqual (WriteAnswer.Failed UnixError.EPIPE, raised)
                                    // No timestamp moves, even on Darwin.
                                    after |> shouldEqual system
                                | true, SignalDisposition.Catch _, Ok (WriteStep.ReturnsRaising (answer, signal, after)) ->
                                    (answer, signal) |> shouldEqual (WriteAnswer.Failed UnixError.EPIPE, raised)
                                    SignalState.pending (Lone.proc after).Signals |> shouldEqual [ raised ]

                                    // The writer takes the SIGPIPE as it returns
                                    // to user mode, which it owes before its next
                                    // call; nothing else changed.
                                    Lone.owedBy (Lone.leader system) after
                                    |> shouldEqual (Some OwedReturn.SignalDue)

                                    withSignals (Lone.proc system).Signals after
                                    |> ForgedThread.settled (Callers.leader system)
                                    |> shouldEqual system
                                | _ -> failwith $"%s{where ()}: %A{actual}"

    [<Test>]
    let ``a blocking read of an empty pipe with a writer sleeps; with no writer it is end of file`` () : unit =
        for platform in platforms do
            let (r, w), system = pipeOrFail 0 (systemOn platform)

            match UnixReadWrite.tryRead (Callers.leader system) r (UserBuffer.Mapped ()) 10UL system with
            | Ok (ReadOutcome.WouldBlock _, _) -> ()
            | other -> failwith $"%O{platform}: %A{other}"

            // A NULL buffer is not consulted before the read sleeps.
            match UnixReadWrite.tryRead (Callers.leader system) r (UserBuffer.Unmapped 0UL) 10UL system with
            | Ok (ReadOutcome.WouldBlock _, _) -> ()
            | other -> failwith $"%O{platform}: %A{other}"

            let system =
                match UnixDescriptor.tryClose (Callers.leader system) w system with
                | Ok (_, system) -> system
                | Error refusal -> failwith $"%A{refusal}"

            match ReadOutcomes.read r (UserBuffer.Unmapped 0UL) 10UL system with
            | Ok (ReadAnswer.Completed bytes, _) -> bytes.Length |> shouldEqual 0
            | other -> failwith $"%O{platform}: %A{other}"

    [<Test>]
    let ``a blocking write that would not fit sleeps having put in what fits, and one that fits completes`` () : unit =
        for platform in platforms do
            let (_, w), system = pipeOrFail 0 (systemOn platform)

            match
                WriteOutcomes.admitThenWrite (Lone.leader system) w (UserBuffer.Mapped ()) (payload 0 70000) system
            with
            | Ok (WriteStep.WouldBlock (_, after)) ->
                match Lone.parkedIn (Lone.leader system) after with
                | Some (ParkedSyscall.PipeWrite parked) -> (parked.Count, parked.Written) |> shouldEqual (70000, 65536)
                | other -> failwith $"%O{platform}: %A{other}"
            | other -> failwith $"%O{platform}: %A{other}"

            let answer, _ = writeOrFail w (payload 0 65536) system
            answer |> shouldEqual (WriteAnswer.Completed 65536L)

    [<Test>]
    let ``lseek, pread, pwrite, ftruncate, posix_fadvise and getdents answer a pipe end as measured`` () : unit =
        for platform in platforms do
            let (r, w), system = pipeOrFail 0 (systemOn platform)
            let flavour = SimulatedUnixPlatform.flavour platform

            for fd in [ r ; w ] do
                for whence in 0..4 do
                    match UnixDescriptor.tryLseek (Callers.leader system) fd 0L whence system with
                    | Ok (SyscallAnswer.Failed UnixError.ESPIPE, _) -> ()
                    | other -> failwith $"%O{platform}: lseek(%d{fd}, 0, %d{whence}): %A{other}"

                // Linux checks the whence first; Darwin the descriptor.
                let expected =
                    match flavour with
                    | SimulatedUnixFlavour.Linux -> UnixError.EINVAL
                    | SimulatedUnixFlavour.Darwin -> UnixError.ESPIPE

                match UnixDescriptor.tryLseek (Callers.leader system) fd 0L 99 system with
                | Ok (SyscallAnswer.Failed error, _) -> error |> shouldEqual expected
                | other -> failwith $"%O{platform}: %A{other}"

                match UnixDescriptor.tryFtruncate (Callers.leader system) fd 0L system with
                | Ok (SyscallAnswer.Failed UnixError.EINVAL, _) -> ()
                | other -> failwith $"%O{platform}: %A{other}"

                match UnixNamespace.tryReadDirectoryEntry (Callers.leader system) fd system with
                | Ok (ReadDirectoryAnswer.Failed error, _) ->
                    error
                    |> shouldEqual (
                        match flavour with
                        | SimulatedUnixFlavour.Linux -> UnixError.ENOTDIR
                        | SimulatedUnixFlavour.Darwin -> UnixError.ENOTSUP
                    )
                | other -> failwith $"%O{platform}: %A{other}"

            // The pread tie on the write end, and the pwrite tie on the read end:
            // Linux answers unseekability, Darwin the access mode.
            let tie =
                match flavour with
                | SimulatedUnixFlavour.Linux -> UnixError.ESPIPE
                | SimulatedUnixFlavour.Darwin -> UnixError.EBADF

            PReadUnchanged.pread r (UserBuffer.Mapped ()) 1UL 0L system
            |> shouldEqual (Ok (ReadAnswer.Failed UnixError.ESPIPE))

            PReadUnchanged.pread w (UserBuffer.Mapped ()) 1UL 0L system
            |> shouldEqual (Ok (ReadAnswer.Failed tie))

            match Lone.UnixReadWrite.tryAdmitPWrite r (UserBuffer.Mapped ()) 1UL 0L system with
            | Ok (PWriteAdmission.Answered (WriteAnswer.Failed error)) -> error |> shouldEqual tie
            | other -> failwith $"%O{platform}: %A{other}"

            match flavour with
            | SimulatedUnixFlavour.Linux ->
                UnixDescriptor.tryPosixFadvise (Callers.leader system) r 0L 0L 0 system
                |> shouldEqual (Ok (FileAdviceAnswer.Failed UnixError.ESPIPE))
            | SimulatedUnixFlavour.Darwin -> ()

    [<Test>]
    let ``flock on Linux contends between a pipe's two ends and not with another pipe; Darwin refuses it`` () : unit =
        // The process's leader, which every system here starts with.
        let thread = 0

        let lockExNb = 2 ||| 4

        let (r, w), system = pipeOrFail 0 (systemOn SimulatedUnixPlatform.linuxX64)

        let (r2, _), system = pipeOrFail 0 system

        let flockOf fd system =
            match UnixDescriptor.tryFlock (Callers.thread thread system) fd lockExNb system with
            | Ok (SyscallOutcome.Answered answer, system) -> answer, system
            | other -> failwith $"%A{other}"

        let first, system = flockOf r system
        first |> shouldEqual (SyscallAnswer.Completed 0L)
        let second, system = flockOf w system
        second |> shouldEqual (SyscallAnswer.Failed UnixError.EAGAIN)
        let third, _ = flockOf r2 system
        third |> shouldEqual (SyscallAnswer.Completed 0L)

        let (r, _), darwin = pipeOrFail 0 (systemOn SimulatedUnixPlatform.macOsArm64)

        match UnixDescriptor.tryFlock (Callers.thread thread darwin) r lockExNb darwin with
        | Error (FLockRefusal.DarwinPipe _) -> ()
        | other -> failwith $"%A{other}"

    [<Test>]
    let ``fstatfs of a pipe end is the pipe filesystem on Linux and EINVAL on Darwin`` () : unit =
        let (r, _), linux = pipeOrFail 0 (systemOn SimulatedUnixPlatform.linuxX64)

        match UnixPathResolution.fstatfs (Callers.leader linux) r (UserBuffer.Mapped ()) linux with
        | FileSystemStatisticsAnswer.Reported statistics ->
            FileSystemStatistics.typeFields statistics
            |> shouldEqual (FileSystemTypeFields.Linux 0x50495045L)
        | other -> failwith $"%A{other}"

        let (r, _), darwin = pipeOrFail 0 (systemOn SimulatedUnixPlatform.macOsArm64)

        UnixPathResolution.fstatfs (Callers.leader darwin) r (UserBuffer.Mapped ()) darwin
        |> shouldEqual (FileSystemStatisticsAnswer.Failed UnixError.EINVAL)

    // --- FIONREAD and the terminal questions ---

    [<Test>]
    let ``FIONREAD: EBADF first, then EFAULT for a bad destination, and a non-pipe is refused`` () : unit =
        for platform in platforms do
            let (r, w), system = pipeOrFail 0 (systemOn platform)
            let _, system = writeOrFail w (payload 0 5) system

            UnixDescriptor.tryBytesAvailable (Callers.leader system) 99 (UserBuffer.Unmapped 8UL) system
            |> Result.map fst
            |> shouldEqual (Ok (BytesAvailableAnswer.Failed UnixError.EBADF))

            for fd in [ r ; w ] do
                UnixDescriptor.tryBytesAvailable (Callers.leader system) fd (UserBuffer.Unmapped 0UL) system
                |> Result.map fst
                |> shouldEqual (Ok (BytesAvailableAnswer.Failed UnixError.EFAULT))

            // The launched standard streams are pipes too, and empty.
            UnixDescriptor.tryBytesAvailable (Callers.leader system) 1 (UserBuffer.Mapped ()) system
            |> Result.map fst
            |> shouldEqual (Ok (BytesAvailableAnswer.Reported 0))

            let socketFd, system =
                NewSocket.create SocketDomain.Inet SocketKind.Stream SocketProtocol.Tcp system

            match UnixDescriptor.tryBytesAvailable (Callers.leader system) socketFd (UserBuffer.Mapped ()) system with
            | Error (BytesAvailableRefusal.UnmodelledTarget fd) when fd = socketFd -> ()
            | other -> failwith $"%A{other}"

    [<Test>]
    let ``FIONREAD on the write end reports the bytes held on Linux, even with no reader, and 0 on Darwin`` () : unit =
        for platform in platforms do
            let (r, w), system = pipeOrFail 0 (systemOn platform)
            let _, system = writeOrFail w (payload 0 5) system

            let system =
                match UnixDescriptor.tryClose (Callers.leader system) r system with
                | Ok (_, system) -> system
                | Error refusal -> failwith $"%A{refusal}"

            let expected =
                match SimulatedUnixPlatform.flavour platform with
                | SimulatedUnixFlavour.Linux -> 5
                | SimulatedUnixFlavour.Darwin -> 0

            UnixDescriptor.tryBytesAvailable (Callers.leader system) w (UserBuffer.Mapped ()) system
            |> Result.map fst
            |> shouldEqual (Ok (BytesAvailableAnswer.Reported expected))

    [<Test>]
    let ``tcgetattr answers each descriptor kind as measured`` () : unit =
        for platform in platforms do
            let flavour = SimulatedUnixPlatform.flavour platform
            let (r, w), system = pipeOrFail 0 (systemOn platform)

            let answer fd system =
                match UnixDescriptor.terminalAttributes (Callers.leader system) fd system with
                | TerminalAttributesAnswer.NotATerminal error -> error
                | TerminalAttributesAnswer.Attributes _ -> failwith $"fd %d{fd} is a terminal"

            for fd in [ 0 ; 1 ; 2 ; r ; w ] do
                answer fd system |> shouldEqual UnixError.ENOTTY

            answer 99 system |> shouldEqual UnixError.EBADF

            let socket domain kind system =
                match UnixSocket.trySocket (Callers.leader system) domain kind 0 system with
                | Ok (DescriptorAnswer.Returned fd, system) -> fd, system
                | other -> failwith $"%A{other}"

            let inet = SimulatedUnixPlatform.internetAddressFamily
            // AF_UNIX, which both flavours number 1.
            let unixDomain = 1
            let tcp, system = socket inet 1 system
            let local, system = socket unixDomain 1 system

            let expectedInet, expectedUnix =
                match flavour with
                | SimulatedUnixFlavour.Linux -> UnixError.ENOTTY, UnixError.ENOTTY
                | SimulatedUnixFlavour.Darwin -> UnixError.ENXIO, UnixError.EOPNOTSUPP

            answer tcp system |> shouldEqual expectedInet
            answer local system |> shouldEqual expectedUnix

    // --- poll and epoll ---

    [<Test>]
    let ``poll reports a pipe's levels as measured on Linux`` () : unit =
        let platform = SimulatedUnixPlatform.linuxX64

        let (r, w), system =
            pipeOrFail (OpenFlagWords.nonBlock platform) (systemOn platform)

        let level fd system =
            let id =
                FileDescriptorRegistry.tryFindId fd (Lone.fileDescriptors system) |> Option.get

            Lone.LinuxReadiness.ofDescription id system

        (level r system, level w system) |> shouldEqual (0u, 0x104u)
        let _, full = writeOrFail w (payload 0 65536) system
        (level r full, level w full) |> shouldEqual (0x41u, 0u)

        let closeOrFail fd system =
            match UnixDescriptor.tryClose (Callers.leader system) fd system with
            | Ok (_, system) -> system
            | Error refusal -> failwith $"%A{refusal}"

        level w (closeOrFail r system) |> shouldEqual 0x10cu
        level w (closeOrFail r full) |> shouldEqual 0x8u
        level r (closeOrFail w system) |> shouldEqual 0x10u
        level r (closeOrFail w full) |> shouldEqual 0x51u

    [<Test>]
    let ``epoll will not register a pipe end, and a pipe end is not an epoll instance to wait on`` () : unit =
        let (r, w), system = pipeOrFail 0 (systemOn SimulatedUnixPlatform.linuxX64)

        let epoll, system =
            match UnixPoll.tryEpollCreate1 (Callers.leader system) 0 system with
            | Ok (DescriptorAnswer.Returned epoll, system) -> epoll, system
            | other -> failwith $"%A{other}"

        let edge = EpollEvents.In ||| EpollEvents.EdgeTriggered

        for fd in [ r ; w ] do
            match
                UnixPoll.tryEpollCtl (Callers.leader system) epoll 1 fd (EpollEventArgument.Readable (edge, 0UL)) system
            with
            | Error (EpollCtlRefusal.PipeTarget refused) -> refused |> shouldEqual fd
            | other -> failwith $"%A{other}"

            match
                UnixPoll.tryEpollCtl (Callers.leader system) epoll 2 fd (EpollEventArgument.Readable (edge, 0UL)) system
            with
            | Ok (EpollCtlAnswer.Failed EpollCtlError.NotRegistered, _) -> ()
            | other -> failwith $"%A{other}"

            let system = Threads.ensure 1 system

            match UnixPoll.tryEpollWait (Callers.thread 1 system) fd 1 (UserBuffer.Mapped ()) 0 system with
            | Ok (EpollWaitOutcome.Failed UnixError.EINVAL, _) -> ()
            | other -> failwith $"%A{other}"

    // --- the table ---

    [<Test>]
    let ``a pipe lives while any descriptor names either end, and a dup keeps an end open`` () : unit =
        for platform in platforms do
            let (r, w), system = pipeOrFail 0 (systemOn platform)

            let closeOrFail fd system =
                match UnixDescriptor.tryClose (Callers.leader system) fd system with
                | Ok (SyscallAnswer.Completed _, system) -> system
                | other -> failwith $"%A{other}"

            let dupped, system =
                match Answered.dup (Callers.leader system) w system with
                | DescriptorAnswer.Returned fd, system -> fd, system
                | other -> failwith $"%A{other}"

            let system = closeOrFail w system

            // The dup holds the write end open: an empty read is not end of file.
            match UnixReadWrite.tryRead (Callers.leader system) r (UserBuffer.Mapped ()) 1UL system with
            | Ok (ReadOutcome.WouldBlock _, _) -> ()
            | other -> failwith $"%A{other}"

            let system = closeOrFail r system
            Map.count (madePipes system) |> shouldEqual 1
            let system = closeOrFail dupped system
            Map.isEmpty (madePipes system) |> shouldEqual true
            assertSound (fun () -> $"%O{platform}") system

    [<Test>]
    let ``wouldTake is the count write takes, and offering only that prefix changes nothing`` () : unit =
        let property (platform : SimulatedUnixPlatform, ops : PipeBufferOp list, count : int) : unit =
            let mutable buffer = PipeBuffer.empty platform

            for op in ops do
                match op with
                | PipeBufferOp.Write n -> buffer <- snd (PipeBuffer.write (payload 0 n) buffer)
                | PipeBufferOp.Read n -> buffer <- snd (PipeBuffer.read n buffer)

            let taken = PipeBuffer.wouldTake count buffer
            let written, afterWhole = PipeBuffer.write (payload 0 count) buffer
            taken |> shouldEqual written

            // Offered only the prefix it takes, the buffer takes all of it and
            // ends as it would have offered the whole.
            let prefixWritten, afterPrefix = PipeBuffer.write (payload 0 taken) buffer
            prefixWritten |> shouldEqual taken
            afterPrefix |> shouldEqual afterWhole

        let countGen =
            Gen.frequency
                [
                    3, Gen.choose (0, 70000)
                    1, Gen.elements [ 0 ; 1 ; 512 ; 513 ; 4096 ; 4097 ; 65536 ]
                ]

        Check.One (
            Config.QuickThrowOnFailure.WithMaxTest 300,
            Prop.forAll (Arb.fromGen (Gen.zip3 (Gen.elements platforms) TestPipeBuffer.opsGen countGen)) property
        )

    // --- the table's invariants: each defect one edit away from a sound pipe ---

    /// A Linux system holding one pipe with both ends open, which is sound.
    let private withPipe (platform : SimulatedUnixPlatform) : UnixSystem<int, string, unit> * PipeId =
        let (r, _), system = pipeOrFail 0 (systemOn platform)
        system, pipeOf r system

    let private defectsOf (system : UnixSystem<int, string, unit>) : UnixSystemDefect<int, unit> list =
        UnixSystem.checkInvariants system

    let private mapPipe (pipeId : PipeId) (f : PipeState -> PipeState) (system : UnixSystem<int, string, unit>) =
        Kernel.mapMachine
            (fun machine ->
                { machine with
                    Pipes = Map.add pipeId (f machine.Pipes.[pipeId]) machine.Pipes
                }
            )
            system

    [<Test>]
    let ``a system holding a pipe is sound`` () : unit =
        for platform in platforms do
            defectsOf (fst (withPipe platform)) |> shouldEqual []

    [<Test>]
    let ``a description naming a pipe the table does not hold is a defect`` () : unit =
        let system, pipeId = withPipe SimulatedUnixPlatform.linuxX64

        let forged =
            Kernel.mapMachine
                (fun machine ->
                    { machine with
                        Pipes = Map.remove pipeId machine.Pipes
                        MadePipePages = 0L
                    }
                )
                system

        let defects = defectsOf forged
        defects |> List.length |> shouldEqual 2

        defects
        |> List.forall (fun defect ->
            match defect with
            | UnixSystemDefect.DanglingPipe (_, dangling) -> dangling = pipeId
            | _ -> false
        )
        |> shouldEqual true

    [<Test>]
    let ``a pipe no description names is a defect`` () : unit =
        let system, pipeId = withPipe SimulatedUnixPlatform.linuxX64

        let forged =
            Kernel.mapMachine
                (fun machine ->
                    { machine with
                        Pipes = Map.add (PipeId 7L) machine.Pipes.[pipeId] machine.Pipes
                        MadePipePages = 2L * machine.MadePipePages
                        NextPipeId = PipeId 8L
                        NextPipeInode = InodeNumber 100L
                    }
                )
                system
            |> mapPipe (PipeId 7L) (withInodes (PipeInodes.Shared (InodeNumber 50L)))

        defectsOf forged
        |> shouldEqual [ UnixSystemDefect.UnreferencedPipe (PipeId 7L) ]

    [<Test>]
    let ``a count of the pipes' pages that is not theirs is a defect`` () : unit =
        let system, _ = withPipe SimulatedUnixPlatform.linuxX64

        let forged =
            Kernel.mapMachine
                (fun machine ->
                    { machine with
                        MadePipePages = machine.MadePipePages + 1L
                    }
                )
                system

        defectsOf forged |> shouldEqual [ UnixSystemDefect.StalePipePages (17L, 16L) ]

    [<Test>]
    let ``a pipe at or past the next identity is a defect`` () : unit =
        let system, pipeId = withPipe SimulatedUnixPlatform.linuxX64

        let forged =
            Kernel.mapMachine
                (fun machine ->
                    { machine with
                        NextPipeId = pipeId
                    }
                )
                system

        defectsOf forged
        |> shouldEqual [ UnixSystemDefect.NextPipeIdNotFresh (pipeId, pipeId) ]

    [<Test>]
    let ``a pipe inode at or past the next to mint, or shared by two pipes, is a defect`` () : unit =
        let system, pipeId = withPipe SimulatedUnixPlatform.linuxX64
        let inode = InodeNumber 1L

        let atNext =
            Kernel.mapMachine
                (fun machine ->
                    { machine with
                        NextPipeInode = inode
                    }
                )
                system

        defectsOf atNext
        |> shouldEqual [ UnixSystemDefect.PipeInodeNotFresh (inode, pipeId, inode) ]

        let (second, _), twoPipes = pipeOrFail 0 system

        let shared =
            twoPipes
            |> mapPipe (pipeOf second twoPipes) (withInodes (PipeInodes.Shared inode))

        defectsOf shared |> shouldEqual [ UnixSystemDefect.DuplicatePipeInode inode ]

    [<Test>]
    let ``a pipe of the other flavour's shape is a defect`` () : unit =
        let linux, pipeId = withPipe SimulatedUnixPlatform.linuxX64
        let darwin, _ = withPipe SimulatedUnixPlatform.macOsArm64

        let perEnd =
            linux
            |> mapPipe pipeId (withInodes (PipeInodes.PerEnd (InodeNumber 1L, InodeNumber 2L)))

        let perEnd =
            Kernel.mapMachine
                (fun machine ->
                    { machine with
                        NextPipeInode = InodeNumber 3L
                    }
                )
                perEnd

        defectsOf perEnd
        |> shouldEqual [ UnixSystemDefect.PipeNotOfPlatform (pipeId, SimulatedUnixPlatform.linuxX64) ]

        let darwinBuffer =
            linux
            |> mapPipe
                pipeId
                (fun pipe ->
                    { pipe with
                        Buffer = (UnixSystem.pipes darwin).[pipeId].Buffer
                    }
                )
            |> Kernel.mapMachine (fun machine ->
                { machine with
                    MadePipePages = 0L
                }
            )

        defectsOf darwinBuffer
        |> shouldEqual [ UnixSystemDefect.PipeNotOfPlatform (pipeId, SimulatedUnixPlatform.linuxX64) ]


    [<Test>]
    let ``a pipe device no machine of the flavour reports is a defect, and the setter refuses one`` () : unit =
        let darwin, _ = withPipe SimulatedUnixPlatform.macOsArm64

        let forged =
            Kernel.mapMachine
                (fun machine ->
                    { machine with
                        PipeDevice = 5L
                    }
                )
                darwin

        defectsOf forged
        |> shouldEqual [ UnixSystemDefect.PipeDeviceNotOfFlavour (5L, SimulatedUnixFlavour.Darwin) ]

        UnixBootImage.withPipeDevice (Some 5L) (imageOn SimulatedUnixPlatform.macOsArm64)
        |> Configured.refusal
        |> shouldEqual (Some (MachineSetting.PipeDevice, RefusalKind.NotOnPlatform))

        let pipeDeviceBootedWith (device : int64 option) : int64 =
            (imageOn SimulatedUnixPlatform.linuxX64
             |> UnixBootImage.withPipeDevice device
             |> (Launched.boot UnixSystem.pipedStandardStreams 0 (CpuId 0))
             |> Kernel.machine)
                .PipeDevice

        pipeDeviceBootedWith (Some 42L) |> shouldEqual 42L
        pipeDeviceBootedWith None |> shouldEqual 0xcL

        let linux, _ = withPipe SimulatedUnixPlatform.linuxX64

        let negative =
            Kernel.mapMachine
                (fun machine ->
                    { machine with
                        PipeDevice = -1L
                    }
                )
                linux

        defectsOf negative
        |> shouldEqual [ UnixSystemDefect.PipeDeviceNotOfFlavour (-1L, SimulatedUnixFlavour.Linux) ]

    // --- what a write that takes nothing leaves behind ---

    [<Test>]
    let ``a write that takes nothing leaves the buffer as write would, and growing first changes no later write``
        ()
        : unit
        =
        let property (platform : SimulatedUnixPlatform, ops : PipeBufferOp list, count : int) : unit =
            let mutable buffer = PipeBuffer.empty platform

            for op in ops do
                match op with
                | PipeBufferOp.Write n -> buffer <- snd (PipeBuffer.write (payload 0 n) buffer)
                | PipeBufferOp.Read n -> buffer <- snd (PipeBuffer.read n buffer)

            let taken, afterWrite = PipeBuffer.write (payload 0 count) buffer
            let untaken = PipeBuffer.withoutTaking count buffer

            if taken = 0 then
                untaken |> shouldEqual afterWrite

            PipeBuffer.held untaken |> shouldEqual (PipeBuffer.held buffer)
            PipeBuffer.write (payload 0 count) untaken |> shouldEqual (taken, afterWrite)

        let countGen =
            Gen.frequency
                [
                    3, Gen.choose (0, 70000)
                    1, Gen.elements [ 0 ; 1 ; 513 ; 4097 ; 8193 ; 16385 ; 65536 ]
                ]

        Check.One (
            Config.QuickThrowOnFailure.WithMaxTest 300,
            Prop.forAll (Arb.fromGen (Gen.zip3 (Gen.elements platforms) TestPipeBuffer.opsGen countGen)) property
        )

    /// Measured by pipe-fault-aftermath.c: a write through a bad pointer, then
    /// the writes named, and whether the write end then polls ready. On Linux
    /// the fault leaves nothing behind; on Darwin it grows the buffer, which a
    /// pipe holding exactly 16384 bytes shows.
    let private measuredChains : (int * int list * bool * bool) list =
        [
            8193, [ 16384 ], true, false
            4097, [ 8192 ; 8192 ], false, true
            513, [ 1024 ; 1024 ; 2048 ; 4096 ; 8192 ], true, false
            16385, [ 16000 ], false, true
        ]

    /// Whether the write end of a fresh pipe on `platform` is ready after
    /// `writes`, preceded by a write of `fault` bytes through a bad pointer if
    /// `faultFirst`.
    let private readyAfter
        (platform : SimulatedUnixPlatform)
        (fault : int)
        (faultFirst : bool)
        (writes : int list)
        : bool
        =
        let (_, w), system = pipeOrFail 0 (systemOn platform)

        let system =
            if faultFirst then
                match WriteOutcomes.admitWrite w (UserBuffer.Unmapped 8UL) (uint64 fault) system with
                | Ok (WriteAdmission.Answered (WriteAnswer.Failed UnixError.EFAULT), after) -> after
                | other -> failwith $"%A{other}"
            else
                system

        let system =
            (system, writes)
            ||> List.fold (fun system count ->
                match writeOrFail w (payload 0 count) system with
                | WriteAnswer.Completed n, after when n = int64 count -> after
                | other -> failwith $"%A{other}"
            )

        PipeBuffer.writable (UnixSystem.pipes system).[pipeOf w system].Buffer

    [<Test>]
    let ``on Darwin a faulting write grows the buffer as measured, and on Linux it changes nothing`` () : unit =
        for fault, writes, control, faulted in measuredChains do
            let darwin = SimulatedUnixPlatform.macOsArm64

            (readyAfter darwin fault false writes, readyAfter darwin fault true writes)
            |> shouldEqual (control, faulted)

            let linux = SimulatedUnixPlatform.linuxX64

            readyAfter linux fault true writes
            |> shouldEqual (readyAfter linux fault false writes)
