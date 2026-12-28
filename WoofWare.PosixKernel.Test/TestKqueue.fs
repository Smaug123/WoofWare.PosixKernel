namespace WoofWare.PosixKernel.Test

open System
open System.IO
open System.Reflection
open FsCheck
open FsCheck.FSharp
open FsUnitTyped
open NUnit.Framework
open WoofWare.PosixKernel

/// `UnixKqueue.kqueue`, `UnixKqueue.kevent` and `UnixKqueue.finishKevent`: the
/// descriptor `kqueue()` makes, `kevent`'s argument ladder, its timeout, and what
/// a close does to a thread asleep in it.
///
/// The facts these rows hold the library to were measured by
/// `docs/plans/2026-08-23-posix-kernel-extraction/kqueue-kevent.c` on Darwin
/// 27.0.0 arm64 (2026-10-02), whose output is embedded and replayed line by line:
/// every one of its 5040 argument combinations, and every wait on a drained
/// kqueue.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestKqueue =

    let private nanosecondsPerSecond : int64 = 1_000_000_000L

    let private config : Config = Config.QuickThrowOnFailure.WithMaxTest 300

    let private darwin : UnixSystem<int, string, unit> =
        UnixSystem.initial SimulatedUnixPlatform.macOsArm64
        |> Launched.boot UnixSystem.pipedStandardStreams 0 (CpuId 0)
        |> fun system -> ([ 1..4 ], system) ||> List.foldBack Threads.ensure

    let private linux : UnixSystem<int, string, unit> =
        UnixSystem.initial SimulatedUnixPlatform.linuxX64
        |> Launched.boot UnixSystem.pipedStandardStreams 0 (CpuId 0)
        |> Threads.ensure 1

    let private withRegistry
        (registry : FileDescriptorRegistry)
        (system : UnixSystem<int, string, unit>)
        : UnixSystem<int, string, unit>
        =
        Lone.withFileDescriptors registry system

    let private idOf (fd : int) (system : UnixSystem<int, string, unit>) : OpenFileDescriptionId =
        match FileDescriptorRegistry.tryFindId fd (Lone.fileDescriptors system) with
        | Some id -> id
        | None -> failwith $"fd %d{fd} names no description"

    let private createKqueue (system : UnixSystem<int, string, unit>) : int * UnixSystem<int, string, unit> =
        match UnixKqueue.tryKqueue (Callers.leader system) system with
        | Ok (DescriptorAnswer.Returned fd, system) -> fd, system
        | Ok (DescriptorAnswer.Failed error, _) -> failwith $"kqueue failed with %O{error}"
        | Error refusal -> failwith $"expected a kqueue, got %s{KqueueRefusal.describe refusal}"

    let private dup (fd : int) (system : UnixSystem<int, string, unit>) : int * UnixSystem<int, string, unit> =
        match
            FileDescriptorRegistry.dup
                (SimulatedUnixPlatform.flavour (UnixSystem.platform system))
                fd
                (Lone.fileDescriptors system)
        with
        | Ok (copy, registry) -> copy, withRegistry registry system
        | Error error -> failwith $"dup: %O{error}"

    let private close (fd : int) (system : UnixSystem<int, string, unit>) : UnixSystem<int, string, unit> =
        match UnixDescriptor.tryClose (Callers.leader system) fd system with
        | Ok (SyscallAnswer.Completed 0L, closed) -> closed
        | other -> failwith $"expected the close of fd %d{fd} to succeed, got %A{other}"

    let private after (nanoseconds : int64) (system : UnixSystem<int, string, unit>) : UnixSystem<int, string, unit> =
        UnixSystem.advanceClock nanoseconds system

    /// A wait for one event, with no changes.
    let private waits
        (thread : int)
        (fd : int)
        (timeout : TimespecArgument)
        (system : UnixSystem<int, string, unit>)
        : Result<KeventOutcome * UnixSystem<int, string, unit>, KeventRefusal>
        =
        UnixKqueue.tryKevent (Callers.thread thread system) fd 0 [] 1 (UserBuffer.Mapped ()) timeout system

    let private parks (thread : int) (fd : int) (timeout : TimespecArgument) (system : UnixSystem<int, string, unit>) =
        match waits thread fd timeout system with
        | Ok (KeventOutcome.WouldBlock condition, parked) -> condition, parked
        | other -> failwith $"expected thread %d{thread} to park, got %A{other}"

    /// `thread`, woken (`Woken.thread`), finishes its `kevent`.
    let private finishes
        (thread : int)
        (system : UnixSystem<int, string, unit>)
        : KeventOutcome * UnixSystem<int, string, unit>
        =
        let system = Woken.thread thread system

        match UnixKqueue.tryFinishKevent (Callers.thread thread system) system with
        | Ok (outcome, finished) ->
            Lone.parkedIn thread finished |> shouldEqual None
            outcome, finished
        | Error refusal ->
            failwith $"expected thread %d{thread}'s wait to finish, got %s{KeventRefusal.describe refusal}"

    /// `system` with a caught SIGUSR1 pending for `thread`.
    let private signalled (thread : int) (system : UnixSystem<int, string, unit>) : UnixSystem<int, string, unit> =
        system
        |> Lone.mapProc (fun proc ->
            { proc with
                Signals =
                    proc.Signals
                    |> SignalState.setDisposition
                        (Kernel.signalNumbering system)
                        Signal.SIGUSR1
                        (SignalDisposition.Catch (SignalCatch.ofHandler "h"))
                    |> SignalState.enqueue
                        (Kernel.signalNumbering system)
                        {
                            Signal = Signal.SIGUSR1
                            Target = ValueSome thread
                        }
            }
        )

    /// A change a kqueue would apply: an `EV_ADD` of `EVFILT_READ` on standard input.
    let private someChange : Kevent =
        {
            Ident = 0UL
            Filter = KeventFilter.Read
            Flags = KeventFlags.Add ||| KeventFlags.Clear ||| KeventFlags.Receipt
            FilterFlags = 0u
            Data = 0L
            UserData = 42UL
        }

    // ------------------------------------------------------------------
    // kqueue()
    // ------------------------------------------------------------------

    [<Test>]
    let ``kqueue makes a fresh blocking kqueue on the lowest free descriptor`` () : unit =
        // Measured (section A): with 3 free and 4 open, kqueue() returned 3; O_RDWR, not
        // O_NONBLOCK. The property sweeps which descriptors above the standard streams are
        // open.
        let property (openMask : bool list) : unit =
            let opened, system =
                ((darwin, []), openMask)
                ||> List.fold (fun (system, opened) keep ->
                    let fd, system = dup 0 system
                    system, (fd, keep) :: opened
                )
                |> fun (system, opened) -> opened, system

            let system =
                (system, opened)
                ||> List.fold (fun system (fd, keep) -> if keep then system else close fd system)

            let expected =
                Seq.initInfinite id
                |> Seq.find (fun fd ->
                    FileDescriptorRegistry.tryFindId fd (Lone.fileDescriptors system)
                    |> Option.isNone
                )

            let fd, created = createKqueue system
            fd |> shouldEqual expected

            match FileDescriptorRegistry.tryFindWithId fd (Lone.fileDescriptors created) with
            | Some (id, description) ->
                description
                |> shouldEqual
                    {
                        Target =
                            OpenFileTarget.Kqueue
                                {
                                    Owner = (Lone.proc created).ProcessId
                                    Drained = false
                                    Registrations = Map.empty
                                    Active = []
                                }
                        AccessMode = FileAccessMode.ReadWrite
                        NonBlocking = false
                        Flock = None
                        Status = OpenFileStatus.none SimulatedUnixFlavour.Darwin
                    }

                // A fresh description, not one any other descriptor shares.
                OpenFileTable.descriptions (UnixSystem.openFiles system)
                |> Map.containsKey id
                |> shouldEqual false
            | None -> failwith "the kqueue's descriptor names nothing"

            // Nothing but the descriptor table and the open file descriptions
            // changed.
            (Kernel.mapMachine
                (fun machine ->
                    { machine with
                        OpenFiles = UnixSystem.openFiles system
                    }
                )
                created)
            |> Lone.mapProc (fun _ -> Lone.proc system)
            |> shouldEqual system

            UnixSystem.checkInvariants created |> shouldEqual []

        let masks =
            Gen.listOf (ArbMap.defaults |> ArbMap.generate<bool>)
            |> Gen.map (List.truncate 8)

        Check.One (config, Prop.forAll (Arb.fromGen masks) property)

    [<Test>]
    let ``Linux has no kqueue, so kqueue and kevent are refused`` () : unit =
        UnixKqueue.tryKqueue (Callers.leader linux) linux
        |> shouldEqual (Error (KqueueRefusal.UnmodelledFlavour SimulatedUnixFlavour.Linux))

        waits 1 3 TimespecArgument.Null linux
        |> shouldEqual (Error (KeventRefusal.UnmodelledFlavour SimulatedUnixFlavour.Linux))

    // ------------------------------------------------------------------
    // The measured sweep
    // ------------------------------------------------------------------

    /// The lines of the embedded probe output that start with `prefix`, split on tabs.
    let private probeLines (prefix : string) : string list list =
        let assembly = Assembly.GetExecutingAssembly ()
        let resource = "WoofWare.PosixKernel.Test.kqueueKevent.darwin.txt"

        use stream =
            match assembly.GetManifestResourceStream resource with
            | null -> failwith $"embedded resource %s{resource} not found"
            | stream -> stream

        use reader = new StreamReader (stream)

        reader.ReadToEnd().Split ('\n', StringSplitOptions.RemoveEmptyEntries)
        |> Array.toList
        |> List.filter (fun line -> line.StartsWith (prefix + "\t", StringComparison.Ordinal))
        |> List.map (fun line -> line.Split '\t' |> Array.toList |> List.tail)

    let private changesOf (column : string) : int * Kevent list =
        // Every changelist the probe passed is null or unreadable, so the copy-in finds no
        // readable change whatever the count.
        match column with
        | "0/NULL" -> 0, []
        | "-1/NULL"
        | "-1/unreadable" -> -1, []
        | "INT_MIN/NULL" -> Int32.MinValue, []
        | "1/unreadable" -> 1, []
        | other -> failwith $"unknown changelist column %s{other}"

    let private eventlistOf (column : string) : UserBuffer<unit> =
        match column with
        | "real" -> UserBuffer.Mapped ()
        | "NULL" -> UserBuffer.Unmapped 0UL
        | "unreadable" -> UserBuffer.Unmapped 8UL
        | other -> failwith $"unknown eventlist column %s{other}"

    let private timeoutOf (column : string) : TimespecArgument =
        let readable (seconds : int64) (nanoseconds : int64) =
            TimespecArgument.Readable
                {
                    Seconds = seconds
                    Nanoseconds = nanoseconds
                }

        match column with
        | "NULL" -> TimespecArgument.Null
        | "unreadable" -> TimespecArgument.Unreadable
        | "{0,0}" -> readable 0L 0L
        | "{0,20ms}" -> readable 0L 20_000_000L
        | "{0,-1}" -> readable 0L -1L
        | "{0,1e9}" -> readable 0L 1_000_000_000L
        | "{0,1e9+1}" -> readable 0L 1_000_000_001L
        | "{-1,0}" -> readable -1L 0L
        | "{-1,1}" -> readable -1L 1L
        | "{INT64_MAX,0}" -> readable Int64.MaxValue 0L
        | "{INT32_MAX,0}" -> readable (int64 Int32.MaxValue) 0L
        | "{INT32_MAX+1,0}" -> readable (int64 Int32.MaxValue + 1L) 0L
        | other -> failwith $"unknown timeout column %s{other}"

    let private errnoOf (name : string) : UnixError =
        match name with
        | "EBADF" -> UnixError.EBADF
        | "EINVAL" -> UnixError.EINVAL
        | "EFAULT" -> UnixError.EFAULT
        | other -> failwith $"unexpected errno %s{other} in the probe's output"

    /// The probe cut every wait short with a 40 ms timer: a sleeper it reports as
    /// interrupted waited at least that long, and one it reports as having returned 0
    /// after sleeping waited less.
    let private probeTimer : int64 = 40_000_000L

    /// Whether `outcome`, from a system whose clock reads `now`, is what the probe's
    /// line reported.
    let private agreesWith
        (now : int64)
        (rv : string)
        (errno : string)
        (slept : string)
        (outcome : KeventOutcome)
        (before : UnixSystem<int, string, unit>)
        (after : UnixSystem<int, string, unit>)
        (thread : int)
        : unit
        =
        match rv, errno, slept, outcome with
        | "rv=-1", errno, "slept=0", KeventOutcome.Failed error ->
            error |> shouldEqual (errnoOf errno)
            after |> shouldEqual before
        | "rv=0", "-", "slept=0", KeventOutcome.Answered [] -> after |> shouldEqual before
        | "rv=0", "-", "slept=1", KeventOutcome.WouldBlock _ ->
            match Lone.parkedIn thread after with
            | Some (ParkedSyscall.Kevent {
                                             Deadline = Some deadline
                                         }) -> deadline - now |> shouldBeSmallerThan probeTimer
            | other -> failwith $"expected a park with a deadline, got %A{other}"
        | "rv=-1", "EINTR", "slept=1", KeventOutcome.WouldBlock _ ->
            match Lone.parkedIn thread after with
            | Some (ParkedSyscall.Kevent {
                                             Deadline = None
                                         }) -> ()
            | Some (ParkedSyscall.Kevent {
                                             Deadline = Some deadline
                                         }) -> deadline - now |> shouldBeGreaterThan (probeTimer - 1L)
            | other -> failwith $"expected a park, got %A{other}"
        | rv, errno, slept, outcome ->
            failwith $"the probe said %s{rv} %s{errno} %s{slept}, and kevent answered %A{outcome}"

    [<Test>]
    let ``every argument combination the probe swept is answered as Darwin answered it`` () : unit =
        // The descriptors the probe waited through, opened in a system whose clock is
        // somewhere past boot.
        let system = after 123_456_789L darwin

        let socketFd, system =
            let socket =
                {
                    Addressing = SocketAddressing.Inet None
                    Kind = SocketKind.Datagram
                    Protocol = SocketProtocol.Udp
                    ReuseAddress = false
                    Options = SocketOptions.initial
                    Phase = SocketPhase.Idle
                    Drained = false
                    UnsentAtRefusal = 0
                    Uid = UserId.root
                }

            let fd, registry =
                FileDescriptorRegistry.createSocket
                    (SimulatedUnixPlatform.flavour (UnixSystem.platform system))
                    (Kernel.machine system).NextSocketId
                    (Lone.fileDescriptors system)

            let (SocketId raw) = (Kernel.machine system).NextSocketId

            fd,
            Kernel.mapMachine
                (fun machine ->
                    { machine with
                        Sockets = SocketTable.set machine.NextSocketId socket machine.Sockets
                        DatagramReceivers = ForgedSocket.receivers machine.NextSocketId socket machine
                        NextSocketId = SocketId (raw + 1L)
                    }
                )
                system
            |> withRegistry registry

        let fileFd, system =
            let fd, registry =
                FileDescriptorRegistry.openFile
                    (DescriptorFlags.none (SimulatedUnixPlatform.flavour (UnixSystem.platform system)))
                    (OpenFileStatus.none (SimulatedUnixPlatform.flavour (UnixSystem.platform system)))
                    false
                    (ForgedName.ofInode system (InodeNumber 1L))
                    (InodeNumber 1L)
                    FileAccessMode.ReadOnly
                    (Lone.fileDescriptors system)

            fd, withRegistry registry system

        let kqueueFd, system = createKqueue system
        let dupFd, system = dup kqueueFd system

        let descriptor (column : string) : int =
            match column with
            | "closed" -> 500
            | "minus1" -> -1
            | "socket" -> socketFd
            | "file" -> fileFd
            // Standard input, the read end of the launch pipe.
            | "pipe" -> 0
            | "kqueue" -> kqueueFd
            | "kqueue-dup" -> dupFd
            | other -> failwith $"unknown descriptor column %s{other}"

        let lines = probeLines "B"
        List.length lines |> shouldEqual 5040

        for line in lines do
            match line with
            | [ changes ; fd ; nevents ; events ; timeout ; rv ; errno ; slept ; _elapsed ] ->
                let nchanges, readable = changesOf changes

                match
                    UnixKqueue.tryKevent
                        (Callers.thread 1 system)
                        (descriptor fd)
                        nchanges
                        readable
                        (int nevents)
                        (eventlistOf events)
                        (timeoutOf timeout)
                        system
                with
                | Ok (outcome, after) ->
                    try
                        agreesWith (UnixSystem.nanosecondsSinceBoot system) rv errno slept outcome system after 1
                    with e ->
                        failwith $"line %A{line}: %s{e.Message}"
                | Error refusal -> failwith $"line %A{line}: refused, %s{KeventRefusal.describe refusal}"
            | other -> failwith $"malformed probe line %A{other}"

    /// A kqueue a close has drained, the descriptor that survived the close onto it, and
    /// the system: thread 1 slept in `kevent` through the closed descriptor, and has
    /// finished.
    let private drained : int * UnixSystem<int, string, unit> =
        let k, system = createKqueue darwin
        let d, system = dup k system
        let _, system = parks 1 k TimespecArgument.Null system
        let system = close k system

        match finishes 1 system with
        | KeventOutcome.Failed UnixError.EBADF, system -> d, system
        | other -> failwith $"expected the sleeper to fail with EBADF, got %A{other}"

    [<Test>]
    let ``every wait the probe made on a drained kqueue is answered as Darwin answered it`` () : unit =
        let d, system = drained

        let lines = probeLines "F" |> List.filter (fun line -> List.length line = 6)
        List.length lines |> shouldEqual 45

        for line in lines do
            match line with
            | [ changes ; nevents ; timeout ; rv ; errno ; slept ] ->
                let nchanges, readable = changesOf changes

                match
                    UnixKqueue.tryKevent
                        (Callers.thread 2 system)
                        d
                        nchanges
                        readable
                        (int nevents)
                        (UserBuffer.Mapped ())
                        (timeoutOf timeout)
                        system
                with
                | Ok (outcome, after) ->
                    try
                        agreesWith (UnixSystem.nanosecondsSinceBoot system) rv errno slept outcome system after 2
                    with e ->
                        failwith $"line %A{line}: %s{e.Message}"
                | Error refusal -> failwith $"line %A{line}: refused, %s{KeventRefusal.describe refusal}"
            | other -> failwith $"malformed probe line %A{other}"

    // ------------------------------------------------------------------
    // The ladder, beyond the probe's columns
    // ------------------------------------------------------------------

    /// What a kqueue in `system`, which holds no socket, makes of the readable
    /// `changes` of a changelist of `nchanges` entries with room for `room` entries:
    /// the entries echoed, or the errno that ends the call, or a refusal. None of them
    /// can change the system: an ADD names no socket, and a DELETE nothing registered.
    let private changesWithNoSocket
        (system : UnixSystem<int, string, unit>)
        (nchanges : int)
        (changes : Kevent list)
        (room : int)
        : Result<Result<Kevent list, UnixError * Kevent list>, KeventRefusal>
        =
        let allowed = [ 0x01us ; 0x21us ; 0x41us ; 0x61us ; 0x02us ; 0x42us ]

        let rec go (echoed : Kevent list) (room : int) (remaining : Kevent list) =
            match remaining with
            | [] when nchanges > List.length changes -> Ok (Error (UnixError.EFAULT, List.rev echoed))
            | [] -> Ok (Ok (List.rev echoed))
            | change :: rest ->
                let outcome =
                    if not (List.contains change.Flags allowed) then
                        Error (KeventRefusal.UnmodelledFlags change)
                    elif change.Filter <> -1s && change.Filter <> -2s then
                        Error (KeventRefusal.UnmodelledFilter change)
                    elif change.FilterFlags <> 0u || change.Data <> 0L then
                        Error (KeventRefusal.UnmodelledFilterParameters change)
                    elif change.Flags &&& 0x02us <> 0us then
                        Ok UnixError.ENOENT
                    else
                        match FileDescriptorRegistry.tryFindTarget (int change.Ident) (Lone.fileDescriptors system) with
                        | None -> Ok UnixError.EBADF
                        | Some target -> Error (KeventRefusal.UnmodelledTarget (change, target))

                match outcome with
                | Error refusal -> Error refusal
                | Ok error when room > 0 ->
                    let entry =
                        { change with
                            Flags = change.Flags ||| 0x4000us
                            Data = int64 (UnixError.toRawErrnoUnder RawErrnoNumbering.Darwin error)
                        }

                    go (entry :: echoed) (room - 1) rest
                | Ok error -> Ok (Error (error, List.rev echoed))

        go [] room changes

    /// What the measured ladder answers for a call that gets past the timeout and the
    /// descriptor, on a kqueue in `system` that nothing has drained and that registers
    /// nothing: `None` for a call that waits.
    let private oracle
        (system : UnixSystem<int, string, unit>)
        (nchanges : int)
        (readable : Kevent list)
        (nevents : int)
        (timeout : TimespecArgument)
        : Result<KeventOutcome option, KeventRefusal>
        =
        match timeout with
        | TimespecArgument.Unreadable -> Ok (Some (KeventOutcome.Failed UnixError.EFAULT))
        | TimespecArgument.Readable {
                                        Seconds = seconds
                                        Nanoseconds = nanoseconds
                                    } when
            seconds < 0L
            || seconds > 2147483647L
            || nanoseconds < 0L
            || nanoseconds > 1_000_000_000L
            ->
            Ok (Some (KeventOutcome.Failed UnixError.EINVAL))
        | _ ->

        match changesWithNoSocket system nchanges readable (max nevents 0) with
        | Error refusal -> Error refusal
        | Ok (Error (error, [])) -> Ok (Some (KeventOutcome.Failed error))
        | Ok (Error (error, echoed)) -> Ok (Some (KeventOutcome.FailedAfterEchoing (error, echoed)))
        | Ok (Ok (_ :: _ as echoed)) -> Ok (Some (KeventOutcome.Echoed echoed))
        | Ok (Ok []) ->

        if nevents <= 0 then
            Ok (Some (KeventOutcome.Answered []))
        else
            match timeout with
            | TimespecArgument.Readable {
                                            Seconds = 0L
                                            Nanoseconds = 0L
                                        } -> Ok (Some (KeventOutcome.Answered []))
            | _ -> Ok None

    let private change : Gen<Kevent> =
        gen {
            let! ident = Gen.choose (0, 10)
            let! filter = Gen.elements [ KeventFilter.Read ; KeventFilter.Write ; -3s ]

            let! flags =
                Gen.elements
                    [
                        KeventFlags.Add ||| KeventFlags.Clear ||| KeventFlags.Receipt
                        KeventFlags.Delete ||| KeventFlags.Receipt
                        KeventFlags.Add
                    ]

            let! data = Gen.choose (0, 3)

            return
                {
                    Ident = uint64 ident
                    Filter = filter
                    Flags = flags
                    FilterFlags = 0u
                    Data = int64 data
                    UserData = uint64 (ident * 7)
                }
        }

    let private timeoutGen : Gen<TimespecArgument> =
        let seconds =
            Gen.oneof
                [
                    Gen.choose64 (-3L, 3L)
                    Gen.elements [ 2147483647L ; 2147483648L ; Int64.MaxValue ; Int64.MinValue ]
                ]

        let nanoseconds =
            Gen.oneof
                [
                    Gen.choose64 (-2L, 2L)
                    Gen.elements [ 999_999_999L ; 1_000_000_000L ; 1_000_000_001L ; Int64.MaxValue ]
                ]

        Gen.oneof
            [
                Gen.constant TimespecArgument.Null
                Gen.constant TimespecArgument.Unreadable
                Gen.map2
                    (fun s ns ->
                        TimespecArgument.Readable
                            {
                                Seconds = s
                                Nanoseconds = ns
                            }
                    )
                    seconds
                    nanoseconds
            ]

    [<Test>]
    let ``on a live kqueue every call is answered by the measured ladder`` () : unit =
        let fd, system = createKqueue darwin

        let gen =
            gen {
                let! nchanges = Gen.oneof [ Gen.choose (-2, 3) ; Gen.constant Int32.MinValue ]
                let! available = Gen.listOf change
                let readable = List.truncate (max nchanges 0) available
                let! nevents = Gen.oneof [ Gen.choose (-2, 3) ; Gen.elements [ Int32.MinValue ; Int32.MaxValue ] ]
                let! timeout = timeoutGen
                return nchanges, readable, nevents, timeout
            }

        let property (nchanges : int, readable : Kevent list, nevents : int, timeout : TimespecArgument) : unit =
            let actual =
                UnixKqueue.tryKevent
                    (Callers.thread 1 system)
                    fd
                    nchanges
                    readable
                    nevents
                    (UserBuffer.Mapped ())
                    timeout
                    system

            match oracle system nchanges readable nevents timeout, actual with
            | Error expected, actual -> actual |> shouldEqual (Error expected)
            | Ok (Some expected), actual -> actual |> shouldEqual (Ok (expected, system))
            | Ok None, Ok (KeventOutcome.WouldBlock _, parked) ->
                match Lone.parkedIn 1 parked with
                | Some (ParkedSyscall.Kevent wait) ->
                    wait.Kqueue |> shouldEqual (idOf fd system)
                    wait.Fd |> shouldEqual fd
                    wait.MaxEvents |> shouldEqual nevents
                | other -> failwith $"expected a kevent park, got %A{other}"

                UnixSystem.checkInvariants parked |> shouldEqual []
            | Ok None, other -> failwith $"expected the call to park, got %A{other}"

        Check.One (config, Prop.forAll (Arb.fromGen gen) property)

    [<Test>]
    let ``a call through a descriptor that is not a kqueue is EBADF, after the timeout and before everything else``
        ()
        : unit
        =
        let property (fd : int, timeout : TimespecArgument, nchanges : int, nevents : int) : unit =
            let expected =
                match oracle darwin 0 [] 1 timeout with
                | Ok (Some (KeventOutcome.Failed error)) when error <> UnixError.EBADF -> KeventOutcome.Failed error
                | _ -> KeventOutcome.Failed UnixError.EBADF

            // Even a readable change, which a kqueue would apply or refuse, is never reached.
            let readable = if nchanges > 0 then [ someChange ] else []

            UnixKqueue.tryKevent
                (Callers.thread 1 darwin)
                fd
                nchanges
                readable
                nevents
                (UserBuffer.Mapped ())
                timeout
                darwin
            |> shouldEqual (Ok (expected, darwin))

        // Standard input, output and error are pipe ends; 7 and -1 are not open.
        let gen =
            Gen.zip
                (Gen.zip (Gen.elements [ 0 ; 1 ; 2 ; 7 ; -1 ]) timeoutGen)
                (Gen.zip (Gen.choose (-1, 2)) (Gen.choose (-1, 2)))
            |> Gen.map (fun ((fd, timeout), (nchanges, nevents)) -> fd, timeout, nchanges, nevents)

        Check.One (config, Prop.forAll (Arb.fromGen gen) property)

    // ------------------------------------------------------------------
    // The timeout
    // ------------------------------------------------------------------

    [<Test>]
    let ``a positive timeout fires exactly at its deadline, and answers no events`` () : unit =
        // Measured (section C): no wait returned before its timeout, and every one returned 0.
        let property (seconds : int64, nanoseconds : int64, now : int64) : unit =
            let fd, system = createKqueue (after now darwin)

            let condition, parked =
                parks
                    1
                    fd
                    (TimespecArgument.Readable
                        {
                            Seconds = seconds
                            Nanoseconds = nanoseconds
                        })
                    system

            let deadline = now + seconds * nanosecondsPerSecond + nanoseconds

            condition
            |> shouldEqual (
                WakeCondition.AnyOf (
                    WakeCondition.Primitive (WakePrimitive.KqueueEventDeliverable (idOf fd system)),
                    [
                        WakeCondition.Primitive (WakePrimitive.KqueueDrained (idOf fd system))
                        WakeCondition.Primitive (WakePrimitive.DeadlinePassed deadline)
                        WakeCondition.Primitive WakePrimitive.SignalDeliverable
                    ]
                )
            )

            Lone.deadlines parked |> shouldEqual [ deadline ]

            // One nanosecond short: nothing wakes it, so there is no call to finish, and it
            // sleeps on to the same deadline.
            let short = after (deadline - 1L - now) parked
            Lone.wakes short |> shouldEqual []

            Assert.Throws<System.InvalidOperationException> (fun () ->
                UnixKqueue.tryFinishKevent (Callers.thread 1 short) short |> ignore
            )
            |> ignore<System.InvalidOperationException>

            Lone.deadlines short |> shouldEqual [ deadline ]

            let expired = after (deadline - now) parked

            Lone.wakes expired
            |> shouldEqual [ 1, Set.singleton (WakePrimitive.DeadlinePassed deadline) ]

            finishes 1 expired |> fst |> shouldEqual (KeventOutcome.Answered [])

        let gen =
            gen {
                let! seconds = Gen.oneof [ Gen.choose64 (0L, 3L) ; Gen.constant 2147483647L ]
                let! nanoseconds = Gen.oneof [ Gen.choose64 (0L, 1_000_000_000L) ; Gen.choose64 (0L, 3L) ]
                let! now = Gen.choose64 (0L, 1_000_000_000_000L)
                return seconds, nanoseconds, now
            }
            |> Gen.filter (fun (seconds, nanoseconds, _) -> seconds > 0L || nanoseconds > 0L)

        Check.One (config, Prop.forAll (Arb.fromGen gen) property)

    [<Test>]
    let ``a null timeout waits for an event, a drain or a signal, and no deadline`` () : unit =
        let fd, system = createKqueue darwin
        let condition, parked = parks 1 fd TimespecArgument.Null system

        condition
        |> shouldEqual (
            WakeCondition.AnyOf (
                WakeCondition.Primitive (WakePrimitive.KqueueEventDeliverable (idOf fd system)),
                [
                    WakeCondition.Primitive (WakePrimitive.KqueueDrained (idOf fd system))
                    WakeCondition.Primitive WakePrimitive.SignalDeliverable
                ]
            )
        )

        match Lone.parkedIn 1 parked with
        | Some (ParkedSyscall.Kevent wait) ->
            wait
            |> shouldEqual
                {
                    Kqueue = idOf fd system
                    Fd = fd
                    MaxEvents = 1
                    Buffer = UserBuffer.Mapped ()
                    Deadline = None
                }
        | other -> failwith $"expected a kevent park, got %A{other}"

        Lone.deadlines parked |> shouldEqual []
        Lone.wakes (after 1_000_000_000_000_000L parked) |> shouldEqual []

    [<Test>]
    let ``a deadline past the clock's range is refused`` () : unit =
        let fd, system = createKqueue (after (Int64.MaxValue - 5L) darwin)

        waits
            1
            fd
            (TimespecArgument.Readable
                {
                    Seconds = 0L
                    Nanoseconds = 6L
                })
            system
        |> shouldEqual (Error (KeventRefusal.DeadlineBeyondClock (Int64.MaxValue - 5L, 0L, 6L)))

        // Exactly the last nanosecond is representable.
        match
            waits
                1
                fd
                (TimespecArgument.Readable
                    {
                        Seconds = 0L
                        Nanoseconds = 5L
                    })
                system
        with
        | Ok (KeventOutcome.WouldBlock _, _) -> ()
        | other -> failwith $"expected a park, got %A{other}"

    // ------------------------------------------------------------------
    // Closing the kqueue under a sleeper
    // ------------------------------------------------------------------

    [<Test>]
    let ``closing the descriptor a sleeper entered through ends its wait with EBADF`` () : unit =
        // Measured (section E, rows E1, E6 and E7): with no other descriptor onto the kqueue,
        // and with or without a timeout.
        for timeout in
            [
                TimespecArgument.Null
                TimespecArgument.Readable
                    {
                        Seconds = 0L
                        Nanoseconds = 300_000_000L
                    }
            ] do
            let k, system = createKqueue darwin
            let kqueue = idOf k system
            let _, parked = parks 1 k timeout system
            let closed = close k parked

            // The number is free again, but the sleeping call holds the kqueue, which
            // outlives its last descriptor drained.
            FileDescriptorRegistry.tryFindId k (Lone.fileDescriptors closed)
            |> shouldEqual None

            OpenFileTable.descriptions (UnixSystem.openFiles closed)
            |> Map.tryFind kqueue
            |> Option.map _.Target
            |> shouldEqual (
                Some (
                    OpenFileTarget.Kqueue
                        {
                            Owner = (Lone.proc closed).ProcessId
                            Drained = true
                            Registrations = Map.empty
                            Active = []
                        }
                )
            )

            UnixSystem.checkInvariants closed |> shouldEqual []

            Lone.wakes closed
            |> shouldEqual [ 1, Set.singleton (WakePrimitive.KqueueDrained kqueue) ]

            // The kqueue goes as the call holding it returns.
            let outcome, finished = finishes 1 closed
            outcome |> shouldEqual (KeventOutcome.Failed UnixError.EBADF)

            OpenFileTable.descriptions (UnixSystem.openFiles finished)
            |> Map.containsKey kqueue
            |> shouldEqual false

            UnixSystem.checkInvariants finished |> shouldEqual []

            // E7: a new kqueue on the freed number is a different kqueue.
            let k', reopened = createKqueue closed
            k' |> shouldEqual k
            idOf k' reopened |> shouldNotEqual kqueue

    /// Which descriptor, of the kqueue's own `k` and its dup `d`, each sleeper entered
    /// through.
    type private Entered =
        | ThroughK
        | ThroughD

    [<Test>]
    let ``a close drains the kqueue exactly when some sleeper entered through the closed descriptor`` () : unit =
        // Measured (section E): closing K with a sleeper through K ends every sleeper's wait
        // with EBADF, a sleeper through D included (E4, E5); closing a descriptor no sleeper
        // entered through ends nothing (E2, E3); and the drain outlives the close (F).
        let property (sleepers : Entered list, closeK : bool) : unit =
            let k, system = createKqueue darwin
            let d, system = dup k system
            let kqueue = idOf k system
            let threads = List.mapi (fun i _ -> i + 1) sleepers

            let parked =
                (system, List.zip threads sleepers)
                ||> List.fold (fun system (thread, entered) ->
                    let fd =
                        match entered with
                        | ThroughK -> k
                        | ThroughD -> d

                    parks thread fd TimespecArgument.Null system |> snd
                )

            let closing, surviving, through = if closeK then k, d, ThroughK else d, k, ThroughD
            let closed = close closing parked
            UnixSystem.checkInvariants closed |> shouldEqual []

            let drains = List.contains through sleepers

            match FileDescriptorRegistry.tryFindTarget surviving (Lone.fileDescriptors closed) with
            | Some (OpenFileTarget.Kqueue state) -> state.Drained |> shouldEqual drains
            | other -> failwith $"expected the surviving kqueue, got %A{other}"

            if drains then
                Lone.wakes closed
                |> shouldEqual (
                    threads
                    |> List.map (fun thread -> thread, Set.singleton (WakePrimitive.KqueueDrained kqueue))
                )

                let finished =
                    (closed, threads)
                    ||> List.fold (fun system thread ->
                        let outcome, system = finishes thread system
                        outcome |> shouldEqual (KeventOutcome.Failed UnixError.EBADF)
                        system
                    )

                // F: every later wait through the survivor that reaches the kqueue is EBADF at
                // once, whatever its timeout.
                for timeout in
                    [
                        TimespecArgument.Null
                        TimespecArgument.Readable
                            {
                                Seconds = 0L
                                Nanoseconds = 0L
                            }
                        TimespecArgument.Readable
                            {
                                Seconds = 1L
                                Nanoseconds = 0L
                            }
                    ] do
                    waits 9 surviving timeout (Threads.ensure 9 finished)
                    |> shouldEqual (Ok (KeventOutcome.Failed UnixError.EBADF, Threads.ensure 9 finished))
            else
                Lone.wakes closed |> shouldEqual []

        let gen =
            Gen.zip
                (Gen.listOf (Gen.elements [ ThroughK ; ThroughD ]) |> Gen.map (List.truncate 4))
                (ArbMap.defaults |> ArbMap.generate<bool>)

        Check.One (config, Prop.forAll (Arb.fromGen gen) property)

    [<Test>]
    let ``a drained kqueue outlives its last descriptor until the last call holding it returns`` () : unit =
        // Every sleeper holds the kqueue, so closing both its descriptors destroys nothing:
        // the drain ends every wait, and the kqueue goes as the last of them returns.
        let property (first : Entered, rest : Entered list) : unit =
            let sleepers = first :: rest
            let k, system = createKqueue darwin
            let d, system = dup k system
            let kqueue = idOf k system
            let threads = List.mapi (fun i _ -> i + 1) sleepers

            let parked =
                (system, List.zip threads sleepers)
                ||> List.fold (fun system (thread, entered) ->
                    let fd =
                        match entered with
                        | ThroughK -> k
                        | ThroughD -> d

                    parks thread fd TimespecArgument.Null system |> snd
                )

            let closed = parked |> close k |> close d
            UnixSystem.checkInvariants closed |> shouldEqual []

            OpenFileTable.descriptions (UnixSystem.openFiles closed)
            |> Map.tryFind kqueue
            |> Option.map _.Target
            |> shouldEqual (
                Some (
                    OpenFileTarget.Kqueue
                        {
                            Owner = (Lone.proc closed).ProcessId
                            Drained = true
                            Registrations = Map.empty
                            Active = []
                        }
                )
            )

            Lone.wakes closed
            |> shouldEqual (
                threads
                |> List.map (fun thread -> thread, Set.singleton (WakePrimitive.KqueueDrained kqueue))
            )

            let finished =
                (closed, threads)
                ||> List.fold (fun system thread ->
                    let outcome, system = finishes thread system
                    outcome |> shouldEqual (KeventOutcome.Failed UnixError.EBADF)
                    UnixSystem.checkInvariants system |> shouldEqual []

                    OpenFileTable.descriptions (UnixSystem.openFiles system)
                    |> Map.containsKey kqueue
                    |> shouldEqual (thread < List.length threads)

                    system
                )

            OpenFileTable.descriptions (UnixSystem.openFiles finished)
            |> Map.containsKey kqueue
            |> shouldEqual false

        let entered = Gen.elements [ ThroughK ; ThroughD ]

        let gen = Gen.zip entered (Gen.listOf entered |> Gen.map (List.truncate 3))

        Check.One (config, Prop.forAll (Arb.fromGen gen) property)

    [<Test>]
    let ``a drain and an expired deadline together are refused, as is a signal beside either`` () : unit =
        // Darwin answers whichever reached the sleeper first, which a wake that
        // found both does not say.
        let k, system = createKqueue darwin
        let d, system = dup k system
        let kqueue = idOf k system

        let _, parked =
            parks
                1
                k
                (TimespecArgument.Readable
                    {
                        Seconds = 0L
                        Nanoseconds = 5L
                    })
                system

        let both = close k parked |> after 5L

        UnixKqueue.tryFinishKevent (Callers.thread 1 both) (Woken.thread 1 both)
        |> shouldEqual (Error (KeventRefusal.DrainBesideDeadline kqueue))

        let signalledDrained = signalled 1 (close k parked)

        match UnixKqueue.tryFinishKevent (Callers.thread 1 signalledDrained) (Woken.thread 1 signalledDrained) with
        | Error (KeventRefusal.Interruption (SyscallInterruptionRefusal.SignalBesideCompletion SimulatedUnixFlavour.Darwin)) ->
            ()
        | other -> failwith $"expected the signal beside the drain to be refused, got %A{other}"

        let signalledExpired = signalled 1 (after 5L parked)

        match UnixKqueue.tryFinishKevent (Callers.thread 1 signalledExpired) (Woken.thread 1 signalledExpired) with
        | Error (KeventRefusal.Interruption (SyscallInterruptionRefusal.SignalBesideCompletion SimulatedUnixFlavour.Darwin)) ->
            ()
        | other -> failwith $"expected the signal beside the deadline to be refused, got %A{other}"

        ignore<int> d

    // ------------------------------------------------------------------
    // Signals
    // ------------------------------------------------------------------

    [<Test>]
    let ``a caught signal ends the wait with EINTR, timed or not`` () : unit =
        // Measured (section D): EINTR under SA_RESTART and without, NULL timeout and 2 s.
        for timeout in
            [
                TimespecArgument.Null
                TimespecArgument.Readable
                    {
                        Seconds = 2L
                        Nanoseconds = 0L
                    }
            ] do
            let fd, system = createKqueue darwin
            let _, parked = parks 1 fd timeout system
            let interrupted = signalled 1 parked

            Lone.wakes interrupted
            |> shouldEqual [ 1, Set.singleton WakePrimitive.SignalDeliverable ]

            let outcome, finished = finishes 1 interrupted
            outcome |> shouldEqual KeventOutcome.Interrupted

            // The return to user mode runs the handler and fails the call.
            let call, frames, _ = Interruptions.ends (Callers.thread 1 finished) finished
            call |> shouldEqual InterruptedCall.FailsWithEintr
            frames |> List.length |> shouldEqual 1

        SyscallInterruption.ruleOf
            SimulatedUnixFlavour.Darwin
            (ParkedSyscall.Kevent
                {
                    Kqueue = OpenFileDescriptionId 0L
                    Fd = 3
                    MaxEvents = 1
                    Buffer = UserBuffer.Mapped ()
                    Deadline = None
                })
        |> shouldEqual SignalRestartRule.FailsWithEintr

    // ------------------------------------------------------------------
    // Misuse, and forged states
    // ------------------------------------------------------------------

    [<Test>]
    let ``a parked thread cannot wait again, and an unparked one cannot finish`` () : unit =
        let fd, system = createKqueue darwin
        let _, parked = parks 1 fd TimespecArgument.Null system

        let exn =
            Assert.Throws<System.InvalidOperationException> (fun () ->
                waits 1 fd TimespecArgument.Null parked |> ignore
            )

        exn.Message |> shouldContainText "is parked"

        let exn =
            Assert.Throws<System.InvalidOperationException> (fun () ->
                UnixKqueue.tryFinishKevent (Callers.thread 1 system) system |> ignore
            )

        exn.Message |> shouldContainText "is not parked"

        let exn =
            Assert.Throws<System.ArgumentException> (fun () ->
                UnixKqueue.tryKevent
                    (Callers.thread 1 system)
                    fd
                    1
                    [ someChange ; someChange ]
                    1
                    (UserBuffer.Mapped ())
                    TimespecArgument.Null
                    system
                |> ignore
            )

        exn.Message |> shouldContainText "at most nchanges"
        exn.ParamName |> shouldEqual "changes"

    [<Test>]
    let ``checkInvariants rejects a kevent park no call could have made`` () : unit =
        let k, system = createKqueue darwin
        let kqueue = idOf k system

        let forged (park : ParkedKevent<unit>) (system : UnixSystem<int, string, unit>) =
            UnixSystem.checkInvariants (Lone.Parking.park 1 (ParkedSyscall.Kevent park) system)

        let honest =
            {
                Kqueue = kqueue
                Fd = k
                MaxEvents = 1
                Buffer = UserBuffer.Mapped ()
                Deadline = None
            }

        forged honest system |> shouldEqual []

        forged
            { honest with
                MaxEvents = 0
            }
            system
        |> shouldEqual [ UnixSystemDefect.ParkedKeventCountNotPositive (Callers.ofDefault 1, 0) ]

        // Entered through stdin, which names a pipe end, not the kqueue.
        forged
            { honest with
                Fd = 0
            }
            system
        |> shouldEqual
            [
                UnixSystemDefect.ParkedKeventDescriptorRebound (Callers.ofDefault 1, 0, kqueue, Some (idOf 0 system))
            ]

        // ...which a drain excuses: the descriptor it entered through may have gone.
        let d, withDup = dup k system
        let drained = close k (Lone.Parking.park 1 (ParkedSyscall.Kevent honest) withDup)
        UnixSystem.checkInvariants drained |> shouldEqual []
        ignore<int> d

        forged
            { honest with
                Kqueue = idOf 0 system
                Fd = 0
            }
            system
        |> shouldEqual
            [
                UnixSystemDefect.ParkedKeventOnNonKqueue (
                    Callers.ofDefault 1,
                    idOf 0 system,
                    (FileDescriptorRegistry.tryFindTarget 0 (Lone.fileDescriptors system)).Value
                )
            ]

    [<Test>]
    let ``checkInvariants rejects an object the flavour's kernel does not have`` () : unit =
        let fd, registry =
            FileDescriptorRegistry.createKqueue
                (SimulatedUnixPlatform.flavour (UnixSystem.platform linux))
                (Lone.proc linux).ProcessId
                (Lone.fileDescriptors linux)

        let withKqueue = withRegistry registry linux

        UnixSystem.checkInvariants withKqueue
        |> shouldEqual
            [
                UnixSystemDefect.DescriptionNotOfFlavour (
                    idOf fd withKqueue,
                    OpenFileTarget.Kqueue
                        {
                            Owner = (Lone.proc linux).ProcessId
                            Drained = false
                            Registrations = Map.empty
                            Active = []
                        },
                    SimulatedUnixFlavour.Linux
                )
            ]

        let fd, registry =
            FileDescriptorRegistry.createEpoll
                (SimulatedUnixPlatform.flavour (UnixSystem.platform darwin))
                (Lone.fileDescriptors darwin)

        let withEpoll = withRegistry registry darwin

        match UnixSystem.checkInvariants withEpoll with
        | [ UnixSystemDefect.DescriptionNotOfFlavour (id, OpenFileTarget.Epoll _, SimulatedUnixFlavour.Darwin) ] ->
            id |> shouldEqual (idOf fd withEpoll)
        | other -> failwith $"expected the epoll instance to be reported, got %A{other}"

    /// The output of `docs/probes/kevent-size`, measured on Darwin 27.2.0 arm64.
    let private keventSize : string list =
        let name = "WoofWare.PosixKernel.Test.keventSize.darwin.txt"

        use stream =
            match Assembly.GetExecutingAssembly().GetManifestResourceStream name with
            | null -> failwith $"embedded resource %s{name} not found"
            | stream -> stream

        use reader = new StreamReader (stream)

        reader.ReadToEnd().Split ('\n', StringSplitOptions.RemoveEmptyEntries)
        |> Array.toList
        |> List.map (fun line -> line.TrimEnd '\r')

    [<Test>]
    let ``an empty kqueue screens no range of the eventlist, whatever nevents is`` () : unit =
        // The probe's empty-kqueue rows: INT_MAX events into a stack buffer of
        // two, and 1 and INT_MAX events into an eventlist outside user space,
        // each with a zero timeout, return 0 with nothing copied.
        let rows =
            keventSize
            |> List.choose (fun line ->
                let row =
                    System.Text.RegularExpressions.Regex.Match (
                        line,
                        @"^empty kqueue, (?:eventlist=(0x[0-9A-F]+), )?nevents=(INT_MAX|\d+): rv=(-?\d+) errno=(\d+)$"
                    )

                if row.Success then
                    let eventlist =
                        if row.Groups.[1].Success then
                            UserBuffer.Unmapped (Convert.ToUInt64 (row.Groups.[1].Value, 16))
                        else
                            (UserBuffer.Mapped ())

                    let nevents =
                        match row.Groups.[2].Value with
                        | "INT_MAX" -> Int32.MaxValue
                        | count -> int count

                    Some (line, eventlist, nevents, int64 row.Groups.[3].Value, int row.Groups.[4].Value)
                else
                    None
            )

        rows |> List.length |> shouldEqual 3

        for line, eventlist, nevents, rv, errno in rows do
            (line, rv, errno) |> shouldEqual (line, 0L, 0)
            let fd, system = createKqueue darwin

            match
                UnixKqueue.tryKevent
                    (Callers.thread 1 system)
                    fd
                    0
                    []
                    nevents
                    eventlist
                    (TimespecArgument.Readable
                        {
                            Seconds = 0L
                            Nanoseconds = 0L
                        })
                    system
            with
            | Ok (outcome, _) -> (line, outcome) |> shouldEqual (line, KeventOutcome.Answered [])
            | Error refusal -> failwith $"%s{line}: %s{KeventRefusal.describe refusal}"
