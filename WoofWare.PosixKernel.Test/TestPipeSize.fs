namespace WoofWare.PosixKernel.Test

open System
open System.Collections.Immutable
open System.IO
open System.Reflection
open FsUnitTyped
open NUnit.Framework
open WoofWare.PosixKernel

/// Linux's `F_GETPIPE_SZ` and `F_SETPIPE_SZ`: the rows `docs/probes/pipe-size` measured, replayed.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestPipeSize =

    let private page : int = 4096

    /// The fields after the tag of each row tagged `tag`.
    let private rows : string -> string list list =
        use stream =
            Assembly.GetExecutingAssembly().GetManifestResourceStream "WoofWare.PosixKernel.Test.pipe-size.linux.txt"

        use reader = new StreamReader (stream)

        let byTag =
            reader.ReadToEnd().Split ('\n', StringSplitOptions.RemoveEmptyEntries)
            |> Array.toList
            |> List.map (fun line -> line.Split ' ' |> Array.toList)
            |> List.groupBy List.head
            |> Map.ofList

        fun tag -> byTag.[tag] |> List.map List.tail

    let private run (name : string) : FcntlWorld.Run =
        FcntlWorld.runs |> List.find (fun run -> run.Name = name)

    let private fresh () : UnixSystem<int, string, unit> =
        FcntlWorld.system (run "linux uid 1000")

    /// A non-blocking pipe: its read and write ends.
    let private newPipe (system : UnixSystem<int, string, unit>) : (int * int) * UnixSystem<int, string, unit> =
        FcntlWorld.pipe (OpenFlagWords.nonBlock (UnixSystem.platform system)) system

    let private getSize (fd : int) (system : UnixSystem<int, string, unit>) : SyscallAnswer =
        let answer, after = FcntlWorld.fcntl fd FcntlNumbering.LinuxGetPipeSize 0 system

        after |> shouldEqual system
        answer

    let private trySetSize (fd : int) (size : int) (system : UnixSystem<int, string, unit>) =
        UnixDescriptor.tryFcntl (Callers.leader system) fd FcntlNumbering.LinuxSetPipeSize size system

    /// `F_SETPIPE_SZ`, which must not be refused, and must change nothing if it fails.
    let private setSize
        (fd : int)
        (size : int)
        (system : UnixSystem<int, string, unit>)
        : SyscallAnswer * UnixSystem<int, string, unit>
        =
        match trySetSize fd size system with
        | Ok (SyscallAnswer.Failed _ as failed, after) ->
            after |> shouldEqual system
            failed, after
        | Ok (SyscallAnswer.Completed _ as completed, after) ->
            UnixSystem.checkInvariants after |> shouldEqual []
            completed, after
        | Error refusal -> failwith $"F_SETPIPE_SZ of %d{size}: %s{FcntlRefusal.describe refusal}"

    let private printed (answer : SyscallAnswer) : string =
        match answer with
        | SyscallAnswer.Completed value -> string<int64> value
        | SyscallAnswer.Failed error -> $"%O{error}"

    /// A write of `bytes` to a non-blocking pipe: how many went in, or `None` for `EAGAIN`.
    let private write
        (fd : int)
        (bytes : byte array)
        (system : UnixSystem<int, string, unit>)
        : int option * UnixSystem<int, string, unit>
        =
        let call =
            Syscall.Write (fd, CopiedArgument.Readable ((), ImmutableArray.CreateRange bytes), uint64 bytes.Length)

        match UnixSystem.tryStep (Callers.leader system) call system with
        | Ok (SteppedCall.Write (ProcessFate.Continues (WriteOutcome.Returns answer, system), _)) ->
            match answer with
            | WriteAnswer.Completed count -> Some (int count), system
            | WriteAnswer.Failed UnixError.EAGAIN -> None, system
            | WriteAnswer.Failed error -> failwith $"write: %O{error}"
        | other -> failwith $"write: %A{other}"

    /// How many writes of one page a non-blocking writer makes before one does not fit, and the pipe
    /// they fill.
    let private fill (fd : int) (system : UnixSystem<int, string, unit>) : int * UnixSystem<int, string, unit> =
        let rec go (made : int) (system : UnixSystem<int, string, unit>) =
            match write fd (Array.zeroCreate page) system with
            | Some 4096, system -> go (made + 1) system
            | None, system -> made, system
            | Some count, _ -> failwith $"a write of a page put in %d{count} bytes"

        go 0 system

    /// The rows prefixed `#` are the probe's header.
    [<Test>]
    let ``the commands have the numbers measured`` () : unit =
        rows "#"
        |> List.filter (fun row -> row.Head.StartsWith ("F_", StringComparison.Ordinal))
        |> shouldEqual
            [
                [ "F_GETPIPE_SZ" ; string<int> FcntlNumbering.LinuxGetPipeSize ]
                [ "F_SETPIPE_SZ" ; string<int> FcntlNumbering.LinuxSetPipeSize ]
            ]

    [<Test>]
    let ``every descriptor answers as measured`` () : unit =
        for row in rows "G" do
            let name = if row.Head = "file" then "file-rdwr" else row.Head
            let name = if name = "dev-null" then "dev-null-rdwr" else name

            match EveryDescriptor.tryMake name (fresh ()) with
            | None -> failwith $"%s{row.Head} is not made"
            | Some (fd, system) ->
                let first, system = setSize fd page system
                let second, system = setSize fd 0 system
                let third, _ = setSize fd -1 system

                match EveryDescriptor.tryMake name (fresh ()) with
                | None -> failwith $"%s{row.Head} is not made"
                | Some (fd, untouched) ->
                    row.Head :: List.map printed [ getSize fd untouched ; first ; second ; third ]
                    |> shouldEqual row

    [<Test>]
    let ``an empty pipe takes each size as measured`` () : unit =
        // Section L's sizes past the limit are those only root may be allowed.
        let measured = rows "R" @ rows "L"
        measured.Length |> shouldEqual 38

        for row in measured do
            match row with
            | [ size ; answer ; after ; writes ] ->
                let (r, w), system = newPipe (fresh ())
                let actual, system = setSize r (int size) system
                let made, _ = fill w system

                [ size ; printed actual ; printed (getSize w system) ; string<int> made ]
                |> shouldEqual [ size ; answer ; after ; writes ]
            | row -> failwith $"unexpected row: %A{row}"

    [<Test>]
    let ``a pipe that holds bytes takes each size as measured`` () : unit =
        let measured = rows "B"
        measured.Length |> shouldEqual (17 * 6)

        for row in measured do
            let slots = int row.[0]
            let (r, w), system = newPipe (fresh ())

            let system =
                (system, [ 1..slots ])
                ||> List.fold (fun system _ -> snd (write w (Array.zeroCreate page) system))

            let actual, system = setSize r (int row.[1]) system

            [ row.[0] ; row.[1] ; printed actual ; printed (getSize r system) ]
            |> shouldEqual row

    [<Test>]
    let ``every call of a pipe whose size changes is answered as measured`` () : unit =
        let measured = rows "T"
        measured.Length |> shouldEqual 2400

        for trace, calls in measured |> List.groupBy List.head do
            let (r, w), system = newPipe (fresh ())
            let mutable system = system
            let mutable next = 0
            let mutable expected = 0

            calls
            |> List.iteri (fun i row ->
                let where = $"trace %s{trace} call %d{i}"
                let argument = int row.[2]

                let answer =
                    match row.[1] with
                    | "S" ->
                        // Through either end alike; the probe does not say which.
                        let answer, after = setSize (if i % 2 = 0 then r else w) argument system
                        system <- after

                        match answer with
                        | SyscallAnswer.Completed size -> string<int64> size, "0"
                        | SyscallAnswer.Failed UnixError.EBUSY -> "-1", "16"
                        | SyscallAnswer.Failed error -> failwith $"%s{where}: %O{error}"
                    | "W" ->
                        let answer, after =
                            write w (Array.init argument (fun k -> byte ((next + k) % 256))) system

                        system <- after

                        match answer with
                        | Some count ->
                            next <- next + count
                            string<int> count, "0"
                        | None -> "-1", "11"
                    | "R" ->
                        match ReadOutcomes.read r (UserBuffer.Mapped ()) (uint64 argument) system with
                        | Ok (ReadAnswer.Completed bytes, after) ->
                            system <- after

                            CopyOutBytes.bytes bytes
                            |> Seq.iteri (fun k value ->
                                if value <> byte ((expected + k) % 256) then
                                    failwith $"%s{where}: byte %d{k} came out of order"
                            )

                            expected <- expected + bytes.Length
                            string<int> bytes.Length, "0"
                        | Ok (ReadAnswer.Failed UnixError.EAGAIN, after) ->
                            system <- after
                            "-1", "11"
                        | other -> failwith $"%s{where}: %A{other}"
                    | other -> failwith $"%s{where}: unknown call %s{other}"

                let held, writable =
                    match Map.toList (UnixSystem.pipes system) |> List.map snd with
                    | pipes ->
                        let pipe =
                            pipes
                            |> List.find (fun pipe ->
                                match pipe.Origin with
                                | PipeOrigin.Made _ -> true
                                | PipeOrigin.Launched _ -> false
                            )

                        PipeBuffer.held pipe.Buffer, PipeBuffer.writable pipe.Buffer

                (where,
                 [
                     fst answer
                     snd answer
                     string<int> held
                     (if writable then "1" else "0")
                     printed (getSize w system)
                 ])
                |> shouldEqual (where, List.skip 4 row)
            )

    /// Section W, which `TestBlockingPipe` holds the library to.
    [<Test>]
    let ``the probe's sleeping write went in only once there was room`` () : unit =
        rows "W"
        |> shouldEqual [ [ "same-size" ; "asleep" ] ; [ "grown" ; "returned" ; "4096" ; "0" ] ]

    /// Section S.
    [<Test>]
    let ``fstat reports no change of size`` () : unit =
        rows "S" |> shouldEqual [ [ "4096" ; "4096" ; "1" ] ]
        let (_, w), system = newPipe (fresh ())

        let status (system : UnixSystem<int, string, unit>) =
            match UnixPathResolution.tryFstat (Callers.leader system) w (UserBuffer.Mapped ()) system with
            | Ok (FileStatusAnswer.Reported status) -> status
            | other -> failwith $"fstat: %A{other}"

        let _, resized = setSize w 262144 (UnixSystem.advanceClock 50_000_000L system)
        status resized |> shouldEqual (status system)

    /// Section E's rows of an empty pipe, on a pipe the client drains, which is the only pipe with a
    /// writer that this library's epoll takes.
    [<Test>]
    let ``a change of size wakes epoll on the write end, and a refused one does not`` () : unit =
        let answered (step : string) =
            rows "E" |> List.find (fun row -> row.Head = step) |> List.tail

        answered "empty-same-size" |> shouldEqual [ "1" ; "4" ]
        answered "empty-failed" |> shouldEqual [ "0" ; "0" ]
        answered "shrunk" |> shouldEqual [ "1" ; "4" ]
        answered "grown" |> shouldEqual [ "1" ; "4" ]

        let system = fresh ()

        let epoll, system =
            match UnixPoll.tryEpollCreate1 (Callers.leader system) 0 system with
            | Ok (DescriptorAnswer.Returned epoll, system) -> epoll, system
            | other -> failwith $"epoll_create1: %A{other}"

        let system =
            let interest = EpollEvents.Out ||| EpollEvents.EdgeTriggered

            match
                UnixPoll.tryEpollCtl
                    (Callers.leader system)
                    epoll
                    1
                    1
                    (EpollEventArgument.Readable (interest, 7UL))
                    system
            with
            | Ok (EpollCtlAnswer.Changed, system) -> system
            | other -> failwith $"epoll_ctl: %A{other}"

        let wait (system : UnixSystem<int, string, unit>) : uint32 option * UnixSystem<int, string, unit> =
            match UnixPoll.tryEpollWait (Callers.leader system) epoll 8 (UserBuffer.Mapped ()) 0 system with
            | Ok (EpollWaitOutcome.Answered [], system) -> None, system
            | Ok (EpollWaitOutcome.Answered [ 7UL, events ], system) -> Some events, system
            | other -> failwith $"epoll_wait: %A{other}"

        let mutable system = system

        let step (size : int option) : uint32 option =
            match size with
            | Some size -> system <- snd (setSize 1 size system)
            | None -> ()

            let reported, after = wait system
            system <- after
            reported

        step None |> shouldEqual (Some 4u)
        step None |> shouldEqual None
        step (Some 65536) |> shouldEqual (Some 4u)
        step None |> shouldEqual None
        step (Some 131072) |> shouldEqual (Some 4u)
        step (Some 4096) |> shouldEqual (Some 4u)
        step (Some -1) |> shouldEqual None

    /// Section O, on the two pipes the client drains.
    [<Test>]
    let ``a change of size queues a registration that asks for nothing the write end has`` () : unit =
        rows "O" |> shouldEqual [ [ "0:4" ; "1:4" ] ]
        let system = fresh ()

        let epoll, system =
            match UnixPoll.tryEpollCreate1 (Callers.leader system) 0 system with
            | Ok (DescriptorAnswer.Returned epoll, system) -> epoll, system
            | other -> failwith $"epoll_create1: %A{other}"

        let control (op : int) (fd : int) (events : uint32) (system : UnixSystem<int, string, unit>) =
            let event =
                EpollEventArgument.Readable (events ||| EpollEvents.EdgeTriggered, uint64 (fd - 1))

            match UnixPoll.tryEpollCtl (Callers.leader system) epoll op fd event system with
            | Ok (EpollCtlAnswer.Changed, system) -> system
            | other -> failwith $"epoll_ctl: %A{other}"

        let wait (system : UnixSystem<int, string, unit>) =
            match UnixPoll.tryEpollWait (Callers.leader system) epoll 4 (UserBuffer.Mapped ()) 0 system with
            | Ok (EpollWaitOutcome.Answered events, system) -> events, system
            | other -> failwith $"epoll_wait: %A{other}"

        // EPOLL_CTL_ADD is 1, and EPOLL_CTL_MOD 3.
        let system = system |> control 1 1 EpollEvents.In |> control 1 2 EpollEvents.Out
        let first, system = wait system
        first |> shouldEqual [ 1UL, EpollEvents.Out ]

        let system = setSize 1 131072 system |> snd |> setSize 2 131072 |> snd
        let events, _ = system |> control 3 1 EpollEvents.Out |> wait
        events |> shouldEqual [ 0UL, EpollEvents.Out ; 1UL, EpollEvents.Out ]

    /// Processes that have ended leave the pipes the client drains in the machine, and their pages
    /// are nobody's.
    [<Test>]
    let ``an ended process's pipes do not count`` () : unit =
        // Three pipes of sixteen pages each: this many would come to twice the limit.
        let launches = 2 * 16384 / 48 + 1

        let system =
            (fresh (), [ 1..launches ])
            ||> List.fold (fun system _ ->
                match UnixSystem.tryLaunch (Launched.launch UnixSystem.pipedStandardStreams 0 (CpuId 0)) system with
                | Ok (pid, system) -> UnixThreadLifecycle.exitGroup (Caller.make pid 0) 0 system |> snd
                | Error refusal -> failwith $"launch: %s{ProcessCreationRefusal.describe refusal}"
            )

        PipeLimits.linuxPages system.Machine |> shouldEqual 48L

    [<Test>]
    let ``root's larger pipe is refused`` () : unit =
        let (r, _), system = newPipe (FcntlWorld.system (run "linux root"))

        trySetSize r 1048577 system
        |> shouldEqual (Error (FcntlRefusal.PipeResize (PipeResizeRefusal.Privileged 2097152u)))

        setSize r 1048576 system
        |> fst
        |> shouldEqual (SyscallAnswer.Completed 1048576L)

    /// Section U: one user's pipes may have 16384 pages before the next is given fewer than
    /// sixteen, which this library refuses instead, not knowing whose each pipe is.
    [<Test>]
    let ``more pages than one user may have are refused`` () : unit =
        rows "U"
        |> shouldEqual [ [ "1023" ; "8192" ; "4096" ; "8192" ; "8192" ; "EPERM" ; "65536" ] ]

        // Three pipes of sixteen pages are launched with, and are counted.
        let launched = 3 * 16

        let system =
            (fresh (), [ 1..63 ])
            ||> List.fold (fun system _ ->
                let (r, _), system = newPipe system
                snd (setSize r 1048576 system)
            )

        let (r, _), system = newPipe system
        let pages = launched + 63 * 256 + 16

        // One more of 128 pages goes past the limit, and one of 64 does not.
        trySetSize r 1048576 system
        |> shouldEqual (Error (FcntlRefusal.PipeResize (PipeResizeRefusal.PagesOfOneUser (int64 (pages + 240)))))

        let _, system = setSize r 524288 system
        let pages = pages + 112

        // Which leaves room for this many of sixteen.
        let room = (16384 - pages) / 16

        let system =
            (system, [ 1..room ]) ||> List.fold (fun system _ -> snd (newPipe system))

        UnixPipe.tryPipe2 (Callers.leader system) 0 (UserBuffer.Mapped ()) system
        |> Result.map fst
        |> shouldEqual (Error (Pipe2Refusal.PagesOfOneUser (int64 (pages + (room + 1) * 16))))

        // A launch makes a pipe for each of its descriptors.
        match UnixSystem.tryLaunch (Launched.launch UnixSystem.pipedStandardStreams 0 (CpuId 0)) system with
        | Error (ProcessCreationRefusal.Launch refusal) ->
            refusal
            |> shouldEqual (LaunchRefusal.PipePagesOfOneUser (int64 (pages + (room + 3) * 16)))
        | other -> failwith $"launch: %A{other}"

        // Making one smaller is allowed all the same.
        let answer, system = setSize r 4096 system
        answer |> shouldEqual (SyscallAnswer.Completed 4096L)
        newPipe system |> ignore

    [<Test>]
    let ``a pipe the client is still writing into is refused`` () : unit =
        let system =
            UnixSystem.initial SimulatedUnixPlatform.linuxX64
            |> Launched.boot
                (Map.add
                    0
                    (LaunchDescriptor.Supplied (ImmutableArray.CreateRange (Array.zeroCreate<byte> 100000)))
                    UnixSystem.pipedStandardStreams)
                0
                (CpuId 0)

        trySetSize 0 131072 system
        |> shouldEqual (Error (FcntlRefusal.PipeResize PipeResizeRefusal.ClientWriting))

        // It is full, whatever the client is doing.
        setSize 0 4096 system
        |> fst
        |> shouldEqual (SyscallAnswer.Failed UnixError.EBUSY)

    /// The numbers name other commands there, if any.
    [<Test>]
    let ``Darwin has neither command`` () : unit =
        let (r, _), system = FcntlWorld.pipe 0 (FcntlWorld.system (run "darwin"))

        for command in [ FcntlNumbering.LinuxGetPipeSize ; FcntlNumbering.LinuxSetPipeSize ] do
            UnixDescriptor.tryFcntl (Callers.leader system) r command 0 system
            |> shouldEqual (Error (FcntlRefusal.UnmodelledCommand command))
