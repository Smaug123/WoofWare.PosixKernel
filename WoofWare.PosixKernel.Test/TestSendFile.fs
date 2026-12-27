namespace WoofWare.PosixKernel.Test

open System
open System.Collections.Immutable
open System.IO
open System.Reflection
open FsCheck
open FsCheck.FSharp
open FsUnitTyped
open NUnit.Framework
open WoofWare.PosixKernel

/// A step of the property that holds a `sendfile` to a `write` of the same
/// bytes.
[<RequireQualifiedAccess>]
type SendFileOp =
    /// Thread 1, if it is in no call, sends `count` bytes of the file from
    /// `offset`.
    | Send of offset : int * count : int
    /// Thread 0 reads up to `count` bytes at the far end, if there are any.
    | Read of count : int
    | SetNonBlocking of value : bool
    /// A caught `SIGUSR1` is sent to thread 1.
    | Signal
    /// Thread 1 is woken, if it would be, and its call finished.
    | Finish

/// `sendfile(2)`: the rows `docs/probes/sendfile` measured, replayed, and what a
/// socket takes held to what a `write(2)` of the same bytes has it take.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestSendFile =

    let private context : string = "TestSendFile"

    /// The fields after the tag of each row tagged `tag`.
    let private rows (tag : string) (platform : string) : string list list =
        use stream =
            Assembly.GetExecutingAssembly().GetManifestResourceStream
                $"WoofWare.PosixKernel.Test.sendfile.%s{platform}.txt"

        use reader = new StreamReader (stream)

        reader.ReadToEnd().Split ('\n', StringSplitOptions.RemoveEmptyEntries)
        |> Array.toList
        |> List.map (fun line -> line.Split ' ' |> Array.toList)
        |> List.choose (fun fields -> if fields.Head = tag then Some fields.Tail else None)

    /// The length of the file `large`, which no socket here has room for a
    /// third of.
    let private largeLength : int = 1_200_000

    let private large : byte[] =
        Array.init largeLength (fun i -> byte ((i * 7 + i / 251) % 256))

    let private isLinux (system : UnixSystem<int, string, unit>) : bool =
        SimulatedUnixPlatform.flavour (UnixSystem.platform system) = SimulatedUnixFlavour.Linux

    /// A system with threads 0 to 2, whose working directory holds the probe's
    /// files: `ten` and `ten-too`, of the ten digits, `empty`, `large`, and the
    /// directory `sub`. `SIGPIPE` is ignored, `SIGUSR1` caught, its handler
    /// installed with `SA_RESTART` if `restart`, and the TCP buffers are small.
    let private systemOn (platform : string) (restart : bool) : UnixSystem<int, string, unit> =
        let platform, user, group =
            match platform with
            | "linux" -> SimulatedUnixPlatform.linuxArm64, 1000u, 1000u
            | "darwin" -> SimulatedUnixPlatform.macOsArm64, 501u, 20u
            | other -> failwith $"%s{context}: no platform %s{other}"

        let credentials =
            Credentials.ofIds (UserId.parseOrFail context user) (GroupId.parseOrFail context group) []

        let owner = InodeOwner.ofProcess credentials

        let bits (mode : int) = PermissionBits.parseOrFail context mode

        let file (name : string) (bytes : byte[]) =
            DirectoryEntryName.parseOrFail context name,
            SeedEntry.File (ImmutableArray.CreateRange bytes, bits 0o644, Some owner)

        let seed =
            Map.ofList
                [
                    DirectoryEntryName.parseOrFail context "w",
                    SeedEntry.Directory (
                        Map.ofList
                            [
                                file "ten" "0123456789"B
                                file "ten-too" "0123456789"B
                                file "empty" [||]
                                file "large" large
                                DirectoryEntryName.parseOrFail context "sub",
                                SeedEntry.Directory (Map.empty, bits 0o755, Some owner)
                            ],
                        bits 0o755,
                        Some owner
                    )
                ]

        let small (image : UnixBootImage) : UnixBootImage =
            match SimulatedUnixPlatform.flavour platform with
            | SimulatedUnixFlavour.Linux ->
                image
                |> UnixBootImage.withTcpSendSpaceMax (Some 30000)
                |> UnixBootImage.withTcpReceiveSpace (Some 10000)
            | SimulatedUnixFlavour.Darwin ->
                image
                |> UnixBootImage.withTcpSendSpace (Some UnixMachineState.darwinLoopbackSendPipe)
                |> UnixBootImage.withTcpReceiveSpace (Some UnixMachineState.darwinLoopbackReceivePipe)

        let system =
            UnixSystem.initial platform
            |> small
            |> UnixBootImage.withFileSystem (UnixTimestamp.ofMillisecondsSinceEpoch 0L) owner seed
            |> Launched.bootAnyWith
                (Launched.credentials credentials
                 >> ProcessLaunch.withCurrentDirectory (AbsoluteUnixPath.parseOrFail context "/w"))
                UnixSystem.pipedStandardStreams
                0
                (CpuId 0)
            |> fun system -> ([ 1 ; 2 ], system) ||> List.foldBack Threads.ensure
            // Past the times `aged` sets.
            |> UnixSystem.advanceClock 4_000_000_000_000L

        system
        |> Lone.mapProc (fun proc ->
            { proc with
                Signals =
                    proc.Signals
                    |> SignalState.setDisposition
                        (Kernel.signalNumbering system)
                        Signal.SIGPIPE
                        SignalDisposition.Ignore
                    |> SignalState.setDisposition
                        (Kernel.signalNumbering system)
                        Signal.SIGUSR1
                        (SignalDisposition.Catch
                            { SignalCatch.ofHandler "h" with
                                Restart = restart
                            })
            }
        )

    let private nonBlocking (fd : int) (value : bool) (system : UnixSystem<int, string, unit>) =
        UnixDescriptor.setNonBlocking (Callers.leader system) fd value system |> snd

    /// A connected TCP pair through `port`, both ends blocking: the end the
    /// calls send to, and its peer.
    let private pairAt
        (port : uint16)
        (system : UnixSystem<int, string, unit>)
        : int * int * UnixSystem<int, string, unit>
        =
        let listener, system = KeventWorld.listenerAt port system
        let client, system = KeventWorld.stream false system

        let system =
            match KeventWorld.connect client port system with
            | SyscallAnswer.Completed 0L, system -> system
            | other, _ -> failwith $"connect: %A{other}"

        let server, system = KeventWorld.accept listener system
        client, server, system |> KeventWorld.close listener |> nonBlocking server false

    /// `pairAt` a port no other test descriptor takes.
    let private pair (system : UnixSystem<int, string, unit>) : int * int * UnixSystem<int, string, unit> =
        pairAt 6300us system

    let private opened (path : string) (flags : int) (system : UnixSystem<int, string, unit>) =
        FcntlWorld.openRaw flags path system

    let private transferOf (fd : int) (system : UnixSystem<int, string, unit>) : ConnectionEnd * TcpTransfer =
        match FileDescriptorRegistry.tryFindTarget fd (Lone.fileDescriptors system) with
        | Some (OpenFileTarget.Socket socketId) ->
            match SocketPhase.connectionEnd (UnixMachineState.socket socketId (Kernel.machine system)).Phase with
            | Some (connection, connectionEnd) ->
                connectionEnd, (UnixMachineState.connection connection (Kernel.machine system)).Transfer
            | None -> failwith $"fd %d{fd} is not connected"
        | other -> failwith $"fd %d{fd} names %A{other}"

    let private pendingError (fd : int) (system : UnixSystem<int, string, unit>) : string =
        let connectionEnd, transfer = transferOf fd system

        match TcpTransfer.pendingError connectionEnd transfer with
        | None -> "0"
        | Some error -> $"%O{TcpError.toUnixError error}"

    let private shutWrite (fd : int) (system : UnixSystem<int, string, unit>) : UnixSystem<int, string, unit> =
        match UnixConnection.tryShutdown (Callers.leader system) fd 1 system with
        | Ok (ShutdownAnswer.Shut, system) -> system
        | other -> failwith $"shutdown: %A{other}"

    /// `path`'s access time put at 1000 s, and its modification time at 2000 s.
    let private aged (path : string) (system : UnixSystem<int, string, unit>) : UnixSystem<int, string, unit> =
        let at (seconds : int64) : TimespecFields =
            {
                Seconds = seconds
                Nanoseconds = 0L
            }

        // AT_FDCWD.
        let here = if isLinux system then -100 else -2

        match
            UnixPathResolution.tryUtimensat
                (Callers.leader system)
                here
                (NullablePathArgument.NotNull (PathArg.ofText path))
                (TimesArgument.Fields (at 1000L, at 2000L))
                0
                system
        with
        | Ok (SyscallAnswer.Completed 0L, system) -> system
        | other -> failwith $"utimensat: %A{other}"

    let private accessTimeMoved (path : string) (system : UnixSystem<int, string, unit>) : string =
        let fd, system = opened path 0 system

        match UnixPathResolution.tryFstat (Callers.leader system) fd (UserBuffer.Mapped ()) system with
        | Ok (FileStatusAnswer.Reported status) ->
            if status.AccessTime = UnixTimestamp.createOrFail context 1000L 0 then
                "0"
            else
                "1"
        | other -> failwith $"fstat: %A{other}"

    /// The root filesystem of the Linux this kernel models is mounted
    /// `noatime`, where the probe's was not: what `measured`, a column saying
    /// whether the time moved, is here.
    let private modelledTime (platform : string) (measured : string) : string =
        if platform = "linux" then "0" else measured

    let private carriesOn
        (fate : ProcessFate<SendFileOutcome<int>, int, string, unit>)
        : SendFileOutcome<int> * UnixSystem<int, string, unit>
        =
        match fate with
        | ProcessFate.Continues (outcome, system) ->
            UnixSystem.checkInvariants system |> shouldEqual []
            outcome, system
        | ProcessFate.ProcessEnded _ -> failwith "the sendfile ended the process"

    let private trySend (thread : int) (out : int) (input : int) (offset : int64) (count : int64) system =
        UnixReadWrite.trySendFile (Callers.thread thread system) out input offset count system
        |> Result.map carriesOn

    let private send (thread : int) (out : int) (input : int) (offset : int64) (count : int64) system =
        match trySend thread out input offset count system with
        | Ok answered -> answered
        | Error refusal -> failwith $"sendfile was refused: %s{SendFileRefusal.describe refusal}"

    /// The answer as the probe prints it, of a call given `count`.
    let private printed (linux : bool) (count : int64) (outcome : SendFileOutcome<int>) : string =
        let answer, raised =
            match outcome with
            | SendFileOutcome.Returns answer -> answer, ""
            | SendFileOutcome.ReturnsRaising (answer, _) -> answer, "!"
            | SendFileOutcome.WouldBlock _
            | SendFileOutcome.Interrupted _ -> failwith $"the call did not return: %A{outcome}"

        match answer with
        | SendFileAnswer.Completed sent -> $"%d{sent}%s{raised}"
        | SendFileAnswer.Failed (error, sent) ->
            if linux then
                sent |> shouldEqual 0L

            if linux || sent = count then
                $"%O{error}%s{raised}"
            else
                $"%O{error}+%d{sent}%s{raised}"

    // ------------------------------------------------------------ the G rows

    /// The descriptor the probe's G rows call `label`, or `None` for one this
    /// kernel makes none of. A socket that needs a port takes `port`.
    let private tryDescriptor
        (port : uint16)
        (label : string)
        (system : UnixSystem<int, string, unit>)
        : (int * UnixSystem<int, string, unit>) option
        =
        match label with
        | "file-rdonly" -> Some (opened "ten" 0 system)
        | "file-rdwr" -> Some (opened "ten" 2 system)
        | "file-wronly" -> Some (opened "ten-too" 1 system)
        | "empty" -> Some (opened "empty" 0 system)
        | "directory" -> Some (opened "sub" 0 system)
        | "tcp-connected" ->
            let out, _, system = pairAt port system
            Some (out, system)
        | "tcp-listening" -> Some (FcntlWorld.listener port false system)
        | "tcp-idle" -> EveryDescriptor.tryMake "tcp" system
        | "unix-pair" -> None
        | "pipe-broken" ->
            let (reader, writer), system = FcntlWorld.pipe 0 system
            Some (writer, KeventWorld.close reader system)
        | "event-queue" -> EveryDescriptor.tryMake "epoll" system
        | label -> EveryDescriptor.tryMake label system

    /// The offsets and counts of `sendfile.c`'s `asked`.
    let private asked : (int64 * int64) list =
        [
            0L, 4L
            0L, 0L
            -1L, 4L
            -1L, 0L
            0L, -1L
            Int64.MaxValue, 4L
            Int64.MaxValue, 0L
            Int64.MaxValue - 4L, 4L
        ]

    [<TestCase "linux">]
    [<TestCase "darwin">]
    let ``every pair of descriptors answers as measured`` (platform : string) : unit =
        let world = systemOn platform false
        let linux = isLinux world
        let measured = rows "G" platform
        measured.Length |> shouldEqual (if linux then 16 * 16 else 15 * 15)

        // The outputs a Linux kernel sends to and this one does not.
        let refusedOutputs =
            Set.ofList [ "udp" ; "pipe-write" ; "pipe-broken" ; "file-wronly" ; "dev-null-wronly" ]

        let mutable replayed = 0
        let mutable refused = Set.empty

        for row in measured do
            match row with
            | output :: input :: answers ->
                answers.Length |> shouldEqual asked.Length

                match tryDescriptor 6301us output world with
                | None -> ()
                | Some (out, system) ->

                match tryDescriptor 6302us input system with
                | None -> ()
                | Some (from, system) ->
                    for (offset, count), answer in List.zip asked answers do
                        match trySend 0 out from offset count system with
                        | Ok (outcome, after) ->
                            replayed <- replayed + 1

                            (output, input, offset, count, printed linux count outcome)
                            |> shouldEqual (output, input, offset, count, answer)

                            match outcome with
                            | SendFileOutcome.Returns (SendFileAnswer.Failed _) when not linux ->
                                after |> shouldEqual system
                            | _ -> ()
                        | Error refusal ->
                            let random = input = "dev-urandom-rdonly" && count <> 0L

                            if not linux || not (Set.contains output refusedOutputs || random) then
                                failwith
                                    $"%s{output} from %s{input}, %d{count} at %d{offset}: %s{SendFileRefusal.describe refusal}"

                            SendFileRefusal.kind refusal |> shouldEqual RefusalKind.Unmodelled

                            if random then
                                match refusal with
                                | SendFileRefusal.UnmodelledInput (_, CharacterDevice.URandom) -> ()
                                | other -> failwith $"%A{other}"
                            else
                                refused <- Set.add output refused
            | row -> failwith $"%A{row}"

        refused |> shouldEqual (if linux then refusedOutputs else Set.empty)
        replayed |> shouldBeGreaterThan 1000

    // ------------------------------------------------------------ the T, P and C rows

    /// The columns of one of the probe's `timed` lines, made here.
    let private timed
        (out : int)
        (input : int)
        (path : string)
        (past : int64)
        (system : UnixSystem<int, string, unit>)
        : string list
        =
        let linux = isLinux system

        (([], system), [ 0L, 4L ; 0L, 0L ; past, 4L ; 0L, -1L ])
        ||> List.fold (fun (columns, system) (offset, count) ->
            let outcome, system = send 0 out input offset count (aged path system)
            accessTimeMoved path system :: printed linux count outcome :: columns, system
        )
        |> fst
        |> List.rev

    /// `columns` with the second of each pair, whether a time moved, as it is
    /// on this kernel's mounts.
    let private withModelledTimes (platform : string) (columns : string list) : string list =
        columns
        |> List.mapi (fun i column -> if i % 2 = 1 then modelledTime platform column else column)

    [<TestCase "linux">]
    [<TestCase "darwin">]
    let ``what a call reads, or does not, moves its file's access time as measured`` (platform : string) : unit =
        let measured = rows "T" platform
        measured.Length |> shouldEqual 8

        for row in measured do
            match row with
            | output :: input :: columns when not (platform = "linux" && output = "udp") ->
                let out, system =
                    tryDescriptor 6301us output (systemOn platform false)
                    |> Option.defaultWith (fun () -> failwith output)

                let path = if input = "file" then "ten" else "sub"
                let from, system = opened path 0 system

                (row, timed out from path 100L system)
                |> shouldEqual (row, withModelledTimes platform columns)
            | _ -> ()

    [<TestCase "linux">]
    [<TestCase "darwin">]
    let ``the bytes asked for arrive, and the file's own offset stays`` (platform : string) : unit =
        let measured = rows "P" platform
        measured.Length |> shouldEqual 8

        for row in measured do
            match row with
            | [ offset ; count ; answer ; came ; at ; moved ] ->
                let out, peer, system = pair (systemOn platform false)
                let from, system = opened "ten" 0 (aged "ten" system)

                let system =
                    match UnixDescriptor.tryLseek (Callers.leader system) from 7L 0 system with
                    | Ok (SyscallAnswer.Completed 7L, system) -> system
                    | other -> failwith $"lseek: %A{other}"

                let outcome, system = send 0 out from (int64 offset) (int64 count) system
                let system = shutWrite out system

                let received, system =
                    match ReadOutcomes.read peer (UserBuffer.Mapped ()) 64UL system with
                    | Ok (ReadAnswer.Completed bytes, system) ->
                        Text.Encoding.ASCII.GetString (Seq.toArray (CopyOutBytes.bytes bytes)), system
                    | other -> failwith $"read: %A{other}"

                let position =
                    match UnixDescriptor.tryLseek (Callers.leader system) from 0L 1 system with
                    | Ok (SyscallAnswer.Completed at, _) -> string<int64> at
                    | other -> failwith $"lseek: %A{other}"

                (row,
                 [
                     printed (isLinux system) (int64 count) outcome
                     $"[%s{received}]"
                     position
                     accessTimeMoved "ten" system
                 ])
                |> shouldEqual (row, [ answer ; came ; at ; modelledTime platform moved ])
            | row -> failwith $"%A{row}"

    /// `write(2)` of `bytes` through `fd` by thread 0, which must take them all.
    let private write (fd : int) (bytes : byte[]) (system : UnixSystem<int, string, unit>) =
        match WriteOutcomes.admitThenWrite 0 fd (UserBuffer.Mapped ()) (ImmutableArray.CreateRange bytes) system with
        | Ok (WriteStep.Returns (WriteAnswer.Completed n, system)) when n = int64 bytes.Length -> system
        | other -> failwith $"write: %A{other}"

    [<TestCase "linux">]
    [<TestCase "darwin">]
    let ``each state of the output's connection answers as measured`` (platform : string) : unit =
        let measured = rows "C" platform
        measured.Length |> shouldEqual 8

        for row in measured do
            let out, peer, system = pair (systemOn platform false)
            let from, system = opened "ten" 0 system

            // The probe's resets are by SO_LINGER; a close over a byte unread
            // resets the connection too.
            let reset (system : UnixSystem<int, string, unit>) = KeventWorld.close peer system

            let system =
                match row.Head with
                | "open" -> system
                | "peer-closed" -> KeventWorld.close peer system
                | "peer-shut-write" -> shutWrite peer system
                | "both-shut-write" -> system |> shutWrite out |> shutWrite peer
                | "shut-write-peer-closed" -> system |> shutWrite out |> KeventWorld.close peer
                | "reset" -> system |> write out "x"B |> reset
                | "shut-write" -> shutWrite out system
                | "shut-write-reset" -> system |> write out "x"B |> shutWrite out |> reset
                | other -> failwith $"no state %s{other}"

            let first, system = send 0 out from 0L 4L (aged "ten" system)

            let columns =
                printed (isLinux system) 4L first
                :: accessTimeMoved "ten" system
                :: timed out from "ten" 100L system

            (row, columns) |> shouldEqual (row, withModelledTimes platform row.Tail)

    // ------------------------------------------------------------ asleep

    let private signalled (thread : int) (system : UnixSystem<int, string, unit>) : UnixSystem<int, string, unit> =
        system
        |> Lone.mapProc (fun proc ->
            { proc with
                Signals =
                    SignalState.enqueue
                        (Kernel.signalNumbering system)
                        {
                            Signal = Signal.SIGUSR1
                            Target = ValueSome thread
                        }
                        proc.Signals
            }
        )

    /// The bytes thread 0 reads through `fd` until none are left there.
    let private drained
        (fd : int)
        (system : UnixSystem<int, string, unit>)
        : byte list * UnixSystem<int, string, unit>
        =
        let rec go (sofar : byte list list) (system : UnixSystem<int, string, unit>) =
            match UnixReadWrite.tryRead (Callers.thread 0 system) fd (UserBuffer.Mapped ()) 65536UL system with
            | Ok (ReadOutcome.Answered (ReadAnswer.Completed bytes), system) when bytes.Length > 0 ->
                go (List.ofSeq (CopyOutBytes.bytes bytes) :: sofar) system
            | Ok (ReadOutcome.Answered (ReadAnswer.Completed _), system)
            | Ok (ReadOutcome.Answered (ReadAnswer.Failed UnixError.EAGAIN), system) ->
                List.concat (List.rev sofar), system
            | other -> failwith $"reading fd %d{fd}: %A{other}"

        let bytes, system = go [] (nonBlocking fd true system)
        bytes, nonBlocking fd false system

    /// `fd`'s buffers, and its peer's, filled with bytes of the file by writes
    /// that do not block, and how many bytes that took.
    let private filled (fd : int) (system : UnixSystem<int, string, unit>) : int * UnixSystem<int, string, unit> =
        let rec fill (total : int) (count : int) (system : UnixSystem<int, string, unit>) =
            match
                WriteOutcomes.admitThenWrite
                    0
                    fd
                    (UserBuffer.Mapped ())
                    (ImmutableArray.CreateRange (Array.sub large 0 count))
                    system
            with
            | Ok (WriteStep.Returns (WriteAnswer.Completed n, system)) -> fill (total + int n) count system
            | Ok (WriteStep.Returns (WriteAnswer.Failed UnixError.EAGAIN, system)) ->
                if count = 1 then total, system else fill total 1 system
            | other -> failwith $"filling fd %d{fd}: %A{other}"

        let total, system = fill 0 65536 (nonBlocking fd true system)
        total, nonBlocking fd false system

    /// Where in the file the A rows' calls begin.
    let private asleepFrom : int64 = 12_345L

    /// What the call of thread 1 comes to by the time it returns: the bytes its
    /// peer reads meanwhile, its last outcome, the bytes its count cell holds,
    /// and whether the return was `EINTR`.
    type private Ended =
        {
            Errno : string
            Sent : int64
            Raised : bool
            Came : byte list
            SleptOn : bool
        }

    /// The count the A rows' calls ask for.
    let private asleepCount : int64 = 900_000L

    /// Thread 1's call through `out` from `input`, woken and finished, its peer
    /// reading through `peer`, if there is one, once nothing else wakes it, until
    /// it returns: as a client makes and remakes it. `came` is what its peer has
    /// read already, the latest first.
    let rec private toTheEnd
        (out : int)
        (input : int)
        (from : int64)
        (peer : int option)
        (came : byte list list)
        (sleptOn : bool)
        (system : UnixSystem<int, string, unit>)
        : Ended * UnixSystem<int, string, unit>
        =
        let returned (errno : string) (sent : int64) (raised : bool) (system : UnixSystem<int, string, unit>) =
            {
                Errno = errno
                Sent = sent
                Raised = raised
                Came = List.concat (List.rev came)
                SleptOn = sleptOn
            },
            system

        let settle (outcome : SendFileOutcome<int>, system : UnixSystem<int, string, unit>) =
            let answered (answer : SendFileAnswer) (raised : bool) =
                match answer with
                | SendFileAnswer.Completed sent -> returned "0" sent raised system
                | SendFileAnswer.Failed (error, sent) -> returned $"%O{error}" sent raised system

            match outcome with
            | SendFileOutcome.Returns answer -> answered answer false
            | SendFileOutcome.ReturnsRaising (answer, _) -> answered answer true
            | SendFileOutcome.WouldBlock _ -> toTheEnd out input from peer came sleptOn system
            | SendFileOutcome.Interrupted sent ->
                match Interruptions.handled (Callers.thread 1 system) system with
                | Ok (InterruptedCall.FailsWithEintr, system) -> returned "EINTR" sent false system
                | Ok (InterruptedCall.Restarts, system) ->
                    // The count cell holds what the call stored there.
                    let count = if isLinux system then asleepCount else sent

                    match send 1 out input from count system with
                    | SendFileOutcome.WouldBlock _, system -> toTheEnd out input from peer came true system
                    | other -> failwith $"the restarted call did not sleep: %A{other}"
                | Error refusal -> failwith $"%s{ReturnToUserRefusal.describe refusal}"

        match Lone.wake system with
        | [ 1, _ ], system ->
            let viaWait =
                match UnixWait.tryFinish (Callers.thread 1 system) system with
                | Ok (FinishedCall.SendFile fate) -> fate
                | other -> failwith $"finishing the sendfile: %A{other}"

            match UnixReadWrite.tryFinishSendFile (Callers.thread 1 system) system with
            | Ok fate ->
                fate |> shouldEqual viaWait
                settle (carriesOn fate)
            | Error refusal -> failwith $"%s{SendFileRefusal.describe refusal}"
        | [], system ->
            match peer with
            | None -> failwith "nothing will wake the call"
            | Some peer ->
                match drained peer system with
                | [], _ -> failwith "nothing will wake the call"
                | bytes, system -> toTheEnd out input from (Some peer) (bytes :: came) true system
        | woken, _ -> failwith $"%A{woken} woke"

    [<TestCase "linux">]
    [<TestCase "darwin">]
    let ``a sleeping call ends as measured`` (platform : string) : unit =
        let measured = rows "A" platform
        measured.Length |> shouldEqual 14

        for row in measured do
            let full = row.[0] = "none"
            let event = row.[1]
            let out, peer, system = pair (systemOn platform (event = "signal-restart"))
            let input, system = opened "large" 0 system
            let already, system = if full then filled out system else 0, system

            let system =
                match send 1 out input asleepFrom asleepCount (aged "large" system) with
                | SendFileOutcome.WouldBlock _, system -> system
                | other, _ -> failwith $"%A{row}: the call did not sleep: %A{other}"

            Lone.wakes system |> shouldEqual []

            let ready, system =
                match event with
                | "signal"
                | "signal-restart" -> Some peer, signalled 1 system
                | "peer-resets"
                | "peer-closes" -> None, KeventWorld.close peer system
                | "shuts-write" -> Some peer, shutWrite out system
                | "closes" -> Some peer, KeventWorld.close out system
                | "closes-input" when platform = "darwin" ->
                    // The close waits for the call, which this kernel refuses.
                    match UnixDescriptor.tryClose (Callers.leader system) input system with
                    | Error (CloseRefusal.DarwinSendFileSource (_, 1)) -> ()
                    | other -> failwith $"closing the input: %A{other}"

                    Some peer, system
                | "closes-input" -> Some peer, KeventWorld.close input system
                | other -> failwith $"no event %s{other}"

            // The probe looks before its peer reads anything.
            let time = accessTimeMoved "large" system
            let ended, system = toTheEnd out input asleepFrom ready [] false system

            let came =
                match ready with
                | None -> None
                | Some peer -> Some (ended.Came @ fst (drained peer system))

            let count =
                match ended.Sent with
                | 0L -> "none"
                | sent when sent = asleepCount -> "all"
                | sent when sent > asleepCount -> "OVER"
                | _ -> "part"

            let columns =
                [
                    row.[0]
                    event
                    if event = "closes-input" && platform = "darwin" then
                        "close-waits"
                    if ended.SleptOn then
                        "sleeps-on"
                    ended.Errno
                    count
                    (if ended.Raised then "1" else "0")
                    time
                    if event <> "closes" then
                        pendingError out system

                        if not (List.contains event [ "signal" ; "signal-restart" ; "closes-input" ]) then
                            printed (isLinux system) 4L (fst (send 0 out input 0L 4L system))
                    match came with
                    | None -> ()
                    | Some came ->
                        let arrived = int64 (came.Length - already)

                        if arrived = ended.Sent then "as-many"
                        elif arrived = 2L * ended.Sent then "TWICE"
                        else $"%d{arrived} of %d{ended.Sent}"

                        if not full then
                            let file = Array.skip (int asleepFrom) large
                            let half = List.ofArray (Array.truncate (came.Length / 2) file)

                            if came = List.ofArray (Array.truncate came.Length file) then
                                "right"
                            elif came = half @ half then
                                "AGAIN"
                            else
                                "WRONG"
                ]

            // The column after the count and the signal says whether the time
            // moved.
            let expected =
                let time =
                    2
                    + 3
                    + (row |> List.filter (fun field -> field = "close-waits" || field = "sleeps-on")).Length

                row
                |> List.mapi (fun i field -> if i = time then modelledTime platform field else field)

            columns |> shouldEqual expected

    /// The L row, and the M row, which on Linux this kernel answers otherwise: its
    /// socket takes the bytes themselves.
    [<TestCase "linux">]
    [<TestCase "darwin">]
    let ``a call marks no description written, and the bytes it sent stay as they were`` (platform : string) : unit =
        let out, peer, system = pair (systemOn platform false)
        let input, system = opened "ten" 2 system
        let before = FcntlWorld.statusFlags out system
        let _, system = send 0 out input 0L 4L system
        FcntlWorld.statusFlags out system |> shouldEqual before

        let system = write input "wxyz"B system
        fst (drained peer system) |> shouldEqual (List.ofArray "0123"B)

    /// Unlinked and closed as the call sleeps, the file is still read to the end
    /// of the call, and goes with it.
    [<Test>]
    let ``a sleeping Linux call holds its file`` () : unit =
        let out, peer, system = pair (systemOn "linux" false)
        let input, system = opened "large" 0 system

        let system =
            match send 1 out input 0L asleepCount system with
            | SendFileOutcome.WouldBlock _, system -> system
            | other, _ -> failwith $"%A{other}"

        let inode, source =
            match FileDescriptorRegistry.tryFindWithId input (Lone.fileDescriptors system) with
            | Some (source,
                    {
                        Target = OpenFileTarget.File (inode, _)
                    }) -> inode, source
            | other -> failwith $"%A{other}"

        let system =
            match UnixNamespace.tryUnlink (Callers.leader system) (PathArg.ofText "large") system with
            | Ok (SyscallAnswer.Completed 0L, system) -> KeventWorld.close input system
            | other -> failwith $"unlink: %A{other}"

        let held (system : UnixSystem<int, string, unit>) =
            let machine = Kernel.machine system

            (OpenFileTable.tryFind source machine.OpenFiles).IsSome,
            (VirtualFileSystem.tryGetContent inode machine.FileSystem).IsSome

        held system |> shouldEqual (true, true)
        let ended, system = toTheEnd out input 0L (Some peer) [] false system
        (ended.Errno, ended.Sent) |> shouldEqual ("0", asleepCount)
        held system |> shouldEqual (false, false)

        ended.Came @ fst (drained peer system)
        |> shouldEqual (List.ofArray (Array.truncate (int asleepCount) large))

    /// A length that leaves the call's own bytes as they were changes nothing,
    /// and one that does not is refused.
    [<Test>]
    let ``a file cut or grown under a sleeping call is refused where the call would see it`` () : unit =
        for platform in [ "linux" ; "darwin" ] do
            for count, length, refused in
                [
                    asleepCount, int asleepCount, None
                    asleepCount, int asleepCount - 1, Some (int64 asleepCount - 1L)
                    asleepCount, 2 * largeLength, None
                    1L <<< 30, 2 * largeLength, Some (2L * int64 largeLength)
                    1L <<< 30, largeLength, None
                ] do
                let out, peer, system = pair (systemOn platform false)
                let input, system = opened "large" 2 system

                let system =
                    match send 1 out input 0L count system with
                    | SendFileOutcome.WouldBlock _, system -> system
                    | other, _ -> failwith $"%A{other}"

                let system =
                    match UnixDescriptor.tryFtruncate (Callers.leader system) input (int64 length) system with
                    | Ok (SyscallAnswer.Completed 0L, system) -> system
                    | other -> failwith $"ftruncate: %A{other}"

                let system = snd (drained peer system) |> Lone.waking [ 1 ]

                match UnixReadWrite.tryFinishSendFile (Callers.thread 1 system) system, refused with
                | Ok _, None -> ()
                | Error (SendFileRefusal.SourceResized (_, was, now)), Some expected ->
                    (was, now) |> shouldEqual (min count (int64 largeLength), expected)
                | other, _ -> failwith $"%s{platform}, %d{count} of %d{length}: %A{other}"

    /// The sendfile rows of `docs/probes/first-wake`: two of the things that end a
    /// call's sleep reach it, the first waking it, before it is finished.
    ///
    /// The timed rows, of a socket with an `SO_SNDTIMEO`, are Darwin's: a Linux
    /// call that would sleep there is refused.
    [<TestCase("linux", "sendfile")>]
    [<TestCase("darwin", "sendfile")>]
    [<TestCase("darwin", "timed")>]
    let ``a call two events reach answers as measured`` (platform : string, run : string) : unit =
        let timed = run = "timed"

        let summaries =
            use stream =
                Assembly.GetExecutingAssembly().GetManifestResourceStream
                    $"WoofWare.PosixKernel.Test.first-wake-%s{run}.%s{platform}.txt"

            use reader = new StreamReader (stream)

            reader.ReadToEnd().Split ('\n', StringSplitOptions.RemoveEmptyEntries)
            |> Array.toList
            |> List.filter (fun line -> line.Contains " summary " && line.Contains " call=sendfile")

        summaries.Length |> shouldEqual (if timed then 8 else 12)

        for line in summaries do
            let fields = line.Split ' '
            let whole = fields.[1] <> "call=sendfile-part"

            let events = fields.[3].Substring("order=".Length).Split ',' |> Array.toList

            // What every held trial answered, `[front=...]xN`, before `unheld:`.
            let measured =
                let held = line.Substring (0, line.IndexOf " unheld:")
                let start = held.IndexOf "[front="
                start |> shouldBeGreaterThan 0
                held.IndexOf ("[front=", start + 1) |> shouldEqual -1
                held.Substring(start + 7).Split(']').[0]

            let out, peer, system = pair (systemOn platform false)
            let input, system = opened "large" 0 system
            let system = if whole then snd (filled out system) else system
            let count = if whole then 1000L else asleepCount

            let system =
                if timed then
                    SocketTimeouts.setSend 150 out system
                else
                    system

            let system =
                match send 1 out input 0L count system with
                | SendFileOutcome.WouldBlock _, system -> system
                | other, _ -> failwith $"%s{line}: %A{other}"

            let already =
                match Lone.parkedIn 1 system with
                | Some (ParkedSyscall.SendFile park) -> int64 park.Sent
                | other -> failwith $"%A{other}"

            let system =
                (system, events)
                ||> List.fold (fun system event ->
                    match event with
                    | "own" -> snd (drained peer system)
                    | "signal" -> signalled 1 system
                    | "close" -> KeventWorld.close peer system
                    | "shut" -> shutWrite out system
                    | "deadline" -> UnixSystem.advanceClock 150_000_000L system
                    | other -> failwith $"no event %s{other}"
                    |> UnixWait.wake
                    |> snd
                )

            let outcome, system =
                match UnixReadWrite.tryFinishSendFile (Callers.thread 1 system) system with
                | Ok fate -> carriesOn fate
                | Error refusal -> failwith $"%s{line}: %s{SendFileRefusal.describe refusal}"

            let errno, sent, raised =
                match outcome with
                | SendFileOutcome.Interrupted sent -> "EINTR", sent, false
                | SendFileOutcome.Returns (SendFileAnswer.Completed sent) -> "0", sent, false
                | SendFileOutcome.ReturnsRaising (SendFileAnswer.Completed sent, _) -> "0", sent, true
                | SendFileOutcome.Returns (SendFileAnswer.Failed (error, sent)) -> $"%O{error}", sent, false
                | SendFileOutcome.ReturnsRaising (SendFileAnswer.Failed (error, sent), _) -> $"%O{error}", sent, true
                | SendFileOutcome.WouldBlock _ -> failwith $"%s{line}: asleep again"

            let relation =
                if sent = 0L then "none"
                elif sent = count then "all"
                elif sent = already then "same"
                elif sent > already then "more"
                else "fewer"

            // A Linux call that fails takes the reset's error with it.
            let mark = if raised then "!" else ""

            (line, $"%s{errno},%s{relation}%s{mark},%s{pendingError out system}")
            |> shouldEqual (line, measured)

    /// Linux gives each piece of the file a timeout of its own
    /// (`docs/probes/socket-timeout`, sections W and T), which is not modelled:
    /// a call that would sleep is refused, whenever the option was set, and one
    /// that need not is answered.
    [<Test>]
    let ``a Linux call that would sleep under a timeout is refused`` () : unit =
        let out, peer, system = pair (systemOn "linux" false)
        let input, system = opened "large" 0 system
        let timed = SocketTimeouts.setSend 1000 out system

        match send 1 out input 0L 1000L timed with
        | SendFileOutcome.Returns (SendFileAnswer.Completed 1000L), _ -> ()
        | other, _ -> failwith $"%A{other}"

        let asleep =
            let full = snd (filled out system)

            match trySend 1 out input 0L asleepCount (SocketTimeouts.setSend 1000 out full) with
            | Error (SendFileRefusal.LinuxSendTimeout _) -> ()
            | other -> failwith $"%A{other}"

            match send 1 out input 0L 1000L full with
            | SendFileOutcome.WouldBlock _, system -> system
            | other, _ -> failwith $"%A{other}"

        // Set under a sleep, the option leaves the piece asleep as it was.
        let woken =
            asleep
            |> SocketTimeouts.setSend 1000 out
            |> drained peer
            |> snd
            |> Lone.waking [ 1 ]

        match
            UnixReadWrite.tryFinishSendFile (Callers.thread 1 woken) woken
            |> Result.map carriesOn
        with
        | Ok (SendFileOutcome.Returns (SendFileAnswer.Completed 1000L), _) -> ()
        | other -> failwith $"%A{other}"

    /// The F rows after the sockets are full: what a non-blocking call answers
    /// then, whatever it asks for, and once the send side is shut too.
    [<TestCase "linux">]
    [<TestCase "darwin">]
    let ``a full non-blocking socket answers as measured`` (platform : string) : unit =
        let out, _, system = pair (systemOn platform false)
        let input, system = opened "large" 0 system
        let system = nonBlocking out true (snd (filled out system))

        let measured (name : string) : string list =
            let row = rows "F" platform |> List.find (fun row -> row.Head = name)
            // The four calls' answers and times end the line.
            row |> List.skip (row.Length - 8) |> withModelledTimes platform

        timed out input "large" (int64 largeLength + 90L) system
        |> shouldEqual (measured "sendfile")

        timed out input "large" (int64 largeLength + 90L) (shutWrite out system)
        |> shouldEqual (measured "shut")

    /// The R rows: a call to a peer that has closed, whose own bytes reset the
    /// connection. A Linux `write` leaves the error pending; a `sendfile` goes on
    /// to its next piece, which finds it, and so raises `SIGPIPE`.
    [<TestCase "linux">]
    [<TestCase "darwin">]
    let ``a call whose own bytes reset the connection ends as measured`` (platform : string) : unit =
        let measured = rows "R" platform |> List.filter (fun row -> row.Head = "sendfile")

        measured.Length |> shouldEqual 2

        for row in measured do
            let blocking = row.[1] = "blocking"
            let out, peer, system = pair (systemOn platform false)
            let input, system = opened "large" 0 system
            let system = system |> KeventWorld.close peer |> nonBlocking out (not blocking)

            let ended, system =
                match send 1 out input 0L asleepCount system with
                | SendFileOutcome.WouldBlock _, system -> toTheEnd out input 0L None [] false system
                | outcome, system ->
                    let answer, raised =
                        match outcome with
                        | SendFileOutcome.Returns answer -> answer, false
                        | SendFileOutcome.ReturnsRaising (answer, signal) ->
                            signal.Signal |> shouldEqual Signal.SIGPIPE
                            answer, true
                        | other -> failwith $"%A{other}"

                    let errno, sent =
                        match answer with
                        | SendFileAnswer.Completed sent -> "0", sent
                        | SendFileAnswer.Failed (error, sent) -> $"%O{error}", sent

                    {
                        Errno = errno
                        Sent = sent
                        Raised = raised
                        Came = []
                        SleptOn = false
                    },
                    system

            let count =
                if ended.Sent = 0L then "none"
                elif ended.Sent = asleepCount then "all"
                else "part"

            // The probe names the second call's errno without its count.
            let again =
                match printed (isLinux system) 4L (fst (send 0 out input 0L 4L system)) with
                | again when again.EndsWith "+0" -> again.Substring (0, again.Length - 2)
                | again -> again

            let raised = if ended.Raised then "1" else "0"

            [
                row.[0]
                row.[1]
                $"%s{ended.Errno},%s{count},%s{raised},%s{pendingError out system},%s{again}"
            ]
            |> shouldEqual row

    /// A signal that wakes the call, and is gone before the call is finished,
    /// leaves what a real one does unmeasured, and is refused.
    [<Test>]
    let ``a call whose waking signal has gone is refused`` () : unit =
        for platform in [ "linux" ; "darwin" ] do
            let out, _, system = pair (systemOn platform false)
            let input, system = opened "large" 0 system

            let system =
                match send 1 out input 0L asleepCount system with
                | SendFileOutcome.WouldBlock _, system -> system |> signalled 1 |> Lone.waking [ 1 ]
                | other, _ -> failwith $"%A{other}"

            let ignored =
                system
                |> Lone.mapProc (fun proc ->
                    { proc with
                        Signals =
                            SignalState.setDisposition
                                (Kernel.signalNumbering system)
                                Signal.SIGUSR1
                                SignalDisposition.Ignore
                                proc.Signals
                    }
                )

            match UnixReadWrite.tryFinishSendFile (Callers.thread 1 ignored) ignored with
            | Error (SendFileRefusal.Socket (WriteRefusal.Interruption SyscallInterruptionRefusal.WakingSignalGone)) ->
                ()
            | other -> failwith $"%A{other}"

            // Nor does a Darwin close of its output end it, which would answer.
            if platform = "darwin" then
                match UnixDescriptor.tryClose (Callers.leader ignored) out ignored with
                | Error (CloseRefusal.DarwinWokenTransfer (_, 1)) -> ()
                | other -> failwith $"%A{other}"

    /// The Z row: what `sendfile` tells a client to do with a Linux caller's
    /// offset cell is what every call the probe made did.
    [<Test>]
    let ``a Linux call moves the caller's offset by the count it answers`` () : unit =
        match rows "Z" "linux" with
        | [ [ "0" ; "of" ; calls ] ; "/dev/urandom" :: _ ] -> int calls |> shouldBeGreaterThan 2000
        | other -> failwith $"%A{other}"

    /// A Darwin close of the output has ended the call, which then holds the file
    /// no more, so its close waits for nothing.
    [<Test>]
    let ``an ended Darwin call lets its file be closed`` () : unit =
        let out, _, system = pair (systemOn "darwin" false)
        let input, system = opened "large" 0 system

        let system =
            match send 1 out input 0L asleepCount system with
            | SendFileOutcome.WouldBlock _, system -> KeventWorld.close out system
            | other, _ -> failwith $"%A{other}"

        let view = Lone.view system

        let every =
            UnixDescriptor.tryCloseExamining UnixDescriptor.ParksExamined.Every input view

        UnixDescriptor.tryCloseExamining UnixDescriptor.ParksExamined.Holding input view
        |> Expect.equal (fun () -> "examining only its holders") every

        match every with
        | Ok (SyscallAnswer.Completed 0L, _) -> ()
        | other -> failwith $"%A{other}"

        let ended, _ = toTheEnd out input 0L None [] false (KeventWorld.close input system)

        ended.Errno |> shouldEqual "EBADF"

    // ------------------------------------------------------------ against write(2)

    /// What thread 1's call came to, a `sendfile` or a `write` alike.
    [<RequireQualifiedAccess>]
    type private Seen =
        /// It returned, having moved `moved` bytes in all, and was cut short by
        /// `EAGAIN` if `wouldBlock`.
        | Returned of moved : int64 * wouldBlock : bool
        | Asleep
        /// A signal ended it, with `moved` bytes moved in all.
        | Signalled of moved : int64
        | Refused

    /// Steps on `platform`, some of whose calls ask for more than its sockets
    /// have room for.
    let private opsGen (platform : string) : Gen<SendFileOp list> =
        let most = if platform = "linux" then 60_000 else 700_000

        let count =
            Gen.frequency
                [
                    3, Gen.elements [ 1 ; 7 ; 2047 ; 2048 ; 5000 ; 20000 ]
                    3, Gen.elements [ most / 5 ; most / 2 ; most ]
                ]

        let op =
            Gen.frequency
                [
                    5,
                    Gen.map2
                        (fun offset count -> SendFileOp.Send (offset, count))
                        (Gen.elements [ 0 ; 13 ; 100000 ])
                        count
                    4, Gen.map SendFileOp.Read count
                    1, Gen.map SendFileOp.SetNonBlocking (Gen.elements [ false ; true ])
                    1, Gen.constant SendFileOp.Signal
                    5, Gen.constant SendFileOp.Finish
                ]

        // The buffers filled without blocking, so that the next call sleeps
        // having sent nothing.
        let full =
            [
                SendFileOp.SetNonBlocking true
                SendFileOp.Send (0, most)
                SendFileOp.Send (0, most)
                SendFileOp.SetNonBlocking false
                SendFileOp.Send (13, 5000)
            ]

        Gen.map2 (@) (Gen.frequency [ 2, Gen.constant [] ; 1, Gen.constant full ]) (Gen.listOfLength 20 op)

    /// Two systems in step, one making each call as a `sendfile` and the other as
    /// a `write` of the bytes it would send: they move as many, sleep and wake
    /// together, and leave the same connection.
    [<Test>]
    let ``a socket takes what a write of the same bytes would have it take`` () : unit =
        let property (cover : string -> unit) (platform : string, ops : SendFileOp list) : unit =
            let out, peer, start = pair (systemOn platform false)
            let input, start = opened "large" 0 start
            let linux = isLinux start

            let sent (current : int64) (outcome : SendFileOutcome<int>) : Seen =
                match outcome with
                | SendFileOutcome.WouldBlock _ -> Seen.Asleep
                | SendFileOutcome.Interrupted moved -> Seen.Signalled moved
                | SendFileOutcome.Returns (SendFileAnswer.Completed moved) ->
                    // Measured (the F rows): a call cut short answers its count on
                    // Linux, and EAGAIN beside it on Darwin.
                    if moved < current then
                        linux |> shouldEqual true
                        cover $"%s{platform}: a short count"

                    Seen.Returned (moved, moved < current)
                | SendFileOutcome.Returns (SendFileAnswer.Failed (UnixError.EAGAIN, moved)) ->
                    if moved > 0L then
                        linux |> shouldEqual false
                        cover $"%s{platform}: EAGAIN with a count"

                    Seen.Returned (moved, true)
                | other -> failwith $"%A{other}"

            let written (current : int64) step : Seen * UnixSystem<int, string, unit> =
                match step with
                | WriteStep.WouldBlock (_, system) -> Seen.Asleep, system
                | WriteStep.Interrupted system -> Seen.Signalled 0L, system
                | WriteStep.Returns (WriteAnswer.Completed moved, system) ->
                    Seen.Returned (moved, moved < current), system
                | WriteStep.Returns (WriteAnswer.Failed UnixError.EAGAIN, system) -> Seen.Returned (0L, true), system
                | other -> failwith $"%A{other}"

            let settled (seen : Seen) (system : UnixSystem<int, string, unit>) =
                match seen with
                | Seen.Signalled _ ->
                    match Interruptions.handled (Callers.thread 1 system) system with
                    | Ok (InterruptedCall.FailsWithEintr, system) -> system
                    | other -> failwith $"%A{other}"
                | Seen.Returned _ -> ReturnsToUser.untilResumed (Callers.thread 1 system) system
                | Seen.Asleep
                | Seen.Refused -> system

            let mutable sending = start
            let mutable writing = start
            // The call thread 1 is in: its offset and count.
            let mutable current : (int * int) option = None
            let mutable stopped = false

            for op in ops do
                if not stopped then
                    match op, current with
                    | SendFileOp.Send (offset, count), None ->
                        let count = min count (largeLength - offset)
                        let outcome, after = send 1 out input (int64 offset) (int64 count) sending
                        let seen = sent (int64 count) outcome

                        let expected, writeAfter =
                            match
                                WriteOutcomes.admitThenWrite
                                    1
                                    out
                                    (UserBuffer.Mapped ())
                                    (ImmutableArray.CreateRange (Array.sub large offset count))
                                    writing
                            with
                            | Ok step -> written (int64 count) step
                            | Error refusal -> failwith $"%s{WriteRefusal.describe refusal}"

                        (op, seen) |> shouldEqual (op, expected)
                        cover $"%s{platform} send: %s{UnionCaseName.ofValue seen}"

                        match seen with
                        | Seen.Returned (_, true) -> cover $"%s{platform} send: EAGAIN"
                        | Seen.Asleep -> current <- Some (offset, count)
                        | _ -> ()

                        sending <- settled seen after
                        writing <- settled seen writeAfter
                    | SendFileOp.Send _, Some _ -> ()
                    | SendFileOp.Read count, _ ->
                        let connectionEnd, transfer = transferOf peer sending

                        if TcpTransfer.readable connectionEnd transfer > 0 then
                            let read (system : UnixSystem<int, string, unit>) =
                                match
                                    UnixReadWrite.tryRead
                                        (Callers.thread 0 system)
                                        peer
                                        (UserBuffer.Mapped ())
                                        (uint64 count)
                                        system
                                with
                                | Ok (ReadOutcome.Answered (ReadAnswer.Completed bytes), system) ->
                                    List.ofSeq (CopyOutBytes.bytes bytes), system
                                | other -> failwith $"%A{other}"

                            let bytes, after = read sending
                            let expected, writeAfter = read writing
                            bytes |> shouldEqual expected
                            sending <- after
                            writing <- writeAfter
                    | SendFileOp.SetNonBlocking value, _ ->
                        sending <- nonBlocking out value sending
                        writing <- nonBlocking out value writing
                    | SendFileOp.Signal, Some _ ->
                        sending <- signalled 1 sending
                        writing <- signalled 1 writing
                    | SendFileOp.Signal, None -> ()
                    | SendFileOp.Finish, None -> ()
                    | SendFileOp.Finish, Some (offset, count) ->
                        let woken, after = Lone.wake sending
                        let expectedWoken, writeAfter = Lone.wake writing
                        List.map fst woken |> shouldEqual (List.map fst expectedWoken)

                        if not (List.isEmpty woken) then
                            let already =
                                match Lone.parkedIn 1 after with
                                | Some (ParkedSyscall.SendFile send) -> int64 send.Sent
                                | other -> failwith $"%A{other}"

                            let seen, after =
                                match UnixReadWrite.tryFinishSendFile (Callers.thread 1 after) after with
                                | Ok fate ->
                                    let outcome, after = carriesOn fate
                                    sent (int64 count) outcome, after
                                | Error (SendFileRefusal.Socket (WriteRefusal.ConnectionBecameNonBlocking _)) ->
                                    Seen.Refused, after
                                | Error refusal -> failwith $"%s{SendFileRefusal.describe refusal}"

                            let bytesAt (from : int) (length : int) =
                                ImmutableArray.CreateRange (Array.sub large (offset + from) length)

                            let expected, writeAfter =
                                match WriteOutcomes.finishWriteAs (Callers.thread 1 writeAfter) bytesAt writeAfter with
                                | Ok step -> written (int64 count) step
                                | Error (WriteRefusal.ConnectionBecameNonBlocking _) -> Seen.Refused, writeAfter
                                | Error refusal -> failwith $"%s{WriteRefusal.describe refusal}"

                            // A signalled Darwin `sendfile` that had sent some
                            // fails with its count beside the error, where a
                            // `write` answers the count.
                            let expected =
                                match expected, linux with
                                | Seen.Returned (moved, true), false -> Seen.Signalled moved
                                | expected, _ -> expected

                            (op, seen) |> shouldEqual (op, expected)

                            cover (
                                (if already > 0L then
                                     $"%s{platform} finish, some sent: "
                                 else
                                     $"%s{platform} finish, none sent: ")
                                + UnionCaseName.ofValue seen
                            )

                            match seen with
                            | Seen.Asleep -> ()
                            | Seen.Refused -> stopped <- true
                            | Seen.Returned _
                            | Seen.Signalled _ -> current <- None

                            // Only the `write`'s answer after a signal says
                            // nothing of it to the thread's return.
                            sending <- settled seen after

                            writing <-
                                match seen, already with
                                | Seen.Signalled _, already when already > 0L ->
                                    ReturnsToUser.untilResumed (Callers.thread 1 writeAfter) writeAfter
                                | _ -> settled seen writeAfter

                    transferOf out sending |> shouldEqual (transferOf out writing)

        let gen =
            Gen.elements [ "linux" ; "darwin" ]
            |> Gen.bind (fun platform -> opsGen platform |> Gen.map (fun ops -> platform, ops))

        let coverage =
            CoverageSample.check (Config.QuickThrowOnFailure.WithMaxTest 100) (Arb.fromGen gen) property

        for platform in [ "linux" ; "darwin" ] do
            for label in
                [
                    "send: Returned"
                    "send: Asleep"
                    "send: EAGAIN"
                    "finish, some sent: Returned"
                    "finish, some sent: Asleep"
                    "finish, none sent: Returned"
                ] do
                if coverage.Count $"%s{platform} %s{label}" = 0 then
                    failwith $"never reached: %s{platform} %s{label}"

        for label in
            [
                "darwin finish, some sent: Signalled"
                "linux: a short count"
                "darwin: EAGAIN with a count"
            ] do
            if coverage.Count label = 0 then
                failwith $"never reached: %s{label}"

    /// `checkInvariants` reports a park no call could have made.
    [<Test>]
    let ``a sendfile parked as no call parks is a defect`` () : unit =
        for platform in [ "linux" ; "darwin" ] do
            let out, _, system = pair (systemOn platform false)
            let input, system = opened "large" 0 system

            let system =
                match send 1 out input 0L asleepCount system with
                | SendFileOutcome.WouldBlock _, system -> system
                | other, _ -> failwith $"%A{other}"

            let park =
                match Lone.parkedIn 1 system with
                | Some (ParkedSyscall.SendFile park) -> park
                | other -> failwith $"%A{other}"

            let socket =
                SleepTarget.description park.Output
                |> Option.defaultWith (fun () -> failwith "no socket")

            let defects (park : ParkedSendFile) =
                system
                |> Lone.UnixParkState.setPark
                    1
                    { (Lone.parkOf 1 system |> Option.get) with
                        Syscall = ParkedSyscall.SendFile park
                    }
                |> UnixSystem.checkInvariants

            defects park |> shouldEqual []

            defects
                { park with
                    Sent = park.ToSend
                }
            |> shouldEqual
                [
                    UnixSystemDefect.ParkedConnectionTransferProgress (Callers.ofDefault 1, park.ToSend, park.ToSend)
                ]

            defects
                { park with
                    Source = socket
                }
            |> shouldEqual [ UnixSystemDefect.ParkedSendFileSource (Callers.ofDefault 1, socket) ]

            // Only a Darwin close asks which descriptor the file came through.
            defects
                { park with
                    SourceDescriptor = 900
                }
            |> shouldEqual (
                if platform = "linux" then
                    []
                else
                    [
                        UnixSystemDefect.ParkedCallDescriptorRebound (Callers.ofDefault 1, 900, park.Source, None)
                    ]
            )
