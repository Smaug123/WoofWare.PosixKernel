namespace WoofWare.PosixKernel.Test

open System
open System.Collections.Immutable
open System.IO
open System.Reflection
open System.Text.RegularExpressions
open FsCheck
open FsCheck.FSharp
open FsUnitTyped
open NUnit.Framework
open WoofWare.PosixKernel

/// `SO_RCVTIMEO`: what sets and reads it, and how it bounds a receive that
/// sleeps on a socket, and a Linux accept.
///
/// `docs/probes/socket-timeout`, measured on Linux 6.18.5 and Darwin 27.3.0, is
/// replayed on the virtual clock, but for its rows about `SO_SNDTIMEO`, which
/// this library does not model.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestSocketTimeout =

    let private flavours : SimulatedUnixFlavour list =
        [ SimulatedUnixFlavour.Linux ; SimulatedUnixFlavour.Darwin ]

    let private port : uint16 = 5000us

    /// Each line of the probe's committed output for `flavour`.
    let private measured (flavour : SimulatedUnixFlavour) : string list =
        let name =
            match flavour with
            | SimulatedUnixFlavour.Linux -> "WoofWare.PosixKernel.Test.socket-timeout.linux.txt"
            | SimulatedUnixFlavour.Darwin -> "WoofWare.PosixKernel.Test.socket-timeout.darwin.txt"

        use stream =
            match Assembly.GetExecutingAssembly().GetManifestResourceStream name with
            | null -> failwith $"embedded resource %s{name} not found"
            | stream -> stream

        use reader = new StreamReader (stream)

        reader.ReadToEnd().Split '\n'
        |> Array.filter (fun line -> line <> "")
        |> List.ofArray

    let private starting (prefix : string) (lines : string list) : string list =
        lines
        |> List.filter (fun line -> line.StartsWith (prefix, StringComparison.Ordinal))

    let private systemOn (flavour : SimulatedUnixFlavour) : UnixSystem<int, string, unit> =
        UnixSystem.initial (HostPlatform.platformOf flavour)
        |> Launched.boot UnixSystem.pipedStandardStreams 0 (CpuId 0)
        |> Threads.spawn 1
        |> Threads.spawn 2
        |> Threads.spawn 3

    // ------------------------------------------------------------------
    // What sets and reads the option
    // ------------------------------------------------------------------

    let private errnoName (error : UnixError) : string = $"%O{error}"

    let private numbers (system : UnixSystem<int, string, unit>) : int * int =
        let platform = UnixSystem.platform system
        SimulatedUnixPlatform.socketOptionLevel platform, SimulatedUnixPlatform.receiveTimeoutOption platform

    /// `setsockopt` of the bytes `value`, declared `length` bytes long.
    let private set
        (fd : int)
        (buffer : UserBuffer<unit>)
        (length : uint32)
        (value : ImmutableArray<byte>)
        (system : UnixSystem<int, string, unit>)
        : Result<SetSockOptAnswer * UnixSystem<int, string, unit>, SocketOptionRefusal>
        =
        let level, name = numbers system
        SockOptCalls.set fd level name buffer length (fun count -> ImmutableArray.Create (value, 0, count)) system

    let private get
        (fd : int)
        (buffer : UserBuffer<unit>)
        (length : uint32)
        (system : UnixSystem<int, string, unit>)
        : Result<GetSockOptAnswer, SocketOptionRefusal>
        =
        let level, name = numbers system

        SockOptCalls.get fd level name buffer (UserBuffer.Mapped ()) length system
        |> Result.map fst

    /// The option's number, as the probe printed it from each flavour's headers.
    [<TestCaseSource(nameof flavours)>]
    let ``the option is numbered as each flavour's headers say`` (flavour : SimulatedUnixFlavour) : unit =
        let m =
            measured flavour
            |> starting "O SOL_SOCKET="
            |> List.exactlyOne
            |> fun line -> Regex.Match (line, @"^O SOL_SOCKET=0x(\w+) SO_RCVTIMEO=0x(\w+) ")

        m.Success |> shouldEqual true

        numbers (systemOn flavour)
        |> shouldEqual (Convert.ToInt32 (m.Groups.[1].Value, 16), Convert.ToInt32 (m.Groups.[2].Value, 16))

    let private timeval (seconds : int64) (microseconds : int64) : ImmutableArray<byte> =
        ImmutableArray.CreateRange (Array.append (BitConverter.GetBytes seconds) (BitConverter.GetBytes microseconds))

    /// What a `getsockopt` through real storage reads back.
    let private readBack
        (fd : int)
        (system : UnixSystem<int, string, unit>)
        : Result<int64 * int64, SocketOptionRefusal>
        =
        get fd (UserBuffer.Mapped ()) 16u system
        |> Result.map (fun answer ->
            match answer with
            | GetSockOptAnswer.Reported (OptionValue.Copied bytes) when bytes.Length = 16 ->
                BitConverter.ToInt64 (bytes.AsSpan().Slice (0, 8)), BitConverter.ToInt64 (bytes.AsSpan().Slice (8, 8))
            | other -> failwith $"getsockopt answered %A{other}"
        )

    let private setName (answer : SetSockOptAnswer) : string =
        match answer with
        | SetSockOptAnswer.Set -> "0"
        | SetSockOptAnswer.Failed error -> errnoName error

    let private optionPattern : Regex =
        Regex @"set=-?\d+ (\w+); get=0 0 \{(-?\d+), (-?\d+)\} len=16$"

    /// The set's answer and the value read back that `line` ends with.
    let private measuredOption (line : string) : string * (int64 * int64) =
        let m = optionPattern.Match line

        if not m.Success then
            failwith $"not an option row: %s{line}"

        m.Groups.[1].Value, (int64 m.Groups.[2].Value, int64 m.Groups.[3].Value)

    [<TestCaseSource(nameof flavours)>]
    let ``the option takes and reads back every measured value, or refuses it``
        (flavour : SimulatedUnixFlavour)
        : unit
        =
        let rows =
            measured flavour
            |> starting "O rcv 7s then {"
            |> List.filter (fun line -> not (line.Contains "at length"))

        rows.Length |> shouldEqual 14
        let valuePattern = Regex @"then \{(-?\d+), (-?\d+)\}"

        let socket, system =
            NewSocket.create SocketDomain.Inet SocketKind.Stream SocketProtocol.Tcp (systemOn flavour)

        readBack socket system |> shouldEqual (Ok (0L, 0L))
        let system = ReceiveTimeout.set 7000 socket system

        let refused =
            [
                for row in rows do
                    let m = valuePattern.Match row
                    let asked = int64 m.Groups.[1].Value, int64 m.Groups.[2].Value
                    let answer, back = measuredOption row

                    match set socket (UserBuffer.Mapped ()) 16u (timeval (fst asked) (snd asked)) system with
                    | Ok (set, system) ->
                        setName set |> shouldEqual answer

                        match readBack socket system with
                        | Ok read -> read |> shouldEqual back
                        | Error (SocketOptionRefusal.TimeoutReadBack _) ->
                            // Linux read back something else.
                            back |> shouldNotEqual asked
                            yield asked, "read"
                        | Error refusal -> failwith $"%s{row}: %A{refusal}"
                    | Error (SocketOptionRefusal.UnmodelledTimeout (_, seconds, microseconds)) ->
                        (seconds, microseconds) |> shouldEqual asked
                        yield asked, "set"
                    | Error refusal -> failwith $"%s{row}: %A{refusal}"
            ]

        refused
        |> shouldEqual (
            match flavour with
            | SimulatedUnixFlavour.Darwin -> [ (Int64.MaxValue, 0L), "set" ]
            | SimulatedUnixFlavour.Linux ->
                [
                    (0L, 1L), "set"
                    (0L, 1000L), "read"
                    (0L, 3000L), "read"
                    (0L, 5000L), "read"
                    (0L, 10000L), "read"
                    (0L, 999000L), "read"
                    (1L, 1000L), "read"
                    (1L, 999999L), "set"
                    (2147483L, 647000L), "read"
                    (-1L, 0L), "set"
                    (Int64.MaxValue, 0L), "set"
                ]
        )

    /// Every timeout an `int64` of nanoseconds holds is taken, and none more.
    [<TestCaseSource(nameof flavours)>]
    let ``the longest timeout held is the longest an int64 of nanoseconds is`` (flavour : SimulatedUnixFlavour) : unit =
        let socket, system =
            NewSocket.create SocketDomain.Inet SocketKind.Stream SocketProtocol.Tcp (systemOn flavour)

        let taken (seconds : int64) (microseconds : int64) : bool =
            match set socket (UserBuffer.Mapped ()) 16u (timeval seconds microseconds) system with
            | Ok (SetSockOptAnswer.Set, _) -> true
            | Error (SocketOptionRefusal.UnmodelledTimeout _) -> false
            | other -> failwith $"%A{other}"

        let longest = Int64.MaxValue / 1_000_000_000L
        taken longest 0L |> shouldEqual true
        taken (longest + 1L) 0L |> shouldEqual false

        match flavour with
        | SimulatedUnixFlavour.Darwin ->
            taken longest 854_775L |> shouldEqual true
            taken longest 854_776L |> shouldEqual false
        // In whole milliseconds.
        | SimulatedUnixFlavour.Linux ->
            taken longest 854_000L |> shouldEqual true
            taken longest 855_000L |> shouldEqual false

    /// Only a copy-out of a timeout Linux would round to its tick is refused: a
    /// read that copies nothing answers as it does for any other.
    [<Test>]
    let ``a Linux timeout read back into nothing is not refused`` () : unit =
        let socket, system =
            NewSocket.create
                SocketDomain.Inet
                SocketKind.Stream
                SocketProtocol.Tcp
                (systemOn SimulatedUnixFlavour.Linux)

        let system = ReceiveTimeout.set 1 socket system

        match get socket (UserBuffer.Mapped ()) 0u system with
        | Ok (GetSockOptAnswer.Reported (OptionValue.Copied copied)) -> copied.Length |> shouldEqual 0
        | other -> failwith $"%A{other}"

        get socket (UserBuffer.Unmapped 8UL) 16u system
        |> shouldEqual (Ok (GetSockOptAnswer.Failed (UnixError.EFAULT, None)))

        get socket (UserBuffer.Mapped ()) 1u system
        |> shouldEqual (Error (SocketOptionRefusal.TimeoutReadBack (SocketId 0L, 1000L)))

    [<TestCaseSource(nameof flavours)>]
    let ``every measured length and address answers as the kernel did, on every socket``
        (flavour : SimulatedUnixFlavour)
        : unit
        =
        let mutable compared = 0
        let pattern = Regex @"^L (set|get) (\w+) (real|null|unmapped): (.*)$"

        for row in measured flavour do
            let m = pattern.Match row

            if m.Success then
                let domain, kind =
                    match m.Groups.[2].Value with
                    | "tcp" -> SocketDomain.Inet, SocketKind.Stream
                    | "tcp6" -> SocketDomain.Inet6, SocketKind.Stream
                    | "udp" -> SocketDomain.Inet, SocketKind.Datagram
                    | "udp6" -> SocketDomain.Inet6, SocketKind.Datagram
                    | "unix" -> SocketDomain.Unix, SocketKind.Stream
                    | "unixdg" -> SocketDomain.Unix, SocketKind.Datagram
                    | other -> failwith $"no socket %s{other}"

                let buffer =
                    match m.Groups.[3].Value with
                    | "real" -> UserBuffer.Mapped ()
                    | "null" -> UserBuffer.Unmapped 0UL
                    | _ -> UserBuffer.Unmapped 8UL

                let socket, system =
                    NewSocket.create domain kind SocketProtocol.Default (systemOn flavour)

                let system = ReceiveTimeout.set 7000 socket system

                for cell in m.Groups.[4].Value.Split ' ' do
                    let length, answer =
                        match cell.Split '=' with
                        | [| length ; answer |] -> Convert.ToUInt32 (length, 16), answer
                        | _ -> failwith $"not a length and its answer: %s{cell}"

                    let actual =
                        if m.Groups.[1].Value = "set" then
                            match set socket buffer length (timeval 3L 0L) system with
                            | Ok (set, system) ->
                                match readBack socket system with
                                | Ok (seconds, 0L) -> $"%s{setName set}/%d{seconds}"
                                | other -> failwith $"%s{row}: read back %A{other}"
                            | Error refusal -> failwith $"%s{row}: %A{refusal}"
                        else
                            // The probe's value was then 3 or 7 seconds, and it
                            // prints only the length.
                            let printed (length : uint32) : string =
                                if length = 0u then "0" else $"0x%x{length}"

                            match get socket buffer length system with
                            | Ok (GetSockOptAnswer.Reported (OptionValue.Copied bytes)) ->
                                $"0/%s{printed (uint32 bytes.Length)}"
                            | Ok (GetSockOptAnswer.Failed (error, None)) -> $"%s{errnoName error}/%s{printed length}"
                            | other -> failwith $"%s{row}: %A{other}"

                    if actual <> answer then
                        failwith $"%s{row}\nat %s{cell} answered %s{actual}"

                    compared <- compared + 1

        compared |> shouldEqual (2 * 6 * 3 * 11)

    /// Darwin's `tv_usec` is an `int`, with padding after it that a set ignores
    /// and a get clears; Linux's is eight bytes. Neither takes the option on a
    /// Darwin socket shut both ways.
    [<TestCaseSource(nameof flavours)>]
    let ``the bytes of the timeval are the measured ones`` (flavour : SimulatedUnixFlavour) : unit =
        let lines = measured flavour

        let only (prefix : string) =
            starting prefix lines |> List.exactlyOne

        let socket, system =
            NewSocket.create SocketDomain.Inet SocketKind.Stream SocketProtocol.Tcp (systemOn flavour)

        let junk = timeval 3L (500000L ||| 0x0101010100000000L)
        let answer = (only "L the last four bytes set to 01010101: ").Split(": ").[1]

        match set socket (UserBuffer.Mapped ()) 16u junk system with
        | Ok (set, _) -> setName set |> shouldEqual answer
        | Error refusal -> failwith $"%A{refusal}"

        match set socket (UserBuffer.Mapped ()) 16u (timeval 3L 500000L) system with
        | Ok (SetSockOptAnswer.Set, system) ->
            // Both store the value first and then the length: the probe's cell,
            // on the value, held the length afterwards.
            let whole = ReceiveTimeout.set 3000 socket system

            match get socket (UserBuffer.Mapped ()) 16u whole with
            | Ok (GetSockOptAnswer.Reported (GetSockOptStores.ValueThenLength _)) ->
                (only "L get {3, 500000}, length cell on the value: 0 ").Contains ": 0 10000000"
                |> shouldEqual true
            | other -> failwith $"%A{other}"

            match flavour, get socket (UserBuffer.Mapped ()) 16u system with
            | SimulatedUnixFlavour.Linux, Error (SocketOptionRefusal.TimeoutReadBack _) -> ()
            | SimulatedUnixFlavour.Darwin, Ok (GetSockOptAnswer.Reported (GetSockOptStores.ValueThenLength bytes)) ->
                // The probe's room was filled with 0xaa beforehand.
                let hex = Convert.ToHexStringLower (bytes.AsSpan ())

                only "L get {3, 500000}, apart: "
                |> shouldEqual $"L get {{3, 500000}}, apart: 0 %s{hex}aaaaaaaaaaaaaaaa"
            | _, other -> failwith $"%A{other}"
        | other -> failwith $"%A{other}"

    /// A connected loopback TCP pair, both blocking: the accepted end, then the
    /// connecting one.
    let private tcpPair (system : UnixSystem<int, string, unit>) : int * int * UnixSystem<int, string, unit> =
        let listener, system = KeventWorld.listenerAt port system
        let client, system = KeventWorld.stream false system

        match KeventWorld.connect client port system with
        | SyscallAnswer.Completed 0L, system ->
            let server, system = KeventWorld.accept listener system
            server, client, KeventWorld.close listener system
        | other, _ -> failwith $"connect: %A{other}"

    /// A bound loopback UDP socket, then one connected to it, both blocking.
    let private udpPair (system : UnixSystem<int, string, unit>) : int * int * UnixSystem<int, string, unit> =
        let receiver, system =
            NewSocket.create SocketDomain.Inet SocketKind.Datagram SocketProtocol.Udp system

        let system = KeventWorld.bind receiver port system

        let sender, system =
            NewSocket.create SocketDomain.Inet SocketKind.Datagram SocketProtocol.Udp system

        match KeventWorld.connect sender port system with
        | SyscallAnswer.Completed 0L, system -> receiver, sender, system
        | other, _ -> failwith $"connect: %A{other}"

    [<TestCaseSource(nameof flavours)>]
    let ``a socket shut both ways takes the option as the kernel did`` (flavour : SimulatedUnixFlavour) : unit =
        let answer, _ =
            measured flavour
            |> starting "L after both ends shut both ways"
            |> List.exactlyOne
            |> measuredOption

        let socket, peer, system = tcpPair (systemOn flavour)

        // Each side's FIN shuts the other's receive side, so that both are shut
        // both ways, as the probe's `SHUT_RDWR`s leave them.
        let shut (fd : int) (system : UnixSystem<int, string, unit>) =
            match UnixConnection.tryShutdown (Callers.leader system) fd 1 system with
            | Ok (ShutdownAnswer.Shut, system) -> system
            | other -> failwith $"shutdown: %A{other}"

        match set socket (UserBuffer.Mapped ()) 16u (timeval 3L 0L) (system |> shut peer |> shut socket) with
        | Ok (set, _) -> setName set |> shouldEqual answer
        | Error refusal -> failwith $"%A{refusal}"

    [<TestCaseSource(nameof flavours)>]
    let ``an accepted socket has the timeout the kernel gave it`` (flavour : SimulatedUnixFlavour) : unit =
        for name, atConnect, atAccept in
            [
                "I rcv: 1s/2s at connect, 5s/6s at accept", 1000, 5000
                "I rcv: 3s/4s throughout", 3000, 3000
            ] do
            let _, back = measured flavour |> starting name |> List.exactlyOne |> measuredOption
            let listener, system = KeventWorld.listenerAt port (systemOn flavour)
            let system = ReceiveTimeout.set atConnect listener system
            let _, system = KeventWorld.client port system
            let system = ReceiveTimeout.set atAccept listener system
            let accepted, system = KeventWorld.accept listener system
            readBack accepted system |> shouldEqual (Ok back)

    // ------------------------------------------------------------------
    // What the option bounds
    // ------------------------------------------------------------------

    /// A call a thread makes, or makes again.
    type private Call = UnixSystem<int, string, unit> -> Finished

    /// Where a call that was made, or finished, has come to.
    and private Finished =
        | Answers of answer : string * system : UnixSystem<int, string, unit>
        | Sleeps of system : UnixSystem<int, string, unit>
        | Interrupted of system : UnixSystem<int, string, unit>

    let private ofRead (outcome : ReadOutcome, system : UnixSystem<int, string, unit>) : Finished =
        match outcome with
        | ReadOutcome.Answered (ReadAnswer.Completed _) -> Answers ("bytes", system)
        | ReadOutcome.Answered (ReadAnswer.Failed error) -> Answers (errnoName error, system)
        | ReadOutcome.WouldBlock _ -> Sleeps system
        | ReadOutcome.Interrupted -> Interrupted system

    let private ofRecvFrom (outcome : RecvFromOutcome, system : UnixSystem<int, string, unit>) : Finished =
        match outcome with
        | RecvFromOutcome.Answered (RecvFromAnswer.Received _) -> Answers ("bytes", system)
        | RecvFromOutcome.Answered (RecvFromAnswer.Failed error) -> Answers (errnoName error, system)
        | RecvFromOutcome.WouldBlock _ -> Sleeps system
        | RecvFromOutcome.Interrupted -> Interrupted system
        | other -> failwith $"recvfrom answered %A{other}"

    let private ofRecvMsg (outcome : RecvMsgOutcome<unit>, system : UnixSystem<int, string, unit>) : Finished =
        match outcome with
        | RecvMsgOutcome.Answered (RecvMsgAnswer.Received _) -> Answers ("bytes", system)
        | RecvMsgOutcome.Answered (RecvMsgAnswer.Failed error) -> Answers (errnoName error, system)
        | RecvMsgOutcome.WouldBlock _ -> Sleeps system
        | RecvMsgOutcome.Interrupted -> Interrupted system
        | other -> failwith $"recvmsg answered %A{other}"

    let private ofAccept (outcome : AcceptOutcome, system : UnixSystem<int, string, unit>) : Finished =
        match outcome with
        | AcceptOutcome.Accepted _ -> Answers ("fd", system)
        | AcceptOutcome.Failed error -> Answers (errnoName error, system)
        | AcceptOutcome.WouldBlock _ -> Sleeps system
        | AcceptOutcome.Interrupted -> Interrupted system
        | other -> failwith $"accept answered %A{other}"

    let private orFail (what : string) (result : Result<'a, 'e>) : 'a =
        match result with
        | Ok answer -> answer
        | Error refusal -> failwith $"%s{what} was refused: %A{refusal}"

    /// The probe's call named `name`, by `thread` through `fd`.
    let private callNamed (name : string) (thread : int) (fd : int) : Call =
        fun system ->
            let caller = Callers.thread thread system
            let room : UserBuffer<unit> = UserBuffer.Mapped ()

            let vectors =
                ImmutableArray.Create<IoVector<unit>> (
                    {
                        VectorBase = room
                        VectorLength = 16UL
                    }
                )

            match name with
            | "read" -> UnixReadWrite.tryRead caller fd room 16UL system |> orFail name |> ofRead
            | "readv" ->
                UnixReadWrite.tryReadv caller fd room 1 system
                |> CallProgress.resumeWith (UnixReadWrite.tryReadvWithVectors vectors)
                |> orFail name
                |> ofRead
            | "recv" -> UnixReadWrite.tryRecv caller fd room 16UL 0 system |> orFail name |> ofRead
            | "recv(PEEK)" ->
                // `MSG_PEEK` is 2 on both.
                UnixReadWrite.tryRecv caller fd room 16UL 2 system |> orFail name |> ofRead
            | "recvfrom" ->
                let nowhere = UserBuffer.Unmapped 0UL

                UnixReadWrite.tryRecvFrom caller fd room 16UL 0 nowhere nowhere system
                |> CallProgress.resumeWith (UnixReadWrite.tryRecvFromWithLength 0u)
                |> orFail name
                |> ofRecvFrom
            | "recvmsg" ->
                let header : MessageHeader<unit> =
                    {
                        MessageName = UserBuffer.Unmapped 0UL
                        MessageNameLength = 0u
                        MessageVectors = room
                        MessageVectorCount = 1UL
                        MessageControl = UserBuffer.Unmapped 0UL
                        MessageControlLength = 0UL
                    }

                match UnixReadWrite.tryRecvMsg caller fd room 0 system |> orFail name with
                | CallProgress.Answered answered -> ofRecvMsg answered
                | CallProgress.NeedsCopyIn paused ->

                match UnixReadWrite.tryRecvMsgWithHeader header paused |> orFail name with
                | CallProgress.Answered answered -> ofRecvMsg answered
                | CallProgress.NeedsCopyIn (RecvMsgCopy.Vectors paused) ->
                    UnixReadWrite.tryRecvMsgWithVectors vectors paused
                    |> CallProgress.resumeWith (UnixReadWrite.tryRecvMsgWithNameLength 0u)
                    |> orFail name
                    |> ofRecvMsg
                | CallProgress.NeedsCopyIn other -> failwith $"recvmsg stopped at %A{other}"
            | "accept" ->
                UnixConnection.tryAccept caller fd (UserBuffer.Unmapped 0UL) None 0 system
                |> orFail name
                |> ofAccept
            | other -> failwith $"no call %s{other}"

    /// The woken `thread`'s call, finished as a client finishes any.
    let private finish (thread : int) (system : UnixSystem<int, string, unit>) : Finished =
        match UnixWait.tryFinish (Callers.thread thread system) system |> orFail "finish" with
        | FinishedCall.Accept (outcome, system) -> ofAccept (outcome, system)
        | FinishedCall.ConnectionRead (FinishedConnectionRead.Read (outcome, system))
        | FinishedCall.DatagramReceive (FinishedDatagramReceive.Read (outcome, system)) -> ofRead (outcome, system)
        | FinishedCall.ConnectionRead (FinishedConnectionRead.RecvMsg progress)
        | FinishedCall.DatagramReceive (FinishedDatagramReceive.RecvMsg progress) ->
            Ok progress
            |> CallProgress.resumeWith (UnixReadWrite.tryRecvMsgWithNameLength 0u)
            |> orFail "finish"
            |> ofRecvMsg
        | FinishedCall.DatagramReceive (FinishedDatagramReceive.RecvFrom progress) ->
            Ok progress
            |> CallProgress.resumeWith (UnixReadWrite.tryRecvFromWithLength 0u)
            |> orFail "finish"
            |> ofRecvFrom
        | other -> failwith $"finishing answered %A{other}"

    let private signo (system : UnixSystem<int, string, unit>) : int32 =
        Signal.toRawSignoUnder (SimulatedUnixPlatform.signalNumbering (UnixSystem.platform system)) Signal.SIGUSR1

    let private installed (restart : bool) (system : UnixSystem<int, string, unit>) : UnixSystem<int, string, unit> =
        let disposition =
            SignalDisposition.Catch
                { SignalCatch.ofHandler "h" with
                    Restart = restart
                }

        match UnixSignal.sigaction (Callers.leader system) (signo system) (Some disposition) system with
        | SigactionAnswer.Completed _, system -> system
        | SigactionAnswer.Failed error, _ -> failwith $"sigaction failed with %O{error}"

    let private signal (thread : int) (system : UnixSystem<int, string, unit>) : UnixSystem<int, string, unit> =
        match UnixSignal.tryPthreadKill (Callers.leader system) thread (signo system) system with
        | Ok (ProcessFate.Continues (KillAnswer.Completed KillOutcome.ProcessRuns, system)) -> system
        | other -> failwith $"pthread_kill: %A{other}"

    let private send (fd : int) (system : UnixSystem<int, string, unit>) : UnixSystem<int, string, unit> =
        match
            WriteOutcomes.admitThenWrite 0 fd (UserBuffer.Mapped ()) (ImmutableArray.Create<byte> [| 7uy |]) system
        with
        | Ok (WriteStep.Returns (WriteAnswer.Completed 1L, system)) -> system
        | other -> failwith $"sending a byte through fd %d{fd}: %A{other}"

    let private milliseconds (system : UnixSystem<int, string, unit>) : int =
        int (UnixSystem.nanosecondsSinceBoot system / 1_000_000L)

    /// What `calls`, each made at its instant by the thread it is listed under,
    /// answered, and how many milliseconds after it was made, with `events`
    /// between, in milliseconds since boot. Woken threads finish in the order
    /// `calls` lists them.
    let private run
        (calls : (int * int * Call) list)
        (events : (int * (UnixSystem<int, string, unit> -> UnixSystem<int, string, unit>)) list)
        (system : UnixSystem<int, string, unit>)
        : Map<int, string * int>
        =
        let started = calls |> List.map (fun (thread, at, _) -> thread, at) |> Map.ofList
        let made = calls |> List.map (fun (thread, _, call) -> thread, call) |> Map.ofList

        // A call's first making, its finishing, or its restart.
        let rec settle
            (thread : int)
            (finished : Finished)
            (answers : Map<int, string * int>)
            : Map<int, string * int> * UnixSystem<int, string, unit>
            =
            match finished with
            | Sleeps system -> answers, system
            | Answers (answer, system) ->
                Map.add thread (answer, milliseconds system - started.[thread]) answers,
                ReturnsToUser.untilResumed (Callers.thread thread system) system
            | Interrupted system ->
                match Interruptions.handled (Callers.thread thread system) system with
                | Ok (InterruptedCall.FailsWithEintr, system) -> settle thread (Answers ("EINTR", system)) answers
                | Ok (InterruptedCall.Restarts, system) -> settle thread (made.[thread] system) answers
                | Error refusal -> failwith $"the return was refused: %A{refusal}"

        let rec finishWoken answers system =
            let system = UnixWait.wake system |> snd

            let woken =
                calls
                |> List.tryPick (fun (thread, _, _) ->
                    match Lone.parkOf thread system with
                    | Some {
                               State = ParkState.Woken _
                           } -> Some thread
                    | _ -> None
                )

            match woken with
            | None -> answers, system
            | Some thread ->
                let answers, system = settle thread (finish thread system) answers
                finishWoken answers system

        let steps =
            [
                for thread, at, call in calls do
                    yield at, (fun answers system -> settle thread (call system) answers)
                for at, event in events do
                    yield at, (fun answers system -> answers, event system)
            ]
            |> List.sortBy fst

        let rec go steps answers (system : UnixSystem<int, string, unit>) =
            let next =
                (UnixWait.deadlines system
                 |> List.map (fun deadline -> deadline / 1_000_000L |> int))
                @ (steps |> List.map fst)

            match next with
            | [] -> answers
            | _ ->
                let at = List.min next

                let system =
                    UnixSystem.advanceClock (int64 (at - milliseconds system) * 1_000_000L) system

                let due, later = steps |> List.partition (fun (when', _) -> when' <= at)

                let answers, system =
                    ((answers, system), due)
                    ||> List.fold (fun (answers, system) (_, step) -> step answers system)

                let answers, system = finishWoken answers system
                go later answers system

        go steps Map.empty system

    let private timedPattern : Regex =
        Regex @"^(.*?)\s+(-1 \w+|bytes|fd)\s+took_ms=\s*(\d+)$"

    /// The probe's row labelled `label`: its answer, and how long it took.
    let private timedRow (flavour : SimulatedUnixFlavour) (label : string) : string * int =
        measured flavour
        |> List.choose (fun line ->
            let m = timedPattern.Match line

            if m.Success && m.Groups.[1].Value = label then
                Some (m.Groups.[2].Value.Replace ("-1 ", ""), int m.Groups.[3].Value)
            else
                None
        )
        |> List.exactlyOne

    /// Fails unless `actual` is what the row labelled `label` answered, at the
    /// time it did: a real kernel is up to 45 ms late, Linux's rounding a
    /// timeout up to its tick included, and never more than a clock reading
    /// early.
    let private agrees (flavour : SimulatedUnixFlavour) (label : string) (actual : string * int) : unit =
        let answer, took = timedRow flavour label
        let actualAnswer, actualTook = actual

        if answer <> actualAnswer || took < actualTook - 1 || took > actualTook + 45 then
            failwith $"%O{flavour} %s{label}: the kernel answered %s{answer} at %d{took} ms, the model %A{actual}"

    /// The probe ends a call still asleep with signals caught without
    /// `SA_RESTART`.
    let private endedAt (at : int) (thread : int) = at, installed false >> signal thread

    let private receiveCalls : string list =
        [ "read" ; "readv" ; "recv" ; "recv(PEEK)" ; "recvfrom" ; "recvmsg" ]

    /// The pair `sock` names, its first socket with a timeout.
    let private pairOf (flavour : SimulatedUnixFlavour) (sock : string) (timeout : int) =
        let system = systemOn flavour |> installed false
        let socket, peer, system = if sock = "udp" then udpPair system else tcpPair system
        socket, peer, ReceiveTimeout.set timeout socket system

    [<TestCaseSource(nameof flavours)>]
    let ``every receive, and accept, gives up as the kernel's did`` (flavour : SimulatedUnixFlavour) : unit =
        for sock in [ "tcp" ; "udp" ] do
            for call in receiveCalls do
                let socket, _, system = pairOf flavour sock 200

                // `recvfrom` of a connected stream socket is not modelled; with
                // no source asked for it is the `recv` the C library makes it.
                let made = if sock = "tcp" && call = "recvfrom" then "recv" else call

                (run [ 1, 0, callNamed made 1 socket ] [ endedAt 1000 1 ] system).[1]
                |> agrees flavour $"R %s{sock} %s{call}"

        let listener, system =
            KeventWorld.listenerAt port (systemOn flavour |> installed false)

        let system = ReceiveTimeout.set 200 listener system

        (run [ 1, 0, callNamed "accept" 1 listener ] [ endedAt 1000 1 ] system).[1]
        |> agrees flavour "R accept"

    /// The rows `first` and `second` of two receives through one socket, the
    /// second made `gap` ms after the first, with one byte or datagram for one
    /// of them. The row that got it finishes first, which is what the kernel's
    /// scheduler chose.
    let private twoReceives
        (flavour : SimulatedUnixFlavour)
        (gap : int)
        (first : string)
        (second : string)
        (events : (int * (UnixSystem<int, string, unit> -> UnixSystem<int, string, unit>)) list)
        (socket : int)
        (system : UnixSystem<int, string, unit>)
        : unit
        =
        let calls = [ 1, 0, callNamed "recv" 1 socket ; 2, gap, callNamed "recv" 2 socket ]

        let calls =
            if fst (timedRow flavour first) = "bytes" then
                calls
            else
                List.rev calls

        let answers = run calls events system
        agrees flavour first answers.[1]
        agrees flavour second answers.[2]

    /// Section T2: a Linux timeout bounds the call, and a Darwin one each of
    /// its sleeps.
    [<TestCaseSource(nameof flavours)>]
    let ``a receive beaten to the data gives up when the kernel's did`` (flavour : SimulatedUnixFlavour) : unit =
        for sock in [ "tcp" ; "udp" ] do
            let socket, peer, system = pairOf flavour sock 250

            twoReceives
                flavour
                20
                $"T2 %s{sock} first"
                $"T2 %s{sock} second, 20 ms later"
                [ 150, send peer ]
                socket
                system

    /// Section M: an option changed under a sleeping receive.
    [<TestCaseSource(nameof flavours)>]
    let ``a receive whose timeout changes gives up when the kernel's did`` (flavour : SimulatedUnixFlavour) : unit =
        for sock in [ "tcp" ; "udp" ] do
            let socket, peer, system = pairOf flavour sock 600
            let change = 50, ReceiveTimeout.set 100 socket

            (run [ 1, 0, callNamed "recv" 1 socket ] [ change ; endedAt 1200 1 ] system).[1]
            |> agrees flavour $"M %s{sock} first"

            twoReceives
                flavour
                10
                $"M %s{sock}, data for one at 200 first"
                $"M %s{sock}, data for one at 200 second"
                [ change ; 200, send peer ]
                socket
                system

    /// Section S: a caught signal 100 ms into a call with a timeout of 300 ms.
    [<TestCaseSource(nameof flavours)>]
    let ``a signal ends or restarts a timed call as the kernel's did`` (flavour : SimulatedUnixFlavour) : unit =
        for restart in [ false ; true ] do
            let prefix = if restart then "S SA_RESTART " else "S "

            for call in [ "read" ; "recvmsg" ] do
                for sock in [ "tcp" ; "udp" ] do
                    let socket, _, system = pairOf flavour sock 300
                    let system = installed restart system

                    (run [ 1, 0, callNamed call 1 socket ] [ 100, signal 1 ] system).[1]
                    |> agrees flavour $"%s{prefix}%s{call} %s{sock} handled=1"

            let listener, system =
                KeventWorld.listenerAt port (systemOn flavour |> installed restart)

            let system = ReceiveTimeout.set 300 listener system

            // The end, 900 ms after the first signal, finds a call that already
            // answered under Linux.
            let ending =
                if restart && flavour = SimulatedUnixFlavour.Darwin then
                    [ endedAt 1005 1 ]
                else
                    []

            (run [ 1, 0, callNamed "accept" 1 listener ] ((100, signal 1) :: ending) system).[1]
            |> agrees flavour $"%s{prefix}accept handled=1"

    // ------------------------------------------------------------------
    // Against a reference
    // ------------------------------------------------------------------

    /// One step of several threads receiving from one socket. A generated
    /// `Signal` or `Finish` picks, by the number it holds, one of the threads
    /// that is asleep or woken in a receive, or does nothing where none is.
    [<RequireQualifiedAccess>]
    type private Op =
        | Receive of thread : int
        | Data
        | Signal of thread : int
        | Advance of milliseconds : int
        | SetTimeout of milliseconds : int
        | Wake
        | Finish of thread : int

    type private Sleeper =
        {
            Deadline : int option
            Ordinal : int
            /// Under Linux, whether a datagram chose it to wake.
            Chosen : bool
            /// Whether it has been woken, and if so whether its deadline had
            /// passed by then, and whether anything else had come.
            Woken : (bool * bool) option
        }

    type private Reference =
        {
            Now : int
            Timeout : int
            Queued : int
            Sleepers : Map<int, Sleeper>
            Signalled : Set<int>
            NextOrdinal : int
        }

    let private opGen : Gen<Op> =
        let thread = Gen.elements [ 1..3 ]

        Gen.frequency
            [
                4, Gen.map Op.Receive thread
                2, Gen.constant Op.Data
                2, Gen.map Op.Signal thread
                3, Gen.map Op.Advance (Gen.elements [ 5 ; 10 ; 20 ])
                1, Gen.map Op.SetTimeout (Gen.elements [ 0 ; 10 ; 20 ])
                5, Gen.constant Op.Wake
                4, Gen.map Op.Finish thread
            ]

    /// Several threads receiving from one TCP or UDP socket whose timeout
    /// changes, with data, signals and time between, against a reference that
    /// states each measured rule again: which of the data, the deadline and a
    /// signal a woken receive answers (`docs/probes/first-wake`, the timed
    /// rows), and when it gives up once it sleeps again
    /// (`docs/probes/socket-timeout`, sections T and M).
    [<Test>]
    let ``receives with a timeout keep to the reference`` () : unit =
        let property
            (cover : string -> unit)
            (flavour : SimulatedUnixFlavour, sock : string, restart : bool, ops : Op list)
            : unit
            =
            let linux = flavour = SimulatedUnixFlavour.Linux
            let mutable system = systemOn flavour |> installed restart
            let socket, peer, paired = if sock = "udp" then udpPair system else tcpPair system
            system <- paired

            let mutable r =
                {
                    Now = 0
                    Timeout = 0
                    Queued = 0
                    Sleepers = Map.empty
                    Signalled = Set.empty
                    NextOrdinal = 0
                }

            let deadlineNow () =
                if r.Timeout = 0 then None else Some (r.Now + r.Timeout)

            // A receive takes one datagram, or up to its sixteen bytes.
            let taken () =
                if sock = "tcp" then min r.Queued 16 else 1

            let sleeps (thread : int) (deadline : int option) =
                r <-
                    { r with
                        Sleepers =
                            Map.add
                                thread
                                {
                                    Deadline = deadline
                                    Ordinal = r.NextOrdinal
                                    Chosen = false
                                    Woken = None
                                }
                                r.Sleepers
                        NextOrdinal = r.NextOrdinal + 1
                    }

            let ends (thread : int) (after : UnixSystem<int, string, unit>) =
                system <- ReturnsToUser.untilResumed (Callers.thread thread after) after

                r <-
                    { r with
                        Sleepers = Map.remove thread r.Sleepers
                        Signalled = Set.remove thread r.Signalled
                    }

            for i, op in List.indexed ops do
                let where () =
                    $"%O{flavour} %s{sock}, restart %b{restart}, op %d{i} (%A{op}) of %A{ops}"

                let label (what : string) = cover $"%O{flavour} %s{sock}: %s{what}"

                let pick (index : int) (eligible : Sleeper -> bool) : int option =
                    match r.Sleepers |> Map.filter (fun _ s -> eligible s) |> Map.keys |> List.ofSeq with
                    | [] -> None
                    | threads -> Some threads.[index % threads.Length]

                match op with
                | Op.Receive thread when not (Map.containsKey thread r.Sleepers) ->
                    match callNamed "recv" thread socket system with
                    | Answers ("bytes", after) when r.Queued > 0 ->
                        system <- after

                        r <-
                            { r with
                                Queued = r.Queued - taken ()
                            }
                    | Sleeps after when r.Queued = 0 ->
                        system <- after
                        sleeps thread (deadlineNow ())
                    | other -> failwith $"%s{where ()}: %A{other}"
                | Op.Receive _ -> ()
                | Op.Data ->
                    system <- send peer system

                    // A Linux datagram wakes the sleeper that parked first, of
                    // those none has chosen.
                    let chosen =
                        r.Sleepers
                        |> Map.toList
                        |> List.filter (fun (_, s) -> s.Woken.IsNone && not s.Chosen)
                        |> List.sortBy (fun (_, s) -> s.Ordinal)
                        |> List.tryHead

                    r <-
                        { r with
                            Queued = r.Queued + 1
                            Sleepers =
                                match chosen with
                                | Some (thread, s) ->
                                    Map.add
                                        thread
                                        { s with
                                            Chosen = true
                                        }
                                        r.Sleepers
                                | None -> r.Sleepers
                        }
                | Op.Signal index ->
                    match pick index (fun _ -> true) with
                    | None -> ()
                    | Some thread ->
                        system <- signal thread system

                        r <-
                            { r with
                                Signalled = Set.add thread r.Signalled
                            }
                | Op.Advance milliseconds ->
                    system <- UnixSystem.advanceClock (int64 milliseconds * 1_000_000L) system

                    r <-
                        { r with
                            Now = r.Now + milliseconds
                        }
                | Op.SetTimeout milliseconds ->
                    system <- ReceiveTimeout.set milliseconds socket system

                    r <-
                        { r with
                            Timeout = milliseconds
                        }
                | Op.Wake ->
                    let passed (s : Sleeper) =
                        s.Deadline |> Option.exists (fun deadline -> r.Now >= deadline)

                    let expected =
                        r.Sleepers
                        |> Map.filter (fun thread s ->
                            s.Woken.IsNone
                            && (passed s
                                || Set.contains thread r.Signalled
                                || (if linux && sock = "udp" then s.Chosen else r.Queued > 0))
                        )

                    let woken, after = Lone.wake system

                    woken
                    |> List.map fst
                    |> Set.ofList
                    |> shouldEqual (expected |> Map.keys |> Set.ofSeq)

                    system <- after

                    r <-
                        { r with
                            Sleepers =
                                r.Sleepers
                                |> Map.map (fun thread s ->
                                    if Map.containsKey thread expected then
                                        { s with
                                            Woken = Some (passed s, r.Queued > 0 || Set.contains thread r.Signalled)
                                        }
                                    else
                                        s
                                )
                        }
                | Op.Finish index ->
                    match pick index (fun s -> s.Woken.IsSome) with
                    | None -> ()
                    | Some thread ->

                    match Map.tryFind thread r.Sleepers with
                    | None
                    | Some {
                               Woken = None
                           } -> ()
                    | Some ({
                                Woken = Some (wokenByDeadline, wokenOtherwise)
                            } as sleeper) ->

                    let signalled = Set.contains thread r.Signalled

                    let passed = sleeper.Deadline |> Option.exists (fun deadline -> r.Now >= deadline)

                    let expected =
                        if linux then
                            if r.Queued > 0 then "bytes"
                            elif passed then "EAGAIN"
                            elif signalled then "EINTR"
                            else "sleeps"
                        else if wokenByDeadline then
                            "EAGAIN"
                        elif signalled then
                            "EINTR"
                        elif r.Queued > 0 then
                            "bytes"
                        else
                            "sleeps"

                    if not linux && wokenByDeadline && wokenOtherwise then
                        // Which came first is not known. The thread stays
                        // where it is.
                        match UnixWait.tryFinish (Callers.thread thread system) system with
                        | Error (FinishRefusal.Read (ReadRefusal.Interruption SyscallInterruptionRefusal.DeadlineBesideWake)) ->
                            label "refused, the deadline beside something else"
                        | _ -> failwith $"%s{where ()}: finished a receive whose first waker is not known"
                    else

                    match finish thread system with
                    | Answers (answer, after) ->
                        answer |> shouldEqual expected

                        if answer = "EAGAIN" && r.Queued > 0 then
                            label "EAGAIN with data queued"

                        if answer = "EAGAIN" && signalled then
                            label "EAGAIN with a signal pending"

                        if answer = "EAGAIN" then
                            label "EAGAIN"

                        if answer = "bytes" && passed then
                            label "bytes after the deadline"

                        ends thread after

                        if answer = "bytes" then
                            r <-
                                { r with
                                    Queued = r.Queued - taken ()
                                }
                    | Interrupted after ->
                        expected |> shouldEqual "EINTR"

                        if passed then
                            label "EINTR after the deadline"

                        match Interruptions.handled (Callers.thread thread after) after with
                        | Ok (call, after) ->
                            // A Linux receive with a timeout never restarts.
                            let restarts = restart && not (linux && sleeper.Deadline.IsSome)

                            if restart && not restarts then
                                label "EINTR in spite of SA_RESTART"

                            call
                            |> shouldEqual (
                                if restarts then
                                    InterruptedCall.Restarts
                                else
                                    InterruptedCall.FailsWithEintr
                            )

                            ends thread after
                        | Error refusal -> failwith $"%s{where ()}: the return refused %A{refusal}"
                    | Sleeps after ->
                        expected |> shouldEqual "sleeps"
                        system <- after

                        let deadline = if linux then sleeper.Deadline else deadlineNow ()

                        if deadline <> sleeper.Deadline then
                            label "sleeps again with a new deadline"
                        elif deadline.IsSome then
                            label "sleeps again with its deadline"

                        sleeps thread deadline

                UnixSystem.checkInvariants system |> shouldEqual []

                UnixWait.deadlines system
                |> List.sort
                |> shouldEqual (
                    r.Sleepers
                    |> Map.toList
                    |> List.choose (fun (_, s) -> if s.Woken.IsSome then None else s.Deadline)
                    |> List.map (fun deadline -> int64 deadline * 1_000_000L)
                    |> List.sort
                )

        let gen =
            gen {
                let! flavour = Gen.elements flavours
                let! sock = Gen.elements [ "tcp" ; "udp" ]
                let! restart = ArbMap.defaults |> ArbMap.generate<bool>
                let! length = Gen.choose (0, 60)
                let! ops = Gen.listOfLength length opGen
                let! timeout = Gen.elements [ 0 ; 10 ; 20 ]
                return flavour, sock, restart, Op.SetTimeout timeout :: ops
            }

        let coverage =
            CoverageSample.check (Config.QuickThrowOnFailure.WithMaxTest 700) (Arb.fromGen gen) property

        let required =
            [
                for sock in [ "tcp" ; "udp" ] do
                    for flavour in flavours do
                        yield $"%O{flavour} %s{sock}: EAGAIN"
                        yield $"%O{flavour} %s{sock}: EAGAIN with a signal pending"
                        yield $"%O{flavour} %s{sock}: bytes after the deadline"

                    yield $"Linux %s{sock}: EINTR in spite of SA_RESTART"
                    yield $"Linux %s{sock}: sleeps again with its deadline"
                    yield $"Darwin %s{sock}: EAGAIN with data queued"
                    yield $"Darwin %s{sock}: refused, the deadline beside something else"
                    yield $"Darwin %s{sock}: EINTR after the deadline"
                    yield $"Darwin %s{sock}: sleeps again with a new deadline"
            ]

        match required |> List.filter (fun label -> coverage.Count label = 0) with
        | [] -> ()
        | missing -> failwith $"the property never reached %A{missing}; it reached %A{coverage.Reached |> List.sort}"

    /// A timeout that ends past the last instant the clock can represent never
    /// passes, and a Linux call with one is still a call with a timeout, which a
    /// signal ends under `SA_RESTART`.
    [<TestCaseSource(nameof flavours)>]
    let ``a timeout past the end of the clock never passes`` (flavour : SimulatedUnixFlavour) : unit =
        for call in [ "recv" ; "accept" ] do
            for left in [ 0L ; 1L ; 999_999_999L ; 1_000_000_000L ] do
                let system = systemOn flavour |> installed true

                let fd, system =
                    if call = "accept" then
                        KeventWorld.listenerAt port system
                    else
                        let receiver, _, system = udpPair system
                        receiver, system

                let system =
                    ReceiveTimeout.set 1000 fd system
                    |> fun system ->
                        UnixSystem.advanceClock (Int64.MaxValue - left - UnixSystem.nanosecondsSinceBoot system) system

                match callNamed call 1 fd system with
                | Sleeps system ->
                    let ignored = flavour = SimulatedUnixFlavour.Darwin && call = "accept"

                    UnixWait.deadlines system
                    |> shouldEqual (
                        if left = 1_000_000_000L && not ignored then
                            [ Int64.MaxValue ]
                        else
                            []
                    )

                    let system = system |> signal 1 |> UnixWait.wake |> snd

                    match finish 1 system with
                    | Interrupted system ->
                        match Interruptions.handled (Callers.thread 1 system) system with
                        | Ok (ended, _) ->
                            ended
                            |> shouldEqual (
                                match flavour with
                                | SimulatedUnixFlavour.Linux -> InterruptedCall.FailsWithEintr
                                | SimulatedUnixFlavour.Darwin -> InterruptedCall.Restarts
                            )
                        | Error refusal -> failwith $"%A{refusal}"
                    | other -> failwith $"%O{flavour} %s{call}, %d{left} ns left: %A{other}"
                | other -> failwith $"%O{flavour} %s{call}, %d{left} ns left: %A{other}"
