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

/// `SO_RCVTIMEO` and `SO_SNDTIMEO`: what sets and reads them, and how they bound
/// a receive or a send that sleeps on a socket, and a Linux accept.
///
/// `docs/probes/socket-timeout`, measured on Linux 6.18.5 and Darwin 27.3.0, is
/// replayed on the virtual clock.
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

    /// The level and number of the option the probe calls `option`: `rcv` or
    /// `snd`.
    let private numbers (option : string) (system : UnixSystem<int, string, unit>) : int * int =
        let platform = UnixSystem.platform system

        SimulatedUnixPlatform.socketOptionLevel platform,
        match option with
        | "rcv" -> SimulatedUnixPlatform.receiveTimeoutOption platform
        | "snd" -> SimulatedUnixPlatform.sendTimeoutOption platform
        | other -> failwith $"no timeout %s{other}"

    let private setTimeout (option : string) (milliseconds : int) =
        match option with
        | "rcv" -> SocketTimeouts.setReceive milliseconds
        | "snd" -> SocketTimeouts.setSend milliseconds
        | other -> failwith $"no timeout %s{other}"

    /// `setsockopt` of `option` to the bytes `value`, declared `length` bytes
    /// long.
    let private set
        (option : string)
        (fd : int)
        (buffer : UserBuffer<unit>)
        (length : uint32)
        (value : ImmutableArray<byte>)
        (system : UnixSystem<int, string, unit>)
        : Result<SetSockOptAnswer * UnixSystem<int, string, unit>, SocketOptionRefusal>
        =
        let level, name = numbers option system
        SockOptCalls.set fd level name buffer length (fun count -> ImmutableArray.Create (value, 0, count)) system

    let private get
        (option : string)
        (fd : int)
        (buffer : UserBuffer<unit>)
        (length : uint32)
        (system : UnixSystem<int, string, unit>)
        : Result<GetSockOptAnswer, SocketOptionRefusal>
        =
        let level, name = numbers option system

        SockOptCalls.get fd level name buffer (UserBuffer.Mapped ()) length system
        |> Result.map fst

    /// The options' numbers, as the probe printed them from each flavour's
    /// headers.
    [<TestCaseSource(nameof flavours)>]
    let ``the options are numbered as each flavour's headers say`` (flavour : SimulatedUnixFlavour) : unit =
        let m =
            measured flavour
            |> starting "O SOL_SOCKET="
            |> List.exactlyOne
            |> fun line -> Regex.Match (line, @"^O SOL_SOCKET=0x(\w+) SO_RCVTIMEO=0x(\w+) SO_SNDTIMEO=0x(\w+) ")

        m.Success |> shouldEqual true

        let printed (group : int) =
            Convert.ToInt32 (m.Groups.[group].Value, 16)

        numbers "rcv" (systemOn flavour) |> shouldEqual (printed 1, printed 2)
        numbers "snd" (systemOn flavour) |> shouldEqual (printed 1, printed 3)

    let private timeval (seconds : int64) (microseconds : int64) : ImmutableArray<byte> =
        ImmutableArray.CreateRange (Array.append (BitConverter.GetBytes seconds) (BitConverter.GetBytes microseconds))

    /// What a `getsockopt` through real storage reads back.
    let private readBack
        (option : string)
        (fd : int)
        (system : UnixSystem<int, string, unit>)
        : Result<int64 * int64, SocketOptionRefusal>
        =
        get option fd (UserBuffer.Mapped ()) 16u system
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

    let private flavoursAndOptions : TestCaseData list =
        [
            for flavour in flavours do
                for option in [ "rcv" ; "snd" ] do
                    TestCaseData (flavour, option)
        ]

    [<TestCaseSource(nameof flavoursAndOptions)>]
    let ``the option takes and reads back every measured value, or refuses it``
        (flavour : SimulatedUnixFlavour)
        (option : string)
        : unit
        =
        let rows =
            measured flavour
            |> starting $"O %s{option} 7s then {{"
            |> List.filter (fun line -> not (line.Contains "at length"))

        rows.Length |> shouldEqual 14
        let valuePattern = Regex @"then \{(-?\d+), (-?\d+)\}"

        let socket, system =
            NewSocket.create SocketDomain.Inet SocketKind.Stream SocketProtocol.Tcp (systemOn flavour)

        readBack option socket system |> shouldEqual (Ok (0L, 0L))
        let system = setTimeout option 7000 socket system

        let refused =
            [
                for row in rows do
                    let m = valuePattern.Match row
                    let asked = int64 m.Groups.[1].Value, int64 m.Groups.[2].Value
                    let answer, back = measuredOption row

                    match set option socket (UserBuffer.Mapped ()) 16u (timeval (fst asked) (snd asked)) system with
                    | Ok (set, system) ->
                        setName set |> shouldEqual answer

                        match readBack option socket system with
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
            match set "rcv" socket (UserBuffer.Mapped ()) 16u (timeval seconds microseconds) system with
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

        let system = SocketTimeouts.setReceive 1 socket system

        match get "rcv" socket (UserBuffer.Mapped ()) 0u system with
        | Ok (GetSockOptAnswer.Reported (OptionValue.Copied copied)) -> copied.Length |> shouldEqual 0
        | other -> failwith $"%A{other}"

        get "rcv" socket (UserBuffer.Unmapped 8UL) 16u system
        |> shouldEqual (Ok (GetSockOptAnswer.Failed (UnixError.EFAULT, None)))

        get "rcv" socket (UserBuffer.Mapped ()) 1u system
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

                let system = SocketTimeouts.setReceive 7000 socket system

                for cell in m.Groups.[4].Value.Split ' ' do
                    let length, answer =
                        match cell.Split '=' with
                        | [| length ; answer |] -> Convert.ToUInt32 (length, 16), answer
                        | _ -> failwith $"not a length and its answer: %s{cell}"

                    let actual =
                        if m.Groups.[1].Value = "set" then
                            match set "rcv" socket buffer length (timeval 3L 0L) system with
                            | Ok (set, system) ->
                                match readBack "rcv" socket system with
                                | Ok (seconds, 0L) -> $"%s{setName set}/%d{seconds}"
                                | other -> failwith $"%s{row}: read back %A{other}"
                            | Error refusal -> failwith $"%s{row}: %A{refusal}"
                        else
                            // The probe's value was then 3 or 7 seconds, and it
                            // prints only the length.
                            let printed (length : uint32) : string =
                                if length = 0u then "0" else $"0x%x{length}"

                            match get "rcv" socket buffer length system with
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

        match set "rcv" socket (UserBuffer.Mapped ()) 16u junk system with
        | Ok (set, _) -> setName set |> shouldEqual answer
        | Error refusal -> failwith $"%A{refusal}"

        for option in [ "rcv" ; "snd" ] do
            match set option socket (UserBuffer.Mapped ()) 16u (timeval 3L 500000L) system with
            | Ok (SetSockOptAnswer.Set, system) ->
                // Both store the value first and then the length: the probe's
                // cell, on the value, held the length afterwards.
                let whole = setTimeout option 3000 socket system

                match get option socket (UserBuffer.Mapped ()) 16u whole with
                | Ok (GetSockOptAnswer.Reported (GetSockOptStores.ValueThenLength _)) ->
                    (only $"L get %s{option} {{3, 500000}}, length cell on the value: 0 ").Contains ": 0 10000000"
                    |> shouldEqual true
                | other -> failwith $"%A{other}"

                match flavour, get option socket (UserBuffer.Mapped ()) 16u system with
                | SimulatedUnixFlavour.Linux, Error (SocketOptionRefusal.TimeoutReadBack _) -> ()
                | SimulatedUnixFlavour.Darwin, Ok (GetSockOptAnswer.Reported (GetSockOptStores.ValueThenLength bytes)) ->
                    // The probe's room was filled with 0xaa beforehand.
                    let hex = Convert.ToHexStringLower (bytes.AsSpan ())

                    only $"L get %s{option} {{3, 500000}}, apart: "
                    |> shouldEqual $"L get %s{option} {{3, 500000}}, apart: 0 %s{hex}aaaaaaaaaaaaaaaa"
                | _, other -> failwith $"%A{other}"
            | other -> failwith $"%A{other}"

    /// `system` with a file `/big` of 64 MiB, all of it a hole.
    let private seeded (system : UnixSystem<int, string, unit>) : UnixSystem<int, string, unit> =
        let create = OpenFlagWords.bitOf (UnixSystem.platform system) OpenFlagBit.Create

        match OpenOutcomes.openPath (PathArg.ofText "/big") (create ||| 2) 0o644 system with
        | Ok (DescriptorAnswer.Returned fd, system) ->
            match UnixDescriptor.tryFtruncate (Callers.leader system) fd (64L * 1024L * 1024L) system with
            | Ok (SyscallAnswer.Completed 0L, system) -> KeventWorld.close fd system
            | other -> failwith $"ftruncate: %A{other}"
        | other -> failwith $"open: %A{other}"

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

        match set "rcv" socket (UserBuffer.Mapped ()) 16u (timeval 3L 0L) (system |> shut peer |> shut socket) with
        | Ok (set, _) -> setName set |> shouldEqual answer
        | Error refusal -> failwith $"%A{refusal}"

    [<TestCaseSource(nameof flavours)>]
    let ``an accepted socket has the timeout the kernel gave it`` (flavour : SimulatedUnixFlavour) : unit =
        for option, name, atConnect, atAccept in
            [
                "rcv", "I rcv: 1s/2s at connect, 5s/6s at accept", 1000, 5000
                "snd", "I snd: 1s/2s at connect, 5s/6s at accept", 2000, 6000
                "rcv", "I rcv: 3s/4s throughout", 3000, 3000
                "snd", "I snd: 3s/4s throughout", 4000, 4000
            ] do
            let _, back = measured flavour |> starting name |> List.exactlyOne |> measuredOption
            let listener, system = KeventWorld.listenerAt port (systemOn flavour)
            let system = setTimeout option atConnect listener system
            let _, system = KeventWorld.client port system
            let system = setTimeout option atAccept listener system
            let accepted, system = KeventWorld.accept listener system
            readBack option accepted system |> shouldEqual (Ok back)

    // ------------------------------------------------------------------
    // What the options bound
    // ------------------------------------------------------------------

    /// A call a thread makes, or makes again.
    type private Call = UnixSystem<int, string, unit> -> Finished

    /// Where a call that was made, or finished, has come to.
    and private Finished =
        | Answers of answer : string * system : UnixSystem<int, string, unit>
        | Sleeps of system : UnixSystem<int, string, unit>
        /// `beside` is what a `sendfile`'s count cell then holds, in the probe's
        /// words, and empty for any other call.
        | Interrupted of beside : string * system : UnixSystem<int, string, unit>

    let private ofRead (outcome : ReadOutcome, system : UnixSystem<int, string, unit>) : Finished =
        match outcome with
        | ReadOutcome.Answered (ReadAnswer.Completed _) -> Answers ("bytes", system)
        | ReadOutcome.Answered (ReadAnswer.Failed error) -> Answers (errnoName error, system)
        | ReadOutcome.WouldBlock _ -> Sleeps system
        | ReadOutcome.Interrupted -> Interrupted ("", system)

    let private ofRecvFrom (outcome : RecvFromOutcome, system : UnixSystem<int, string, unit>) : Finished =
        match outcome with
        | RecvFromOutcome.Answered (RecvFromAnswer.Received _) -> Answers ("bytes", system)
        | RecvFromOutcome.Answered (RecvFromAnswer.Failed error) -> Answers (errnoName error, system)
        | RecvFromOutcome.WouldBlock _ -> Sleeps system
        | RecvFromOutcome.Interrupted -> Interrupted ("", system)
        | other -> failwith $"recvfrom answered %A{other}"

    let private ofRecvMsg (outcome : RecvMsgOutcome<unit>, system : UnixSystem<int, string, unit>) : Finished =
        match outcome with
        | RecvMsgOutcome.Answered (RecvMsgAnswer.Received _) -> Answers ("bytes", system)
        | RecvMsgOutcome.Answered (RecvMsgAnswer.Failed error) -> Answers (errnoName error, system)
        | RecvMsgOutcome.WouldBlock _ -> Sleeps system
        | RecvMsgOutcome.Interrupted -> Interrupted ("", system)
        | other -> failwith $"recvmsg answered %A{other}"

    let private ofAccept (outcome : AcceptOutcome, system : UnixSystem<int, string, unit>) : Finished =
        match outcome with
        | AcceptOutcome.Accepted _ -> Answers ("fd", system)
        | AcceptOutcome.Failed error -> Answers (errnoName error, system)
        | AcceptOutcome.WouldBlock _ -> Sleeps system
        | AcceptOutcome.Interrupted -> Interrupted ("", system)
        | other -> failwith $"accept answered %A{other}"

    let private orFail (what : string) (result : Result<'a, 'e>) : 'a =
        match result with
        | Ok answer -> answer
        | Error refusal -> failwith $"%s{what} was refused: %A{refusal}"

    /// How a send of `count` bytes answered, in the probe's words.
    let private sentName (count : int64) (sent : int64) : string =
        if sent = count then "all"
        elif sent = 0L then "0"
        else "part"

    let private ofWrite (count : int64) (fate : ProcessFate<WriteOutcome<int>, int, string, unit>) : Finished =
        match fate with
        | ProcessFate.Continues (WriteOutcome.Returns (WriteAnswer.Completed sent), system) ->
            Answers (sentName count sent, system)
        | ProcessFate.Continues (WriteOutcome.Returns (WriteAnswer.Failed error), system) ->
            Answers (errnoName error, system)
        | ProcessFate.Continues (WriteOutcome.WouldBlock _, system) -> Sleeps system
        | ProcessFate.Continues (WriteOutcome.Interrupted, system) -> Interrupted ("", system)
        | other -> failwith $"a write answered %A{other}"

    let private ofSendFile (count : int64) (fate : ProcessFate<SendFileOutcome<int>, int, string, unit>) : Finished =
        match fate with
        | ProcessFate.Continues (SendFileOutcome.Returns (SendFileAnswer.Completed sent), system) ->
            Answers (sentName count sent, system)
        | ProcessFate.Continues (SendFileOutcome.Returns (SendFileAnswer.Failed (error, sent)), system) ->
            Answers ($"%s{errnoName error} (len out: %s{sentName count sent})", system)
        | ProcessFate.Continues (SendFileOutcome.WouldBlock _, system) -> Sleeps system
        | ProcessFate.Continues (SendFileOutcome.Interrupted sent, system) ->
            Interrupted ($" (len out: %s{sentName count sent})", system)
        | other -> failwith $"a sendfile answered %A{other}"

    let private zeros (count : int) : ImmutableArray<byte> =
        ImmutableArray.CreateRange (Array.zeroCreate<byte> count)

    /// The probe's send named `name`, of `count` bytes, by `thread` through
    /// `fd`; a `sendfile`'s bytes are those of the file `source` names.
    let private sendNamed (name : string) (count : int) (source : int) (thread : int) (fd : int) : Call =
        fun system ->
            let caller = Callers.thread thread system
            let room : UserBuffer<unit> = UserBuffer.Mapped ()

            // The bytes a stopped call asks for: none of these goes to a
            // descriptor that delivers out of the machine.
            let undelivered (fate, delivery : 'delivery option) =
                if delivery.IsSome then
                    failwith $"%s{name} delivered bytes out of the machine"

                fate

            match name with
            | "write" ->
                UnixReadWrite.tryWrite caller fd room (uint64 count) system
                |> CallProgress.resumeWith (fun paused ->
                    UnixReadWrite.tryWriteWithBytes (zeros (PausedWrite.copyRange paused).ByteCount) paused
                    |> Result.map undelivered
                )
                |> orFail name
                |> ofWrite (int64 count)
            | "send" ->
                UnixReadWrite.trySend caller fd room (uint64 count) 0 system
                |> CallProgress.resumeWith (fun paused ->
                    UnixReadWrite.trySendWithBytes (zeros (PausedSend.copyRange paused).ByteCount) paused
                )
                |> orFail name
                |> ofWrite (int64 count)
            | "writev" ->
                let vectors =
                    ImmutableArray.Create<IoVector<unit>> (
                        {
                            VectorBase = room
                            VectorLength = uint64 count
                        }
                    )

                UnixReadWrite.tryWritev caller fd room 1 system
                |> CallProgress.resumeWith (fun paused ->
                    UnixReadWrite.tryWritevWithVectors vectors paused
                    |> CallProgress.resumeWith (fun paused ->
                        let bytes =
                            PausedWriteVBytes.copyRanges paused
                            |> Seq.map (fun (_, range) -> zeros range.ByteCount)
                            |> ImmutableArray.CreateRange

                        UnixReadWrite.tryWritevWithBytes bytes paused
                        |> Result.map undelivered
                        |> Result.mapError WriteVRefusal.Write
                    )
                )
                |> orFail name
                |> ofWrite (int64 count)
            | "sendmsg" ->
                let message = ParkedCall.sentMessage [ count ] (zeros count)

                match
                    UnixSystem.tryStep caller (Syscall.SendMsg (fd, CopiedArgument.Readable ((), message), 0)) system
                with
                | Ok (SteppedCall.SendMsg fate) -> ofWrite (int64 count) fate
                | other -> failwith $"sendmsg answered %A{other}"
            | "sendfile" ->
                UnixReadWrite.trySendFile caller fd source 0L (int64 count) system
                |> orFail name
                |> ofSendFile (int64 count)
            | other -> failwith $"no send %s{other}"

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

    /// The woken `thread`'s call, which for a send is of `count` bytes, finished
    /// as a client finishes any.
    let private finishOf (count : int64) (thread : int) (system : UnixSystem<int, string, unit>) : Finished =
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
        | FinishedCall.ConnectionWrite progress ->
            match progress with
            | CallProgress.Answered fate -> ofWrite count fate
            | CallProgress.NeedsCopyIn copy ->
                match ParkedCall.resume copy with
                | Ok fate -> ofWrite count fate
                | Error refusal -> failwith $"finishing was refused: %s{refusal}"
        | FinishedCall.SendFile fate -> ofSendFile count fate
        | other -> failwith $"finishing answered %A{other}"

    let private finish : int -> UnixSystem<int, string, unit> -> Finished = finishOf 0L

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

    /// What `calls`, a send among them being of `count` bytes, each made at its
    /// instant by the thread it is listed under,
    /// answered, and how many milliseconds after it was made, with `events`
    /// between, in milliseconds since boot. Woken threads finish in the order
    /// `calls` lists them.
    let private runOf
        (count : int64)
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
            | Interrupted (beside, system) ->
                match Interruptions.handled (Callers.thread thread system) system with
                | Ok (InterruptedCall.FailsWithEintr, system) ->
                    settle thread (Answers ($"EINTR%s{beside}", system)) answers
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
                let answers, system = settle thread (finishOf count thread system) answers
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

    let private run = runOf 0L

    let private timedPattern : Regex =
        Regex @"^(.*?)\s+(-1 \w+(?: \(len out: \w+\))?|bytes|fd|all|part)\s+took_ms=\s*(\d+)$"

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
    /// time it did: a real kernel is up to `late` ms late, Linux's rounding a
    /// timeout up to its tick included, and never more than a clock reading
    /// early.
    let private agreesWithin
        (late : int)
        (flavour : SimulatedUnixFlavour)
        (label : string)
        (actual : string * int)
        : unit
        =
        let answer, took = timedRow flavour label
        let actualAnswer, actualTook = actual

        if answer <> actualAnswer || took < actualTook - 1 || took > actualTook + late then
            failwith $"%O{flavour} %s{label}: the kernel answered %s{answer} at %d{took} ms, the model %A{actual}"

    let private agrees : SimulatedUnixFlavour -> string -> string * int -> unit =
        agreesWithin 45

    /// The probe ends a call still asleep with signals caught without
    /// `SA_RESTART`.
    let private endedAt (at : int) (thread : int) = at, installed false >> signal thread

    let private receiveCalls : string list =
        [ "read" ; "readv" ; "recv" ; "recv(PEEK)" ; "recvfrom" ; "recvmsg" ]

    /// The pair `sock` names, its first socket with a timeout.
    let private pairOf (flavour : SimulatedUnixFlavour) (sock : string) (timeout : int) =
        let system = systemOn flavour |> installed false
        let socket, peer, system = if sock = "udp" then udpPair system else tcpPair system
        socket, peer, SocketTimeouts.setReceive timeout socket system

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

        let system = SocketTimeouts.setReceive 200 listener system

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
            let change = 50, SocketTimeouts.setReceive 100 socket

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

            let system = SocketTimeouts.setReceive 300 listener system

            // The end, 900 ms after the first signal, finds a call that already
            // answered under Linux.
            let ending =
                if restart && flavour = SimulatedUnixFlavour.Darwin then
                    [ endedAt 1005 1 ]
                else
                    []

            (run [ 1, 0, callNamed "accept" 1 listener ] ((100, signal 1) :: ending) system).[1]
            |> agrees flavour $"%s{prefix}accept handled=1"

    let private sends : string list =
        [ "write" ; "writev" ; "send" ; "sendmsg" ; "sendfile" ]

    /// The bytes of a call for more than any connection holds, and than any
    /// scenario here drains.
    let private big : int = 64 * 1024 * 1024

    /// A connected TCP pair on `flavour`, the sending end first and with a
    /// timeout, and full if `full`; and a file of `big` bytes open for
    /// reading.
    let private senderOf (flavour : SimulatedUnixFlavour) (full : bool) (timeout : int) =
        let receiver, sender, system = tcpPair (systemOn flavour |> installed false)
        let source, system = FcntlWorld.openRaw 2 "/big" (seeded system)

        let rec fill (count : int) (system : UnixSystem<int, string, unit>) =
            match sendNamed "write" count source 0 sender system with
            | Answers (("all" | "part"), system) -> fill count system
            | Answers ("EAGAIN", system) -> system
            | other -> failwith $"filling: %A{other}"

        let blocking (value : bool) (system : UnixSystem<int, string, unit>) =
            UnixDescriptor.setNonBlocking (Callers.leader system) sender (not value) system
            |> snd

        let system =
            if full then
                system |> blocking false |> fill 65536 |> fill 1 |> blocking true
            else
                system

        sender, receiver, source, SocketTimeouts.setSend timeout sender system

    /// Everything the peer can read, read, until `limit` bytes are.
    let private drain
        (limit : int)
        (fd : int)
        (system : UnixSystem<int, string, unit>)
        : UnixSystem<int, string, unit>
        =
        let blocking (value : bool) (system : UnixSystem<int, string, unit>) =
            UnixDescriptor.setNonBlocking (Callers.leader system) fd (not value) system
            |> snd

        let rec go (left : int) (system : UnixSystem<int, string, unit>) =
            if left = 0 then
                system
            else

            match
                UnixReadWrite.tryRead
                    (Callers.leader system)
                    fd
                    (UserBuffer.Mapped ())
                    (uint64 (min left 1_000_000))
                    system
            with
            | Ok (ReadOutcome.Answered (ReadAnswer.Completed bytes), system) when bytes.Length > 0 ->
                go (left - bytes.Length) system
            | Ok (ReadOutcome.Answered (ReadAnswer.Failed UnixError.EAGAIN), system) -> system
            | other -> failwith $"draining: %A{other}"

        system |> blocking false |> go limit |> blocking true

    /// A Linux `sendfile` that would sleep under a timeout is refused, so has no
    /// answer to compare: whether it is.
    let private refusedLinuxSendFile (flavour : SimulatedUnixFlavour) (call : string) (made : Call) system : bool =
        if flavour = SimulatedUnixFlavour.Linux && call = "sendfile" then
            let mutable refused = false

            try
                made system |> ignore<Finished>
            with error ->
                refused <- error.Message.Contains "LinuxSendTimeout"

            refused |> shouldEqual true
            true
        else
            false

    /// How much later than this library's a send's answer may be. A Darwin
    /// `sendfile` with some sent took its timeout, or in about half the runs
    /// 100 ms more, as if something had woken it 100 ms into its last sleep and
    /// started its timeout again; its `write` never did. What woke it is not
    /// known.
    let private laterFor (call : string) : int = if call = "sendfile" then 150 else 0

    /// Section W: into a full connection, and of more than one holds.
    [<TestCaseSource(nameof flavours)>]
    let ``every send gives up as the kernel's did`` (flavour : SimulatedUnixFlavour) : unit =
        let mutable compared = 0

        for full in [ true ; false ] do
            for call in sends do
                let label = if full then $"W full %s{call}" else $"W part %s{call}"
                let count = if full then 4096 else big
                let sender, _, source, system = senderOf flavour full 200
                let made = sendNamed call count source 1 sender

                // A real Linux connection now and then found room by itself
                // after it had been filled, and then the row shows nothing.
                if not (full && fst (timedRow flavour label) = "all") then
                    if not (refusedLinuxSendFile flavour call made system) then
                        (runOf (int64 count) [ 1, 0, made ] [ endedAt 1500 1 ] system).[1]
                        |> agreesWithin (45 + laterFor call) flavour label

                        compared <- compared + 1

        compared |> shouldBeGreaterThan 5

    /// Section T1: the peer empties the connection every 100 ms, eight times. A
    /// Linux timeout bounds the call, and a Darwin one each of its sleeps. The
    /// probe's own steps run late, so by the end it is 100 ms behind.
    [<TestCaseSource(nameof flavours)>]
    let ``a send whose peer goes on reading gives up when the kernel's did`` (flavour : SimulatedUnixFlavour) : unit =
        for call in [ "write" ; "sendmsg" ; "sendfile" ] do
            let sender, receiver, source, system = senderOf flavour false 250
            let made = sendNamed call big source 1 sender

            if not (refusedLinuxSendFile flavour call made system) then
                let reads = [ for i in 1..8 -> i * 100, drain Int32.MaxValue receiver ]

                (runOf (int64 big) [ 1, 0, made ] (reads @ [ endedAt 2400 1 ]) system).[1]
                |> agreesWithin (100 + laterFor call) flavour $"T1 %s{call}"

    /// Section M, the write: an option changed under a sleeping write, which is
    /// then given room and sleeps again. The probe's connection was emptied at
    /// 200 ms or a little later.
    [<TestCaseSource(nameof flavours)>]
    let ``a write whose timeout changes gives up when the kernel's did`` (flavour : SimulatedUnixFlavour) : unit =
        let sender, receiver, source, system = senderOf flavour false 600

        (runOf
            (int64 big)
            [ 1, 0, sendNamed "write" big source 1 sender ]
            [
                50, SocketTimeouts.setSend 100 sender
                200, drain Int32.MaxValue receiver
                endedAt 1700 1
            ]
            system).[1]
        |> agrees flavour "M write, room at 200"

    /// A timed write woken by a signal that another thread then ignores, and
    /// given no room, is refused; with no timeout it sleeps again.
    [<TestCaseSource(nameof flavours)>]
    let ``a timed send whose waking signal has gone is refused`` (flavour : SimulatedUnixFlavour) : unit =
        for timeout in [ 0 ; 1000 ] do
            for full in [ true ; false ] do
                let sender, _, source, system = senderOf flavour full timeout

                match sendNamed "write" big source 1 sender system with
                | Sleeps system ->
                    let system = system |> signal 1 |> UnixWait.wake |> snd

                    let system =
                        match
                            UnixSignal.sigaction
                                (Callers.leader system)
                                (signo system)
                                (Some SignalDisposition.Ignore)
                                system
                        with
                        | SigactionAnswer.Completed _, system -> system
                        | other, _ -> failwith $"%A{other}"

                    match UnixWait.tryFinish (Callers.thread 1 system) system, timeout with
                    | Error (FinishRefusal.Write (WriteRefusal.Interruption SyscallInterruptionRefusal.WakingSignalGone)),
                      1000 -> ()
                    | Ok (FinishedCall.ConnectionWrite (CallProgress.Answered (ProcessFate.Continues (WriteOutcome.WouldBlock _,
                                                                                                      _)))),
                      0 -> ()
                    | _ -> failwith $"%O{flavour}, timeout %d{timeout}, full %b{full}: not as expected"
                | other -> failwith $"%A{other}"

    /// A Linux `sendfile` asleep with no timeout, on a socket given one since,
    /// has it for its next piece, so is refused if that would sleep.
    [<Test>]
    let ``a Linux sendfile given a timeout as it slept is refused if it would sleep again`` () : unit =
        let sender, receiver, source, system = senderOf SimulatedUnixFlavour.Linux false 0

        match sendNamed "sendfile" big source 1 sender system with
        | Sleeps system ->
            let system =
                system
                |> SocketTimeouts.setSend 1000 sender
                |> drain Int32.MaxValue receiver
                |> UnixWait.wake
                |> snd

            match UnixWait.tryFinish (Callers.thread 1 system) system with
            | Error (FinishRefusal.SendFile (SendFileRefusal.LinuxSendTimeout _)) -> ()
            | _ -> failwith "expected the sendfile to be refused"
        | other -> failwith $"%A{other}"

    /// Section P: a read too small to give a writer room does not start its
    /// timeout again. How much room a larger one gives depends on how a real
    /// receiver opens its window, so the rows of larger ones are not replayed.
    [<TestCaseSource(nameof flavours)>]
    let ``a small read leaves a writer's timeout as it was`` (flavour : SimulatedUnixFlavour) : unit =
        for read in [ 0 ; 1 ; 1000 ; 2047 ] do
            let label = $"P the peer reads %d{read} at 150 ms"

            // As for section W.
            if flavour = SimulatedUnixFlavour.Darwin || fst (timedRow flavour label) = "EAGAIN" then
                let sender, receiver, source, system = senderOf flavour true 300

                (runOf
                    100000L
                    [ 1, 0, sendNamed "write" 100000 source 1 sender ]
                    [ 150, drain read receiver ; endedAt 1650 1 ]
                    system).[1]
                |> agrees flavour label

    /// Section S, the sends: a caught signal 100 ms into a call with a timeout
    /// of 300 ms.
    [<TestCaseSource(nameof flavours)>]
    let ``a signal ends or restarts a timed send as the kernel's did`` (flavour : SimulatedUnixFlavour) : unit =
        for restart in [ false ; true ] do
            for full in [ true ; false ] do
                for call in [ "write" ; "sendmsg" ; "sendfile" ] do
                    let prefix = if restart then "S SA_RESTART " else "S "
                    let kind = if full then "full" else "part"
                    let count = if full then 4096 else big
                    let sender, _, source, system = senderOf flavour full 300
                    let system = installed restart system
                    let made = sendNamed call count source 1 sender

                    // A Darwin `sendfile` restarted having sent some reads what
                    // its count cell then holds, which the client stores
                    // (`SendFileOutcome.Interrupted`).
                    let clientRestarts = call = "sendfile" && restart && not full

                    let label handled =
                        $"%s{prefix}%s{call} %s{kind} handled=%d{handled}"

                    let measuredIt =
                        measured flavour
                        |> List.exists (fun line -> line.StartsWith (label 1 + " ", StringComparison.Ordinal))

                    if not clientRestarts && measuredIt then
                        if not (refusedLinuxSendFile flavour call made system) then
                            (runOf (int64 count) [ 1, 0, made ] [ 100, signal 1 ] system).[1]
                            |> agrees flavour (label 1)

    /// TCP buffers as small as each flavour admits, so that a write soon fills
    /// them.
    let private smallBuffers (flavour : SimulatedUnixFlavour) (image : UnixBootImage) : UnixBootImage =
        match flavour with
        | SimulatedUnixFlavour.Linux ->
            image
            |> UnixBootImage.withTcpSendSpaceMax (Some 30000)
            |> UnixBootImage.withTcpReceiveSpace (Some 10000)
        | SimulatedUnixFlavour.Darwin ->
            image
            |> UnixBootImage.withTcpSendSpace (Some UnixMachineState.darwinLoopbackSendPipe)
            |> UnixBootImage.withTcpReceiveSpace (Some UnixMachineState.darwinLoopbackReceivePipe)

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
                    system <- SocketTimeouts.setReceive milliseconds socket system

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
                    | Interrupted (_, after) ->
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

    /// What ended a sleeping write before it had sent everything.
    [<RequireQualifiedAccess>]
    type private SendEnd =
        | Deadline
        | Signal

    /// One step of two threads writing to one connection.
    [<RequireQualifiedAccess>]
    type private SendOp =
        | Write of count : int
        /// The peer reads up to this many bytes.
        | Read of count : int
        | Signal of index : int
        | Advance of milliseconds : int
        | SetTimeout of milliseconds : int
        | Wake
        | Finish of index : int

    type private Writer =
        {
            Count : int
            GivesUp : int option
            /// Whether it has been woken, and if so whether its deadline had
            /// passed by then, and whether anything else had come.
            WokenBy : (bool * bool) option
        }

    let private sendOpGen : Gen<SendOp> =
        Gen.frequency
            [
                3, Gen.map SendOp.Write (Gen.elements [ 1 ; 5_000 ; 400_000 ; 2_000_000 ])
                3, Gen.map SendOp.Read (Gen.elements [ 1_000 ; 20_000 ; 200_000 ; Int32.MaxValue ])
                3, Gen.map SendOp.Signal (Gen.choose (0, 1))
                2, Gen.map SendOp.Advance (Gen.elements [ 5 ; 10 ; 20 ])
                1, Gen.map SendOp.SetTimeout (Gen.elements [ 0 ; 10 ; 20 ])
                5, Gen.constant SendOp.Wake
                4, Gen.map SendOp.Finish (Gen.choose (0, 1))
            ]

    /// Two threads writing to one connection whose timeout changes, with reads
    /// at the peer, signals and time between, against a reference that states
    /// each measured rule again: whether a woken write answers its deadline, a
    /// signal or the room it was given (`docs/probes/first-wake`, the timed
    /// rows), and when it gives up once it sleeps again
    /// (`docs/probes/socket-timeout`, sections T and M). How much room there is,
    /// and how much a write takes, `TestBlockingConnection` holds to a reference
    /// of its own, so this asks the kernel.
    [<Test>]
    let ``sends with a timeout keep to the reference`` () : unit =
        let property
            (cover : string -> unit)
            (flavour : SimulatedUnixFlavour, restart : bool, ops : SendOp list)
            : unit
            =
            let linux = flavour = SimulatedUnixFlavour.Linux

            let mutable system =
                UnixSystem.initial (HostPlatform.platformOf flavour)
                |> smallBuffers flavour
                |> Launched.boot UnixSystem.pipedStandardStreams 0 (CpuId 0)
                |> Threads.spawn 1
                |> Threads.spawn 2
                |> installed restart

            let peer, sender, paired = tcpPair system
            system <- paired
            let mutable now = 0
            let mutable timeout = 0
            let mutable writers : Map<int, Writer> = Map.empty
            let mutable signalled : Set<int> = Set.empty

            let deadlineNow () =
                if timeout = 0 then None else Some (now + timeout)

            let transferNow () : ConnectionEnd * TcpTransfer =
                match FileDescriptorRegistry.tryFindTarget sender (Lone.fileDescriptors system) with
                | Some (OpenFileTarget.Socket socket) ->
                    let machine = Kernel.machine system

                    match SocketPhase.connectionEnd (UnixMachineState.socket socket machine).Phase with
                    | Some (connection, connectionEnd) ->
                        connectionEnd, (UnixMachineState.connection connection machine).Transfer
                    | None -> failwith "the sender is not connected"
                | other -> failwith $"the sender names %A{other}"

            let parkOf (thread : int) : ParkedConnectionWrite<unit> =
                match Lone.parkedIn thread system with
                | Some (ParkedSyscall.ConnectionWrite park) -> park
                | other -> failwith $"thread %d{thread} is parked in %A{other}"

            let ends (thread : int) (after : UnixSystem<int, string, unit>) =
                system <- ReturnsToUser.untilResumed (Callers.thread thread after) after
                writers <- Map.remove thread writers
                signalled <- Set.remove thread signalled

            for op in ops do
                let label (what : string) = cover $"%O{flavour}: %s{what}"

                let where () =
                    $"%O{flavour}, restart %b{restart}: %A{op} of %A{ops}"

                let pick (index : int) (eligible : Writer -> bool) : int option =
                    match writers |> Map.filter (fun _ w -> eligible w) |> Map.keys |> List.ofSeq with
                    | [] -> None
                    | threads -> Some threads.[index % threads.Length]

                match op with
                | SendOp.Write count ->
                    match [ 1 ; 2 ] |> List.tryFind (fun thread -> not (Map.containsKey thread writers)) with
                    | None -> ()
                    | Some thread ->

                    match sendNamed "write" count -1 thread sender system with
                    | Answers ("all", after) -> system <- after
                    | Sleeps after ->
                        system <- after

                        writers <-
                            Map.add
                                thread
                                {
                                    Count = count
                                    GivesUp = deadlineNow ()
                                    WokenBy = None
                                }
                                writers
                    | other -> failwith $"%s{where ()}: %A{other}"
                | SendOp.Read count -> system <- drain count peer system
                | SendOp.Signal index ->
                    match pick index (fun _ -> true) with
                    | None -> ()
                    | Some thread ->
                        system <- signal thread system
                        signalled <- Set.add thread signalled
                | SendOp.Advance milliseconds ->
                    system <- UnixSystem.advanceClock (int64 milliseconds * 1_000_000L) system
                    now <- now + milliseconds
                | SendOp.SetTimeout milliseconds ->
                    system <- SocketTimeouts.setSend milliseconds sender system
                    timeout <- milliseconds
                | SendOp.Wake ->
                    let writerEnd, transfer = transferNow ()

                    let passed (w : Writer) =
                        w.GivesUp |> Option.exists (fun deadline -> now >= deadline)

                    let otherwise (thread : int) =
                        let park = parkOf thread

                        Set.contains thread signalled
                        || TcpTransfer.writeResumes writerEnd (park.Count - park.Written) transfer

                    let expected =
                        writers
                        |> Map.toList
                        |> List.filter (fun (thread, w) -> w.WokenBy.IsNone && (passed w || otherwise thread))
                        |> List.map (fun (thread, w) -> thread, (passed w, otherwise thread))

                    let woken, after = Lone.wake system

                    woken
                    |> List.map fst
                    |> Set.ofList
                    |> shouldEqual (expected |> List.map fst |> Set.ofList)

                    system <- after

                    for thread, by in expected do
                        writers <-
                            Map.add
                                thread
                                { writers.[thread] with
                                    WokenBy = Some by
                                }
                                writers
                | SendOp.Finish index ->
                    match pick index (fun w -> w.WokenBy.IsSome) with
                    | None -> ()
                    | Some thread ->

                    let writer = writers.[thread]
                    let byDeadline, byOther = writer.WokenBy.Value
                    let written = (parkOf thread).Written

                    let passed = writer.GivesUp |> Option.exists (fun deadline -> now >= deadline)

                    // `None` where the room decides.
                    let ended =
                        let signalIsPending = Set.contains thread signalled

                        if (if linux then passed else byDeadline) then
                            Some SendEnd.Deadline
                        elif signalIsPending then
                            Some SendEnd.Signal
                        else
                            None

                    let expected =
                        match ended with
                        | None -> "all"
                        | Some _ when written > 0 -> "part"
                        | Some SendEnd.Deadline -> "EAGAIN"
                        | Some SendEnd.Signal -> "EINTR"

                    if not linux && byDeadline && byOther then
                        match UnixWait.tryFinish (Callers.thread thread system) system with
                        | Error (FinishRefusal.Write (WriteRefusal.Interruption SyscallInterruptionRefusal.DeadlineBesideWake)) ->
                            label "refused, the deadline beside something else"
                        | _ -> failwith $"%s{where ()}: finished a write whose first waker is not known"
                    else

                    match finishOf (int64 writer.Count) thread system with
                    | Answers (answer, after) ->
                        answer |> shouldEqual expected

                        if ended = Some SendEnd.Deadline then
                            label (
                                if written > 0 then
                                    "gives up with some taken"
                                else
                                    "gives up with none taken"
                            )

                            if Set.contains thread signalled then
                                label "gives up beside a signal"

                        elif ended.IsNone && passed then
                            label "completes after its deadline"

                        ends thread after

                        // Linux leaves the socket marked out of space, unless
                        // the write had taken nothing and no byte was left for
                        // the peer to acknowledge.
                        if linux && ended = Some SendEnd.Deadline then
                            match transferNow () with
                            | writerEnd,
                              ({
                                   Rules = TcpTransferRules.Linux armed
                               } as transfer) ->
                                let unacknowledged =
                                    (match writerEnd with
                                     | ConnectionEnd.Client -> TcpTransfer.towards ConnectionEnd.Server transfer
                                     | ConnectionEnd.Server -> TcpTransfer.towards ConnectionEnd.Client transfer)
                                        .Sending
                                    |> ByteQueue.length

                                Set.contains writerEnd armed |> shouldEqual (written > 0 || unacknowledged > 0)
                            | _ -> failwith "a Linux transfer has Linux's rules"

                    | Interrupted (_, after) ->
                        expected |> shouldEqual "EINTR"

                        match Interruptions.handled (Callers.thread thread after) after with
                        | Ok (call, after) ->
                            let restarts = restart && not (linux && writer.GivesUp.IsSome)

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
                        ended |> shouldEqual None
                        system <- after

                        let deadline = if linux then writer.GivesUp else deadlineNow ()

                        if (parkOf thread).Written > written then
                            if deadline <> writer.GivesUp then
                                label "takes some and sleeps with a new deadline"
                            elif deadline.IsSome then
                                label "takes some and sleeps with its deadline"

                        writers <-
                            Map.add
                                thread
                                { writer with
                                    GivesUp = deadline
                                    WokenBy = None
                                }
                                writers

                UnixSystem.checkInvariants system |> shouldEqual []

                UnixWait.deadlines system
                |> List.sort
                |> shouldEqual (
                    writers
                    |> Map.toList
                    |> List.choose (fun (_, w) -> if w.WokenBy.IsSome then None else w.GivesUp)
                    |> List.map (fun deadline -> int64 deadline * 1_000_000L)
                    |> List.sort
                )

        let gen =
            gen {
                let! flavour = Gen.elements flavours
                let! restart = ArbMap.defaults |> ArbMap.generate<bool>
                let! timeout = Gen.elements [ 0 ; 10 ; 20 ]
                let! full = Gen.elements [ true ; false ]
                let! length = Gen.choose (0, 40)
                let! ops = Gen.listOfLength length sendOpGen

                let opening =
                    if full then
                        [ SendOp.SetTimeout timeout ; SendOp.Write 2_000_000 ; SendOp.Write 5_000 ]
                    else
                        [ SendOp.SetTimeout timeout ]

                return flavour, restart, opening @ ops
            }

        let coverage =
            CoverageSample.check (Config.QuickThrowOnFailure.WithMaxTest 400) (Arb.fromGen gen) property

        let required =
            [
                for flavour in flavours do
                    yield $"%O{flavour}: gives up with some taken"
                    yield $"%O{flavour}: gives up with none taken"
                    yield $"%O{flavour}: gives up beside a signal"

                yield "Linux: EINTR in spite of SA_RESTART"
                yield "Linux: takes some and sleeps with its deadline"
                yield "Darwin: takes some and sleeps with a new deadline"
                yield "Darwin: completes after its deadline"
                yield "Darwin: refused, the deadline beside something else"
            ]

        match required |> List.filter (fun label -> coverage.Count label = 0) with
        | [] -> ()
        | missing -> failwith $"the property never reached %A{missing}; it reached %A{coverage.Reached |> List.sort}"

    /// A timeout that ends past the last instant the clock can represent never
    /// passes, and a Linux call with one is still a call with a timeout, which a
    /// signal ends under `SA_RESTART`.
    [<TestCaseSource(nameof flavours)>]
    let ``a timeout past the end of the clock never passes`` (flavour : SimulatedUnixFlavour) : unit =
        for call in [ "recv" ; "accept" ; "write" ] do
            for left in [ 0L ; 1L ; 999_999_999L ; 1_000_000_000L ] do
                let system = systemOn flavour |> installed true

                let fd, system =
                    match call with
                    | "accept" -> KeventWorld.listenerAt port system
                    | "write" ->
                        let sender, _, _, system = senderOf flavour true 0
                        sender, installed true system
                    | _ ->
                        let receiver, _, system = udpPair system
                        receiver, system

                let system =
                    SocketTimeouts.setReceive 1000 fd system
                    |> SocketTimeouts.setSend 1000 fd
                    |> fun system ->
                        UnixSystem.advanceClock (Int64.MaxValue - left - UnixSystem.nanosecondsSinceBoot system) system

                let made =
                    if call = "write" then
                        sendNamed "write" 4096 -1 1 fd
                    else
                        callNamed call 1 fd

                match made system with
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

                    match finishOf 4096L 1 system with
                    | Interrupted (_, system) ->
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
