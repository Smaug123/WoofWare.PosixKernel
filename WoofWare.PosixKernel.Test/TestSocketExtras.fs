namespace WoofWare.PosixKernel.Test

open System
open System.Collections.Immutable
open System.IO
open System.Reflection
open FsUnitTyped
open NUnit.Framework
open WoofWare.PosixKernel

/// `ioctl(SIOCATMARK)`, and Linux's `getsockopt(TCP_FASTOPEN)` and
/// `recvmsg(MSG_ERRQUEUE)`: the rows `docs/probes/socket-extras` measured,
/// replayed.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestSocketExtras =

    type private World = UnixSystem<int, string, unit>

    let private linux = SimulatedUnixPlatform.linuxArm64
    let private darwin = SimulatedUnixPlatform.macOsArm64

    /// The recording, each line split at its tabs.
    let private recorded (platform : SimulatedUnixPlatform) : string list list =
        let name =
            match SimulatedUnixPlatform.flavour platform with
            | SimulatedUnixFlavour.Linux -> "linux"
            | SimulatedUnixFlavour.Darwin -> "darwin"

        use stream =
            Assembly.GetExecutingAssembly().GetManifestResourceStream
                $"WoofWare.PosixKernel.Test.socket-extras.%s{name}.txt"

        use reader = new StreamReader (stream)

        reader.ReadToEnd().Split ('\n', StringSplitOptions.RemoveEmptyEntries)
        |> Array.map (fun line -> line.Split '\t' |> Array.toList)
        |> Array.toList

    /// The two fields after the tag of each row tagged `tag`.
    let private rows (tag : string) (platform : SimulatedUnixPlatform) : (string * string) list =
        recorded platform
        |> List.choose (fun fields ->
            match fields with
            | [ found ; what ; seen ] when found = tag -> Some (what, seen)
            | _ -> None
        )

    /// The number Linux's header line gives `name`.
    let private number (name : string) : int =
        recorded linux
        |> List.pick (fun fields ->
            match fields with
            | [ "#" ; numbers ] ->
                numbers.Split ' '
                |> Array.pick (fun pair ->
                    match pair.Split '=' with
                    | [| found ; value |] when found = name -> Some (Convert.ToInt32 (value, 16))
                    | _ -> None
                )
                |> Some
            | _ -> None
        )

    let private fresh (platform : SimulatedUnixPlatform) : World =
        UnixSystem.initial platform
        |> Launched.boot UnixSystem.pipedStandardStreams 0 (CpuId 0)

    let private port : uint16 = 5000us

    let private completed (what : string) (answer : SyscallAnswer * World) : World =
        match answer with
        | SyscallAnswer.Completed _, system -> system
        | other, _ -> failwith $"%s{what}: %A{other}"

    let private shutdown (fd : int) (how : int) (system : World) : World =
        match UnixConnection.tryShutdown (Callers.leader system) fd how system with
        | Ok (ShutdownAnswer.Shut, system) -> system
        | other -> failwith $"shutdown: %A{other}"

    let private write (fd : int) (bytes : byte list) (system : World) : World =
        let call =
            Syscall.Send (fd, CopiedArgument.Readable ((), ImmutableArray.CreateRange bytes), uint64 bytes.Length, 0)

        match UnixSystem.tryStep (Callers.leader system) call system with
        | Ok (SteppedCall.Send (ProcessFate.Continues (WriteOutcome.Returns (WriteAnswer.Completed _), system))) ->
            system
        | other -> failwith $"send: %A{other}"

    /// The descriptor in the state `what` names, or `None` for one this kernel
    /// makes none of: an IPv6 connection, a FIFO, a connected Unix-domain socket, a
    /// Darwin device, or a file opened with `O_PATH`.
    let private stateOf (what : string) (system : World) : (int * World) option =
        let socket (domain : SocketDomain) (kind : SocketKind) (system : World) : int * World =
            NewSocket.create domain kind SocketProtocol.Default system

        let connection (system : World) : int * int * World =
            let listener, system = KeventWorld.listenerAt port system
            let client, system = KeventWorld.stream false system

            let system =
                KeventWorld.connectAs (Callers.leader system) client port system
                |> completed "connect"

            let accepted, system = KeventWorld.acceptAs (Callers.leader system) listener system
            client, accepted, system

        match what with
        | "tcp4 unbound" -> Some (socket SocketDomain.Inet SocketKind.Stream system)
        | "tcp6 unbound" -> Some (socket SocketDomain.Inet6 SocketKind.Stream system)
        | "tcp4 bound" ->
            let fd, system = socket SocketDomain.Inet SocketKind.Stream system
            Some (fd, KeventWorld.bind fd port system)
        | "tcp4 listening" -> Some (KeventWorld.listenerAt port system)
        | "tcp4 connected" ->
            let client, _, system = connection system
            Some (client, system)
        | "tcp4 accepted" ->
            let _, accepted, system = connection system
            Some (accepted, system)
        | "tcp4 data waiting" ->
            let client, accepted, system = connection system
            Some (client, write accepted [ 97uy ; 98uy ; 99uy ] system)
        | "tcp4 peer shut down writing" ->
            let client, accepted, system = connection system
            Some (client, shutdown accepted 1 system)
        | "tcp4 own write side shut down" ->
            let _, accepted, system = connection system
            Some (accepted, shutdown accepted 1 system)
        | "tcp4 both ends shut down" ->
            let client, accepted, system = connection system
            Some (client, system |> shutdown accepted 2 |> shutdown client 1)
        | "tcp4 reset by peer" ->
            // Closed with a byte unread, which resets on both flavours.
            let client, accepted, system = connection system
            Some (client, system |> write client [ 97uy ] |> KeventWorld.close accepted)
        | "tcp4 refused" ->
            let fd, system = socket SocketDomain.Inet SocketKind.Stream system

            match KeventWorld.connectAs (Callers.leader system) fd port system with
            | SyscallAnswer.Failed UnixError.ECONNREFUSED, system -> Some (fd, system)
            | other, _ -> failwith $"connect: %A{other}"
        | "udp4 unbound" -> Some (socket SocketDomain.Inet SocketKind.Datagram system)
        | "udp6 unbound" -> Some (socket SocketDomain.Inet6 SocketKind.Datagram system)
        | "udp4 bound, a datagram waiting"
        | "udp4 connected"
        | "udp4 an error pending" ->
            let bound, system = socket SocketDomain.Inet SocketKind.Datagram system
            let system = KeventWorld.bind bound port system
            let sender, system = socket SocketDomain.Inet SocketKind.Datagram system

            let system =
                KeventWorld.connectAs (Callers.leader system) sender port system
                |> completed "connect"


            match what with
            | "udp4 connected" -> Some (sender, system)
            | "udp4 bound, a datagram waiting" -> Some (bound, write sender [ 97uy ] system)
            | _ -> Some (sender, system |> KeventWorld.close bound |> write sender [ 97uy ])
        | "unix stream unconnected" -> Some (socket SocketDomain.Unix SocketKind.Stream system)
        | "unix datagram unconnected" -> Some (socket SocketDomain.Unix SocketKind.Datagram system)
        | "pipe read end" -> EveryDescriptor.tryMake "pipe-read" system
        | "pipe write end" -> EveryDescriptor.tryMake "pipe-write" system
        | "directory" -> EveryDescriptor.tryMake "root" system
        | "/dev/null" -> EveryDescriptor.tryMake "dev-null-rdwr" system
        | "/dev/urandom" -> EveryDescriptor.tryMake "dev-urandom-rdonly" system
        | "epoll"
        | "kqueue"
        | "inotify" -> EveryDescriptor.tryMake what system
        | "regular file" ->
            let create = OpenFlagWords.bitOf (UnixSystem.platform system) OpenFlagBit.Create

            Some (FcntlWorld.openRaw (create ||| 2) "/file" system)
        | "closed descriptor" -> EveryDescriptor.tryMake "closed" system
        | "unix stream pair"
        | "unix datagram pair"
        | "fifo"
        | "O_PATH" -> None
        | other when
            other.StartsWith ("tcp6 ", StringComparison.Ordinal)
            || other.StartsWith ("udp6 ", StringComparison.Ordinal)
            ->
            None
        | other -> failwith $"unknown state %s{other}"

    /// Replays each of `rows`, and answers how many it could not.
    let private replay
        (platform : SimulatedUnixPlatform)
        (rows : (string * string) list)
        (answer : string -> int -> World -> string)
        : int
        =
        let mutable unmade = 0

        for what, seen in rows do
            let state = what.Replace (", to address 8", "")

            match stateOf state (fresh platform) with
            | None -> unmade <- unmade + 1
            | Some (fd, system) -> (what, answer what fd system) |> shouldEqual (what, seen)

        unmade

    [<Test>]
    let ``the out-of-band mark is as measured for every descriptor`` () : unit =
        let answer (what : string) (fd : int) (system : World) : string =
            let missing = what.EndsWith (", to address 8", StringComparison.Ordinal)

            let destination =
                if missing then
                    UserBuffer.Unmapped 8UL
                else
                    UserBuffer.Mapped ()

            match UnixDescriptor.tryOutOfBandMark (Callers.leader system) fd destination system with
            | Ok (OutOfBandMarkAnswer.Reported mark) -> $"rv=0 - mark=%d{mark}"
            | Ok (OutOfBandMarkAnswer.Failed error) when missing -> $"rv=-1 %O{error}"
            | Ok (OutOfBandMarkAnswer.Failed error) -> $"rv=-1 %O{error} mark=0x55"
            | Error refusal -> failwith $"%s{what}: %A{refusal}"

        // Refused on Linux: a socket that is not a TCP one, and an epoll instance.
        let refused (what : string) =
            [ "udp" ; "unix " ; "epoll" ]
            |> List.exists (fun prefix -> what.StartsWith (prefix, StringComparison.Ordinal))

        let unanswered, linuxRows = rows "A" linux |> List.partition (fst >> refused)
        unanswered.Length |> shouldEqual (2 * (8 + 4 + 1))

        for what, _ in unanswered do
            match stateOf (what.Replace (", to address 8", "")) (fresh linux) with
            | None -> ()
            | Some (fd, system) ->

            for destination in [ UserBuffer.Mapped () ; UserBuffer.Unmapped 8UL ] do
                match UnixDescriptor.tryOutOfBandMark (Callers.leader system) fd destination system with
                | Error (OutOfBandMarkRefusal.LinuxSocketNotTcp _) when not (what.StartsWith "epoll") -> ()
                | Error (OutOfBandMarkRefusal.LinuxEpoll _) when what.StartsWith "epoll" -> ()
                | other -> failwith $"%s{what}: %A{other}"

        // Ten states of an IPv6 TCP socket, a FIFO, and a descriptor opened with
        // O_PATH, or three states of an IPv6 UDP one, a pair of connected
        // Unix-domain sockets and two devices, each to both destinations.
        replay linux linuxRows answer |> shouldEqual (2 * (10 + 1 + 1))

        replay darwin (rows "A" darwin) answer |> shouldEqual (2 * (10 + 3 + 1 + 2 + 2))

    /// A buffer the client has not described is refused where the call reaches it,
    /// and only there.
    [<Test>]
    let ``the out-of-band mark is refused for an unknown destination of a socket`` () : unit =
        for platform in [ linux ; darwin ] do
            for buffer, refusal in
                [
                    UserBuffer.Opaque, BufferRefusal.OpaqueAtTransfer
                    UserBuffer.Addressless, BufferRefusal.AddresslessAtTransfer
                ] do
                let everySocket =
                    SimulatedUnixPlatform.flavour platform = SimulatedUnixFlavour.Darwin

                let ask (what : string) =
                    match stateOf what (fresh platform) with
                    | Some (fd, system) -> UnixDescriptor.tryOutOfBandMark (Callers.leader system) fd buffer system
                    | None -> failwith what

                let refusal = OutOfBandMarkRefusal.Buffer refusal
                ask "tcp4 unbound" |> shouldEqual (Error refusal)

                if everySocket then
                    ask "udp4 unbound" |> shouldEqual (Error refusal)


                ask "pipe read end"
                |> shouldEqual (Ok (OutOfBandMarkAnswer.Failed UnixError.ENOTTY))

                ask "closed descriptor"
                |> shouldEqual (Ok (OutOfBandMarkAnswer.Failed UnixError.EBADF))

    let private getFastOpen
        (fd : int)
        (value : UserBuffer<unit>)
        (length : UserBuffer<unit>)
        (declared : uint32)
        (system : World)
        : GetSockOptAnswer
        =
        match SockOptCalls.get fd (number "IPPROTO_TCP") (number "TCP_FASTOPEN") value length declared system with
        | Ok (answer, _) -> answer
        | Error refusal -> failwith (SocketOptionRefusal.describe refusal)

    [<Test>]
    let ``TCP_FASTOPEN reads as measured, on every socket and at every length`` () : unit =
        let answer (_ : string) (fd : int) (system : World) : string =
            match getFastOpen fd (UserBuffer.Mapped ()) (UserBuffer.Mapped ()) 4u system with
            | GetSockOptAnswer.Reported (GetSockOptStores.LengthThenValue bytes) ->
                $"rv=0 - value=%d{BitConverter.ToInt32 (bytes.AsSpan ())} length=%d{bytes.Length}"
            // Both cells keep what the probe put there.
            | GetSockOptAnswer.Failed (error, None) -> $"rv=-1 %O{error} value=1 length=4"
            | other -> failwith $"%A{other}"

        replay linux (rows "F" linux) answer |> shouldEqual (10 + 3 + 1 + 1 + 2)

        let fd, system = stateOf "tcp4 unbound" (fresh linux) |> Option.get
        let lengths = rows "F!" linux
        lengths.Length |> shouldEqual 11

        for what, seen in lengths do
            let actual =
                match what with
                | "value at address 8" ->
                    match getFastOpen fd (UserBuffer.Unmapped 8UL) (UserBuffer.Mapped ()) 8u system with
                    | GetSockOptAnswer.Failed (error, stored) ->
                        $"rv=-1 %O{error} cell=0x%x{Option.defaultValue 8u stored}"
                    | other -> failwith $"%A{other}"
                | "cell at address 8" ->
                    match getFastOpen fd (UserBuffer.Mapped ()) (UserBuffer.Unmapped 8UL) 4u system with
                    | GetSockOptAnswer.Failed (error, None) -> $"rv=-1 %O{error} value=0x55"
                    | other -> failwith $"%A{other}"
                | _ ->

                let overlapped = what.StartsWith ("overlapped, ", StringComparison.Ordinal)
                let given = what.Substring (what.LastIndexOf ' ' + 1)

                let declared = if given = "0" then 0u else Convert.ToUInt32 (given, 16)

                let value = Array.create 8 0xaauy
                let cell = if overlapped then value else Array.zeroCreate 4
                BitConverter.TryWriteBytes (cell.AsSpan (), declared) |> shouldEqual true

                let result =
                    match getFastOpen fd (UserBuffer.Mapped ()) (UserBuffer.Mapped ()) declared system with
                    | GetSockOptAnswer.Reported (GetSockOptStores.LengthThenValue bytes) ->
                        BitConverter.TryWriteBytes (cell.AsSpan (), uint32 bytes.Length)
                        |> shouldEqual true

                        bytes.CopyTo value
                        "rv=0 -"
                    | GetSockOptAnswer.Failed (error, None) -> $"rv=-1 %O{error}"
                    | other -> failwith $"%A{other}"

                let cell = BitConverter.ToUInt32 (cell, 0)
                let cell = if cell = 0u then "0" else $"0x%x{cell}"
                $"%s{result} cell=%s{cell} value=%s{Convert.ToHexStringLower value}"

            (what, actual) |> shouldEqual (what, seen)

    [<Test>]
    let ``TCP_FASTOPEN is refused where its answer is not modelled`` () : unit =
        let level, name = number "IPPROTO_TCP", number "TCP_FASTOPEN"

        for platform, name in [ linux, name ; darwin, name ; darwin, 0x105 ] do
            let fd, system = stateOf "tcp4 unbound" (fresh platform) |> Option.get

            let set =
                SockOptCalls.set
                    fd
                    level
                    name
                    (UserBuffer.Mapped ())
                    4u
                    (fun _ -> ImmutableArray.Create<byte> (1uy, 0uy, 0uy, 0uy))
                    system

            match set with
            | Error (SocketOptionRefusal.UnmodelledOption _) -> ()
            | other -> failwith $"%O{platform}: %A{other}"

            if platform = darwin then
                match SockOptCalls.get fd level name (UserBuffer.Mapped ()) (UserBuffer.Mapped ()) 4u system with
                | Error (SocketOptionRefusal.UnmodelledOption _) -> ()
                | other -> failwith $"%O{platform}: %A{other}"

    let private header : MessageHeader<unit> =
        {
            MessageName = UserBuffer.Mapped ()
            MessageNameLength = 128u
            MessageVectors = UserBuffer.Mapped ()
            MessageVectorCount = 1UL
            MessageControl = UserBuffer.Mapped ()
            MessageControlLength = 144UL
        }

    let private vector : IoVector<unit> =
        {
            VectorBase = UserBuffer.Mapped ()
            VectorLength = 8UL
        }

    /// A `recvmsg` to its answer, given what its process's memory holds.
    let private recvmsg
        (fd : int)
        (message : UserBuffer<unit>)
        (header : MessageHeader<unit>)
        (vectors : IoVector<unit> list)
        (flags : int)
        (system : World)
        : Result<RecvMsgOutcome<unit> * World, ReceiveRefusal>
        =
        match UnixReadWrite.tryRecvMsg (Callers.leader system) fd message flags system with
        | Error refusal -> Error refusal
        | Ok (CallProgress.Answered answered) -> Ok answered
        | Ok (CallProgress.NeedsCopyIn paused) ->

        match UnixReadWrite.tryRecvMsgWithHeader header paused with
        | Error refusal -> Error refusal
        | Ok (CallProgress.Answered answered) -> Ok answered
        | Ok (CallProgress.NeedsCopyIn (RecvMsgCopy.NameLength _)) -> failwith "the call received something"
        | Ok (CallProgress.NeedsCopyIn (RecvMsgCopy.Vectors paused)) ->

        match UnixReadWrite.tryRecvMsgWithVectors (ImmutableArray.CreateRange vectors) paused with
        | Error refusal -> Error refusal
        | Ok (CallProgress.Answered answered) -> Ok answered
        | Ok (CallProgress.NeedsCopyIn _) -> failwith "the call received something"

    let private failure (outcome : Result<RecvMsgOutcome<unit> * World, ReceiveRefusal>) : UnixError * World =
        match outcome with
        | Ok (RecvMsgOutcome.Answered (RecvMsgAnswer.Failed error), system) -> error, system
        | other -> failwith $"%A{other}"

    [<Test>]
    let ``the error queue is empty as measured, and its reading takes nothing`` () : unit =
        let flags = number "MSG_DONTWAIT" ||| number "MSG_ERRQUEUE"

        let answer (what : string) (fd : int) (system : World) : string =
            let error, after =
                recvmsg fd (UserBuffer.Mapped ()) header [ vector ] flags system |> failure

            after |> shouldEqual system

            // A failed call writes nothing to its header.
            $"rv=-1 %O{error} namelen=128 controllen=144 flags=0x55 name untouched control untouched"

        let calls, afterwards =
            rows "Q" linux
            |> List.partition (fun (_, seen) -> seen.StartsWith ("rv=", StringComparison.Ordinal))

        // The kernel refuses a Unix-domain socket.
        let unix, calls =
            calls
            |> List.partition (fun (what, _) -> what.StartsWith ("unix ", StringComparison.Ordinal))

        replay linux calls answer |> shouldEqual (10 + 3 + 1 + 1)
        unix.Length |> shouldEqual 4

        for what in [ "unix stream unconnected" ; "unix datagram unconnected" ] do
            unix |> List.map fst |> List.contains what |> shouldEqual true
            let fd, system = stateOf what (fresh linux) |> Option.get

            match recvmsg fd (UserBuffer.Mapped ()) header [ vector ] flags system with
            | Error (ReceiveRefusal.UnmodelledReceiveMessage _) -> ()
            | other -> failwith $"%s{what}: %A{other}"

        // And `SO_ERROR` then is what it was.
        afterwards.Length |> shouldEqual (calls.Length + unix.Length)

        let afterwards =
            afterwards
            |> List.filter (fun (what, _) -> not (what.StartsWith ("unix ", StringComparison.Ordinal)))

        replay
            linux
            afterwards
            (fun _ fd system ->
                let _, system =
                    recvmsg fd (UserBuffer.Mapped ()) header [ vector ] flags system |> failure

                let platform = UnixSystem.platform system

                match
                    SockOptCalls.get
                        fd
                        (SimulatedUnixPlatform.socketOptionLevel platform)
                        (SimulatedUnixPlatform.socketErrorOption platform)
                        (UserBuffer.Mapped ())
                        (UserBuffer.Mapped ())
                        4u
                        system
                with
                | Ok (GetSockOptAnswer.Reported (GetSockOptStores.ValueThenLength bytes), _) ->
                    match BitConverter.ToInt32 (bytes.AsSpan ()) with
                    | 0 -> "SO_ERROR then: -"
                    | raw ->
                        match UnixError.ofRawErrnoUnder RawErrnoNumbering.Linux raw with
                        | Some error -> $"SO_ERROR then: %O{error}"
                        | None -> failwith $"errno %d{raw}"
                | Ok (GetSockOptAnswer.Failed (error, None), _) -> $"SO_ERROR then: %O{error}"
                | other -> failwith $"%A{other}"
            )
        |> shouldEqual (10 + 3 + 1 + 1)

    [<Test>]
    let ``a malformed read of the error queue fails as measured`` () : unit =
        let variations = rows "Q!" linux
        variations.Length |> shouldEqual (2 * 14)
        let plain = number "MSG_DONTWAIT" ||| number "MSG_ERRQUEUE"
        let real = UserBuffer.Mapped ()
        let wild = UserBuffer.Unmapped 8UL

        let header =
            { header with
                MessageName = UserBuffer.Unmapped 0UL
                MessageNameLength = 0u
                MessageControl = UserBuffer.Unmapped 0UL
                MessageControlLength = 0UL
            }

        for what, seen in variations do
            let state, change =
                match what.Split (", ", 2) with
                | [| "udp" ; change |] -> "udp4 unbound", change
                | [| "tcp" ; change |] -> "tcp4 data waiting", change
                | _ -> failwith what

            let fd, system = stateOf state (fresh linux) |> Option.get

            let with' (flag : MessageFlag) : int =
                plain ||| (MessageFlag.number SimulatedUnixFlavour.Linux flag |> Option.get)

            let message, header, vectors, flags =
                match change with
                | "nothing wrong" -> real, header, [ vector ], plain
                | "without MSG_DONTWAIT" -> real, header, [ vector ], number "MSG_ERRQUEUE"
                | "with MSG_PEEK" -> real, header, [ vector ], with' MessageFlag.Peek
                | "with MSG_TRUNC" -> real, header, [ vector ], with' MessageFlag.Truncate
                | "with MSG_NOSIGNAL" -> real, header, [ vector ], with' MessageFlag.NoSignal
                | "with MSG_RST" -> real, header, [ vector ], with' MessageFlag.Reset
                | "a null header" -> UserBuffer.Unmapped 0UL, header, [ vector ], plain
                | "no iovecs" ->
                    real,
                    { header with
                        MessageVectors = UserBuffer.Unmapped 0UL
                        MessageVectorCount = 0UL
                    },
                    [],
                    plain
                | "iovecs at address 8" ->
                    real,
                    { header with
                        MessageVectors = wild
                    },
                    [ vector ],
                    plain
                | "1025 iovecs" ->
                    real,
                    { header with
                        MessageVectorCount = 1025UL
                    },
                    List.replicate 1025 vector,
                    plain
                | "a buffer at address 8" ->
                    real,
                    header,
                    [
                        { vector with
                            VectorBase = wild
                        }
                    ],
                    plain
                | "an iovec of length -1" ->
                    real,
                    header,
                    [
                        { vector with
                            VectorLength = UInt64.MaxValue
                        }
                    ],
                    plain
                | "a name of length -1" ->
                    real,
                    { header with
                        MessageName = real
                        MessageNameLength = UInt32.MaxValue
                    },
                    [ vector ],
                    plain
                | "a name at address 8" ->
                    real,
                    { header with
                        MessageName = wild
                        MessageNameLength = 16u
                    },
                    [ vector ],
                    plain
                | other -> failwith $"unknown variation %s{other}"

            let error, _ = recvmsg fd message header vectors flags system |> failure
            (what, $"rv=-1 %O{error}") |> shouldEqual (what, seen)

    /// The flag is `recvmsg`'s alone, and Linux's.
    [<Test>]
    let ``MSG_ERRQUEUE is refused for recv, for recvfrom and on Darwin`` () : unit =
        let flags = number "MSG_ERRQUEUE"
        let fd, system = stateOf "udp4 unbound" (fresh linux) |> Option.get

        let refused (outcome : Result<'a, ReceiveRefusal>) : unit =
            match outcome with
            | Error (ReceiveRefusal.UnmodelledFlags [ _ ]) -> ()
            | other -> failwith $"%A{other}"

        UnixReadWrite.tryRecv (Callers.leader system) fd (UserBuffer.Mapped ()) 8UL flags system
        |> refused

        UnixReadWrite.tryRecvFrom
            (Callers.leader system)
            fd
            (UserBuffer.Mapped ())
            8UL
            flags
            (UserBuffer.Unmapped 0UL)
            (UserBuffer.Unmapped 0UL)
            system
        |> refused

        let fd, system = stateOf "udp4 unbound" (fresh darwin) |> Option.get
        recvmsg fd (UserBuffer.Mapped ()) header [ vector ] flags system |> refused
