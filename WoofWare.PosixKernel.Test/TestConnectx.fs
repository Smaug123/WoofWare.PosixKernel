namespace WoofWare.PosixKernel.Test

open System
open System.Collections.Immutable
open System.IO
open System.Reflection
open System.Text.RegularExpressions
open FsUnitTyped
open NUnit.Framework
open WoofWare.PosixKernel

/// Darwin's `connectx(2)`: the rows `docs/probes/connectx` measured, replayed.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestConnectx =

    type private World = UnixSystem<int, string, unit>

    /// Each row tagged `tag`: what it did, and what it saw.
    let private rows (tag : string) : (string * string) list =
        use stream =
            Assembly.GetExecutingAssembly().GetManifestResourceStream "WoofWare.PosixKernel.Test.connectx.txt"

        use reader = new StreamReader (stream)

        reader.ReadToEnd().Split ('\n', StringSplitOptions.RemoveEmptyEntries)
        |> Array.map (fun line -> line.TrimEnd('\r').Split '\t' |> Array.toList)
        |> Array.choose (fun fields ->
            match fields with
            | [ found ; what ; seen ] when found = tag -> Some (what, seen)
            | _ -> None
        )
        |> Array.toList

    let private port : uint16 = 5000us
    let private closedPort : uint16 = 6000us

    let private payload (count : int) : byte[] =
        Array.init count (fun i -> byte (i % 251))

    let private sockaddr (dualMode : bool) (port : uint16) (system : World) : ImmutableArray<byte> =
        let platform = UnixSystem.platform system
        let to' = KeventWorld.loopback port

        if dualMode then
            {
                Address = Ipv6Address.v4Mapped to'.Address
                Port = port
                FlowInfo = 0u
                ScopeId = 0u
            }
            |> SimulatedUnixPlatform.encodeInternetV6Sockaddr platform
            |> ImmutableArray.CreateRange
        else
            CopyIn.inet platform to' |> Seq.truncate 16 |> ImmutableArray.CreateRange

    /// A `connectx` of `fd` to `address` with `data` in iovecs of these many bytes.
    let private connectx
        (fd : int)
        (address : ImmutableArray<byte>)
        (flags : uint32)
        (lengths : int list)
        (system : World)
        : Result<ConnectxAnswer * World, ConnectxRefusal>
        =
        let vectors =
            lengths
            |> List.map (fun length ->
                {
                    VectorBase = UserBuffer.Mapped ()
                    VectorLength = uint64 length
                }
            )
            |> ImmutableArray.CreateRange

        let data = payload (List.sum lengths)

        UnixConnectx.tryConnectx
            (Callers.leader system)
            fd
            (UserBuffer.Mapped ())
            (uint32 address.Length)
            flags
            (if lengths.IsEmpty then
                 UserBuffer.Unmapped 0UL
             else
                 UserBuffer.Mapped ())
            (uint32 lengths.Length)
            (UserBuffer.Mapped ())
            system
        |> CallProgress.resumeWith (fun paused ->
            PausedConnectxArguments.vectorCount paused |> shouldEqual lengths.Length

            PausedConnectxArguments.addressRange paused
            |> shouldEqual
                {
                    FirstByte = 0
                    ByteCount = address.Length
                }

            UnixConnectx.tryConnectxWithArguments address vectors paused
            |> CallProgress.resumeWith (fun paused ->
                let starts = List.scan (+) 0 lengths

                PausedConnectxData.copyRanges paused
                |> Seq.mapi (fun index (_, range) ->
                    ImmutableArray.Create (data, starts.[index] + range.FirstByte, range.ByteCount)
                )
                |> ImmutableArray.CreateRange
                |> fun bytes -> UnixConnectx.tryConnectxWithBytes bytes paused
            )
        )

    let private refused (what : string) (refusal : ConnectxRefusal) : 'a =
        failwith $"%s{what}: %s{ConnectxRefusal.describe refusal}"

    /// `rv=`, the errno and `length=`, as the probe prints them: -7 is a length that
    /// nothing wrote.
    let private printed (answer : ConnectxAnswer) : string =
        let outcome =
            match answer.Outcome with
            | SyscallAnswer.Completed n -> $"rv=%d{n} -"
            | SyscallAnswer.Failed error -> $"rv=-1 %O{error}"

        let length =
            match answer.BytesTaken with
            | Some length -> int64 length
            | None -> -7L

        $"%s{outcome} length=%d{length}"

    /// `SO_ERROR`, taken.
    let private socketError (fd : int) (system : World) : string * World =
        match KeventWorld.readSocketError fd system with
        | GetSockOptAnswer.Reported (OptionValue.Copied (OptionValue.Int 0)), system -> "-", system
        | GetSockOptAnswer.Reported (OptionValue.Copied (OptionValue.Int 61)), system -> "ECONNREFUSED", system
        | other, _ -> failwith $"SO_ERROR: %A{other}"

    /// Whether `fd` has a port, as the probe prints it.
    let private portPrinted (fd : int) (system : World) : string =
        match FileDescriptorRegistry.tryFindTarget fd (Lone.fileDescriptors system) with
        | Some (OpenFileTarget.Socket socket) ->
            match (UnixMachineState.socket socket (Kernel.machine system)).Ipv4Binding with
            | Some binding when binding.Endpoint.Port <> 0us -> "has a port"
            | _ -> "no port"
        | other -> failwith $"%A{other}"

    /// The room in `fd`'s send buffer: what `EVFILT_WRITE` reports.
    let private roomIn (fd : int) (system : World) : int64 =
        match FileDescriptorRegistry.tryFindTarget fd (Lone.fileDescriptors system) with
        | Some (OpenFileTarget.Socket socketId) ->
            let machine = Kernel.machine system
            DarwinReadiness.sendBufferSpace (UnixMachineState.socket socketId machine) machine
        | other -> failwith $"%A{other}"

    /// Every byte the first connection queued at `listener` holds for its server,
    /// if there is one.
    let private arrived (listener : int) (system : World) : byte[] option =
        let readable =
            match FileDescriptorRegistry.tryFindTarget listener (Lone.fileDescriptors system) with
            | Some (OpenFileTarget.Socket socket) ->
                match (UnixMachineState.socket socket (Kernel.machine system)).Phase with
                | SocketPhase.Listening state -> not state.Queue.IsEmpty
                | other -> failwith $"%A{other}"
            | other -> failwith $"%A{other}"

        if not readable then
            None
        else

        let accepted, system = KeventWorld.accept listener system

        let _, system =
            UnixDescriptor.setNonBlocking (Callers.leader system) accepted true system

        let rec go (got : byte list list) (system : World) : byte[] =
            match ReadOutcomes.read accepted (UserBuffer.Mapped ()) 65536UL system with
            | Ok (ReadAnswer.Completed bytes, system) when bytes.Length > 0 ->
                go (List.ofSeq (CopyOutBytes.bytes bytes) :: got) system
            | Ok (ReadAnswer.Failed UnixError.EAGAIN, _) -> got |> List.rev |> List.concat |> Array.ofList
            | other -> failwith $"reading: %A{other}"

        Some (go [] system)

    let private agrees (what : string) (expected : string) (actual : string) : unit =
        if actual <> expected then
            failwith $"%s{what}: measured %s{expected}, got %s{actual}"

    [<Test>]
    let ``a call to a listener connects and sends as the probe's did`` () : unit =
        let mutable replayed = 0

        for what, expected in rows "C" do
            let m =
                Regex.Match (what, @"^connectx, (blocking|non-blocking), data (-?\d+), flags (\d)$")

            if m.Success then
                let listener, system = KeventWorld.listenerAt port KeventWorld.darwin
                let fd, system = KeventWorld.stream (m.Groups.[1].Value = "non-blocking") system
                let length = int m.Groups.[2].Value
                let flags = uint32 m.Groups.[3].Value
                let lengths = if length < 0 then [] else [ length ]

                match connectx fd (sockaddr false port system) flags lengths system with
                | Error (ConnectxRefusal.UnmodelledFlags found) when flags &&& 1u = 1u -> found |> shouldEqual flags
                | Error refusal -> refused what refusal
                | Ok (answer, after) ->
                    replayed <- replayed + 1
                    UnixSystem.checkInvariants after |> shouldEqual []
                    let error, after = socketError fd after

                    match arrived listener after with
                    | None -> failwith $"%s{what}: nothing arrived"
                    | Some bytes ->
                        // What arrives is the start of the data.
                        bytes |> shouldEqual (payload (max length 0) |> Array.truncate bytes.Length)

                        $"%s{printed answer} SO_ERROR=%s{error} connection=yes read=%d{bytes.Length}"
                        |> agrees what expected

        // Each of five lengths, two flags and two modes.
        replayed |> shouldEqual 20

    [<Test>]
    let ``a call on a socket in another state answers as the probe's did`` () : unit =
        let mutable replayed = 0

        for what, expected in rows "S" do
            let m =
                Regex.Match (what, @"^connectx, (.*), (blocking|non-blocking), (no data|data 3)$")

            if m.Success then
                let nonBlocking = m.Groups.[2].Value = "non-blocking"
                let lengths = if m.Groups.[3].Value = "data 3" then [ 3 ] else []
                let _, system = KeventWorld.listenerAt port KeventWorld.darwin
                let fd, system = KeventWorld.stream false system

                let connectedTo (system : World) : int * World =
                    let other, system = KeventWorld.listenerAt 5001us system

                    match KeventWorld.connect fd 5001us system with
                    | SyscallAnswer.Completed 0L, system -> KeventWorld.accept other system
                    | other, _ -> failwith $"connect: %A{other}"

                let mutable target = port

                let fd, system =
                    match m.Groups.[1].Value with
                    | "refused by the port" ->
                        target <- closedPort
                        fd, system
                    | "bound" -> fd, KeventWorld.bind fd 5002us system
                    | "already connected" -> fd, snd (connectedTo system)
                    | "connected, its peer closed" ->
                        let peer, system = connectedTo system
                        fd, KeventWorld.close peer system
                    | "listening" -> fd, system |> KeventWorld.bind fd 5002us |> KeventWorld.listen fd
                    | "refused before" -> fd, snd (KeventWorld.connect fd closedPort system)
                    | "udp"
                    | "udp connected" ->
                        NewSocket.create SocketDomain.Inet SocketKind.Datagram SocketProtocol.Udp system
                    | "unix stream" ->
                        NewSocket.create SocketDomain.Unix SocketKind.Stream SocketProtocol.Default system
                    | "a pipe" -> FcntlWorld.pipe 0 system |> fun ((r, _), system) -> r, system
                    | "closed" -> 900, system
                    // Any descriptor that is no socket.
                    | "a file" -> KeventWorld.kqueue system
                    | other -> failwith $"no state %s{other}"

                let system =
                    if nonBlocking && fd <> 900 && m.Groups.[1].Value <> "a file" then
                        UnixDescriptor.setNonBlocking (Callers.leader system) fd true system |> snd
                    else
                        system

                match connectx fd (sockaddr false target system) 0u lengths system with
                | Error (ConnectxRefusal.UnmodelledSocket _) when
                    m.Groups.[1].Value.StartsWith ("udp", StringComparison.Ordinal)
                    || m.Groups.[1].Value = "unix stream"
                    ->
                    ()
                | Error refusal -> refused what refusal
                | Ok (answer, after) ->
                    replayed <- replayed + 1
                    UnixSystem.checkInvariants after |> shouldEqual []

                    match answer.BytesTaken with
                    | None ->
                        expected.StartsWith (printed answer + " ", StringComparison.Ordinal)
                        |> shouldEqual true
                    | Some _ ->
                        let error, after = socketError fd after

                        $"%s{printed answer} then SO_ERROR=%s{error} %s{portPrinted fd after}"
                        |> agrees what expected

        // Nine states, two modes, with data and without.
        replayed |> shouldEqual 36

    [<Test>]
    let ``a dual-mode socket answers as an IPv4 one does, and a second call is EISCONN`` () : unit =
        let rows = rows "D"
        rows.Length |> shouldEqual 24
        let mutable midway = 0

        for what, expected in rows do
            let m =
                Regex.Match (
                    what,
                    @"^connectx, (IPv4|dual-mode), (blocking|non-blocking), (to a listener|refused by the port), data (-?\d+)$"
                )

            let dualMode = m.Groups.[1].Value = "dual-mode"
            let nonBlocking = m.Groups.[2].Value = "non-blocking"
            let length = int m.Groups.[4].Value
            let _, system = KeventWorld.listenerAt port KeventWorld.darwin

            let fd, system =
                NewSocket.create
                    (if dualMode then SocketDomain.Inet6 else SocketDomain.Inet)
                    SocketKind.Stream
                    SocketProtocol.Default
                    system

            let system =
                UnixDescriptor.setNonBlocking (Callers.leader system) fd nonBlocking system
                |> snd

            let target =
                if m.Groups.[3].Value = "to a listener" then
                    port
                else
                    closedPort

            let address = sockaddr dualMode target system

            match connectx fd address 2u (if length < 0 then [] else [ length ]) system with
            | Error (ConnectxRefusal.RefusedMidway 5000UL) ->
                midway <- midway + 1

                expected.StartsWith ("rv=-1 EPIPE length=0 ", StringComparison.Ordinal)
                |> shouldEqual true
            | Error refusal -> refused what refusal
            | Ok (answer, after) ->
                let flags =
                    match UnixDescriptor.tryFcntl (Callers.leader after) fd 3 0 after with
                    | Ok (SyscallAnswer.Completed flags, _) -> flags
                    | other -> failwith $"F_GETFL: %A{other}"

                let error, after = socketError fd after

                match connectx fd address 0u [] after with
                | Error refusal -> refused what refusal
                | Ok (again, _) ->
                    $"%s{printed answer} F_GETFL=0x%x{flags} SO_ERROR=%s{error}; again: %s{printed again}"
                    |> agrees what expected

        midway |> shouldEqual 2

    [<Test>]
    let ``how much of its data a call takes changes where the probe's did`` () : unit =
        let rows = rows "L"

        rows
        |> shouldEqual
            [
                "blocking, one iovec, from 1 bytes", "rv=0 - length=all"
                "blocking, iovecs of 100, from 1 bytes", "rv=0 - length=all"
                "non-blocking, one iovec, from 1 bytes", "rv=-1 EINPROGRESS length=all"
                "non-blocking, one iovec, from 2049 bytes", "rv=-1 EINPROGRESS length=2048"
                "non-blocking, iovecs of 100, from 1 bytes", "rv=-1 EINPROGRESS length=all"
                "non-blocking, iovecs of 100, from 2049 bytes", "rv=-1 EINPROGRESS length=2048"
                "blocking, dual-mode, one iovec, 146988 bytes", "rv=0 - length=all"
            ]

        for nonBlocking in [ false ; true ] do
            for total in [ 1 ; 99 ; 100 ; 101 ; 2047 ; 2048 ; 2049 ; 2100 ; 5000 ; 60000 ] do
                for lengths in
                    [
                        [ total ]
                        [ 0 ; total ; 0 ]
                        List.replicate (total / 100) 100 @ [ total % 100 ]
                    ] do
                    let listener, system = KeventWorld.listenerAt port KeventWorld.darwin
                    let fd, system = KeventWorld.stream nonBlocking system
                    let expected = if nonBlocking then min total 2048 else total

                    match connectx fd (sockaddr false port system) 0u lengths system with
                    | Error refusal -> refused $"%d{total} bytes" refusal
                    | Ok (answer, after) ->
                        answer.BytesTaken |> shouldEqual (Some (uint64 expected))

                        arrived listener after
                        |> shouldEqual (Some (Array.truncate expected (payload total)))

    [<Test>]
    let ``what the probe's wrong arguments did is refused, or answered alike`` () : unit =
        let answered = rows "E" |> Map.ofList
        let listener, system = KeventWorld.listenerAt port KeventWorld.darwin
        let fd, system = KeventWorld.stream false system
        let good = sockaddr false port system

        // What the call answered, and all it left behind, as the probe prints it.
        let left (listener : int) (answer : ConnectxAnswer) (after : World) : string =
            let connection, read =
                match arrived listener after with
                | None -> "no", -1
                | Some bytes -> "yes", bytes.Length

            let error, after = socketError fd after

            $"%s{printed answer} connection=%s{connection} read=%d{read} then SO_ERROR=%s{error} %s{portPrinted fd after}"

        for what, address, lengths in
            [
                "port 0", sockaddr false 0us system, [ 3 ]
                "two iovecs", good, [ 3 ; 4 ]
                "a NULL iovec array counted 1", good, []
            ] do
            match connectx fd address 0u lengths system with
            | Ok (answer, after) -> left listener answer after |> agrees what answered.["connectx, " + what]
            | Error refusal -> refused what refusal

        // An empty iovec's base can be anything.
        let vectors =
            ImmutableArray.Create (
                {
                    SentBase = CopiedArgument.Unmapped 0UL
                    SentLength = 0UL
                },
                {
                    SentBase = CopiedArgument.Readable ((), ImmutableArray.CreateRange (payload 3))
                    SentLength = 3UL
                }
            )

        let call =
            Syscall.Connectx (
                fd,
                CopiedArgument.Readable ((), good),
                16u,
                0u,
                CopiedArgument.Readable ((), vectors),
                2u,
                UserBuffer.Mapped ()
            )

        match UnixSystem.step (Callers.leader system) call system with
        | SteppedCall.Connectx (answer, after) ->
            left listener answer after
            |> agrees "an empty iovec" answered.["connectx, an empty iovec at NULL, then one of 3 bytes"]
        | other -> failwith $"%A{other}"

        let call address addressLength flags vectors count length =
            UnixConnectx.tryConnectx (Callers.leader system) fd address addressLength flags vectors count length system
            |> Result.map ignore<CallProgress<PausedConnectxArguments<int, string, unit>, ConnectxAnswer * World>>

        let real = UserBuffer.Mapped ()
        let nowhere = UserBuffer.Unmapped 8UL

        for refusal, result in
            [
                ConnectxRefusal.UnmodelledPointer "the address", call nowhere 16u 0u real 1u real
                ConnectxRefusal.UnmodelledPointer "len", call real 16u 0u real 1u (UserBuffer.Unmapped 0UL)
                ConnectxRefusal.UnmodelledPointer "the iovec array", call real 16u 0u nowhere 1u real
                for buffer, refusal in
                    [
                        UserBuffer.Opaque, BufferRefusal.OpaqueAtTransfer
                        UserBuffer.Addressless, BufferRefusal.AddresslessAtScreen
                    ] do
                    ConnectxRefusal.Buffer ("the address", refusal), call buffer 16u 0u real 1u real
                    ConnectxRefusal.Buffer ("len", refusal), call real 16u 0u real 1u buffer
                    ConnectxRefusal.Buffer ("the iovec array", refusal), call real 16u 0u buffer 1u real
                for length in [ 0u ; 1u ; 15u ; 17u ; 24u ; 28u ; 29u ; 256u ; UInt32.MaxValue ] do
                    ConnectxRefusal.UnmodelledAddressLength length, call real length 0u real 1u real
                ConnectxRefusal.UnmodelledVectorCount 0u, call real 16u 0u real 0u real
                ConnectxRefusal.UnmodelledVectorCount 1025u, call real 16u 0u real 1025u real
                ConnectxRefusal.UnmodelledFlags 8u, call real 16u 8u real 1u real
            ] do
            result |> shouldEqual (Error refusal)

        // Nor does a dual-mode socket take an address of any length but its own.
        let six, dual =
            NewSocket.create SocketDomain.Inet6 SocketKind.Stream SocketProtocol.Default system

        for length in [ 16u ; 24u ; 27u ; 29u ] do
            match UnixConnectx.tryConnectx (Callers.leader dual) six real length 0u real 1u real dual with
            | Error (ConnectxRefusal.UnmodelledAddressLength refused) -> refused |> shouldEqual length
            | _ -> failwith $"expected a refusal of %d{length} bytes"

        // A NULL array is no data, whatever its count.
        match
            UnixConnectx.tryConnectx (Callers.leader system) fd real 16u 0u (UserBuffer.Unmapped 0UL) 1u real system
        with
        | Ok (CallProgress.NeedsCopyIn paused) -> PausedConnectxArguments.vectorCount paused |> shouldEqual 0
        | _ -> failwith "expected the call to stop for its address"

        // Another family, and a base that faults.
        let mapped = KeventWorld.loopback port

        let other =
            CopyIn.blob (UnixSystem.platform system) 30 mapped
            |> Seq.truncate 16
            |> ImmutableArray.CreateRange

        match connectx fd other 0u [] system with
        | Error (ConnectxRefusal.UnmodelledFamily (_, 30)) -> ()
        | other -> failwith $"%A{other}"

        match UnixConnectx.tryConnectx (Callers.leader system) fd real 16u 0u real 1u real system with
        | Ok (CallProgress.NeedsCopyIn paused) ->
            let faulting =
                ImmutableArray.Create
                    {
                        VectorBase = nowhere
                        VectorLength = 3UL
                    }

            match UnixConnectx.tryConnectxWithArguments good faulting paused with
            | Error (ConnectxRefusal.UnmodelledPointer "an iovec's base") -> ()
            | _ -> failwith "expected a refusal of the base"

            let supply () =
                UnixConnectx.connectxWithArguments good ImmutableArray.Empty paused
                |> ignore<CallProgress<PausedConnectxData<int, string, unit>, ConnectxAnswer * World>>

            Assert.Throws<InvalidOperationException> (TestDelegate supply)
            |> ignore<InvalidOperationException>
        | _ -> failwith "expected the call to stop for its arguments"

    [<Test>]
    let ``a blocking call whose data would grow its send buffer is refused`` () : unit =
        // Section T: the probe's took some and answered EINPROGRESS.
        rows "T"
        |> List.filter (fun (what, _) -> what.StartsWith ("connectx, blocking", StringComparison.Ordinal))
        |> List.map (
            snd
            >> fun seen -> seen.StartsWith ("rv=-1 EINPROGRESS length=some", StringComparison.Ordinal)
        )
        |> shouldEqual [ true ]

        // Section M: of data enough, the probe's calls each took some, not all the
        // same.
        rows "M"
        |> List.filter (fun (_, took) -> took.Contains ", ")
        |> List.isEmpty
        |> shouldEqual false

        // Seven eighths of what the buffer holds, over IPv4 and as a dual-mode socket.
        let most = 128614

        for dualMode in [ false ; true ] do
            let listener, system = KeventWorld.listenerAt port KeventWorld.darwin

            let fd, system =
                NewSocket.create
                    (if dualMode then SocketDomain.Inet6 else SocketDomain.Inet)
                    SocketKind.Stream
                    SocketProtocol.Default
                    system

            let address = sockaddr dualMode port system

            match connectx fd address 0u [ most ] system with
            | Ok (answer, after) ->
                printed answer |> shouldEqual $"rv=0 - length=%d{most}"
                UnixSystem.checkInvariants after |> shouldEqual []
                (arrived listener after).IsSome |> shouldEqual true
            | Error refusal -> refused "seven eighths of a send buffer" refusal

            for given in [ most + 1 ; 146988 ; 400000 ; 4 <<< 20 ] do
                match connectx fd address 0u [ given ] system with
                | Error (ConnectxRefusal.GrowsSendBuffer (length, limit)) ->
                    (length, limit) |> shouldEqual (uint64 given, most)
                | other -> failwith $"%A{other}"

        let _, system = KeventWorld.listenerAt port KeventWorld.darwin
        let blocking, system = KeventWorld.stream false system
        let nonBlocking, system = KeventWorld.stream true system

        let vector (length : uint64) =
            {
                VectorBase = UserBuffer.Mapped ()
                VectorLength = length
            }

        let real = UserBuffer.Mapped ()

        // More than an `int` holds, which the probe's calls failed for, whether they
        // blocked or not; and lengths whose sum a `size_t` does not hold.
        rows "E"
        |> List.filter (fun (what, seen) ->
            what.Contains "2147483648 bytes"
            && seen.StartsWith ("rv=-1 EINVAL length=0 connection=no", StringComparison.Ordinal)
        )
        |> List.length
        |> shouldEqual 3

        for fd in [ blocking ; nonBlocking ] do
            for lengths, total in
                [
                    [ 1UL <<< 31 ], 1UL <<< 31
                    [ 1UL <<< 30 ; 1UL <<< 30 ], 1UL <<< 31
                    [ UInt64.MaxValue ; 2UL ], UInt64.MaxValue
                ] do
                match
                    UnixConnectx.tryConnectx
                        (Callers.leader system)
                        fd
                        real
                        16u
                        0u
                        real
                        (uint32 lengths.Length)
                        real
                        system
                with
                | Ok (CallProgress.NeedsCopyIn paused) ->
                    match
                        UnixConnectx.tryConnectxWithArguments
                            (sockaddr false port system)
                            (lengths |> List.map vector |> ImmutableArray.CreateRange)
                            paused
                    with
                    | Error (ConnectxRefusal.LongerThanInt given) -> given |> shouldEqual total
                    | _ -> failwith "expected a refusal"
                | _ -> failwith "expected the call to stop for its arguments"

    [<Test>]
    let ``a call that connects leaves the room in its send buffer that the probe's did, or is refused`` () : unit =
        let rows = rows "G"
        rows.Length |> shouldEqual 18
        let mutable grows = 0

        for what, expected in rows do
            let m = Regex.Match (what, @"^connectx, (blocking|non-blocking), data (\d+)$")
            let given = int m.Groups.[2].Value
            let _, system = KeventWorld.listenerAt port KeventWorld.darwin
            let fd, system = KeventWorld.stream (m.Groups.[1].Value = "non-blocking") system

            match connectx fd (sockaddr false port system) 0u [ given ] system with
            | Ok (answer, after) ->
                $"length=%d{Option.get answer.BytesTaken} room=%d{roomIn fd after}"
                |> agrees what expected
            | Error (ConnectxRefusal.GrowsSendBuffer (length, _)) ->
                grows <- grows + 1
                length |> shouldEqual (uint64 given)
            | Error refusal -> refused what refusal

        // Every call whose buffer grew, and one just short of it.
        grows |> shouldEqual 4

    [<Test>]
    let ``a refused call leaves what it took in the send buffer, as the probe's did`` () : unit =
        let rows = rows "R"
        rows.Length |> shouldEqual 28
        let mutable midway = 0

        for what, expected in rows do
            let m =
                Regex.Match (what, @"^connectx, (IPv4|dual-mode), (blocking|non-blocking), data (\d+)$")

            let dualMode = m.Groups.[1].Value = "dual-mode"
            let length = int m.Groups.[3].Value

            let fd, system =
                NewSocket.create
                    (if dualMode then SocketDomain.Inet6 else SocketDomain.Inet)
                    SocketKind.Stream
                    SocketProtocol.Default
                    KeventWorld.darwin

            let system =
                UnixDescriptor.setNonBlocking (Callers.leader system) fd (m.Groups.[2].Value = "non-blocking") system
                |> snd

            let room = roomIn fd

            match connectx fd (sockaddr dualMode closedPort system) 0u [ length ] system with
            | Error (ConnectxRefusal.RefusedMidway given) ->
                midway <- midway + 1
                given |> shouldEqual (uint64 length)

                expected.StartsWith ("rv=-1 EPIPE length=0 ", StringComparison.Ordinal)
                |> shouldEqual true
            | Error refusal -> refused what refusal
            | Ok (answer, after) ->
                UnixSystem.checkInvariants after |> shouldEqual []
                let before = room after
                let error, after = socketError fd after

                $"%s{printed answer} room=%d{before} SO_ERROR=%s{error} room=%d{room after}"
                |> agrees what expected

        midway |> shouldEqual 4

    [<Test>]
    let ``a base is looked at only where the probe's call copied from it`` () : unit =
        let answered = rows "E" |> Map.ofList
        let unmapped (address : uint64) = CopiedArgument.Unmapped address

        let mapped (count : int) =
            CopiedArgument.Readable ((), ImmutableArray.CreateRange (payload count))

        let connected (fd : int) (system : World) : World =
            match KeventWorld.connect fd port system with
            | SyscallAnswer.Completed 0L, system -> system
            | other, _ -> failwith $"%A{other}"

        for what, prepare, target, nonBlocking, vectors in
            [
                "an unmapped base, port 0", (fun _ system -> system), 0us, false, [ unmapped 8UL, 3 ]
                "an unmapped base, already connected", connected, port, false, [ unmapped 8UL, 3 ]
                "an unmapped base, listening", KeventWorld.listen, port, false, [ unmapped 8UL, 3 ]
                "2048 bytes and then 1 at NULL, non-blocking",
                (fun _ system -> system),
                port,
                true,
                [ mapped 2048, 2048 ; unmapped 0UL, 1 ]
                "2048 bytes and then 1 at the last address, non-blocking",
                (fun _ system -> system),
                port,
                true,
                [ mapped 2048, 2048 ; unmapped UInt64.MaxValue, 1 ]
                "2047 bytes and then 1 at NULL, non-blocking",
                (fun _ system -> system),
                port,
                true,
                [ mapped 2047, 2047 ; unmapped 0UL, 1 ]
                "an unmapped base", (fun _ system -> system), port, false, [ unmapped 8UL, 3 ]
                "an unmapped base, refused by the port",
                (fun _ system -> system),
                closedPort,
                false,
                [ unmapped 8UL, 3 ]
            ] do
            let listener, system = KeventWorld.listenerAt port KeventWorld.darwin
            let fd, system = KeventWorld.stream false system

            let system =
                UnixDescriptor.setNonBlocking (Callers.leader system) fd nonBlocking (prepare fd system)
                |> snd

            let sent =
                vectors
                |> List.map (fun (storage, length) ->
                    {
                        SentBase = storage
                        SentLength = uint64 length
                    }
                )
                |> ImmutableArray.CreateRange

            let call =
                Syscall.Connectx (
                    fd,
                    CopiedArgument.Readable ((), sockaddr false target system),
                    16u,
                    0u,
                    CopiedArgument.Readable ((), sent),
                    uint32 sent.Length,
                    UserBuffer.Mapped ()
                )

            let expected = answered.["connectx, " + what]

            match UnixSystem.tryStep (Callers.leader system) call system with
            | Ok (SteppedCall.Connectx (answer, after)) ->
                let connection, read =
                    match arrived listener after with
                    | None -> "no", -1
                    | Some bytes -> "yes", bytes.Length

                let error, after = socketError fd after

                $"%s{printed answer} connection=%s{connection} read=%d{read} then SO_ERROR=%s{error} %s{portPrinted fd after}"
                |> agrees what expected
            | Error (SyscallRefusal.Connectx (ConnectxRefusal.UnmodelledPointer "an iovec's base")) ->
                expected.StartsWith ("rv=-1 EFAULT ", StringComparison.Ordinal)
                |> shouldEqual true
            | other -> failwith $"%s{what}: %A{other}"

    [<Test>]
    let ``a blocking call with iovecs on a socket with a send timeout is refused, and one without is not`` () : unit =
        let rows = rows "O"
        rows.Length |> shouldEqual 18
        let mutable refusals = 0

        for what, expected in rows do
            let m =
                Regex.Match (
                    what,
                    @"^connectx, blocking, timeout \{(\d+), (\d+)\}, (to a listener|refused by the port), data (-?\d+)$"
                )

            let timeout =
                SocketTimeout.After (int64 m.Groups.[1].Value * 1_000_000L + int64 m.Groups.[2].Value)

            let target =
                if m.Groups.[3].Value = "to a listener" then
                    port
                else
                    closedPort

            let length = int m.Groups.[4].Value
            let _, system = KeventWorld.listenerAt port KeventWorld.darwin
            let fd, system = KeventWorld.stream false system

            let timed =
                system
                |> Kernel.mapMachine (fun machine ->
                    match FileDescriptorRegistry.tryFindTarget fd (Lone.fileDescriptors system) with
                    | Some (OpenFileTarget.Socket socketId) ->
                        let socket = UnixMachineState.socket socketId machine

                        { machine with
                            Sockets =
                                SocketTable.set
                                    socketId
                                    { socket with
                                        Options =
                                            { socket.Options with
                                                SendTimeout = timeout
                                            }
                                    }
                                    machine.Sockets
                        }
                    | other -> failwith $"%A{other}"
                )

            let lengths = if length < 0 then [] else [ length ]
            let address = sockaddr false target timed

            match connectx fd address 0u lengths timed with
            | Error (ConnectxRefusal.Timed _) ->
                refusals <- refusals + 1
                length >= 0 |> shouldEqual true
            | Error refusal -> refused what refusal
            | Ok (answer, after) ->
                let error, _ = socketError fd after

                $"%s{printed answer} SO_ERROR=%s{error} (24)" |> agrees what expected

            // A non-blocking call never waits.
            let nonBlocking =
                UnixDescriptor.setNonBlocking (Callers.leader timed) fd true timed |> snd

            match connectx fd address 0u lengths nonBlocking with
            | Ok (answer, _) -> answer.Outcome |> shouldEqual (SyscallAnswer.Failed UnixError.EINPROGRESS)
            | Error refusal -> refused what refusal

        refusals |> shouldEqual 12

    [<Test>]
    let ``only the iovecs a call copies from need storage whose contents are known`` () : unit =
        for target in [ port ; closedPort ] do
            let _, system = KeventWorld.listenerAt port KeventWorld.darwin
            let fd, system = KeventWorld.stream true system
            let bytes = ImmutableArray.CreateRange (payload 2048)

            let call (first : CopiedArgument<unit, ImmutableArray<byte>>) =
                let vectors =
                    ImmutableArray.Create (
                        {
                            SentBase = first
                            SentLength = 2048UL
                        },
                        {
                            SentBase = CopiedArgument.Opaque
                            SentLength = 5UL
                        }
                    )

                UnixSystem.tryStep
                    (Callers.leader system)
                    (Syscall.Connectx (
                        fd,
                        CopiedArgument.Readable ((), sockaddr false target system),
                        16u,
                        0u,
                        CopiedArgument.Readable ((), vectors),
                        2u,
                        UserBuffer.Mapped ()
                    ))
                    system

            match call (CopiedArgument.Readable ((), bytes)) with
            | Ok (SteppedCall.Connectx (answer, _)) -> printed answer |> shouldEqual "rv=-1 EINPROGRESS length=2048"
            | other -> failwith $"%A{other}"

            match call CopiedArgument.Addressless with
            | Error (SyscallRefusal.Connectx (ConnectxRefusal.Buffer ("an iovec's base",
                                                                      BufferRefusal.AddresslessAtTransfer))) -> ()
            | other -> failwith $"%A{other}"

            match call CopiedArgument.Opaque with
            | Error (SyscallRefusal.Connectx (ConnectxRefusal.Buffer ("an iovec's base", BufferRefusal.OpaqueAtTransfer))) ->
                ()
            | other -> failwith $"%A{other}"

            // Darwin copies the data whether or not the connection is then refused, so
            // a client that holds less than it says is told so either way.
            Assert.Throws<InvalidOperationException> (fun () ->
                call (CopiedArgument.Readable ((), ImmutableArray.CreateRange (payload 2047)))
                |> ignore<Result<SteppedCall<int, string, unit>, SyscallRefusal<int, unit>>>
            )
            |> ignore<InvalidOperationException>

    [<Test>]
    let ``bytes left by no refused call are a defect`` () : unit =
        let fd, system = KeventWorld.stream true KeventWorld.darwin

        let refusedSystem =
            match connectx fd (sockaddr false closedPort system) 0u [ 3 ] system with
            | Ok (_, after) -> after
            | Error refusal -> refused "refused" refusal

        let left (count : int) (system : World) =
            let socketId =
                match FileDescriptorRegistry.tryFindTarget fd (Lone.fileDescriptors system) with
                | Some (OpenFileTarget.Socket socketId) -> socketId
                | other -> failwith $"%A{other}"

            let forged =
                system
                |> Kernel.mapMachine (fun machine ->
                    { machine with
                        Sockets =
                            SocketTable.set
                                socketId
                                { UnixMachineState.socket socketId machine with
                                    UnsentAtRefusal = count
                                }
                                machine.Sockets
                    }
                )

            UnixSystem.checkInvariants forged
            |> List.map (fun defect ->
                match defect with
                | UnixSystemDefect.UnsentAtRefusalImpossible (found, count) -> found = socketId, count
                | other -> failwith $"%A{other}"
            )

        left 2048 refusedSystem |> shouldEqual []
        left 2049 refusedSystem |> shouldEqual [ true, 2049 ]
        left -1 refusedSystem |> shouldEqual [ true, -1 ]
        left 0 system |> shouldEqual []
        left 1 system |> shouldEqual [ true, 1 ]

    [<Test>]
    let ``a descriptor that is no socket is reported before anything else that is wrong`` () : unit =
        let rows = rows "B"
        rows.Length |> shouldEqual 28
        let (pipe, _), system = FcntlWorld.pipe 0 KeventWorld.darwin
        let real = UserBuffer.Mapped ()
        let unmapped = UserBuffer.Unmapped 8UL
        let nowhere = UserBuffer.Unmapped 0UL

        let call
            (what : string)
            (address : UserBuffer<unit>)
            (addressLength : uint32)
            (flags : uint32)
            (vectors : UserBuffer<unit>)
            (count : uint32)
            (length : UserBuffer<unit>)
            : unit
            =
            for name, fd in [ "closed", 900 ; "a pipe", pipe ] do
                match
                    UnixConnectx.tryConnectx
                        (Callers.leader system)
                        fd
                        address
                        addressLength
                        flags
                        vectors
                        count
                        length
                        system
                with
                | Ok (CallProgress.Answered (answer, _)) ->
                    rows
                    |> List.filter (fun (row, _) -> row = $"connectx, %s{name}, %s{what}")
                    |> List.map snd
                    |> shouldEqual [ printed answer ]
                | Error refusal -> refused what refusal
                | Ok (CallProgress.NeedsCopyIn _) -> failwith $"%s{what}: stopped to copy"

        call "nothing else wrong" real 16u 0u real 1u real
        call "an unmapped address" unmapped 16u 0u real 1u real
        call "a NULL address" nowhere 16u 0u real 1u real
        call "an unmapped iovec array" real 16u 0u unmapped 1u real
        call "a NULL length" real 16u 0u real 1u nowhere
        call "an unmapped length" real 16u 0u real 1u unmapped
        call "an array of no iovecs" real 16u 0u real 0u real
        call "1025 iovecs" real 16u 0u real 1025u real
        call "a 0-byte address" real 0u 0u real 1u real
        call "a 1-byte address" real 1u 0u real 1u real
        call "a 256-byte address" real 256u 0u real 1u real
        call "flag 1" real 16u 1u real 1u real
        call "flag 8" real 16u 8u real 1u real

        // Storage the call never reaches need not be known.
        for unknown in [ UserBuffer.Opaque ; UserBuffer.Addressless ] do
            call "nothing else wrong" unknown 16u 0u unknown 1u unknown

    [<Test>]
    let ``Linux has no connectx`` () : unit =
        let system =
            UnixSystem.initial SimulatedUnixPlatform.linuxArm64
            |> Launched.boot UnixSystem.pipedStandardStreams 0 (CpuId 0)

        let real = UserBuffer.Mapped ()

        match
            UnixConnectx.tryConnectx (Callers.leader system) 0 real 16u 0u (UserBuffer.Unmapped 0UL) 0u real system
        with
        | Error (ConnectxRefusal.NotOnFlavour SimulatedUnixFlavour.Linux) -> ()
        | _ -> failwith "expected a refusal"

        let raising () =
            UnixConnectx.connectx (Callers.leader system) 0 real 16u 0u (UserBuffer.Unmapped 0UL) 0u real system
            |> ignore<CallProgress<PausedConnectxArguments<int, string, unit>, ConnectxAnswer * World>>

        Assert.Throws<PlatformNotSupportedException> (TestDelegate raising)
        |> ignore<PlatformNotSupportedException>
