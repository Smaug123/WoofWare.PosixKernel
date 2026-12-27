namespace WoofWare.PosixKernel.Test

open System
open System.Buffers.Binary
open System.Collections.Immutable
open System.IO
open System.Reflection
open System.Text.RegularExpressions
open FsUnitTyped
open NUnit.Framework
open WoofWare.PosixKernel

/// `IP_PKTINFO`, and the control message that says where a datagram was sent and
/// which interface it came by: the rows `docs/probes/packet-info` measured on each
/// flavour, replayed.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestPacketInformation =

    type private World = UnixSystem<int, string, unit>

    let private platforms : (string * SimulatedUnixPlatform) list =
        [
            "linux", SimulatedUnixPlatform.linuxArm64
            "darwin", SimulatedUnixPlatform.macOsArm64
        ]

    let private flavours : string list = platforms |> List.map fst

    let private platformOf (flavour : string) : SimulatedUnixPlatform =
        platforms |> List.find (fst >> (=) flavour) |> snd

    /// Each row tagged `tag`: what it did, and what it saw.
    let private rows (tag : string) (flavour : string) : (string * string) list =
        use stream =
            Assembly.GetExecutingAssembly().GetManifestResourceStream
                $"WoofWare.PosixKernel.Test.packet-info.%s{flavour}.txt"

        use reader = new StreamReader (stream)

        reader.ReadToEnd().Split ('\n', StringSplitOptions.RemoveEmptyEntries)
        |> Array.map (fun line -> line.TrimEnd('\r').Split '\t' |> Array.toList)
        |> Array.choose (fun fields ->
            match fields with
            | [ found ; what ; seen ] when found = tag -> Some (what, seen)
            | _ -> None
        )
        |> Array.toList

    let private leader : int = 0
    let private sleeper : int = 1

    let private boot (platform : SimulatedUnixPlatform) : World =
        UnixSystem.initial platform
        |> Launched.boot UnixSystem.pipedStandardStreams leader (CpuId 0)
        |> Threads.spawn sleeper

    let private udp (system : World) : int * World =
        NewSocket.create SocketDomain.Inet SocketKind.Datagram SocketProtocol.Udp system

    let private address (text : string) : Ipv4Address =
        text.Split '.'
        |> Array.fold (fun sum part -> sum * 256u + uint32 part) 0u
        |> Ipv4Address

    let private port : uint16 = 5000us

    let private sockaddr (at : Ipv4Address) (port : uint16) (system : World) : ImmutableArray<byte> =
        CopyIn.blob
            (UnixSystem.platform system)
            SimulatedUnixPlatform.internetAddressFamily
            (Ipv4Endpoint.ofParts at port)
        |> ImmutableArray.CreateRange

    let private bind (fd : int) (at : Ipv4Address) (port : uint16) (system : World) : World =
        match
            UnixSystem.step
                (Callers.leader system)
                (Syscall.Bind (fd, CopiedArgument.Readable ((), sockaddr at port system), 16u))
                system
        with
        | SteppedCall.Bind (BindAnswer.Bound _, system) -> system
        | other -> failwith $"bind: %A{Stepped.view other}"

    /// A UDP socket bound to `at`.
    let private receiver (at : Ipv4Address) (system : World) : int * World =
        let fd, system = udp system
        fd, bind fd at port system

    let private set
        (fd : int)
        (value : ImmutableArray<byte>)
        (buffer : UserBuffer<unit>)
        (length : uint32)
        (system : World)
        : Result<SetSockOptAnswer * World, SocketOptionRefusal>
        =
        let platform = UnixSystem.platform system

        SockOptCalls.set
            fd
            (SimulatedUnixPlatform.ipv4OptionLevel platform)
            (SimulatedUnixPlatform.packetInformationOption platform)
            buffer
            length
            (fun count -> ImmutableArray.Create (value, 0, count))
            system

    let private ask (fd : int) (on : bool) (system : World) : World =
        match set fd (OptionValue.ofInt (if on then 1 else 0)) (UserBuffer.Mapped ()) 4u system with
        | Ok (SetSockOptAnswer.Set, system) -> system
        | other -> failwith $"IP_PKTINFO: %A{other}"

    /// A datagram from a socket of its own: the errno the send fails with, if it
    /// does.
    let private trySendTo (at : Ipv4Address) (bytes : string) (system : World) : UnixError option * World =
        let fd, system = udp system
        let payload = ImmutableArray.CreateRange (Text.Encoding.ASCII.GetBytes bytes)

        match
            UnixSystem.step
                (Callers.leader system)
                (Syscall.SendTo (
                    fd,
                    CopiedArgument.Readable ((), payload),
                    uint64 payload.Length,
                    0,
                    CopiedArgument.Readable ((), sockaddr at port system),
                    16u
                ))
                system
        with
        | SteppedCall.SendTo (ProcessFate.Continues (WriteOutcome.Returns (WriteAnswer.Completed _), system)) ->
            None, system
        | SteppedCall.SendTo (ProcessFate.Continues (WriteOutcome.Returns (WriteAnswer.Failed error), system)) ->
            Some error, system
        | other -> failwith $"sendto: %A{Stepped.view other}"

    let private sendTo (at : Ipv4Address) (bytes : string) (system : World) : World =
        match trySendTo at bytes system with
        | None, system -> system
        | Some error, _ -> failwith $"sendto: %O{error}"

    // ------------------------------------------------------------------
    // recvmsg
    // ------------------------------------------------------------------

    let private dontWait (platform : SimulatedUnixPlatform) : int =
        MessageFlag.number (SimulatedUnixPlatform.flavour platform) MessageFlag.DontWait
        |> Option.get

    /// What a `recvmsg` came to: its return and errno, the control buffer, 128
    /// bytes that each held 0xee, and the header's `msg_controllen` and
    /// `msg_flags`.
    type private Seen =
        {
            Returned : string
            Control : byte[]
            ControlLength : uint64
            Flags : int
        }

    let private seen (header : MessageHeader<unit>) (outcome : RecvMsgOutcome<unit>) : Seen =
        let control = Array.create 128 0xeeuy

        match outcome with
        | RecvMsgOutcome.Answered (RecvMsgAnswer.Received (_, returned, written)) ->
            written.Control.CopyTo control

            {
                Returned = $"rv=%d{returned} -"
                Control = control
                ControlLength = written.ControlLength |> Option.defaultValue header.MessageControlLength
                Flags = written.Flags
            }
        | RecvMsgOutcome.Answered (RecvMsgAnswer.FailedAfterReceiving (error, _, stored, _)) ->
            stored.CopyTo control

            {
                Returned = $"rv=-1 %O{error}"
                Control = control
                ControlLength = header.MessageControlLength
                Flags = 0
            }
        | RecvMsgOutcome.Answered (RecvMsgAnswer.Failed error) ->
            {
                Returned = $"rv=-1 %O{error}"
                Control = control
                ControlLength = header.MessageControlLength
                Flags = 0
            }
        | other -> failwith $"recvmsg: %A{other}"

    let private header (name : UserBuffer<unit>) (control : UserBuffer<unit>) (length : int) : MessageHeader<unit> =
        {
            MessageName = name
            MessageNameLength = (if name = UserBuffer.Unmapped 0UL then 0u else 16u)
            MessageVectors = UserBuffer.Mapped ()
            MessageVectorCount = 1UL
            MessageControl = control
            MessageControlLength = uint64 length
        }

    /// `recvmsg` by `thread` into one iovec of `size` bytes, its name's length
    /// still what `header` says when a Linux call reads it again.
    let private recvmsg
        (thread : int)
        (fd : int)
        (size : int)
        (header : MessageHeader<unit>)
        (flags : int)
        (system : World)
        : Result<RecvMsgOutcome<unit> * World, ReceiveRefusal>
        =
        let vectors =
            ImmutableArray.Create
                {
                    VectorBase = UserBuffer.Mapped ()
                    VectorLength = uint64 size
                }

        UnixReadWrite.tryRecvMsg (Callers.thread thread system) fd (UserBuffer.Mapped ()) flags system
        |> CallProgress.resumeWith (fun paused ->
            match UnixReadWrite.tryRecvMsgWithHeader header paused with
            | Error refusal -> Error refusal
            | Ok (CallProgress.Answered answer) -> Ok answer
            | Ok (CallProgress.NeedsCopyIn (RecvMsgCopy.NameLength _)) -> failwith "the call has an iovec to read"
            | Ok (CallProgress.NeedsCopyIn (RecvMsgCopy.Vectors paused)) ->
                UnixReadWrite.tryRecvMsgWithVectors vectors paused
                |> CallProgress.resumeWith (fun paused ->
                    // The control message is stored before the length is read.
                    let received = PausedRecvMsgNameLength.received paused

                    match UnixReadWrite.tryRecvMsgWithNameLength header.MessageNameLength paused with
                    | Ok (outcome, system) ->
                        match outcome with
                        | RecvMsgOutcome.Answered (RecvMsgAnswer.FailedAfterReceiving (_, _, control, _)) ->
                            received
                            |> Seq.skip 1
                            |> Seq.collect snd
                            |> List.ofSeq
                            |> shouldEqual (List.ofSeq control)
                        | RecvMsgOutcome.Answered (RecvMsgAnswer.Received (_, _, written)) ->
                            received
                            |> Seq.skip 1
                            |> Seq.collect snd
                            |> List.ofSeq
                            |> shouldEqual (List.ofSeq written.Control)
                        | other -> failwith $"%A{other}"

                        Ok (outcome, system)
                    | Error refusal -> Error refusal
                )
        )

    /// The probe's `receive`: a non-blocking `recvmsg` into 4 bytes, with `length`
    /// bytes of control buffer, or a null one where that is negative.
    let private receive (fd : int) (length : int) (flags : int) (system : World) : Seen * World =
        let header =
            if length < 0 then
                header (UserBuffer.Unmapped 0UL) (UserBuffer.Unmapped 0UL) 0
            else
                header (UserBuffer.Unmapped 0UL) (UserBuffer.Mapped ()) length

        match recvmsg leader fd 4 header (flags ||| dontWait (UnixSystem.platform system)) system with
        | Ok (outcome, system) -> seen header outcome, system
        | Error refusal -> failwith $"recvmsg: %s{ReceiveRefusal.describe refusal}"

    /// `seen` as the probe prints it, with the bytes it finds stored, or the
    /// message they make.
    let private printed (platform : SimulatedUnixPlatform) (bytesToo : bool) (seen : Seen) : string =
        if seen.Returned.StartsWith ("rv=-1", StringComparison.Ordinal) then
            seen.Returned
        else

        let prefix =
            $"%s{seen.Returned} controllen=%d{seen.ControlLength} flags=0x%x{seen.Flags}"

        if bytesToo then
            let last = Array.FindLastIndex (seen.Control, (fun b -> b <> 0xeeuy))
            let stored = Convert.ToHexString(seen.Control, 0, last + 1).ToLowerInvariant ()
            $"%s{prefix} bytes=%s{stored}"
        else

        let int32At (offset : int) : int =
            BinaryPrimitives.ReadInt32LittleEndian (ReadOnlySpan (seen.Control, offset, 4))

        let headerSize, length, levelAt =
            match SimulatedUnixPlatform.flavour platform with
            | SimulatedUnixFlavour.Linux ->
                16, BinaryPrimitives.ReadInt64LittleEndian (ReadOnlySpan (seen.Control, 0, 8)), 8
            | SimulatedUnixFlavour.Darwin -> 12, int64 (int32At 0), 4

        if seen.ControlLength < uint64 headerSize then
            prefix
        else

        let dotted (offset : int) : string =
            seen.Control.[offset .. offset + 3]
            |> Array.map string<byte>
            |> String.concat "."

        let information =
            if length = int64 (headerSize + 12) then
                let index =
                    match int32At headerSize with
                    | 1 -> "loopback(1)"
                    | other -> string<int> other

                $" ifindex=%s{index} spec_dst=%s{dotted (headerSize + 4)} addr=%s{dotted (headerSize + 8)}"
            else
                ""

        $"%s{prefix} [level=%d{int32At levelAt} type=%d{int32At (levelAt + 4)} len=%d{length}%s{information}]"

    let private agrees (what : string) (expected : string) (actual : string) : unit =
        if actual <> expected then
            failwith $"%s{what}: measured %s{expected}, got %s{actual}"

    [<TestCaseSource(nameof flavours)>]
    let ``a datagram has the message where the option was on when the probe says`` (flavour : string) : unit =
        let platform = platformOf flavour
        let rows = rows "T" flavour
        rows.Length |> shouldEqual 4

        for what, expected in rows do
            let m =
                Regex.Match (what, @"^(on|off) when it arrives, (on|off) when it is received$")

            let fd, system = receiver Ipv4Address.loopback (boot platform)
            let on (group : int) : bool = m.Groups.[group].Value = "on"

            let system =
                system |> ask fd (on 1) |> sendTo Ipv4Address.loopback "abc" |> ask fd (on 2)

            let answer, _ = receive fd 128 0 system
            printed platform false answer |> agrees what expected

    [<TestCaseSource(nameof flavours)>]
    let ``a call asleep when the datagram comes has the message where the probe says`` (flavour : string) : unit =
        let platform = platformOf flavour
        let rows = rows "W" flavour
        rows.Length |> shouldEqual 4

        for what, expected in rows do
            let m =
                Regex.Match (what, @"^(on|off) when the call sleeps, (on|off) when it arrives$")

            let on (group : int) : bool = m.Groups.[group].Value = "on"
            let header = header (UserBuffer.Unmapped 0UL) (UserBuffer.Mapped ()) 128
            let fd, system = receiver Ipv4Address.loopback (boot platform)
            let system = ask fd (on 1) system

            match recvmsg sleeper fd 4 header 0 system with
            | Ok (RecvMsgOutcome.WouldBlock _, asleep) ->
                let woken =
                    asleep
                    |> ask fd (on 2)
                    |> sendTo Ipv4Address.loopback "abc"
                    |> UnixWait.wake
                    |> snd

                match UnixReadWrite.tryFinishRecvMsg (Callers.thread sleeper woken) woken with
                | Ok (CallProgress.Answered (outcome, _)) ->
                    seen header outcome |> printed platform false |> agrees what expected
                | other -> failwith $"%A{other}"
            | other -> failwith $"%A{other}"

    [<TestCaseSource(nameof flavours)>]
    let ``the message has the address the datagram was sent to`` (flavour : string) : unit =
        let platform = platformOf flavour

        let replayed =
            rows "A" flavour
            |> List.filter (fun (what, expected) ->
                let m =
                    Regex.Match (
                        what,
                        @"^bound to (loopback|any|127\.0\.0\.2), sent (there|to (loopback|127\.0\.0\.2|0\.0\.0\.0))$"
                    )

                // This machine delivers nothing beyond loopback.
                if not m.Success then
                    what.Contains "the machine's address" |> shouldEqual true
                    false
                else

                let named (name : string) : Ipv4Address =
                    match name with
                    | "loopback" -> Ipv4Address.loopback
                    | "any" -> Ipv4Address.any
                    | dotted -> address dotted

                let bound = named m.Groups.[1].Value

                let destination =
                    if m.Groups.[2].Value = "there" then
                        bound
                    else
                        named m.Groups.[3].Value

                let fd, system = receiver bound (boot platform)

                match system |> ask fd true |> trySendTo destination "abc" with
                | None, system -> receive fd 128 0 system |> fst |> printed platform false |> agrees what expected
                | Some error, _ ->
                    (error, expected)
                    |> shouldEqual (UnixError.EHOSTUNREACH, "the send fails: No route to host")

                true
            )

        replayed.Length |> shouldEqual (if flavour = "linux" then 5 else 3)

    [<TestCaseSource(nameof flavours)>]
    let ``the message is cut to the control buffer as the probe's was`` (flavour : string) : unit =
        let platform = platformOf flavour
        let rows = rows "B" flavour
        rows.Length |> shouldEqual 43

        for what, expected in rows do
            let on, length =
                match what with
                | "no control buffer" -> true, -1
                | "the option off, 128 bytes" -> false, 128
                | _ -> true, int (what.Split(' ').[0])

            let fd, system = receiver Ipv4Address.loopback (boot platform)
            let system = system |> ask fd on |> sendTo Ipv4Address.loopback "abc"

            receive fd length 0 system
            |> fst
            |> printed platform true
            |> agrees what expected

    [<TestCaseSource(nameof flavours)>]
    let ``the message comes with peeks, cut datagrams, empty ones and connected sockets`` (flavour : string) : unit =
        let platform = platformOf flavour
        let rows = rows "F" flavour |> Map.ofList
        rows.Count |> shouldEqual 8

        let flag (name : MessageFlag) : int =
            MessageFlag.number (SimulatedUnixPlatform.flavour platform) name |> Option.get

        let check (what : string) (fd : int) (length : int) (flags : int) (system : World) : World =
            let answer, system = receive fd length flags system
            printed platform false answer |> agrees what rows.[what]
            system

        let fd, system = receiver Ipv4Address.loopback (boot platform)

        let system =
            system
            |> ask fd true
            |> sendTo Ipv4Address.loopback "abcdef"
            |> check "peeked at, cut to 4 bytes" fd 128 (flag MessageFlag.Peek)
            |> check "then peeked at with 20 bytes of control buffer" fd 20 (flag MessageFlag.Peek)
            |> check "then taken with MSG_TRUNC" fd 128 (flag MessageFlag.Truncate)
            |> check "then with nothing held" fd 128 0
            |> sendTo Ipv4Address.loopback ""
            |> check "an empty datagram" fd 128 0
            |> sendTo Ipv4Address.loopback "abc"

        match ReadOutcomes.read fd (UserBuffer.Mapped ()) 4UL system with
        | Ok (ReadAnswer.Completed bytes, _) -> $"rv=%d{bytes.Length}" |> shouldEqual rows.["read"]
        | other -> failwith $"%A{other}"

        // Two sockets, each connected to the other.
        let fd, system = receiver Ipv4Address.loopback (boot platform)
        let peer, system = udp system
        let system = system |> bind peer Ipv4Address.loopback 5001us |> ask fd true

        let connect (fd : int) (port : uint16) (system : World) : World =
            match KeventWorld.connect fd port system with
            | SyscallAnswer.Completed 0L, system -> system
            | other, _ -> failwith $"connect: %A{other}"

        let system = system |> connect peer port |> connect fd 5001us

        match
            WriteOutcomes.returned (
                WriteOutcomes.admitThenWrite
                    leader
                    peer
                    (UserBuffer.Mapped ())
                    (ImmutableArray.CreateRange [ 1uy ; 2uy ; 3uy ])
                    system
            )
        with
        | Ok (WriteAnswer.Completed 3L, system) -> check "connected" fd 128 0 system |> ignore<World>
        | other -> failwith $"%A{other}"

    /// Darwin's call fails having stored what it received, which no answer here
    /// says, so it is refused; Linux's ignores the fault.
    [<TestCaseSource(nameof flavours)>]
    let ``a control buffer that faults is refused where the probe's call failed, and ignored where it did not``
        (flavour : string)
        : unit
        =
        let platform = platformOf flavour
        let rows = rows "G" flavour
        rows.Length |> shouldEqual 8

        for what, expected in rows do
            let m =
                Regex.Match (what, @"^a datagram of ([03]) bytes, (peeked|taken), (a name|no name)$")

            let length = int m.Groups.[1].Value
            let named = m.Groups.[3].Value = "a name"

            let name =
                if named then
                    UserBuffer.Mapped ()
                else
                    UserBuffer.Unmapped 0UL

            let header = header name (UserBuffer.Unmapped 8UL) 64

            let peek =
                if m.Groups.[2].Value = "peeked" then
                    MessageFlag.number (SimulatedUnixPlatform.flavour platform) MessageFlag.Peek
                    |> Option.get
                else
                    0

            let fd, system = receiver Ipv4Address.loopback (boot platform)

            let system =
                system
                |> ask fd true
                |> sendTo Ipv4Address.loopback ("abc".Substring (0, length))

            match recvmsg leader fd 16 header (dontWait platform ||| peek) system with
            | Error ReceiveRefusal.ControlFault ->
                expected.StartsWith ("rv=-1 EFAULT; ", StringComparison.Ordinal)
                |> shouldEqual true
            | Ok (RecvMsgOutcome.Answered (RecvMsgAnswer.Received (vectors, returned, written)), after) ->
                let bytes = vectors |> Seq.sumBy _.Length

                let nameStored =
                    match written.Name with
                    | PeerAddressCopy.Written _ -> "its name"
                    | _ -> "no name"

                let again =
                    match recvmsg leader fd 16 header (dontWait platform) after with
                    | Ok (RecvMsgOutcome.Answered (RecvMsgAnswer.Received (_, returned, _)), _) -> $"%d{returned} -"
                    | Ok (RecvMsgOutcome.Answered (RecvMsgAnswer.Failed error), _) -> $"-1 %O{error}"
                    | other -> failwith $"%s{what}: %A{other}"

                $"rv=%d{returned} -; %d{bytes} bytes of it stored and %s{nameStored}; then a recv: %s{again}"
                |> agrees what expected
            | other -> failwith $"%s{what}: %A{other}"

    [<TestCaseSource(nameof flavours)>]
    let ``a control buffer or a name that is NULL or unmapped does what the probe's did`` (flavour : string) : unit =
        let platform = platformOf flavour
        let rows = rows "E" flavour
        rows.Length |> shouldEqual 15
        let mutable refused = 0

        for what, expected in rows do
            let m =
                Regex.Match (
                    what,
                    @"^(a NULL control buffer|an unmapped control buffer|an unmapped name and a control buffer) of (\d+) bytes$"
                )

            let length = int m.Groups.[2].Value

            let header =
                match m.Groups.[1].Value with
                | "a NULL control buffer" -> header (UserBuffer.Unmapped 0UL) (UserBuffer.Unmapped 0UL) length
                | "an unmapped control buffer" -> header (UserBuffer.Unmapped 0UL) (UserBuffer.Unmapped 8UL) length
                | _ -> header (UserBuffer.Unmapped 8UL) (UserBuffer.Mapped ()) length

            let fd, system = receiver Ipv4Address.loopback (boot platform)
            let system = system |> ask fd true |> sendTo Ipv4Address.loopback "abc"

            match recvmsg leader fd 16 header (dontWait platform) system with
            | Error ReceiveRefusal.ControlFault ->
                refused <- refused + 1

                expected.StartsWith ("rv=-1 EFAULT", StringComparison.Ordinal)
                |> shouldEqual true
            | Error refusal -> failwith $"%s{what}: %s{ReceiveRefusal.describe refusal}"
            | Ok (outcome, after) ->
                let seen = seen header outcome

                let stored = seen.Control |> Seq.takeWhile (fun b -> b <> 0xeeuy) |> Seq.length

                match recvmsg leader fd 16 header (dontWait platform) after with
                | Ok (RecvMsgOutcome.Answered (RecvMsgAnswer.Failed UnixError.EAGAIN), _) -> ()
                | other -> failwith $"%s{what}: the datagram stays: %A{other}"

                $"%s{seen.Returned} controllen=%d{seen.ControlLength} flags=0x%x{seen.Flags} stored=%d{stored}; then a recv: -1 EAGAIN"
                |> agrees what expected

        refused |> shouldEqual (if flavour = "linux" then 0 else 4)

    [<Test>]
    let ``Linux never looks at a control buffer too short for a header`` () : unit =
        let platform = platformOf "linux"

        for length in [ 0 ; 1 ; 15 ; 16 ] do
            for control in
                [
                    UserBuffer.Unmapped 0UL
                    UserBuffer.Unmapped 8UL
                    UserBuffer.Mapped ()
                    UserBuffer.Opaque
                    UserBuffer.Addressless
                ] do
                let fd, system = receiver Ipv4Address.loopback (boot platform)
                let system = system |> ask fd true |> sendTo Ipv4Address.loopback "abc"
                let header = header (UserBuffer.Unmapped 0UL) control length

                match recvmsg leader fd 16 header (dontWait platform) system, length < 16, control with
                | Ok (outcome, _), true, _ ->
                    seen header outcome
                    |> printed platform true
                    |> shouldEqual "rv=3 - controllen=0 flags=0x8 bytes="
                | Error (ReceiveRefusal.HeaderBuffer _), false, (UserBuffer.Opaque | UserBuffer.Addressless)
                | Ok _, false, (UserBuffer.Unmapped _ | UserBuffer.Mapped _) -> ()
                | other, _, _ -> failwith $"%d{length} bytes at %A{control}: %A{other}"

    [<TestCaseSource(nameof flavours)>]
    let ``FIONREAD counts what the probe's did`` (flavour : string) : unit =
        let platform = platformOf flavour
        let rows = rows "C" flavour
        rows.Length |> shouldEqual 8

        for what, expected in rows do
            let m = Regex.Match (what, @"^datagrams of (\d+), the option (on|off)$")
            let bytes = String ('x', int m.Groups.[1].Value)
            let fd, system = receiver Ipv4Address.loopback (boot platform)
            let system = ask fd (m.Groups.[2].Value = "on") system

            let available (system : World) : int * World =
                match UnixDescriptor.tryBytesAvailable (Callers.leader system) fd (UserBuffer.Mapped ()) system with
                | Ok (BytesAvailableAnswer.Reported count, system) -> count, system
                | other -> failwith $"%A{other}"

            let one, system = system |> sendTo Ipv4Address.loopback bytes |> available
            let two, _ = system |> sendTo Ipv4Address.loopback bytes |> available

            $"FIONREAD %d{one} with one, %d{two} with two" |> agrees what expected

    // ------------------------------------------------------------------
    // The option
    // ------------------------------------------------------------------

    [<TestCaseSource(nameof flavours)>]
    let ``the option is set and read as the probe's was`` (flavour : string) : unit =
        let platform = platformOf flavour
        let level = SimulatedUnixPlatform.ipv4OptionLevel platform
        let name = SimulatedUnixPlatform.packetInformationOption platform

        let get (fd : int) (buffer : UserBuffer<unit>) (length : uint32) (system : World) =
            match SockOptCalls.get fd level name buffer (UserBuffer.Mapped ()) length system with
            | Ok (answer, _) -> answer
            | Error refusal -> failwith $"getsockopt: %s{SocketOptionRefusal.describe refusal}"

        let value (fd : int) (system : World) : int =
            match get fd (UserBuffer.Mapped ()) 4u system with
            | GetSockOptAnswer.Reported (OptionValue.Copied (OptionValue.Int value)) -> value
            | other -> failwith $"%A{other}"

        let setOption = set

        let answered (answer : SetSockOptAnswer) : string =
            match answer with
            | SetSockOptAnswer.Set -> "rv=0 -"
            | SetSockOptAnswer.Failed error -> $"rv=-1 %O{error}"

        let where (name : string) : UserBuffer<unit> =
            if name = "NULL" then
                UserBuffer.Unmapped 0UL
            else
                UserBuffer.Unmapped 8UL

        let mutable replayed = 0

        for what, expected in rows "O" flavour do
            let fd, system = udp (boot platform)

            let set (value : ImmutableArray<byte>) (buffer : UserBuffer<unit>) (length : int) =
                match set fd value buffer (uint32 length) system with
                | Ok answer -> answer
                | Error refusal -> failwith $"%s{what}: %s{SocketOptionRefusal.describe refusal}"

            if what.StartsWith ("udp ", StringComparison.Ordinal) then
                replayed <- replayed + 1

                let (|Row|_|) (pattern : string) (what : string) : string list option =
                    let m = Regex.Match (what, "^udp " + pattern + "$")

                    if m.Success then
                        Some [ for group in 1 .. m.Groups.Count - 1 -> m.Groups.[group].Value ]
                    else
                        None

                match what with
                | Row @"set to 1 in (\d) bytes" [ length ] ->
                    let one = ImmutableArray.CreateRange [ 1uy ; 0uy ; 0uy ; 0uy ; 0uy ]
                    let answer, after = set one (UserBuffer.Mapped ()) (int length)

                    $"%s{answered answer}; get rv=0 - value=%d{value fd after} size=4"
                    |> agrees what expected
                | Row @"set to (-?\d+)" [ to' ] ->
                    match set (OptionValue.ofInt (int to')) (UserBuffer.Mapped ()) 4 with
                    | SetSockOptAnswer.Set, after -> $"rv=0; get rv=0 value=%d{value fd after}" |> agrees what expected
                    | other -> failwith $"%A{other}"
                | Row @"get in (\d) bytes" [ length ] ->
                    match get fd (UserBuffer.Mapped ()) (uint32 length) (ask fd true system) with
                    | GetSockOptAnswer.Reported (OptionValue.Copied copied) ->
                        let bytes = Array.create 5 0xeeuy
                        copied.CopyTo bytes

                        $"rv=0 - size=%d{copied.Length} bytes=%s{Convert.ToHexString(bytes).ToLowerInvariant ()}"
                        |> agrees what expected
                    | other -> failwith $"%A{other}"
                | Row @"set from (NULL|an unmapped address) in (-?\d) bytes" [ from ; length ] ->
                    set ImmutableArray.Empty (where from) (int length)
                    |> fst
                    |> answered
                    |> agrees what expected
                | Row @"get to (NULL|an unmapped address) in (-?\d) bytes" [ to' ; length ] ->
                    match get fd (where to') (uint32 (int length)) system with
                    | GetSockOptAnswer.Reported (OptionValue.Copied copied) ->
                        $"rv=0 - size=%d{copied.Length}" |> agrees what expected
                    | GetSockOptAnswer.Failed (error, overwritten) ->
                        let size =
                            match overwritten with
                            | Some size -> int size
                            | None -> int length

                        $"rv=-1 %O{error} size=%d{size}" |> agrees what expected
                | "udp get, the value and its length in one place" ->
                    match get fd (UserBuffer.Mapped ()) 4u (ask fd true system) with
                    | GetSockOptAnswer.Reported stores ->
                        // What is stored last is what is left.
                        let left =
                            match stores with
                            | GetSockOptStores.ValueThenLength copied -> copied.Length
                            | GetSockOptStores.LengthThenValue (OptionValue.Int value) -> value
                            | other -> failwith $"%A{other}"

                        $"rv=0 left=%d{left}" |> agrees what expected
                    | other -> failwith $"%A{other}"
                | Row @"(off|on), then set to bytes (\d),(\d),(\d),(\d) in (\d)" [ before ; a ; b ; c ; d ; length ] ->
                    let bytes = [ a ; b ; c ; d ] |> List.map byte |> ImmutableArray.CreateRange

                    match setOption fd bytes (UserBuffer.Mapped ()) (uint32 length) (ask fd (before = "on") system) with
                    | Ok (answer, after) ->
                        $"%s{answered answer}; get rv=0 value=%d{value fd after}"
                        |> agrees what expected
                    | Error refusal -> failwith $"%s{what}: %s{SocketOptionRefusal.describe refusal}"
                | other -> failwith $"unread row %s{other}"

        replayed |> shouldEqual 61

    [<TestCaseSource(nameof flavours)>]
    let ``the option is refused on every socket but an IPv4 UDP one`` (flavour : string) : unit =
        let platform = platformOf flavour

        for domain, kind in
            [
                SocketDomain.Inet, SocketKind.Stream
                SocketDomain.Inet6, SocketKind.Stream
                SocketDomain.Inet6, SocketKind.Datagram
                SocketDomain.Unix, SocketKind.Datagram
            ] do
            let fd, system = NewSocket.create domain kind SocketProtocol.Default (boot platform)

            match set fd (OptionValue.ofInt 1) (UserBuffer.Mapped ()) 4u system with
            | Error (SocketOptionRefusal.UnmodelledOption _) -> ()
            | other -> failwith $"%A{domain} %A{kind}: %A{other}"

            match
                SockOptCalls.get
                    fd
                    (SimulatedUnixPlatform.ipv4OptionLevel platform)
                    (SimulatedUnixPlatform.packetInformationOption platform)
                    (UserBuffer.Mapped ())
                    (UserBuffer.Mapped ())
                    4u
                    system
            with
            | Error (SocketOptionRefusal.UnmodelledOption _) -> ()
            | other -> failwith $"%A{domain} %A{kind}: %A{other}"
