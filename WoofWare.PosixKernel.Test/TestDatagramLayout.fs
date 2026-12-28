namespace WoofWare.PosixKernel.Test

open System
open System.Collections.Immutable
open System.IO
open System.Reflection
open System.Text.RegularExpressions
open FsUnitTyped
open NUnit.Framework
open WoofWare.PosixKernel

/// What the history of a Darwin UDP sender does to the charge of the datagrams it
/// sends, against sections 4 and 5 of `udp-mbufs.c`
/// (docs/plans/2026-10-18-udp-data-path).
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestDatagramLayout =

    type private World = UnixSystem<int, string, unit>

    /// The probe's output, and whether its receivers had `IP_PKTINFO` on.
    let private recordings : (string * bool) list =
        [
            "WoofWare.PosixKernel.Test.udpMbufsSenders.darwin.txt", false
            "WoofWare.PosixKernel.Test.packet-info.mbufs.txt", true
        ]

    let private linesOf (name : string) : string list =
        use stream =
            match Assembly.GetExecutingAssembly().GetManifestResourceStream name with
            | null -> failwith $"embedded resource %s{name} not found"
            | stream -> stream

        use reader = new StreamReader (stream)

        reader.ReadToEnd().Split '\n'
        |> Array.toList
        |> List.map (fun line -> line.TrimEnd '\r')

    let private stepped (call : Syscall<int, string, unit>) (system : World) : SteppedCall<int, string, unit> =
        match UnixSystem.tryStep (Callers.leader system) call system with
        | Ok stepped -> stepped
        | Error refusal -> failwith $"%A{call} was refused: %s{SyscallRefusal.describe refusal}"

    let private udp (system : World) : int * World =
        match stepped (Syscall.Socket (SimulatedUnixPlatform.internetAddressFamily, 2, 0)) system with
        | SteppedCall.Socket (DescriptorAnswer.Returned fd, system) -> fd, system
        | other -> failwith $"socket: %A{other}"

    let private at (address : Ipv4Address) (port : uint16) : Ipv4Endpoint = Ipv4Endpoint.ofParts address port

    let private sockaddr (family : int) (endpoint : Ipv4Endpoint) (system : World) =
        CopiedArgument.Readable (
            (),
            ImmutableArray.Create<byte> (CopyIn.blob (UnixSystem.platform system) family endpoint)
        )

    let private inet = sockaddr SimulatedUnixPlatform.internetAddressFamily

    let private bind (fd : int) (endpoint : Ipv4Endpoint) (system : World) : UnixError option * World =
        match stepped (Syscall.Bind (fd, inet endpoint system, 16u)) system with
        | SteppedCall.Bind (BindAnswer.Bound _, system) -> None, system
        | SteppedCall.Bind (BindAnswer.Failed error, system) -> Some error, system
        | other -> failwith $"bind: %A{other}"

    let private connect
        (fd : int)
        (family : int)
        (endpoint : Ipv4Endpoint)
        (system : World)
        : UnixError option * World
        =
        match stepped (Syscall.Connect (fd, sockaddr family endpoint system, 16u)) system with
        | SteppedCall.Connect (SyscallOutcome.Answered answer, system) ->
            match answer with
            | SyscallAnswer.Completed _ -> None, system
            | SyscallAnswer.Failed error -> Some error, system
        | other -> failwith $"connect: %A{other}"

    let private payload (length : int) : CopiedArgument<unit, ImmutableArray<byte>> =
        CopiedArgument.Readable ((), ImmutableArray.CreateRange (Array.zeroCreate<byte> length))

    let private wrote (stepped : SteppedCall<int, string, unit>) : UnixError option * World =
        match stepped with
        | SteppedCall.SendTo (ProcessFate.Continues (WriteOutcome.Returns answer, system))
        | SteppedCall.Send (ProcessFate.Continues (WriteOutcome.Returns answer, system)) ->
            match answer with
            | WriteAnswer.Completed _ -> None, system
            | WriteAnswer.Failed error -> Some error, system
        | other -> failwith $"send: %A{other}"

    let private sendTo
        (fd : int)
        (buffer : CopiedArgument<unit, ImmutableArray<byte>>)
        (length : int)
        (endpoint : Ipv4Endpoint)
        (system : World)
        : UnixError option * World
        =
        system
        |> stepped (Syscall.SendTo (fd, buffer, uint64 length, 0, inet endpoint system, 16u))
        |> wrote

    let private send (fd : int) (length : int) (system : World) : UnixError option * World =
        system |> stepped (Syscall.Send (fd, payload length, uint64 length, 0)) |> wrote

    let private succeeds (error : UnixError option, system : World) : World =
        error |> shouldEqual None
        system

    let private socketOf (fd : int) (system : World) : SocketId =
        match FileDescriptorRegistry.tryFindTarget fd (Lone.fileDescriptors system) with
        | Some (OpenFileTarget.Socket socketId) -> socketId
        | other -> failwith $"fd %d{fd} is %A{other}"

    let private socket (fd : int) (system : World) : SocketDescription =
        UnixMachineState.socket (socketOf fd system) (Kernel.machine system)

    let private charges (fd : int) (system : World) : int * int =
        let receiver =
            UnixMachineState.datagramReceiver (socketOf fd system) (Kernel.machine system)

        DatagramReceiver.charged receiver, DatagramReceiver.mbufsCharged receiver

    let private portOf (fd : int) (system : World) : uint16 =
        match (socket fd system).Ipv4Binding with
        | Some binding -> binding.Endpoint.Port
        | None -> failwith $"fd %d{fd} is not bound"

    let private close (fd : int) (system : World) : World =
        match stepped (Syscall.Close fd) system with
        | SteppedCall.Close (SyscallAnswer.Completed _, system) -> system
        | other -> failwith $"close: %A{other}"

    let private boundUdp (system : World) : int * World =
        let fd, system = udp system
        fd, bind fd (at Ipv4Address.loopback 0us) system |> succeeds

    /// What each of the two datagrams of `length` bytes that `sender` now sends
    /// `receiver` adds to its two charges.
    let private twoCharges (sender : int) (receiver : int) (length : int) (system : World) : (int * int) list =
        let one (system : World) : (int * int) * World =
            let bytes, mbufs = charges receiver system

            let after =
                match (socket sender system).Phase with
                | SocketPhase.DatagramPeer _ -> send sender length system
                | _ -> sendTo sender (payload length) length (at Ipv4Address.loopback (portOf receiver system)) system
                |> succeeds

            UnixSystem.checkInvariants after |> shouldEqual []
            let bytesAfter, mbufsAfter = charges receiver after
            (bytesAfter - bytes, mbufsAfter - mbufs), after

        let first, system = one system
        let second, _ = one system
        [ first ; second ]

    let private start (informationAsked : bool) : int * int * World =
        let system =
            UnixSystem.initial SimulatedUnixPlatform.macOsArm64
            |> Launched.boot UnixSystem.pipedStandardStreams 0 (CpuId 0)

        let receiver, system = boundUdp system

        let system =
            if not informationAsked then
                system
            else

            let platform = UnixSystem.platform system

            let call =
                Syscall.SetSockOpt (
                    receiver,
                    SimulatedUnixPlatform.ipv4OptionLevel platform,
                    SimulatedUnixPlatform.packetInformationOption platform,
                    CopiedArgument.Readable (
                        (),
                        ImmutableArray.CreateRange (SimulatedUnixPlatform.encodeCInt platform 1)
                    ),
                    4u
                )

            match stepped call system with
            | SteppedCall.SetSockOpt (SetSockOptAnswer.Set, system) -> system
            | other -> failwith $"setsockopt: %A{other}"

        let sender, system = udp system
        receiver, sender, system

    let private errno (platform : SimulatedUnixPlatform) (error : UnixError option) : int =
        match error with
        | None -> 0
        | Some error -> UnixError.toRawErrnoUnder (SimulatedUnixPlatform.rawErrnoNumbering platform) error

    [<Test>]
    let ``a sender's history charges its datagrams what the probe's did`` () : unit =
        for name, informationAsked in recordings do
            let lines = linesOf name

            let rows =
                lines
                |> List.choose (fun line ->
                    let m =
                        Regex.Match (
                            line,
                            @"^5 (.*), errno (\d+): first datagram cc \+(\d+) mbcnt \+(\d+); second cc \+(\d+) mbcnt \+(\d+)$"
                        )

                    if m.Success then
                        Some (m.Groups.[1].Value, [ for i in 2..6 -> Int32.Parse m.Groups.[i].Value ])
                    else
                        None
                )

            rows.Length |> shouldEqual 29

            for history, measured in rows do
                let receiver, s, system = start informationAsked
                let other, system = boundUdp system
                let gone, system = boundUdp system
                let nobody = at Ipv4Address.loopback (portOf gone system)
                let system = close gone system
                let loopback = Ipv4Address.loopback
                let there = at loopback (portOf other system)
                let steps = history.Split ", " |> Array.toList

                let step (isLast : bool) (step : string) (system : World) : UnixError option * World =
                    match step with
                    | "nothing" -> None, system
                    | "bind 127.0.0.1"
                    | "bind 127.0.0.1 (refused)" -> bind s (at loopback 0us) system
                    | "bind 0.0.0.0" -> bind s (at Ipv4Address.any 0us) system
                    | "connect" ->
                        let port = portOf (if isLast then receiver else other) system
                        connect s SimulatedUnixPlatform.internetAddressFamily (at loopback port) system
                    | "connect to port 0" ->
                        connect s SimulatedUnixPlatform.internetAddressFamily (at loopback 0us) system
                    | "AF_UNSPEC" -> connect s 0 there system
                    | "send" ->
                        match (socket s system).Phase with
                        | SocketPhase.DatagramPeer _ -> send s 1 system
                        | _ -> sendTo s (payload 1) 1 there system
                    | "send of 0 bytes" -> sendTo s (payload 0) 0 there system
                    | "send to a port nobody has" -> sendTo s (payload 1) 1 nobody system
                    | "send to 127.0.0.2 (no address of the host)" ->
                        sendTo s (payload 1) 1 (at (Ipv4Address 0x7F000002u) there.Port) system
                    | "send of 9217 bytes (EMSGSIZE)" -> sendTo s (payload 9217) 9217 there system
                    | "send from an unmapped buffer (EFAULT)" -> sendTo s (CopiedArgument.Unmapped 8UL) 10 there system
                    | "send to 0.0.0.0 (EHOSTUNREACH)"
                    | "send to 0.0.0.0" -> sendTo s (payload 1) 1 (at Ipv4Address.any there.Port) system
                    | "send to port 0 (EADDRNOTAVAIL)" -> sendTo s (payload 1) 1 (at loopback 0us) system
                    | "send(2) unconnected (EDESTADDRREQ)" -> send s 1 system
                    | "a datagram received" ->
                        let system = bind s (at Ipv4Address.any 0us) system |> succeeds

                        let system =
                            sendTo other (payload 1) 1 (at loopback (portOf s system)) system |> succeeds

                        match stepped (Syscall.Recv (s, UserBuffer.Mapped (), 10UL, 0)) system with
                        | SteppedCall.Recv (ReadOutcome.Answered (ReadAnswer.Completed bytes), system) ->
                            bytes.Length |> shouldEqual 1
                            None, system
                        | other -> failwith $"recv: %A{other}"
                    | step -> failwith $"no replay of %s{step}"

                let error, system =
                    ((None, system), List.indexed steps)
                    ||> List.fold (fun (_, system) (i, what) -> step (i = steps.Length - 1) what system)

                let seen =
                    errno (UnixSystem.platform system) error
                    :: (twoCharges s receiver 300 system
                        |> List.collect (fun (bytes, mbufs) -> [ bytes ; mbufs ]))

                if seen <> measured then
                    failwith $"%s{history}: measured %A{measured}, got %A{seen}"

    [<Test>]
    let ``a sender's datagrams of every size are charged what the probe's were`` () : unit =
        for name, informationAsked in recordings do
            let lines = linesOf name

            let runs =
                lines
                |> List.choose (fun line ->
                    let m =
                        Regex.Match (
                            line,
                            @"^4 (.*), sizes (\d+)\.\.(\d+): first datagram cc \+size\+(\d+) mbcnt \+(\d+); second cc \+size\+(\d+) mbcnt \+(\d+)$"
                        )

                    if m.Success then
                        Some (m.Groups.[1].Value, [ for i in 2..7 -> Int32.Parse m.Groups.[i].Value ])
                    else
                        None
                )

            runs
            |> List.sumBy (fun (_, run) -> run.[1] - run.[0] + 1)
            |> shouldEqual (2 * 9217)

            for sender, run in runs do
                let receiver, s, system = start informationAsked

                let system =
                    match sender with
                    | "sent before" ->
                        let other, system = boundUdp system

                        sendTo s (payload 1) 1 (at Ipv4Address.loopback (portOf other system)) system
                        |> succeeds
                    | "bound to 127.0.0.1" -> bind s (at Ipv4Address.loopback 0us) system |> succeeds
                    | sender -> failwith $"no replay of a sender %s{sender}"

                match run with
                | [ low ; high ; firstBytes ; firstMbufs ; laterBytes ; laterMbufs ] ->
                    // A run's charges are the same throughout but for the size itself.
                    for size in List.distinct [ low ; (low + high) / 2 ; high ] do
                        (sender, size, twoCharges s receiver size system)
                        |> shouldEqual (sender, size, [ size + firstBytes, firstMbufs ; size + laterBytes, laterMbufs ])
                | _ -> failwith "unreachable"

    /// The probe's host answered as its routes had it, and `udp-sendto.c`'s, on
    /// another network, otherwise again; so the model answers neither.
    [<Test>]
    let ``a send to 255.255.255.255 from the wildcard is refused, its answer being the host's routes'`` () : unit =
        let errnos =
            linesOf "WoofWare.PosixKernel.Test.udpMbufsSenders.darwin.txt"
            |> List.choose (fun line ->
                let m =
                    Regex.Match (line, @"^6 255\.255\.255\.255 from (.*), .*: errno (\d+); then mbcnt \+\d+$")

                if m.Success then
                    Some (m.Groups.[1].Value, Int32.Parse m.Groups.[2].Value)
                else
                    None
            )

        for sender in [ "an unbound socket" ; "0.0.0.0" ] do
            errnos
            |> List.filter (fun (from, _) -> from = sender)
            |> List.map snd
            |> shouldEqual (
                [ UnixError.EACCES ; UnixError.ENETUNREACH ]
                |> List.map (Some >> errno SimulatedUnixPlatform.macOsArm64)
            )

            let _, s, system = start false

            let system =
                if sender = "0.0.0.0" then
                    bind s (at Ipv4Address.any 0us) system |> succeeds
                else
                    system

            let destination = at Ipv4Address.broadcast 9us

            let call = Syscall.SendTo (s, payload 1, 1UL, 0, inet destination system, 16u)

            match UnixSystem.tryStep (Callers.leader system) call system with
            | Error (SyscallRefusal.SendTo (SendRefusal.GroupDestination refused)) -> refused |> shouldEqual destination
            | other -> failwith $"%A{Result.map ignore other}"
