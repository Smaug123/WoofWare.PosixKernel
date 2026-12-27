namespace WoofWare.PosixKernel.Test

open System.Collections.Immutable
open FsUnitTyped
open NUnit.Framework
open WoofWare.PosixKernel

/// `UnixSocket.bind`, driven directly on a constructed system.
///
/// The screens it shares with `connect` are `TestConnect`'s; what is only here
/// is what `bind` adds — the fault *ordering*, which the two flavours disagree
/// about, and the ephemeral allocation a request for port 0 performs.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestBind =

    let private context : string = "TestBind"

    let private epoch : UnixTimestamp = UnixTimestamp.ofMillisecondsSinceEpoch 0L

    /// A simulated process on the flavour asked for, before anything has
    /// happened to it, booted with `credentials` if there are any.
    let private systemOnAs
        (credentials : Credentials option)
        (platform : SimulatedUnixPlatform)
        : UnixSystem<int, string, unit>
        =
        let configure =
            match credentials with
            | None -> id
            | Some credentials -> Launched.credentials credentials

        UnixSystem.initial platform
        |> Launched.bootWith configure UnixSystem.pipedStandardStreams 0 (CpuId 0)

    /// A simulated process on the flavour asked for, before anything has
    /// happened to it.
    let private systemOn (platform : SimulatedUnixPlatform) : UnixSystem<int, string, unit> = systemOnAs None platform


    let private platforms : SimulatedUnixPlatform list =
        [ SimulatedUnixPlatform.linuxX64 ; SimulatedUnixPlatform.macOsArm64 ]

    let private loopback (port : uint16) : Ipv4Endpoint =
        Ipv4Endpoint.ofParts Ipv4Address.loopback port

    /// The length of a well-formed `sockaddr_in`, which every row below declares
    /// unless it is testing the length itself.
    let private exactLength : uint32 = 16u

    let private socketOfKind (kind : SocketKind) (phase : SocketPhase) : SocketDescription =
        {
            Addressing = SocketAddressing.Inet None
            Kind = kind
            Protocol =
                if kind = SocketKind.Stream then
                    SocketProtocol.Tcp
                else
                    SocketProtocol.Udp
            ReuseAddress = false
            Options = SocketOptions.initial
            Phase = phase
            Drained = false
            UnsentAtRefusal = 0
            Uid = UserId.root
        }

    let private withSocket
        (socketId : SocketId)
        (socket : SocketDescription)
        (system : UnixSystem<int, string, unit>)
        : int * UnixSystem<int, string, unit>
        =
        let fd, registry =
            FileDescriptorRegistry.createSocket
                (SimulatedUnixPlatform.flavour (UnixSystem.platform system))
                socketId
                (Lone.fileDescriptors system)

        let (SocketId raw) = socketId
        let (SocketId next) = (Kernel.machine system).NextSocketId

        fd,
        Kernel.mapMachine
            (fun machine ->
                { machine with
                    Sockets = SocketTable.set socketId socket machine.Sockets
                    DatagramReceivers = ForgedSocket.receivers socketId socket machine
                    NextSocketId = SocketId (max next (raw + 1L))
                }
            )
            system
        |> Lone.withFileDescriptors registry

    /// A fresh unbound TCP socket, and the descriptor onto it, in a process
    /// booted with `credentials` if there are any.
    let private streamAs
        (credentials : Credentials option)
        (platform : SimulatedUnixPlatform)
        : int * UnixSystem<int, string, unit>
        =
        withSocket (SocketId 0L) (socketOfKind SocketKind.Stream SocketPhase.Idle) (systemOnAs credentials platform)

    /// A fresh unbound TCP socket, and the descriptor onto it.
    let private stream (platform : SimulatedUnixPlatform) : int * UnixSystem<int, string, unit> = streamAs None platform

    let private bindOrFail
        (fd : int)
        (endpoint : Ipv4Endpoint)
        (system : UnixSystem<int, string, unit>)
        : BindAnswer * UnixSystem<int, string, unit>
        =
        match
            CopyIn.bind fd (UserBuffer.Mapped ()) exactLength (CopyIn.inet (UnixSystem.platform system) endpoint) system
        with
        | Ok result -> result
        | Error refusal -> failwith $"expected an answer, got a refusal: %s{BindRefusal.describe refusal}"

    let private bound (fd : int) (endpoint : Ipv4Endpoint) (system : UnixSystem<int, string, unit>) =
        match bindOrFail fd endpoint system with
        | BindAnswer.Bound (SocketAddress.Inet bound), system -> bound, system
        | answer, _ -> failwith $"expected an IPv4 bind to succeed, got %A{answer}"

    let private bindingOf (socketId : SocketId) (system : UnixSystem<int, string, unit>) : Ipv4Binding option =
        (UnixMachineState.socket socketId (Kernel.machine system)).Ipv4Binding

    // ------------------------------------------------------------------
    // The happy path
    // ------------------------------------------------------------------

    [<TestCaseSource(nameof platforms)>]
    let ``a bind of a local address takes it`` (platform : SimulatedUnixPlatform) : unit =
        let fd, system = stream platform
        let where, system = bound fd (loopback 5000us) system

        where |> shouldEqual (loopback 5000us)

        bindingOf (SocketId 0L) system
        |> shouldEqual (
            Some
                {
                    Endpoint = loopback 5000us
                    // `bind(2)`'s own address is locked, so a later Linux refusal
                    // delivery reverts a connect's source resolution to exactly it.
                    LockedAddress = Some Ipv4Address.loopback
                    LockedPort = true
                    PortHold = PortHold.Reserved
                }
        )

    /// A request for port 0 asks for any free port, so the answer says where the
    /// socket actually landed rather than echoing the request.
    [<TestCaseSource(nameof platforms)>]
    let ``a bind of port zero allocates an ephemeral port`` (platform : SimulatedUnixPlatform) : unit =
        let fd, system = stream platform
        let where, system = bound fd (loopback 0us) system

        let low, high = UnixSystem.ephemeralPortRange system
        (where.Port >= low && where.Port <= high) |> shouldEqual true
        where.Address |> shouldEqual Ipv4Address.loopback

        // ...and the socket records where it landed, not the zero it asked for.
        match bindingOf (SocketId 0L) system with
        | Some binding -> binding.Endpoint |> shouldEqual where
        | None -> failwith "the socket is not bound"

    /// The wildcard is always bindable, whatever this machine's addresses are.
    [<TestCaseSource(nameof platforms)>]
    let ``the wildcard address is always bindable`` (platform : SimulatedUnixPlatform) : unit =
        let fd, system = stream platform

        bound fd (Ipv4Endpoint.ofParts Ipv4Address.any 5000us) system
        |> fst
        |> shouldEqual (Ipv4Endpoint.ofParts Ipv4Address.any 5000us)

    // ------------------------------------------------------------------
    // The individual faults
    // ------------------------------------------------------------------

    [<TestCaseSource(nameof platforms)>]
    let ``binding twice is EINVAL`` (platform : SimulatedUnixPlatform) : unit =
        let fd, system = stream platform
        let _, system = bound fd (loopback 5000us) system

        bindOrFail fd (loopback 5001us) system
        |> fst
        |> shouldEqual (BindAnswer.Failed UnixError.EINVAL)

    /// An address this machine does not hold. `127.0.0.9` is inside loopback's
    /// `/8` route but is not an assigned address, which is the row the two
    /// flavours read differently — Linux takes anything inside a local prefix,
    /// Darwin assigns loopback exactly one address.
    [<Test>]
    let ``an unassigned address inside a local prefix splits by flavour`` () : unit =
        let rows =
            [
                SimulatedUnixPlatform.linuxX64, None
                SimulatedUnixPlatform.macOsArm64, Some UnixError.EADDRNOTAVAIL
            ]

        for platform, expected in rows do
            let fd, system = stream platform
            let inside = Ipv4Endpoint.ofParts (Ipv4Address 0x7F000009u) 5000us

            match bindOrFail fd inside system |> fst, expected with
            | BindAnswer.Bound (SocketAddress.Inet where), None -> where |> shouldEqual inside
            | BindAnswer.Failed error, Some expected -> error |> shouldEqual expected
            | answer, expected -> failwith $"platform %O{platform}: got %A{answer}, expected %A{expected}"

    /// A port below the ceiling needs root, and root is a property of the
    /// process rather than of the socket.
    [<TestCaseSource(nameof platforms)>]
    let ``a privileged port needs root`` (platform : SimulatedUnixPlatform) : unit =
        let fd, system = stream platform

        // 1023 is the last privileged port; 1024 is the first free one.
        bindOrFail fd (loopback 1023us) system
        |> fst
        |> shouldEqual (BindAnswer.Failed UnixError.EACCES)

        bindOrFail fd (loopback 1024us) system
        |> fst
        |> shouldEqual (BindAnswer.Bound (SocketAddress.Inet (loopback 1024us)))

        let rootFd, asRoot =
            streamAs (Some (Credentials.ofIds UserId.root (GroupId.parseOrFail "test" 0u) [])) platform

        bindOrFail rootFd (loopback 1023us) asRoot
        |> fst
        |> shouldEqual (BindAnswer.Bound (SocketAddress.Inet (loopback 1023us)))

    /// Darwin asks for root only when the address is not the wildcard; Linux
    /// asks whatever the address. Measured, stream and datagram alike, at
    /// ports 1, 80 and 1023 (`docs/probes/privileged-port`).
    [<Test>]
    let ``only Darwin lets an unprivileged process bind the wildcard at a privileged port`` () : unit =
        let rows =
            [
                SimulatedUnixPlatform.linuxX64, SocketKind.Stream, false
                SimulatedUnixPlatform.linuxX64, SocketKind.Datagram, false
                SimulatedUnixPlatform.macOsArm64, SocketKind.Stream, true
                SimulatedUnixPlatform.macOsArm64, SocketKind.Datagram, true
            ]

        for platform, kind, binds in rows do
            for port in [ 1us ; 80us ; 1023us ] do
                let fd, system =
                    withSocket (SocketId 0L) (socketOfKind kind SocketPhase.Idle) (systemOn platform)

                let wildcard = Ipv4Endpoint.ofParts Ipv4Address.any port

                match bindOrFail fd wildcard system |> fst, binds with
                | BindAnswer.Bound (SocketAddress.Inet where), true -> where |> shouldEqual wildcard
                | BindAnswer.Failed UnixError.EACCES, false -> ()
                | answer, _ -> failwith $"platform %O{platform}, %O{kind}, port %d{port}: got %A{answer}"

                bindOrFail fd (loopback port) system
                |> fst
                |> shouldEqual (BindAnswer.Failed UnixError.EACCES)

    /// Whether a port below the ceiling may be bound is decided by the effective
    /// user ID alone, measured on Linux (`credentials.c`): a real or saved uid of
    /// 0 grants nothing, and an effective one does whatever the other two are.
    [<Test>]
    let ``a privileged port needs an effective uid of 0`` () : unit =
        let rows =
            [
                // real, effective, saved, measured answer
                0u, 1000u, 0u, BindAnswer.Failed UnixError.EACCES
                1000u, 0u, 1000u, BindAnswer.Bound (SocketAddress.Inet (loopback 80us))
                1000u, 1000u, 0u, BindAnswer.Failed UnixError.EACCES
            ]

        for real, effective, saved, expected in rows do
            let credentials =
                { Credentials.ofIds (UserId.parseOrFail context effective) (GroupId.parseOrFail context 1000u) [] with
                    RealUser = UserId.parseOrFail context real
                    SavedUser = UserId.parseOrFail context saved
                }

            let fd, system = streamAs (Some credentials) SimulatedUnixPlatform.linuxX64

            bindOrFail fd (loopback 80us) system |> fst |> shouldEqual expected

    /// Port 0 is not a privileged port: it is a request for an allocation rather
    /// than for a number, so the ceiling does not apply to it.
    [<TestCaseSource(nameof platforms)>]
    let ``port zero is not privileged`` (platform : SimulatedUnixPlatform) : unit =
        let fd, system = stream platform

        match bindOrFail fd (loopback 0us) system |> fst with
        | BindAnswer.Bound _ -> ()
        | BindAnswer.Failed error -> failwith $"expected an allocation, got %O{error}"

    /// Two sockets of the same kind cannot hold the same address; two of
    /// *different* kinds can, which is measured — the transports have separate
    /// port namespaces.
    [<TestCaseSource(nameof platforms)>]
    let ``a taken address is EADDRINUSE, and the namespaces are per-transport``
        (platform : SimulatedUnixPlatform)
        : unit
        =
        let first, system = stream platform
        let _, system = bound first (loopback 5000us) system

        let second, system =
            withSocket (SocketId 1L) (socketOfKind SocketKind.Stream SocketPhase.Idle) system

        bindOrFail second (loopback 5000us) system
        |> fst
        |> shouldEqual (BindAnswer.Failed UnixError.EADDRINUSE)

        let datagram, system =
            withSocket (SocketId 2L) (socketOfKind SocketKind.Datagram SocketPhase.Idle) system

        bindOrFail datagram (loopback 5000us) system
        |> fst
        |> shouldEqual (BindAnswer.Bound (SocketAddress.Inet (loopback 5000us)))

    /// A family that is neither `AF_INET` nor `AF_UNSPEC`.
    [<TestCaseSource(nameof platforms)>]
    let ``a foreign family is EAFNOSUPPORT`` (platform : SimulatedUnixPlatform) : unit =
        let fd, system = stream platform

        CopyIn.bind fd (UserBuffer.Mapped ()) exactLength (CopyIn.blob platform 99 (loopback 5000us)) system
        |> shouldEqual (Ok (BindAnswer.Failed UnixError.EAFNOSUPPORT, system))

    /// `AF_UNSPEC` is two rules. Linux takes it only with an all-zero address;
    /// Darwin reads the address out of it and binds, exactly as for `AF_INET`.
    [<Test>]
    let ``AF_UNSPEC is two different rules`` () : unit =
        for platform in platforms do
            let fd, system = stream platform

            // A zero address: both take it.
            match
                CopyIn.bind
                    fd
                    (UserBuffer.Mapped ())
                    exactLength
                    (CopyIn.blob platform 0 (Ipv4Endpoint.ofParts Ipv4Address.any 5000us))
                    system
            with
            | Ok (BindAnswer.Bound _, _) -> ()
            | other -> failwith $"platform %O{platform}: expected a bind of the zero address, got %A{other}"

            // A non-zero one: Linux refuses, Darwin binds it.
            let answer =
                CopyIn.bind fd (UserBuffer.Mapped ()) exactLength (CopyIn.blob platform 0 (loopback 5000us)) system

            match SimulatedUnixPlatform.flavour platform, answer with
            | SimulatedUnixFlavour.Linux, Ok (BindAnswer.Failed UnixError.EAFNOSUPPORT, _) -> ()
            | SimulatedUnixFlavour.Darwin, Ok (BindAnswer.Bound (SocketAddress.Inet where), _) ->
                where |> shouldEqual (loopback 5000us)
            | flavour, other -> failwith $"flavour %O{flavour}: got %A{other}"

    // ------------------------------------------------------------------
    // The ordering, which is what `bind` adds over its parts
    // ------------------------------------------------------------------

    /// The two flavours rank the faults differently, and these are the two pairs
    /// that show it. The expected errnos are written out rather than asked of
    /// `firstBindFault`, which is the thing under test: a row that consulted it
    /// would agree with any order at all.
    ///
    /// Measured (`bindFaultOrder`): Linux ranks the address ahead of the
    /// privileged port ahead of already-bound; Darwin ranks already-bound ahead
    /// of the address ahead of the privileged port.
    [<Test>]
    let ``already-bound and privileged-port are ordered per flavour`` () : unit =
        let rows =
            [
                // Linux: PrivilegedPort comes first, so EACCES.
                SimulatedUnixPlatform.linuxX64, UnixError.EACCES
                // Darwin: AlreadyBound comes first, so EINVAL.
                SimulatedUnixPlatform.macOsArm64, UnixError.EINVAL
            ]

        for platform, expected in rows do
            let fd, system = stream platform
            let _, system = bound fd (loopback 5000us) system

            bindOrFail fd (loopback 1023us) system
            |> fst
            |> shouldEqual (BindAnswer.Failed expected)

    /// A multicast address on a socket that is already bound. The flavours
    /// judge it differently, not merely in a different place: Linux accepts it
    /// as an address and answers EINVAL for the socket already being bound;
    /// Darwin's stream bind rules it out with the family, EAFNOSUPPORT, before
    /// it asks whether the socket is bound. Measured
    /// (`sockaddr-bind-ladder.c`, Z).
    [<Test>]
    let ``a multicast address on a bound stream socket is answered as measured`` () : unit =
        let multicast = Ipv4Address 0xE0000001u

        let attempt (platform : SimulatedUnixPlatform) =
            let fd, system = stream platform
            let _, system = bound fd (loopback 5000us) system

            CopyIn.bind
                fd
                (UserBuffer.Mapped ())
                exactLength
                (CopyIn.inet platform (Ipv4Endpoint.ofParts multicast 5000us))
                system

        match attempt SimulatedUnixPlatform.linuxX64 with
        | Ok (BindAnswer.Failed UnixError.EINVAL, _) -> ()
        | other -> failwith $"Linux: expected EINVAL, got %A{other}"

        match attempt SimulatedUnixPlatform.macOsArm64 with
        | Ok (BindAnswer.Failed UnixError.EAFNOSUPPORT, _) -> ()
        | other -> failwith $"Darwin: expected EAFNOSUPPORT, got %A{other}"

    // ------------------------------------------------------------------
    // SO_REUSEADDR, which bind reads and never writes
    // ------------------------------------------------------------------

    /// `bind(2)` consults `SO_REUSEADDR` and leaves it as it found it, whether
    /// the bind succeeds, fails on the address, or fails on the buffer before
    /// the address is read -- and whichever way the flag was set beforehand.
    [<TestCaseSource(nameof platforms)>]
    let ``bind leaves SO_REUSEADDR as it found it`` (platform : SimulatedUnixPlatform) : unit =
        let attempts =
            [
                UserBuffer.Mapped (), loopback 5000us, true
                UserBuffer.Mapped (), loopback 1023us, false
                UserBuffer.Unmapped 4096UL, loopback 5000us, false
            ]

        for reuse in [ false ; true ] do
            for destination, endpoint, succeeds in attempts do
                let fd, system =
                    withSocket
                        (SocketId 0L)
                        { socketOfKind SocketKind.Stream SocketPhase.Idle with
                            ReuseAddress = reuse
                        }
                        (systemOn platform)

                match CopyIn.bind fd destination exactLength (CopyIn.inet platform endpoint) system with
                | Ok (answer, after) ->
                    (match answer with
                     | BindAnswer.Bound _ -> true
                     | BindAnswer.Failed _ -> false)
                    |> shouldEqual succeeds

                    (UnixMachineState.socket (SocketId 0L) (Kernel.machine after)).ReuseAddress
                    |> shouldEqual reuse
                | Error refusal -> failwith $"expected an answer, got a refusal: %s{BindRefusal.describe refusal}"

    // ------------------------------------------------------------------
    // Refusals
    // ------------------------------------------------------------------

    /// A bind of a multicast address that would succeed is refused, since
    /// nothing downstream could honour the binding: Linux's on a fresh stream
    /// socket, and Darwin's on a fresh datagram one. Darwin's stream bind
    /// answers EAFNOSUPPORT instead, which needs no model of multicast.
    [<TestCaseSource(nameof platforms)>]
    let ``a multicast address that would bind is refused`` (platform : SimulatedUnixPlatform) : unit =
        let multicast = Ipv4Address 0xE0000001u

        let attempt (fd : int) (system : UnixSystem<int, string, unit>) =
            CopyIn.bind
                fd
                (UserBuffer.Mapped ())
                exactLength
                (CopyIn.inet platform (Ipv4Endpoint.ofParts multicast 5000us))
                system

        let fd, system = stream platform

        let datagram, datagramSystem =
            withSocket (SocketId 0L) (socketOfKind SocketKind.Datagram SocketPhase.Idle) (systemOn platform)

        match SimulatedUnixPlatform.flavour platform with
        | SimulatedUnixFlavour.Linux ->
            attempt fd system
            |> shouldEqual (Error (BindRefusal.UnmodelledMulticast (SocketId 0L, multicast)))
        | SimulatedUnixFlavour.Darwin ->
            attempt fd system
            |> shouldEqual (Ok (BindAnswer.Failed UnixError.EAFNOSUPPORT, system))

        attempt datagram datagramSystem
        |> shouldEqual (Error (BindRefusal.UnmodelledMulticast (SocketId 0L, multicast)))

    /// A socket whose connect to 127.0.0.1:1, where nothing is bound, was
    /// refused: blocking, or non-blocking with the refusal left pending.
    /// `prepare` runs on the socket first. Answers the port the refused socket
    /// reports.
    let private refusedSocket
        (platform : SimulatedUnixPlatform)
        (blocking : bool)
        (prepare : int -> UnixSystem<int, string, unit> -> UnixSystem<int, string, unit>)
        : uint16 * UnixSystem<int, string, unit>
        =
        let fd, system = stream platform
        let system = prepare fd system

        let system =
            if blocking then
                system
            else
                Lone.withFileDescriptors
                    (FileDescriptorRegistry.setNonBlocking fd true (Lone.fileDescriptors system))
                    system

        let expected =
            if blocking then
                UnixError.ECONNREFUSED
            else
                UnixError.EINPROGRESS

        match CopyIn.connect fd (UserBuffer.Mapped ()) exactLength (CopyIn.inet platform (loopback 1us)) system with
        | Ok (SyscallAnswer.Failed error, system) when error = expected ->
            match bindingOf (SocketId 0L) system with
            | Some binding -> binding.Endpoint.Port, system
            | None -> failwith "the refused socket reports no port"
        | other -> failwith $"connect to a closed port: %A{other}"

    /// What a fresh socket's bind of 127.0.0.1 at `port` answers beside the
    /// refused one.
    let private freshBind (port : uint16) (system : UnixSystem<int, string, unit>) : BindAnswer =
        let fd, system =
            withSocket (SocketId 1L) (socketOfKind SocketKind.Stream SocketPhase.Idle) system

        bindOrFail fd (loopback port) system |> fst

    /// A refused connect gives back a port the socket's own implicit bind
    /// chose, on both flavours, though `getsockname` goes on reporting it
    /// (measured, `docs/probes/refused-connect-port`, rows Ib1, In1 and Is1).
    [<TestCaseSource(nameof platforms)>]
    let ``a refused connect's implicit port does not hold off a bind`` (platform : SimulatedUnixPlatform) : unit =
        for blocking in [ true ; false ] do
            let port, system = refusedSocket platform blocking (fun _ system -> system)

            match freshBind port system with
            | BindAnswer.Bound _ -> ()
            | answer -> failwith $"blocking %b{blocking}: bind 127.0.0.1:%d{port} beside the refused socket: %A{answer}"

    /// A port bind(2) chose is kept by Linux, as `tcp_set_state` keeps a
    /// locked port, and given back by Darwin too (measured,
    /// `docs/probes/refused-connect-port`, rows Xb1 and Xn1).
    [<TestCaseSource(nameof platforms)>]
    let ``a refused connect gives back a port bind chose under Darwin alone``
        (platform : SimulatedUnixPlatform)
        : unit
        =
        for blocking in [ true ; false ] do
            let port, system =
                refusedSocket platform blocking (fun fd system -> bound fd (loopback 47000us) system |> snd)

            port |> shouldEqual 47000us

            let expected =
                match SimulatedUnixPlatform.flavour platform with
                | SimulatedUnixFlavour.Linux -> BindAnswer.Failed UnixError.EADDRINUSE
                | SimulatedUnixFlavour.Darwin -> BindAnswer.Bound (SocketAddress.Inet (loopback port))

            freshBind port system |> shouldEqual expected

    /// A port-0 bind that finds the whole range taken: Linux answers
    /// EADDRINUSE, leaving the socket unbound (measured,
    /// `docs/probes/ephemeral-search`, the rows ending in B). Darwin answers
    /// EADDRNOTAVAIL, but this library's search can pass over a port Darwin's
    /// would take, so it refuses.
    [<TestCaseSource(nameof platforms)>]
    let ``an exhausted ephemeral range is answered under Linux and refused under Darwin``
        (platform : SimulatedUnixPlatform)
        : unit
        =
        let system = systemOn platform

        // One port in the range, and a socket already holding it.
        let system =
            Kernel.mapMachine
                (fun machine ->
                    { machine with
                        EphemeralPortRange = (40000us, 40000us)
                        NextEphemeralPort = 40000us
                    }
                )
                system

        let holder, system =
            withSocket (SocketId 1L) (socketOfKind SocketKind.Stream SocketPhase.Idle) system

        let _, system = bound holder (loopback 40000us) system

        let fd, system =
            withSocket (SocketId 0L) (socketOfKind SocketKind.Stream SocketPhase.Idle) system

        let expected =
            match SimulatedUnixPlatform.flavour platform with
            | SimulatedUnixFlavour.Linux -> Ok (BindAnswer.Failed UnixError.EADDRINUSE, system)
            | SimulatedUnixFlavour.Darwin -> Error (BindRefusal.EphemeralPortsExhausted (40000us, 40000us))

        CopyIn.bind fd (UserBuffer.Mapped ()) exactLength (CopyIn.inet platform (loopback 0us)) system
        |> shouldEqual expected

    /// The byte-count contract `connect` states, restated because `bind` is a
    /// second caller of it and a short copy here is just as silent.
    [<TestCaseSource(nameof platforms)>]
    let ``passing fewer bytes than the copy takes is a caller bug`` (platform : SimulatedUnixPlatform) : unit =
        let fd, system = stream platform

        let e =
            Assert.Throws<System.InvalidOperationException> (fun () ->
                Lone.UnixSocket.tryBindBytes fd (UserBuffer.Mapped ()) exactLength ImmutableArray.Empty system
                |> ignore<_>
            )

        e.Message |> shouldContainText "have different answers"
