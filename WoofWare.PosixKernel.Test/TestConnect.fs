namespace WoofWare.PosixKernel.Test

open System.Collections.Immutable
open FsUnitTyped
open NUnit.Framework
open WoofWare.PosixKernel

/// `UnixSocket.admitSockaddrCopy` and `UnixConnection.connect`, driven directly on a
/// constructed system.
///
/// Two jobs. The first is the admission itself: which screens precede the
/// sockaddr copy, and how many of its bytes the copy takes. The second is a
/// floor under `connectSocket`, the largest function in the library, beside the
/// rows `TestSocketTable` drives it through.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestConnect =

    let private context : string = "TestConnect"

    let private epoch : UnixTimestamp = UnixTimestamp.ofMillisecondsSinceEpoch 0L

    /// `AF_INET`'s number, which the two platforms agree on -- so, unlike
    /// `AF_INET6`, it takes no platform argument.
    let private inetFamily (_platform : SimulatedUnixPlatform) : int =
        SimulatedUnixPlatform.internetAddressFamily

    /// A simulated process on the flavour asked for, before anything has
    /// happened to it, on a machine with no local routes, booted from an image
    /// `configure` configured.
    let private systemOnWith
        (configure : UnixBootImage<int, string, unit> -> UnixBootImage<int, string, unit>)
        (platform : SimulatedUnixPlatform)
        : UnixSystem<int, string, unit>
        =
        UnixSystem.initial platform
        |> UnixBootImage.withLocalIpv4Addresses UnixSystem.defaultLocalIpv4Addresses []
        |> configure
        |> Launched.boot UnixSystem.pipedStandardStreams 0 (CpuId 0)

    /// A simulated process on the flavour asked for, before anything has
    /// happened to it, on a machine with no local routes.
    let private systemOn (platform : SimulatedUnixPlatform) : UnixSystem<int, string, unit> = systemOnWith id platform


    let private platforms : SimulatedUnixPlatform list =
        [ SimulatedUnixPlatform.linuxX64 ; SimulatedUnixPlatform.macOsArm64 ]

    let private loopback (port : uint16) : Ipv4Endpoint =
        Ipv4Endpoint.ofParts Ipv4Address.loopback port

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

    let private streamSocket (binding : Ipv4Binding option) (phase : SocketPhase) : SocketDescription =
        {
            Addressing = SocketAddressing.Inet binding
            Kind = SocketKind.Stream
            Protocol = SocketProtocol.Tcp
            ReuseAddress = false
            Options = SocketOptions.initial
            Phase = phase
            Drained = false
            Uid = UserId.root
        }

    let private boundAt (endpoint : Ipv4Endpoint) : Ipv4Binding option =
        Some
            {
                Endpoint = endpoint
                LockedAddress = Some endpoint.Address
                LockedPort = true
                PortHold = PortHold.Reserved
            }

    /// A client socket bound to loopback, and the descriptor it is open on.
    let private client (platform : SimulatedUnixPlatform) : int * UnixSystem<int, string, unit> =
        withSocket (SocketId 0L) (streamSocket (boundAt (loopback 40000us)) SocketPhase.Idle) (systemOn platform)

    /// A client bound to loopback plus a listener at `port` with an empty queue.
    let private clientAndListener
        (platform : SimulatedUnixPlatform)
        (port : uint16)
        : int * UnixSystem<int, string, unit>
        =
        let fd, system = client platform

        let listener =
            streamSocket
                (boundAt (loopback port))
                (SocketPhase.Listening
                    {
                        Backlog = 8
                        Queue = []
                    })

        let _, system = withSocket (SocketId 1L) listener system
        fd, system

    let private admitOrFail
        (fd : int)
        (destination : UserBuffer<unit>)
        (declaredLength : uint32)
        (system : UnixSystem<int, string, unit>)
        : SockaddrCopyAdmission
        =
        match Lone.UnixSocket.tryAdmitSockaddrCopy SockaddrCopySyscall.Connect fd destination declaredLength system with
        | Ok admission -> admission
        | Error refusal -> failwith $"expected an admission, got a refusal: %s{SockaddrCopyRefusal.describe refusal}"

    /// The full call, for a caller holding a well-formed IPv4 sockaddr naming
    /// `destination`.
    let private connectTo
        (fd : int)
        (declaredLength : uint32)
        (destination : Ipv4Endpoint)
        (system : UnixSystem<int, string, unit>)
        : SyscallAnswer * UnixSystem<int, string, unit>
        =
        let blob =
            CopyIn.blob (UnixSystem.platform system) (inetFamily (UnixSystem.platform system)) destination

        match CopyIn.connect fd (UserBuffer.Mapped ()) declaredLength blob system with
        | Ok result -> result
        | Error refusal -> failwith $"expected an answer, got a refusal: %s{ConnectRefusal.describe refusal}"

    // ------------------------------------------------------------------
    // The admission's screens
    // ------------------------------------------------------------------

    [<TestCaseSource(nameof platforms)>]
    let ``a descriptor that is not open is EBADF`` (platform : SimulatedUnixPlatform) : unit =
        admitOrFail 99 (UserBuffer.Mapped ()) 16u (systemOn platform)
        |> shouldEqual (SockaddrCopyAdmission.Answered UnixError.EBADF)

    [<TestCaseSource(nameof platforms)>]
    let ``a descriptor that is not a socket is ENOTSOCK`` (platform : SimulatedUnixPlatform) : unit =
        let system = systemOn platform

        let fileFd, registry =
            FileDescriptorRegistry.openFile
                (DescriptorFlags.none (SimulatedUnixPlatform.flavour (UnixSystem.platform system)))
                (OpenFileStatus.none (SimulatedUnixPlatform.flavour (UnixSystem.platform system)))
                false
                (ForgedName.ofInode system (InodeNumber 1L))
                (InodeNumber 1L)
                FileAccessMode.ReadOnly
                (Lone.fileDescriptors system)

        let queueFd, registry =
            FileDescriptorRegistry.createEpoll SimulatedUnixFlavour.Linux registry

        let system = Lone.withFileDescriptors registry system

        for fd in [ 0 ; fileFd ; queueFd ] do
            admitOrFail fd (UserBuffer.Mapped ()) 16u system
            |> shouldEqual (SockaddrCopyAdmission.Answered UnixError.ENOTSOCK)

    /// A copy that succeeds reaches a socket in an unmodelled domain, which is
    /// refused: there is no destination to connect to. (Linux judges the length
    /// and the copy before the socket, so a length it rejects outright is
    /// answered there instead; `TestSocketAddressLength` holds that order.)
    [<TestCaseSource(nameof platforms)>]
    let ``a socket in an unmodelled domain is refused`` (platform : SimulatedUnixPlatform) : unit =
        let socket =
            { streamSocket None SocketPhase.Idle with
                Addressing = SocketAddressing.Unix None
            }

        let fd, system = withSocket (SocketId 0L) socket (systemOn platform)

        Lone.UnixSocket.tryAdmitSockaddrCopy SockaddrCopySyscall.Connect fd (UserBuffer.Mapped ()) 16u system
        |> shouldEqual (Error (SockaddrCopyRefusal.UnmodelledDomain (SocketId 0L, SocketDomain.Unix)))

        // An IPv6 datagram socket's addresses are not modelled either.
        let socket =
            { streamSocket None SocketPhase.Idle with
                Addressing = SocketAddressing.Inet6DualMode None
                Kind = SocketKind.Datagram
            }

        let fd, system = withSocket (SocketId 0L) socket (systemOn platform)

        Lone.UnixSocket.tryAdmitSockaddrCopy SockaddrCopySyscall.Connect fd (UserBuffer.Mapped ()) 28u system
        |> shouldEqual (Error (SockaddrCopyRefusal.UnmodelledInet6Kind (SocketId 0L, SocketKind.Datagram)))

    /// `connectSocket` skips the descriptor screens, but not the domain's: a
    /// Unix-domain socket has no IPv4 destination to connect to, even with a
    /// listener at the address its bytes would name as one.
    [<TestCaseSource(nameof platforms)>]
    let ``connectSocket refuses a Unix-domain socket as connect does`` (platform : SimulatedUnixPlatform) : unit =
        let _, system = clientAndListener platform 5000us

        let system =
            Kernel.mapMachine
                (fun machine ->
                    { machine with
                        Sockets =
                            SocketTable.set
                                (SocketId 0L)
                                { streamSocket None SocketPhase.Idle with
                                    Addressing = SocketAddressing.initial SocketDomain.Unix false
                                }
                                machine.Sockets
                    }
                )
                system

        Lone.UnixConnection.connectSocket
            (SocketId 0L)
            false
            16u
            (CopyIn.mapped platform 16u (CopyIn.inet platform (loopback 5000us)))
            system
        |> shouldEqual (
            Error (ConnectRefusal.Copy (SockaddrCopyRefusal.UnmodelledDomain (SocketId 0L, SocketDomain.Unix)))
        )

        // A length the copy-in rejects outright: Linux's connect answers it
        // before anything about the socket, Darwin's after the domain.
        let unixFd, unixSystem =
            withSocket
                (SocketId 9L)
                ({ streamSocket None SocketPhase.Idle with
                    Addressing = SocketAddressing.Unix None
                })
                system

        let overlong =
            match SimulatedUnixPlatform.flavour platform with
            | SimulatedUnixFlavour.Linux -> 129u
            | SimulatedUnixFlavour.Darwin -> 256u

        let viaSocket =
            Lone.UnixConnection.connectSocket (SocketId 9L) false overlong ImmutableArray.Empty unixSystem

        viaSocket
        |> shouldEqual (
            CopyIn.connect unixFd (UserBuffer.Mapped ()) overlong (CopyIn.inet platform (loopback 5000us)) unixSystem
        )

        match SimulatedUnixPlatform.flavour platform with
        | SimulatedUnixFlavour.Linux ->
            viaSocket
            |> shouldEqual (Ok (SyscallAnswer.Failed UnixError.EINVAL, unixSystem))
        | SimulatedUnixFlavour.Darwin ->
            viaSocket
            |> shouldEqual (
                Error (ConnectRefusal.Copy (SockaddrCopyRefusal.UnmodelledDomain (SocketId 9L, SocketDomain.Unix)))
            )

    /// Measured: Linux takes 16 through 128 and answers EINVAL above, Darwin
    /// insists on exactly 16, answers EINVAL up to 255, and ENAMETOOLONG beyond.
    /// Only the outright rejections are answers *before the copy*; the rest reach
    /// the ladder, which has its own answer for a length it will not accept.
    [<Test>]
    let ``an over-long sockaddr is rejected before the copy`` () : unit =
        let rows =
            [
                SimulatedUnixPlatform.linuxX64, 129u, UnixError.EINVAL
                SimulatedUnixPlatform.macOsArm64, 256u, UnixError.ENAMETOOLONG
            ]

        for platform, declaredLength, expected in rows do
            let fd, system = client platform

            admitOrFail fd (UserBuffer.Mapped ()) declaredLength system
            |> shouldEqual (SockaddrCopyAdmission.Answered expected)

    /// Under the length the *other* flavour rejects, each admits the copy — which
    /// is what stops the row above from passing for the wrong reason.
    [<Test>]
    let ``each flavour admits the length the other rejects`` () : unit =
        for platform, declaredLength in
            [
                SimulatedUnixPlatform.linuxX64, 128u
                SimulatedUnixPlatform.macOsArm64, 255u
            ] do
            let fd, system = client platform

            admitOrFail fd (UserBuffer.Mapped ()) declaredLength system
            |> shouldEqual (SockaddrCopyAdmission.Transfer (int declaredLength))

    // ------------------------------------------------------------------
    // How many bytes the copy takes
    // ------------------------------------------------------------------

    /// Linux's `move_addr_to_kernel` copies at any positive length; Darwin's
    /// `getsockaddr` reads nothing at a length that does not reach `sa_family`.
    /// So the two disagree about whether the caller's buffer is touched at all
    /// for a length of 1, and that is the whole reason the admission exists.
    [<Test>]
    let ``the copy's extent is the flavour's, not the length's`` () : unit =
        let rows =
            [
                // (platform, declaredLength, expected admission)
                SimulatedUnixPlatform.linuxX64, 0u, SockaddrCopyAdmission.Transfer (0)
                SimulatedUnixPlatform.linuxX64, 1u, SockaddrCopyAdmission.Transfer (1)
                SimulatedUnixPlatform.linuxX64, 2u, SockaddrCopyAdmission.Transfer (2)
                SimulatedUnixPlatform.linuxX64, 7u, SockaddrCopyAdmission.Transfer (7)
                SimulatedUnixPlatform.linuxX64, 8u, SockaddrCopyAdmission.Transfer (8)
                SimulatedUnixPlatform.linuxX64, 16u, SockaddrCopyAdmission.Transfer (16)

                // Darwin's family is one byte at offset 1, so a length of 2
                // reaches it and a length of 1 does not — and at 1 the kernel
                // reads nothing at all.
                SimulatedUnixPlatform.macOsArm64, 0u, SockaddrCopyAdmission.Transfer (0)
                SimulatedUnixPlatform.macOsArm64, 1u, SockaddrCopyAdmission.Transfer (0)
                SimulatedUnixPlatform.macOsArm64, 2u, SockaddrCopyAdmission.Transfer (2)
                SimulatedUnixPlatform.macOsArm64, 7u, SockaddrCopyAdmission.Transfer (7)
                SimulatedUnixPlatform.macOsArm64, 8u, SockaddrCopyAdmission.Transfer (8)
                SimulatedUnixPlatform.macOsArm64, 16u, SockaddrCopyAdmission.Transfer (16)
            ]

        for platform, declaredLength, expected in rows do
            let fd, system = client platform

            admitOrFail fd (UserBuffer.Mapped ()) declaredLength system
            |> shouldEqual expected

    /// A call whose copy takes no bytes never looks at the buffer, so every
    /// classification succeeds there — including the two a copy refuses.
    [<Test>]
    let ``a copy of no bytes admits any buffer`` () : unit =
        let buffers =
            [
                (UserBuffer.Mapped ())
                UserBuffer.Unmapped 4096UL
                UserBuffer.Opaque
                UserBuffer.Addressless
            ]

        // Length 0 on both, and Darwin's length 1, which reaches no family.
        let rows =
            [
                SimulatedUnixPlatform.linuxX64, 0u
                SimulatedUnixPlatform.macOsArm64, 0u
                SimulatedUnixPlatform.macOsArm64, 1u
            ]

        for platform, declaredLength in rows do
            for destination in buffers do
                let fd, system = client platform

                admitOrFail fd destination declaredLength system
                |> shouldEqual (SockaddrCopyAdmission.Transfer (0))

    /// An unmapped buffer is an ordinary EFAULT once the copy happens: unlike
    /// `accept`'s copy-*out*, nothing has been consumed by the time it faults.
    [<TestCaseSource(nameof platforms)>]
    let ``an unmapped buffer the copy reaches is EFAULT`` (platform : SimulatedUnixPlatform) : unit =
        let fd, system = client platform

        admitOrFail fd (UserBuffer.Unmapped 4096UL) 16u system
        |> shouldEqual (SockaddrCopyAdmission.Answered UnixError.EFAULT)

    /// The two classifications a client cannot represent are refusals, not
    /// EFAULT: the memory really is there and a real kernel really would copy it.
    [<TestCaseSource(nameof platforms)>]
    let ``a buffer the client cannot represent is refused`` (platform : SimulatedUnixPlatform) : unit =
        let rows =
            [
                UserBuffer.Opaque, BufferRefusal.OpaqueAtTransfer
                UserBuffer.Addressless, BufferRefusal.AddresslessAtTransfer
            ]

        for destination, expected in rows do
            let fd, system = client platform

            Lone.UnixSocket.tryAdmitSockaddrCopy SockaddrCopySyscall.Connect fd destination 16u system
            |> shouldEqual (Error (SockaddrCopyRefusal.Buffer expected))

    /// The length verdict precedes the buffer: a length the copy helper rejects
    /// outright answers its own errno rather than EFAULT, whatever the pointer.
    [<Test>]
    let ``the length verdict outranks the buffer`` () : unit =
        for platform, declaredLength, expected in
            [
                SimulatedUnixPlatform.linuxX64, 129u, UnixError.EINVAL
                SimulatedUnixPlatform.macOsArm64, 256u, UnixError.ENAMETOOLONG
            ] do
            let fd, system = client platform

            admitOrFail fd (UserBuffer.Unmapped 4096UL) declaredLength system
            |> shouldEqual (SockaddrCopyAdmission.Answered expected)

    // ------------------------------------------------------------------
    // `connect` against what the admission asked for
    // ------------------------------------------------------------------

    /// A field this kernel could not read and a field holding zero have
    /// different measured answers, so `connect` refuses to be handed any number
    /// of bytes but the copy's, rather than silently answering for the wrong
    /// one.
    [<TestCaseSource(nameof platforms)>]
    let ``passing bytes other than the copy's is a caller bug`` (platform : SimulatedUnixPlatform) : unit =
        let fd, system = client platform
        let blob = CopyIn.inet platform (loopback 5000us)

        // The copy takes 16 bytes, so every other count is wrong.
        for passed in [ 0 ; 2 ; 8 ; 15 ; 17 ] do
            let e =
                Assert.Throws<System.InvalidOperationException> (fun () ->
                    Lone.UnixConnection.tryConnectBytes
                        fd
                        (UserBuffer.Mapped ())
                        16u
                        (CopyIn.prefix blob passed)
                        system
                    |> ignore<_>
                )

            e.Message |> shouldContainText "have different answers"

    /// ...and the admission's own answers come back through `connect` unchanged,
    /// so a caller that never asked is not punished for it.
    [<TestCaseSource(nameof platforms)>]
    let ``connect repeats the admission's answers`` (platform : SimulatedUnixPlatform) : unit =
        Lone.UnixConnection.tryConnectBytes 99 (UserBuffer.Mapped ()) 16u ImmutableArray.Empty (systemOn platform)
        |> shouldEqual (Ok (SyscallAnswer.Failed UnixError.EBADF, systemOn platform))

    // ------------------------------------------------------------------
    // A floor under the ladder itself
    // ------------------------------------------------------------------

    /// The happy path, end to end through the entry point: a blocking connect to
    /// a listening loopback socket completes and queues the connection.
    [<TestCaseSource(nameof platforms)>]
    let ``a blocking connect to a listener completes`` (platform : SimulatedUnixPlatform) : unit =
        let fd, system = clientAndListener platform 5000us

        let outcome, system = connectTo fd 16u (loopback 5000us) system
        outcome |> shouldEqual (SyscallAnswer.Completed 0L)

        match (UnixMachineState.socket (SocketId 0L) (Kernel.machine system)).Phase with
        | SocketPhase.Established _ -> ()
        | other -> failwith $"expected Established, got %A{other}"

        match (UnixMachineState.socket (SocketId 1L) (Kernel.machine system)).Phase with
        | SocketPhase.Listening listenState -> listenState.Queue |> List.length |> shouldEqual 1
        | other -> failwith $"expected Listening, got %A{other}"

    /// Measured on both kernels, even on loopback: a non-blocking connect answers
    /// EINPROGRESS and latches the completion on the phase.
    [<TestCaseSource(nameof platforms)>]
    let ``a non-blocking connect answers EINPROGRESS`` (platform : SimulatedUnixPlatform) : unit =
        let fd, system = clientAndListener platform 5000us

        let system =
            Lone.withFileDescriptors
                (FileDescriptorRegistry.setNonBlocking fd true (Lone.fileDescriptors system))
                system

        let outcome, system = connectTo fd 16u (loopback 5000us) system
        outcome |> shouldEqual (SyscallAnswer.Failed UnixError.EINPROGRESS)

        // The connection is made whatever the syscall answered.
        match (UnixMachineState.socket (SocketId 1L) (Kernel.machine system)).Phase with
        | SocketPhase.Listening listenState -> listenState.Queue |> List.length |> shouldEqual 1
        | other -> failwith $"expected Listening, got %A{other}"

    /// A second connect on an established socket, which is the one row the two
    /// flavours reach by different routes and answer the same.
    [<TestCaseSource(nameof platforms)>]
    let ``connecting an established socket is EISCONN`` (platform : SimulatedUnixPlatform) : unit =
        let fd, system = clientAndListener platform 5000us
        let _, system = connectTo fd 16u (loopback 5000us) system

        connectTo fd 16u (loopback 5000us) system
        |> fst
        |> shouldEqual (SyscallAnswer.Failed UnixError.EISCONN)

    /// Nothing is listening, so the SYN is refused. Blocking, so the refusal is
    /// delivered inline rather than latched.
    [<TestCaseSource(nameof platforms)>]
    let ``a blocking connect to a closed port is ECONNREFUSED`` (platform : SimulatedUnixPlatform) : unit =
        let fd, system = client platform

        connectTo fd 16u (loopback 5000us) system
        |> fst
        |> shouldEqual (SyscallAnswer.Failed UnixError.ECONNREFUSED)

    // ------------------------------------------------------------------
    // What this kernel refuses, by type
    // ------------------------------------------------------------------

    /// The refusal `connect` answers, for the rows about what this kernel
    /// will not model. Each is a case a client can match on rather than a
    /// message it would have to read.
    let private refusedBy
        (fd : int)
        (destination : Ipv4Endpoint)
        (system : UnixSystem<int, string, unit>)
        : ConnectRefusal
        =
        match
            CopyIn.connect fd (UserBuffer.Mapped ()) 16u (CopyIn.inet (UnixSystem.platform system) destination) system
        with
        | Error refusal -> refusal
        | Ok answer -> failwith $"expected a refusal, got %A{answer}"

    [<TestCaseSource(nameof platforms)>]
    let ``a seqpacket socket's connect is refused as unmeasured`` (platform : SimulatedUnixPlatform) : unit =
        let seqPacket =
            { streamSocket None SocketPhase.Idle with
                Kind = SocketKind.SeqPacket
            }

        let fd, system = withSocket (SocketId 0L) seqPacket (systemOn platform)

        refusedBy fd (loopback 5000us) system
        |> shouldEqual (ConnectRefusal.UnmeasuredKind (SocketId 0L, SocketKind.SeqPacket))

    /// 127.0.0.2 is on both flavours' loopback route. Linux takes it as
    /// local, and connects to it from 127.0.0.1, refused where nothing
    /// listens; Darwin holds no such address and drops the SYN, which is
    /// refused (measured, `docs/probes/loopback-alias-connect`, rows SNf).
    [<TestCaseSource(nameof platforms)>]
    let ``an unbound connect to an unheld loopback address other than 127.0.0.1``
        (platform : SimulatedUnixPlatform)
        : unit
        =
        let fd, system =
            withSocket (SocketId 0L) (streamSocket None SocketPhase.Idle) (systemOn platform)

        let system =
            Kernel.mapMachine
                (fun machine ->
                    { machine with
                        LocalRoutes = UnixSystem.defaultLocalRoutes
                    }
                )
                system

        let other = Ipv4Endpoint.ofParts (Ipv4Address 0x7F000002u) 5000us

        match SimulatedUnixPlatform.flavour platform with
        | SimulatedUnixFlavour.Linux ->
            let answer, system = connectTo fd 16u other system
            answer |> shouldEqual (SyscallAnswer.Failed UnixError.ECONNREFUSED)

            // The refusal reverts the address it resolved to the wildcard,
            // and keeps the port.
            match (UnixMachineState.socket (SocketId 0L) (Kernel.machine system)).Ipv4Binding with
            | Some binding -> binding.Endpoint.Address |> shouldEqual Ipv4Address.any
            | None -> failwith "the refused socket holds no binding"
        | SimulatedUnixFlavour.Darwin ->
            refusedBy fd other system
            |> shouldEqual (ConnectRefusal.UnheldDestination (SocketAddress.Inet other))

    /// Linux's local route for an address the machine holds names that address
    /// as its source, which is unmeasured, so a connect to a loopback address
    /// the machine holds besides 127.0.0.1 is refused.
    [<Test>]
    let ``an unbound Linux connect to a held loopback address other than 127.0.0.1 is refused`` () : unit =
        let held = Ipv4Address 0x7F000002u

        let system =
            SimulatedUnixPlatform.linuxX64
            |> systemOnWith (
                UnixBootImage.withLocalIpv4Addresses
                    (UnixSystem.defaultLocalIpv4Addresses @ [ held ])
                    UnixSystem.defaultLocalRoutes
            )

        let fd, system =
            withSocket (SocketId 0L) (streamSocket None SocketPhase.Idle) system

        let other = Ipv4Endpoint.ofParts held 5000us

        refusedBy fd other system
        |> shouldEqual (ConnectRefusal.SourceForNonLoopbackDestination (SocketId 0L, SocketAddress.Inet other, false))

    /// Linux answers EADDRNOTAVAIL, leaving the socket unbound (measured,
    /// `docs/probes/ephemeral-search`, the rows ending in Y). Darwin answers
    /// EADDRNOTAVAIL too, but this library's search can pass over a port
    /// Darwin's would take, so it refuses, naming the range.
    [<TestCaseSource(nameof platforms)>]
    let ``an implicit bind with no port left is answered under Linux and refused under Darwin``
        (platform : SimulatedUnixPlatform)
        : unit
        =
        // One port in the range, and a live socket already holding it.
        let holder =
            streamSocket (boundAt (Ipv4Endpoint.ofParts Ipv4Address.any 40000us)) SocketPhase.Idle

        let _, system =
            withSocket
                (SocketId 0L)
                holder
                (systemOnWith
                    (UnixBootImage.tryWithEphemeralPortRange (40000us, 40000us)
                     >> Configured.expectOk EphemeralPortRangeRefusal.describe)
                    platform)

        let fd, system =
            withSocket (SocketId 1L) (streamSocket None SocketPhase.Idle) system

        let expected =
            match SimulatedUnixPlatform.flavour platform with
            | SimulatedUnixFlavour.Linux -> Ok (SyscallAnswer.Failed UnixError.EADDRNOTAVAIL, system)
            | SimulatedUnixFlavour.Darwin -> Error (ConnectRefusal.EphemeralPortsExhausted (40000us, 40000us))

        CopyIn.connect fd (UserBuffer.Mapped ()) 16u (CopyIn.inet platform (loopback 5000us)) system
        |> shouldEqual expected

    /// A system whose ephemeral range is the one port `port`, so that an
    /// implicit bind can only take that port.
    let private systemWithOnePort (platform : SimulatedUnixPlatform) (port : uint16) : UnixSystem<int, string, unit> =
        systemOnWith
            (UnixBootImage.tryWithEphemeralPortRange (port, port)
             >> Configured.expectOk EphemeralPortRangeRefusal.describe)
            platform

    let private nonBlocking (fd : int) (system : UnixSystem<int, string, unit>) : UnixSystem<int, string, unit> =
        Lone.withFileDescriptors (FileDescriptorRegistry.setNonBlocking fd true (Lone.fileDescriptors system)) system

    /// The three ways a socket's source comes to be its own destination, port
    /// 40000 on loopback, with nothing listening: connect's own implicit bind
    /// taking the only ephemeral port, and bind(2) to loopback or to the
    /// wildcard.
    let private selfTupleSockets
        (platform : SimulatedUnixPlatform)
        : (string * int * UnixSystem<int, string, unit>) list
        =
        let wildcard = Ipv4Endpoint.ofParts Ipv4Address.any 40000us

        [
            "implicit", streamSocket None SocketPhase.Idle, systemWithOnePort platform 40000us
            "bound to loopback", streamSocket (boundAt (loopback 40000us)) SocketPhase.Idle, systemOn platform
            "bound to the wildcard", streamSocket (boundAt wildcard) SocketPhase.Idle, systemOn platform
        ]
        |> List.map (fun (name, socket, system) ->
            let fd, system = withSocket (SocketId 0L) socket system
            name, fd, system
        )

    /// Linux completes such a connect as a TCP simultaneous open, connecting
    /// the socket to itself, whichever way the source came about (measured,
    /// `docs/probes/implicit-self-connect`, rows L1, L2, E1 and E2). This
    /// library does not model that, so it refuses each alike.
    [<Test>]
    let ``Linux refuses a connect to the socket's own source as a simultaneous open`` () : unit =
        for name, fd, system in selfTupleSockets SimulatedUnixPlatform.linuxX64 do
            for blocking in [ true ; false ] do
                let system = if blocking then system else nonBlocking fd system

                match
                    CopyIn.connect
                        fd
                        (UserBuffer.Mapped ())
                        16u
                        (CopyIn.inet (UnixSystem.platform system) (loopback 40000us))
                        system
                with
                | Error (ConnectRefusal.SimultaneousOpen destination) ->
                    destination |> shouldEqual (SocketAddress.Inet (loopback 40000us))
                | other -> failwith $"%s{name}, blocking %b{blocking}: expected SimultaneousOpen, got %A{other}"

    /// Darwin answers EINVAL instead, blocking or not, and the socket stays
    /// idle with the binding it had, or, if it had none, the one its implicit
    /// bind gave it: the wildcard at the port (measured,
    /// `docs/probes/implicit-self-connect`, rows D1, N1, E1 and E2).
    [<Test>]
    let ``Darwin answers EINVAL to a connect to the socket's own source`` () : unit =
        for name, fd, system in selfTupleSockets SimulatedUnixPlatform.macOsArm64 do
            for blocking in [ true ; false ] do
                let system = if blocking then system else nonBlocking fd system

                let before =
                    (UnixMachineState.socket (SocketId 0L) (Kernel.machine system)).Ipv4Binding

                let answer, after = connectTo fd 16u (loopback 40000us) system
                answer |> shouldEqual (SyscallAnswer.Failed UnixError.EINVAL)

                let socket = UnixMachineState.socket (SocketId 0L) (Kernel.machine after)
                socket.Phase |> shouldEqual SocketPhase.Idle

                let expected =
                    match before with
                    | Some binding -> binding
                    | None ->
                        {
                            Endpoint = Ipv4Endpoint.ofParts Ipv4Address.any 40000us
                            LockedAddress = None
                            LockedPort = false
                            PortHold = PortHold.Connected
                        }

                if socket.Ipv4Binding <> Some expected then
                    failwith $"%s{name}, blocking %b{blocking}: bound at %A{socket.Ipv4Binding}, not %A{expected}"

                UnixSystem.checkInvariants after |> shouldEqual []

    /// Darwin's implicit bind binds the wildcard at the port before it resolves
    /// the source, and its search passes over a port another socket holds at
    /// any address, whatever `SO_REUSEADDR` says (measured,
    /// `docs/probes/implicit-self-connect`, rows H and Hr). So where the
    /// destination's own port is held at another address, the connect never
    /// takes it, and is refused from the next port.
    [<Test>]
    let ``Darwin's implicit bind passes over the destination's port held at another address`` () : unit =
        let platform = SimulatedUnixPlatform.macOsArm64

        for reuse in [ false ; true ] do
            // Held at an address 127.0.0.1 does not overlap; a holder that did
            // would have Darwin drop the SYN before any port is chosen.
            let system =
                let system =
                    systemOnWith
                        (UnixBootImage.tryWithEphemeralPortRange (40000us, 40001us)
                         >> Configured.expectOk EphemeralPortRangeRefusal.describe)
                        platform

                Kernel.mapMachine
                    (fun machine ->
                        { machine with
                            LocalRoutes = UnixSystem.defaultLocalRoutes
                        }
                    )
                    system

            let holder =
                { streamSocket (boundAt (Ipv4Endpoint.ofParts (Ipv4Address 0x7F000002u) 40000us)) SocketPhase.Idle with
                    ReuseAddress = reuse
                }

            let _, system = withSocket (SocketId 0L) holder system

            let connecting =
                { streamSocket None SocketPhase.Idle with
                    ReuseAddress = reuse
                }

            let fd, system = withSocket (SocketId 1L) connecting system

            match connectTo fd 16u (loopback 40000us) system with
            | SyscallAnswer.Failed UnixError.ECONNREFUSED, after ->
                match (UnixMachineState.socket (SocketId 1L) (Kernel.machine after)).Ipv4Binding with
                | Some binding when binding.Endpoint.Port = 40001us -> ()
                | other -> failwith $"SO_REUSEADDR %b{reuse}: the refused socket is bound at %A{other}"

                UnixSystem.checkInvariants after |> shouldEqual []
            | answer, _ -> failwith $"SO_REUSEADDR %b{reuse}: expected ECONNREFUSED from 40001, got %A{answer}"

    /// A socket `bind(2)` gave the wildcard at the port searches for no port,
    /// so another socket holding the port at another address, which the bind
    /// rule lets two sockets carrying `SO_REUSEADDR` do, does not change its
    /// answer: Darwin's EINVAL, as for row E2 of
    /// `docs/probes/implicit-self-connect`.
    [<Test>]
    let ``Darwin answers a wildcard-bound self-tuple beside a port held elsewhere`` () : unit =
        let platform = SimulatedUnixPlatform.macOsArm64

        let system =
            let system = systemOn platform

            Kernel.mapMachine
                (fun machine ->
                    { machine with
                        LocalRoutes = UnixSystem.defaultLocalRoutes
                    }
                )
                system

        let holder =
            { streamSocket (boundAt (Ipv4Endpoint.ofParts (Ipv4Address 0x7F000002u) 40000us)) SocketPhase.Idle with
                ReuseAddress = true
            }

        let _, system = withSocket (SocketId 0L) holder system

        let bound =
            { streamSocket (boundAt (Ipv4Endpoint.ofParts Ipv4Address.any 40000us)) SocketPhase.Idle with
                ReuseAddress = true
            }

        let fd, system = withSocket (SocketId 1L) bound system
        let answer, after = connectTo fd 16u (loopback 40000us) system
        answer |> shouldEqual (SyscallAnswer.Failed UnixError.EINVAL)

        (UnixMachineState.socket (SocketId 1L) (Kernel.machine after))
        |> shouldEqual bound

    /// A socket bound to the wildcard is its own destination only where its
    /// source is known to be: towards 127.0.0.1, which it resolves to.
    /// The source measured for 127.0.0.2 is 127.0.0.1, an address the
    /// machine held; one that does not hold it has no measured source.
    [<Test>]
    let ``an unbound Linux connect to 127.0.0.2 from a machine without 127.0.0.1 is refused`` () : unit =
        let system =
            SimulatedUnixPlatform.linuxX64
            |> systemOnWith (
                UnixBootImage.withLocalIpv4Addresses [ Ipv4Address 0x0A000001u ] UnixSystem.defaultLocalRoutes
            )

        let fd, system =
            withSocket (SocketId 0L) (streamSocket None SocketPhase.Idle) system

        let other = Ipv4Endpoint.ofParts (Ipv4Address 0x7F000002u) 5000us

        refusedBy fd other system
        |> shouldEqual (ConnectRefusal.SourceForNonLoopbackDestination (SocketId 0L, SocketAddress.Inet other, false))

    /// Towards another loopback address the connect is no self-tuple: on Linux
    /// its source is 127.0.0.1, and nothing listens, so it is refused
    /// (ECONNREFUSED); Darwin drops the SYN, which this library refuses.
    [<TestCaseSource(nameof platforms)>]
    let ``a wildcard binding towards another loopback address is not a self-tuple``
        (platform : SimulatedUnixPlatform)
        : unit
        =
        let system =
            let system = systemOn platform

            Kernel.mapMachine
                (fun machine ->
                    { machine with
                        LocalRoutes = UnixSystem.defaultLocalRoutes
                    }
                )
                system

        let wildcard = Ipv4Endpoint.ofParts Ipv4Address.any 40000us

        let fd, system =
            withSocket (SocketId 0L) (streamSocket (boundAt wildcard) SocketPhase.Idle) system

        let other = Ipv4Endpoint.ofParts (Ipv4Address 0x7F000002u) 40000us

        match SimulatedUnixPlatform.flavour platform with
        | SimulatedUnixFlavour.Linux ->
            connectTo fd 16u other system
            |> fst
            |> shouldEqual (SyscallAnswer.Failed UnixError.ECONNREFUSED)
        | SimulatedUnixFlavour.Darwin ->
            refusedBy fd other system
            |> shouldEqual (ConnectRefusal.UnheldDestination (SocketAddress.Inet other))

    /// Under Linux a refused connect gives back a port no `bind(2)` chose, and
    /// the socket's next connect chooses a port as an unbound socket's does
    /// (measured, `docs/probes/refused-connect-port`, rows Ib4 and Ib5). So a
    /// connect to the port it gave back is no simultaneous open unless it
    /// chooses that port again, which here it does not: the range's other port
    /// is next.
    [<Test>]
    let ``a Linux connect to the port its refusal gave back is no simultaneous open`` () : unit =
        let platform = SimulatedUnixPlatform.linuxX64

        let system =
            systemOnWith
                (UnixBootImage.tryWithEphemeralPortRange (40000us, 40001us)
                 >> Configured.expectOk EphemeralPortRangeRefusal.describe)
                platform

        let fd, system =
            withSocket (SocketId 0L) (streamSocket None SocketPhase.Idle) system

        let answer, system = connectTo fd 16u (loopback 1us) system
        answer |> shouldEqual (SyscallAnswer.Failed UnixError.ECONNREFUSED)

        let given =
            (UnixMachineState.socket (SocketId 0L) (Kernel.machine system)).Ipv4Binding

        given
        |> Option.map (fun binding -> binding.Endpoint.Port, PortHold.isHeld binding.PortHold)
        |> shouldEqual (Some (40000us, false))

        let answer, system = connectTo fd 16u (loopback 40000us) system
        answer |> shouldEqual (SyscallAnswer.Failed UnixError.ECONNREFUSED)

        (UnixMachineState.socket (SocketId 0L) (Kernel.machine system)).Ipv4Binding
        |> Option.map (fun binding -> binding.Endpoint)
        |> shouldEqual (Some (Ipv4Endpoint.ofParts Ipv4Address.any 40001us))

    /// Where the only port the socket's next connect can choose is the one its
    /// refusal gave back, the connect is from that port to itself, a
    /// simultaneous open, and refused as one.
    [<Test>]
    let ``a Linux connect that chooses again the port its refusal gave back is a simultaneous open`` () : unit =
        let fd, system =
            withSocket
                (SocketId 0L)
                (streamSocket None SocketPhase.Idle)
                (systemWithOnePort SimulatedUnixPlatform.linuxX64 40000us)

        let answer, system = connectTo fd 16u (loopback 1us) system
        answer |> shouldEqual (SyscallAnswer.Failed UnixError.ECONNREFUSED)

        refusedBy fd (loopback 40000us) system
        |> shouldEqual (ConnectRefusal.SimultaneousOpen (SocketAddress.Inet (loopback 40000us)))

    /// The sockaddr copy's refusals come through `connect` under `Copy`, so a
    /// client matching on one type sees both kinds of refusal.
    [<TestCaseSource(nameof platforms)>]
    let ``a copy refusal is carried as a connect refusal`` (platform : SimulatedUnixPlatform) : unit =
        let fd, system = client platform

        match Lone.UnixConnection.tryConnectBytes fd UserBuffer.Addressless 16u ImmutableArray.Empty system with
        | Error (ConnectRefusal.Copy _) -> ()
        | other -> failwith $"expected a copy refusal, got %A{other}"

    /// Under Darwin, a datagram connect that would give the socket the source
    /// and peer another datagram socket already holds is refused: Darwin
    /// refuses the duplicate, and how is unmeasured. It reaches it when a
    /// connected socket bound to an interface address reconnects to the
    /// wildcard, which resolves its source to 127.0.0.1.
    [<Test>]
    let ``a duplicate datagram four-tuple is refused`` () : unit =
        let platform = SimulatedUnixPlatform.macOsArm64
        let iface = Ipv4Address 0x0A000005u

        let system =
            systemOnWith (UnixBootImage.withLocalIpv4Addresses [ Ipv4Address.loopback ; iface ] []) platform

        let udp (system : UnixSystem<int, string, unit>) =
            NewSocket.create SocketDomain.Inet SocketKind.Datagram SocketProtocol.Udp system

        let bindTo fd (endpoint : Ipv4Endpoint) system =
            match CopyIn.bind fd (UserBuffer.Mapped ()) 16u (CopyIn.inet platform endpoint) system with
            | Ok (BindAnswer.Bound _, system) -> system
            | other -> failwith $"bind answered %A{other}"

        let connectTo fd (endpoint : Ipv4Endpoint) system =
            CopyIn.connect fd (UserBuffer.Mapped ()) 16u (CopyIn.inet platform endpoint) system

        let completes fd endpoint system =
            match connectTo fd endpoint system with
            | Ok (SyscallAnswer.Completed 0L, system) -> system
            | other -> failwith $"connect answered %A{other}"

        let first, system = udp system

        let system =
            system |> bindTo first (loopback 5000us) |> completes first (loopback 6000us)

        let second, system = udp system

        let system =
            system
            |> bindTo second (Ipv4Endpoint.ofParts iface 5000us)
            |> completes second (Ipv4Endpoint.ofParts iface 6000us)

        match connectTo second (Ipv4Endpoint.ofParts (Ipv4Address 0u) 6000us) system with
        | Error (ConnectRefusal.DuplicateFourTuple (source, destination)) ->
            (source, destination)
            |> shouldEqual (SocketAddress.Inet (loopback 5000us), SocketAddress.Inet (loopback 6000us))
        | other -> failwith $"expected the duplicate to be refused, got %A{other}"

    /// Linux lets two datagram sockets share a four-tuple: both set
    /// SO_REUSEADDR, bind one endpoint, and connect to one peer. Measured
    /// (`sockaddr-dgram-duplicate.c`).
    [<Test>]
    let ``Linux datagram sockets may share a four-tuple`` () : unit =
        let platform = SimulatedUnixPlatform.linuxX64
        let system = systemOn platform

        let reusable (system : UnixSystem<int, string, unit>) =
            let fd, system =
                NewSocket.create SocketDomain.Inet SocketKind.Datagram SocketProtocol.Udp system

            let level = SimulatedUnixPlatform.socketOptionLevel platform
            let option = SimulatedUnixPlatform.reuseAddressOption platform

            match
                Lone.UnixSocket.trySetsockoptBytes
                    fd
                    level
                    option
                    (UserBuffer.Mapped ())
                    4u
                    (Some (OptionValue.ofInt 1))
                    system
            with
            | Ok (SetSockOptAnswer.Set, system) -> fd, system
            | other -> failwith $"setsockopt answered %A{other}"

        let bindAndConnect fd system =
            let system =
                match CopyIn.bind fd (UserBuffer.Mapped ()) 16u (CopyIn.inet platform (loopback 5000us)) system with
                | Ok (BindAnswer.Bound _, system) -> system
                | other -> failwith $"bind answered %A{other}"

            match CopyIn.connect fd (UserBuffer.Mapped ()) 16u (CopyIn.inet platform (loopback 6000us)) system with
            | Ok (SyscallAnswer.Completed 0L, system) -> system
            | other -> failwith $"connect answered %A{other}"

        let first, system = reusable system
        let second, system = reusable system

        system
        |> bindAndConnect first
        |> bindAndConnect second
        |> ignore<UnixSystem<int, string, unit>>
