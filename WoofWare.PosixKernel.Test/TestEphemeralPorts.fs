namespace WoofWare.PosixKernel.Test

open System.Collections.Immutable
open FsCheck
open FsCheck.FSharp
open FsUnitTyped
open NUnit.Framework
open WoofWare.PosixKernel

/// The ephemeral port that `bind(2)` with port 0, `listen(2)` on an unbound
/// socket, and `connect(2)` on an unbound socket each choose, driven through
/// those syscalls on one system so that the three choices are held to one
/// rule.
///
/// The occupant these tests care about is a TCP connection whose client
/// closed: the connection survives in the accepted socket, and a real kernel
/// keeps the closed client's port in its bind table until the connection is
/// gone. `bind(0)` and `listen` must therefore not hand that port out. Linux's
/// `connect` towards a *different* listener may, because it selects a
/// connect-time port by four-tuple where connect's own implicit bind chose the
/// port, and Darwin's does not (measured,
/// `docs/probes/connect-search-holders`, rows f and fr).
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestEphemeralPorts =

    let private propertyConfig : Config = Config.QuickThrowOnFailure.WithMaxTest 200

    /// A seed for a walk's own `System.Random`, drawn from the whole range so
    /// that each run walks fresh sequences: FsCheck sizes an integer generator,
    /// so at the default end size `NonNegativeInt` yields only 0 to 100, and
    /// every run would walk some of the same 101 sequences. A seed has no meaningful shrink, since a smaller seed is a
    /// different walk rather than a simpler one, so it is given no shrinker.
    let private walkSeed : Arbitrary<int> =
        Arb.fromGen (Gen.choose (0, System.Int32.MaxValue))

    let private platforms : SimulatedUnixPlatform list =
        [ SimulatedUnixPlatform.linuxX64 ; SimulatedUnixPlatform.macOsArm64 ]

    let private inetFamily : int option =
        Some SimulatedUnixPlatform.internetAddressFamily

    let private loopback (port : uint16) : Ipv4Endpoint =
        Ipv4Endpoint.ofParts Ipv4Address.loopback port

    let private wildcard (port : uint16) : Ipv4Endpoint =
        Ipv4Endpoint.ofParts Ipv4Address.any port

    /// A fresh system whose ephemeral range is `low..high`, so that the
    /// allocator wraps within a test.
    let private systemOn
        (platform : SimulatedUnixPlatform)
        (low : uint16, high : uint16)
        : UnixSystem<int, string, unit>
        =
        let system : UnixBootImage<int, string, unit> = UnixSystem.initial platform


        system
        |> UnixBootImage.tryWithEphemeralPortRange (low, high)
        |> Configured.expectOk EphemeralPortRangeRefusal.describe
        |> Launched.boot UnixSystem.pipedStandardStreams 0 (CpuId 0)

    let private newStream (system : UnixSystem<int, string, unit>) : int * UnixSystem<int, string, unit> =
        NewSocket.create SocketDomain.Inet SocketKind.Stream SocketProtocol.Tcp system

    let private bindWithReuse
        (reuseAddress : bool)
        (fd : int)
        (endpoint : Ipv4Endpoint)
        (system : UnixSystem<int, string, unit>)
        : Result<BindAnswer, BindRefusal> * UnixSystem<int, string, unit>
        =
        let system =
            if reuseAddress then
                ReuseAddress.set true fd system
            else
                system

        match CopyIn.bind fd (UserBuffer.Mapped ()) 16u (CopyIn.inet (UnixSystem.platform system) endpoint) system with
        | Ok (answer, system) -> Ok answer, system
        | Error refusal -> Error refusal, system

    let private bindTo
        (fd : int)
        (endpoint : Ipv4Endpoint)
        (system : UnixSystem<int, string, unit>)
        : Result<BindAnswer, BindRefusal> * UnixSystem<int, string, unit>
        =
        bindWithReuse false fd endpoint system

    /// `bind(2)` to the wildcard address and port 0, answering the port the
    /// kernel chose, or that it found none: an errno where the platform
    /// answers one, and the refusal where it does not.
    let private bindEphemeral
        (fd : int)
        (system : UnixSystem<int, string, unit>)
        : Result<uint16, Choice<UnixError, BindRefusal>> * UnixSystem<int, string, unit>
        =
        match bindTo fd (wildcard 0us) system with
        | Ok (BindAnswer.Bound (SocketAddress.Inet endpoint)), system -> Ok endpoint.Port, system
        | Ok (BindAnswer.Failed error), system -> Error (Choice1Of2 error), system
        | Ok answer, _ -> failwith $"bind(0.0.0.0:0) answered %A{answer}"
        | Error refusal, system -> Error (Choice2Of2 refusal), system

    /// What finding no ephemeral port answers on `platform`: Linux's
    /// EADDRINUSE, and Darwin's refusal.
    let private noPortForBind
        (platform : SimulatedUnixPlatform)
        (range : uint16 * uint16)
        : Choice<UnixError, BindRefusal>
        =
        match SimulatedUnixPlatform.flavour platform with
        | SimulatedUnixFlavour.Linux -> Choice1Of2 UnixError.EADDRINUSE
        | SimulatedUnixFlavour.Darwin -> Choice2Of2 (BindRefusal.EphemeralPortsExhausted range)

    let private listenOn
        (fd : int)
        (system : UnixSystem<int, string, unit>)
        : ListenAnswer * UnixSystem<int, string, unit>
        =
        match UnixSocket.tryListen (Callers.leader system) fd 8 system with
        | Ok (answer, system) -> answer, system
        | Error refusal -> failwith $"listen refused: %A{refusal}"

    /// A new socket bound to loopback at `port` and listening.
    let private listener
        (port : uint16)
        (system : UnixSystem<int, string, unit>)
        : int * UnixSystem<int, string, unit>
        =
        let fd, system = newStream system

        let system =
            match bindTo fd (loopback port) system with
            | Ok (BindAnswer.Bound _), system -> system
            | other, _ -> failwith $"binding the listener at port %d{port}: %A{other}"

        match listenOn fd system with
        | ListenAnswer.Listening _, system -> fd, system
        | ListenAnswer.Failed error, _ -> failwith $"listen at port %d{port} failed with %A{error}"

    let private connectTo
        (fd : int)
        (destination : Ipv4Endpoint)
        (system : UnixSystem<int, string, unit>)
        : SyscallAnswer * UnixSystem<int, string, unit>
        =
        match
            CopyIn.connect fd (UserBuffer.Mapped ()) 16u (CopyIn.inet (UnixSystem.platform system) destination) system
        with
        | Ok result -> result
        | Error refusal -> failwith $"connect refused: %s{ConnectRefusal.describe refusal}"

    let private acceptFrom (fd : int) (system : UnixSystem<int, string, unit>) : int * UnixSystem<int, string, unit> =
        match UnixConnection.tryAccept (Callers.thread 0 system) fd (UserBuffer.Mapped ()) (Some 16u) 0 system with
        | Ok (AcceptOutcome.Accepted (accepted, _), system) -> accepted, system
        | Ok (AcceptOutcome.Failed error, _) -> failwith $"accept failed with %A{error}"
        | Ok (AcceptOutcome.DroppedConnection error, _) -> failwith $"accept dropped the connection with %A{error}"
        | Ok (AcceptOutcome.WouldBlock _, _) -> failwith "accept parked"
        | Ok (AcceptOutcome.Interrupted, _) -> failwith "accept was interrupted"
        | Error refusal -> failwith $"accept refused: %A{refusal}"

    let private closeFd (fd : int) (system : UnixSystem<int, string, unit>) : UnixSystem<int, string, unit> =
        match UnixDescriptor.tryClose (Callers.leader system) fd system with
        | Ok (SyscallAnswer.Completed 0L, system) -> system
        | Ok (answer, _) -> failwith $"close answered %A{answer}"
        | Error refusal -> failwith $"close refused: %A{refusal}"

    /// The local port the socket behind `fd` holds.
    let private localPort (fd : int) (system : UnixSystem<int, string, unit>) : uint16 =
        match FileDescriptorRegistry.tryFindTarget fd (Lone.fileDescriptors system) with
        | Some (OpenFileTarget.Socket socketId) ->
            match (UnixMachineState.socket socketId (Kernel.machine system)).Ipv4Binding with
            | Some binding -> binding.Endpoint.Port
            | None -> failwith $"fd %d{fd} is unbound"
        | other -> failwith $"fd %d{fd} is %A{other}, not a socket"

    let private noDefects (system : UnixSystem<int, string, unit>) : unit =
        UnixSystem.checkInvariants system |> shouldEqual []

    /// A listener at 5000, a client that connected to it from the first
    /// ephemeral port and then closed, and the accepted socket still holding
    /// the connection. Answers the closed client's port and the system.
    let private closedClientAtFirstPort
        (platform : SimulatedUnixPlatform)
        (range : uint16 * uint16)
        : uint16 * UnixSystem<int, string, unit>
        =
        let system = systemOn platform range
        let listenerFd, system = listener 5000us system
        let clientFd, system = newStream system

        let system =
            match connectTo clientFd (loopback 5000us) system with
            | SyscallAnswer.Completed _, system -> system
            | SyscallAnswer.Failed error, _ -> failwith $"the first connect failed with %A{error}"

        let clientPort = localPort clientFd system
        clientPort |> shouldEqual (fst range)

        let _accepted, system = acceptFrom listenerFd system
        let system = closeFd clientFd system

        // The connection outlives its client.
        (Kernel.machine system).Connections
        |> Map.exists (fun _ connection -> connection.ClientAddress = loopback clientPort)
        |> shouldEqual true

        noDefects system
        clientPort, system

    /// `closedClientAtFirstPort`, with the allocator's cursor put back on the
    /// closed client's port so that it is the first port considered.
    let private cursorOnClosedClient
        (platform : SimulatedUnixPlatform)
        (range : uint16 * uint16)
        : uint16 * UnixSystem<int, string, unit>
        =
        let occupied, system = closedClientAtFirstPort platform range

        occupied,
        Kernel.mapMachine
            (fun machine ->
                { machine with
                    NextEphemeralPort = occupied
                }
            )
            system

    [<TestCaseSource(nameof platforms)>]
    let ``bind(0) skips a port a closed client's connection still occupies`` (platform : SimulatedUnixPlatform) : unit =
        let occupied, system = cursorOnClosedClient platform (40000us, 40001us)

        let fd1, system = newStream system
        let port1, system = bindEphemeral fd1 system
        port1 |> shouldEqual (Ok 40001us)
        noDefects system

        // The sweep passed the occupied port and found nothing else.
        let fd2, system = newStream system
        let port2, system = bindEphemeral fd2 system

        port2 |> shouldEqual (Error (noPortForBind platform (40000us, 40001us)))

        // ...and the socket that did get a port can connect to the listener,
        // which is what crashed when the occupied port was handed out.
        match connectTo fd1 (loopback 5000us) system with
        | SyscallAnswer.Completed _, system ->
            localPort fd1 system |> shouldNotEqual occupied
            noDefects system
        | SyscallAnswer.Failed error, _ -> failwith $"connect from the bound socket failed with %A{error}"

    [<TestCaseSource(nameof platforms)>]
    let ``listen on an unbound socket skips a port a closed client's connection still occupies``
        (platform : SimulatedUnixPlatform)
        : unit
        =
        let _, system = cursorOnClosedClient platform (40000us, 40001us)

        let fd, system = newStream system

        match listenOn fd system with
        | ListenAnswer.Listening (SocketAddress.Inet endpoint), system ->
            endpoint.Port |> shouldEqual 40001us
            noDefects system
        | answer, _ -> failwith $"listen answered %A{answer}"

    /// The client's port is the one the cursor has come back round to, so
    /// the connect-time choice is between reusing it and skipping it.
    let private cursorBackAtClosedClient
        (platform : SimulatedUnixPlatform)
        : uint16 * int * UnixSystem<int, string, unit>
        =
        let occupied, system = closedClientAtFirstPort platform (40000us, 40001us)
        let listener1, system = listener 5001us system

        // Takes 40001, wrapping the cursor to 40000.
        let filler, system = newStream system

        let system =
            match connectTo filler (loopback 5001us) system with
            | SyscallAnswer.Completed _, system ->
                localPort filler system |> shouldEqual 40001us
                system
            | SyscallAnswer.Failed error, _ -> failwith $"the filler connect failed with %A{error}"

        let _, system = acceptFrom listener1 system
        let system = closeFd filler system
        (Kernel.machine system).NextEphemeralPort |> shouldEqual 40000us
        occupied, listener1, system

    [<Test>]
    let ``Linux's connect reuses a closed client's port towards a different listener`` () : unit =
        let occupied, _, system = cursorBackAtClosedClient SimulatedUnixPlatform.linuxX64

        // Towards the other listener the four-tuple is free, so the kernel's
        // connect-time selection reuses the port.
        let fd, system = newStream system

        match connectTo fd (loopback 5001us) system with
        | SyscallAnswer.Completed _, system ->
            localPort fd system |> shouldEqual occupied
            noDefects system
        | SyscallAnswer.Failed error, _ -> failwith $"connect to the second listener failed with %A{error}"

    [<Test>]
    let ``Linux's connect skips a closed client's port towards the same listener`` () : unit =
        let occupied, _, system = cursorBackAtClosedClient SimulatedUnixPlatform.linuxX64

        // 40000 is taken towards 5000; 40001 is taken only towards 5001.
        let fd, system = newStream system

        match connectTo fd (loopback 5000us) system with
        | SyscallAnswer.Completed _, system ->
            localPort fd system |> shouldNotEqual occupied
            localPort fd system |> shouldEqual 40001us
            noDefects system
        | SyscallAnswer.Failed error, _ -> failwith $"connect to the first listener failed with %A{error}"

    /// Darwin's search for a connect's port passes over a port a closed
    /// client's connection still holds, towards any destination (measured,
    /// `docs/probes/connect-search-holders`, rows f and fr).
    [<Test>]
    let ``Darwin's connect passes over a closed client's port towards any listener`` () : unit =
        for destination in [ 5000us ; 5001us ] do
            let occupied, system =
                cursorOnClosedClient SimulatedUnixPlatform.macOsArm64 (40000us, 40001us)

            let _, system = listener 5001us system
            let fd, system = newStream system

            match connectTo fd (loopback destination) system with
            | SyscallAnswer.Completed _, system ->
                localPort fd system |> shouldNotEqual occupied
                localPort fd system |> shouldEqual 40001us
                noDefects system
            | SyscallAnswer.Failed error, _ -> failwith $"connect to %d{destination} failed with %A{error}"

    /// A connection queued at a wildcard listener has a concrete server
    /// endpoint that no socket is bound at, and the listener owns it through
    /// its queue: it is not an orphan, so it takes nothing away from a bind
    /// the measured conflict rule admits beside the listener.
    [<Test>]
    let ``a queued connection's server endpoint belongs to the listener`` () : unit =
        // Darwin's measured rule: a specific reuse-address bind beside a
        // wildcard reuse-address listener on the same port is admitted, so
        // the only thing that could refuse the port is a misread of the queue.
        let system = systemOn SimulatedUnixPlatform.macOsArm64 (40000us, 40001us)

        let listenerFd, system = newStream system

        let system =
            match bindWithReuse true listenerFd (wildcard 0us) system with
            | Ok (BindAnswer.Bound (SocketAddress.Inet endpoint)), system ->
                endpoint.Port |> shouldEqual 40000us
                system
            | other, _ -> failwith $"binding the wildcard listener: %A{other}"

        let system =
            match listenOn listenerFd system with
            | ListenAnswer.Listening _, system -> system
            | ListenAnswer.Failed error, _ -> failwith $"listen failed with %A{error}"

        let clientFd, system = newStream system

        let system =
            match connectTo clientFd (loopback 40000us) system with
            | SyscallAnswer.Completed _, system -> system
            | SyscallAnswer.Failed error, _ -> failwith $"connect failed with %A{error}"

        localPort clientFd system |> shouldEqual 40001us

        // An explicit bind: a search for a port passes over every port held
        // at an overlapping address, whatever SO_REUSEADDR says.
        let bindBesideListener (system : UnixSystem<int, string, unit>) : uint16 =
            let fd, system = newStream system

            match bindWithReuse true fd (loopback 40000us) system with
            | Ok (BindAnswer.Bound (SocketAddress.Inet endpoint)), _ -> endpoint.Port
            | other, _ -> failwith $"binding beside the listener: %A{other}"

        // Not yet accepted: the connection sits in the listener's queue.
        bindBesideListener system |> shouldEqual 40000us

        // Accepted: the accepted socket is bound at the server endpoint, and
        // the same answer follows from the measured established-socket row.
        let _, system = acceptFrom listenerFd system
        bindBesideListener system |> shouldEqual 40000us

    // ------------------------------------------------------------------
    // For all interleavings: the three choices never contradict each other
    // ------------------------------------------------------------------

    type private Run =
        {
            System : UnixSystem<int, string, unit>
            /// The sockets this run created and has not closed, oldest first.
            Sockets : int list
            /// The fds of the two fixed listeners, at 5000 and 5001.
            Listeners : int list
        }

    let private listenerPort (listener : int) : uint16 = 5000us + uint16 listener

    /// Where nothing is ever bound in a walk.
    let private closedPort : uint16 = 6000us

    /// The phase of the socket behind `fd`, and whether it holds a port: a
    /// refused connect may have given back the port it still reports. The
    /// walk is constructive: it makes only the calls the model answers in that
    /// phase, rather than refuses outright.
    let private phaseOf (fd : int) (run : Run) : SocketPhase * bool =
        match FileDescriptorRegistry.tryFindTarget fd (Lone.fileDescriptors run.System) with
        | Some (OpenFileTarget.Socket socketId) ->
            let socket = UnixMachineState.socket socketId (Kernel.machine run.System)

            socket.Phase,
            socket.Ipv4Binding
            |> Option.exists (fun binding -> PortHold.isHeld binding.PortHold)
        | other -> failwith $"socket fd %d{fd} is %A{other}"

    /// Whether `connect` from the unbound socket behind `fd` towards
    /// `destination` would find a port to take.
    let private implicitBindHasAPort (fd : int) (destination : Ipv4Endpoint) (run : Run) : bool =
        match FileDescriptorRegistry.tryFindTarget fd (Lone.fileDescriptors run.System) with
        | Some (OpenFileTarget.Socket socketId) ->
            let socket = UnixMachineState.socket socketId (Kernel.machine run.System)

            let candidate (port : uint16) : Ipv4Binding =
                {
                    Endpoint = loopback port
                    LockedAddress = None
                    LockedPort = false
                    PortHold = PortHold.Reserved
                }

            match
                UnixMachineState.allocateEphemeralPort
                    (UnixSystem.nanosecondsSinceBoot run.System)
                    (EphemeralPortUse.ConnectTo destination)
                    socketId
                    socket
                    candidate
                    (Kernel.machine run.System)
            with
            | Ok found -> Option.isSome found
            | Error refusal -> failwith $"socket fd %d{fd}'s search met %A{refusal}"
        | other -> failwith $"socket fd %d{fd} is %A{other}"

    let private queueLength (listenerFd : int) (run : Run) : int =
        match phaseOf listenerFd run with
        | SocketPhase.Listening state, _ -> List.length state.Queue
        | phase, _ -> failwith $"listener is in phase %A{phase}"

    /// A `struct sockaddr_in` holding `endpoint`, as a caller of `bind(2)` or
    /// `connect(2)` on `platform` declaring it 16 bytes long holds it.
    let private sockaddr
        (platform : SimulatedUnixPlatform)
        (endpoint : Ipv4Endpoint)
        : CopiedArgument<unit, ImmutableArray<byte>>
        =
        CopiedArgument.Readable ((), CopyIn.inetCopy platform endpoint)

    /// The endpoint the `struct sockaddr_in` `address` holds.
    let private endpointOf (address : CopiedArgument<unit, ImmutableArray<byte>>) : Ipv4Endpoint =
        match address with
        | CopiedArgument.Readable (_, bytes) -> CopyOut.endpoint bytes
        | CopiedArgument.Unmapped _
        | CopiedArgument.Opaque
        | CopiedArgument.Addressless -> failwith $"the walk makes no such sockaddr: %A{address}"

    /// What `stepped` answered, for a failure message: the refusal, or the
    /// answer without the system beside it.
    let private describe (stepped : Result<SteppedCall<int, string, unit>, SyscallRefusal<int, unit>>) : string =
        match stepped with
        | Error refusal -> $"a refusal: %s{SyscallRefusal.describe refusal}"
        | Ok (SteppedCall.Socket (answer, _)) -> $"%A{answer}"
        | Ok (SteppedCall.Bind (answer, _)) -> $"%A{answer}"
        | Ok (SteppedCall.Listen (answer, _)) -> $"%A{answer}"
        | Ok (SteppedCall.Connect (outcome, _)) -> $"%A{outcome}"
        | Ok (SteppedCall.Accept (outcome, _)) -> $"%A{outcome}"
        | Ok (SteppedCall.Close (answer, _)) -> $"%A{answer}"
        | Ok other -> $"SteppedCall.%s{UnionCaseName.ofValue other}"

    /// The bytes the sockaddr `address` holds.
    let private bytesOf (address : CopiedArgument<unit, ImmutableArray<byte>>) : byte[] =
        match address with
        | CopiedArgument.Readable (_, bytes) -> Seq.toArray bytes
        | CopiedArgument.Unmapped _
        | CopiedArgument.Opaque
        | CopiedArgument.Addressless -> failwith $"the walk makes no such sockaddr: %A{address}"

    /// Fails the test unless `stepped`, what `UnixSystem.tryStep` answered for
    /// `bind(fd, address, declaredLength)` in `system`, is what the same bind
    /// answers through the call's own functions, held to it made a step at a
    /// time (`CopyIn.bind`): the same answer, leaving the same system, or the
    /// same refusal.
    let private requireBoundAlike
        (fd : int)
        (address : byte[])
        (declaredLength : uint32)
        (stepped : Result<SteppedCall<int, string, unit>, SyscallRefusal<int, unit>>)
        (system : UnixSystem<int, string, unit>)
        : unit
        =
        let throughSteps =
            CopyIn.bind fd (UserBuffer.Mapped ()) declaredLength address system

        match stepped, throughSteps with
        | Ok (SteppedCall.Bind (answer, after)), Ok (stepsAnswer, stepsAfter) when
            answer = stepsAnswer && after = stepsAfter
            ->
            ()
        | Error (SyscallRefusal.Bind refusal), Error stepsRefusal when refusal = stepsRefusal -> ()
        | _ ->
            failwith
                $"bind(%d{fd}): UnixSystem.tryStep answered %s{describe stepped}, and the call's own functions %A{Result.map fst throughSteps}, or left another system"

    /// Fails the test unless `stepped`, what `UnixSystem.tryStep` answered for
    /// `connect(fd, address, declaredLength)` in `system`, is what the same
    /// connect answers through the call's own functions, held to it made a
    /// step at a time (`CopyIn.connect`, which fails the test if the call
    /// sleeps), as `requireBoundAlike` holds a bind.
    let private requireConnectedAlike
        (fd : int)
        (address : byte[])
        (declaredLength : uint32)
        (stepped : Result<SteppedCall<int, string, unit>, SyscallRefusal<int, unit>>)
        (system : UnixSystem<int, string, unit>)
        : unit
        =
        let throughSteps =
            CopyIn.connect fd (UserBuffer.Mapped ()) declaredLength address system

        match stepped, throughSteps with
        | Ok (SteppedCall.Connect (SyscallOutcome.Answered answer, after)), Ok (stepsAnswer, stepsAfter) when
            answer = stepsAnswer && after = stepsAfter
            ->
            ()
        | Error (SyscallRefusal.Connect refusal), Error stepsRefusal when refusal = stepsRefusal -> ()
        | _ ->
            failwith
                $"connect(%d{fd}): UnixSystem.tryStep answered %s{describe stepped}, and the call's own functions %A{Result.map fst throughSteps}, or left another system"

    /// `call` made by the process's leader, through `UnixSystem.tryStep`. A
    /// listen, and a connect towards a listener, may answer anything; a bind
    /// must take a port or find none (Linux's EADDRINUSE, Darwin's refusal); a
    /// connect towards the closed port must fail with ECONNREFUSED; and a
    /// socket, an accept and a close must succeed. The property rejects
    /// besides a throw, an invariant defect, or an ephemeral port handed to
    /// `bind`/`listen` that a surviving connection endpoint still occupies.
    let private execute (call : Syscall<int, string, unit>) (run : Run) : Run =
        let stepped = UnixSystem.tryStep (Callers.leader run.System) call run.System

        let unexpected () : Run =
            failwith $"Syscall.%s{UnionCaseName.ofValue call} answered %s{describe stepped}"

        match call with
        | Syscall.Socket _ ->
            match stepped with
            | Ok (SteppedCall.Socket (DescriptorAnswer.Returned fd, system)) ->
                { run with
                    System = system
                    Sockets = run.Sockets @ [ fd ]
                }
            | _ -> unexpected ()
        | Syscall.Bind (fd, address, declaredLength) ->
            requireBoundAlike fd (bytesOf address) declaredLength stepped run.System

            match stepped with
            | Ok (SteppedCall.Bind (BindAnswer.Bound (SocketAddress.Inet _), system))
            | Ok (SteppedCall.Bind (BindAnswer.Failed UnixError.EADDRINUSE, system)) ->
                { run with
                    System = system
                }
            | Error (SyscallRefusal.Bind (BindRefusal.EphemeralPortsExhausted _)) -> run
            | _ -> unexpected ()
        | Syscall.Listen _ ->
            match stepped with
            | Ok (SteppedCall.Listen (_, system)) ->
                { run with
                    System = system
                }
            | Error (SyscallRefusal.Listen (ListenRefusal.EphemeralPortsExhausted _)) -> run
            | _ -> unexpected ()
        | Syscall.Connect (fd, address, declaredLength) when endpointOf address = loopback closedPort ->
            requireConnectedAlike fd (bytesOf address) declaredLength stepped run.System

            match stepped with
            | Ok (SteppedCall.Connect (SyscallOutcome.Answered (SyscallAnswer.Failed UnixError.ECONNREFUSED), system)) ->
                { run with
                    System = system
                }
            | _ -> unexpected ()
        | Syscall.Connect (fd, address, declaredLength) ->
            requireConnectedAlike fd (bytesOf address) declaredLength stepped run.System

            match stepped with
            | Ok (SteppedCall.Connect (SyscallOutcome.Answered _, system)) ->
                { run with
                    System = system
                }
            | _ -> unexpected ()
        | Syscall.Accept _ ->
            match stepped with
            | Ok (SteppedCall.Accept (AcceptOutcome.Accepted _, system)) ->
                { run with
                    System = system
                }
            | _ -> unexpected ()
        | Syscall.Close fd ->
            match stepped with
            | Ok (SteppedCall.Close (SyscallAnswer.Completed 0L, system)) ->
                { run with
                    System = system
                    Sockets = run.Sockets |> List.filter (fun socket -> socket <> fd)
                }
            | _ -> unexpected ()
        | other -> failwith $"Syscall.%s{UnionCaseName.ofValue other} is not generated by the interleaving walk"

    /// The next call, chosen among those the model answers rather than refuses.
    let private nextCall (rng : System.Random) (run : Run) : Syscall<int, string, unit> =
        let platform = UnixSystem.platform run.System

        let domain, kind, protocol =
            NewSocket.arguments platform SocketDomain.Inet SocketKind.Stream SocketProtocol.Tcp

        let candidates : Syscall<int, string, unit> list =
            [
                yield Syscall.Socket (domain, kind, protocol)

                for fd in run.Sockets do
                    match phaseOf fd run with
                    | SocketPhase.Idle, false ->
                        yield Syscall.Bind (fd, sockaddr platform (wildcard 0us), 16u)
                        yield Syscall.Listen (fd, 8)
                    | SocketPhase.Idle, true -> yield Syscall.Listen (fd, 8)
                    // EINVAL, on both flavours.
                    | SocketPhase.Refused _, _ -> yield Syscall.Listen (fd, 8)
                    | _ -> ()

                    match phaseOf fd run with
                    | SocketPhase.Idle, bound ->
                        if bound || implicitBindHasAPort fd (loopback closedPort) run then
                            yield Syscall.Connect (fd, sockaddr platform (loopback closedPort), 16u)

                        for listener in 0..1 do
                            // A listener whose queue is full has no measured
                            // answer, so keep every queue short of it; and an
                            // unbound connect with no port left to take is a
                            // refusal `connectSocket` still states as a throw,
                            // which is not what this property is about.
                            if
                                queueLength run.Listeners.[listener] run < 8
                                && (bound || implicitBindHasAPort fd (loopback (listenerPort listener)) run)
                            then
                                yield Syscall.Connect (fd, sockaddr platform (loopback (listenerPort listener)), 16u)
                    | _ -> ()

                    // A listener created by `Listen` may hold a queue only
                    // through the fixed listeners, which are never closed,
                    // so any socket may close; and any established peer's
                    // close is answered, never refused.
                    yield Syscall.Close fd

                for listener in run.Listeners do
                    if queueLength listener run > 0 then
                        yield Syscall.Accept (listener, UserBuffer.Mapped (), (Some 16u), 0)
            ]

        candidates.[rng.Next candidates.Length]

    /// Whether the socket behind `fd` reports a port its refused connect gave
    /// back.
    let private givenBack (fd : int) (run : Run) : bool =
        match FileDescriptorRegistry.tryFindTarget fd (Lone.fileDescriptors run.System) with
        | Some (OpenFileTarget.Socket socketId) ->
            (UnixMachineState.socket socketId (Kernel.machine run.System)).Ipv4Binding
            |> Option.exists (fun binding -> not (PortHold.isHeld binding.PortHold))
        | other -> failwith $"socket fd %d{fd} is %A{other}"

    /// The coverage label `call`, made on `run`, reaches, if any: a connect
    /// towards the closed port, or another bind, listen or connect on a socket
    /// whose refused connect gave its port back.
    let private labelOf (call : Syscall<int, string, unit>) (run : Run) : string option =
        match call with
        | Syscall.Connect (_, address, _) when endpointOf address = loopback closedPort -> Some "a refused connect"
        | Syscall.Bind (fd, _, _)
        | Syscall.Listen (fd, _)
        | Syscall.Connect (fd, _, _) when givenBack fd run ->
            Some "a call on a socket whose refused connect gave its port back"
        | Syscall.Socket _
        | Syscall.Bind _
        | Syscall.Listen _
        | Syscall.Connect _
        | Syscall.Accept _
        | Syscall.Close _ -> None
        | other -> failwith $"Syscall.%s{UnionCaseName.ofValue other} is not generated by the interleaving walk"

    /// Whether `machine` and `without`, which lacks one of its sockets, agree
    /// about every port of the range: what a new stream socket's bind of it
    /// at loopback and at the wildcard conflicts with, and which port an
    /// allocation for it chooses, for a bind and for a connect to either
    /// fixed listener.
    let private invisibleTo (now : int64) (machine : UnixMachineState) (without : UnixMachineState) : bool =
        let probeId = SocketId 999999L

        let probe : SocketDescription =
            {
                Addressing = SocketAddressing.Inet None
                Kind = SocketKind.Stream
                Protocol = SocketProtocol.Tcp
                ReuseAddress = false
                Options = SocketOptions.initial
                Phase = SocketPhase.Idle
                Drained = false
                Uid = UserId.root
            }

        let low, high = machine.EphemeralPortRange

        let binding (address : Ipv4Address) (port : uint16) : Ipv4Binding =
            {
                Endpoint = Ipv4Endpoint.ofParts address port
                LockedAddress = None
                LockedPort = false
                PortHold = PortHold.Reserved
            }

        let conflictsAgree =
            [ low..high ]
            |> List.forall (fun port ->
                [ Ipv4Address.loopback ; Ipv4Address.any ]
                |> List.forall (fun address ->
                    UnixMachineState.bindingConflicts now probeId probe (binding address port) machine = UnixMachineState.bindingConflicts
                        now
                        probeId
                        probe
                        (binding address port)
                        without
                )
            )

        let chosen (use' : EphemeralPortUse) (machine : UnixMachineState) : Result<uint16, TimeWaitRefusal> option =
            match
                UnixMachineState.allocateEphemeralPort now use' probeId probe (binding Ipv4Address.loopback) machine
            with
            | Ok found -> found |> Option.map (fun (binding, _) -> Ok binding.Endpoint.Port)
            | Error refusal -> Some (Error refusal)

        let uses =
            [
                EphemeralPortUse.Reserve
                EphemeralPortUse.ConnectTo (loopback (listenerPort 0))
                EphemeralPortUse.ConnectTo (loopback (listenerPort 1))
            ]

        conflictsAgree
        && uses |> List.forall (fun use' -> chosen use' machine = chosen use' without)

    /// Every port `bind(0)` or an unbound `listen` handed out in this run,
    /// checked against the endpoints of every surviving connection whose
    /// socket has gone.
    let private orphanedEndpointPorts (system : UnixSystem<int, string, unit>) : Set<uint16> =
        let boundEndpoints =
            SocketTable.all (Kernel.machine system).Sockets
            |> Map.toSeq
            |> Seq.choose (fun (_, socket) ->
                socket.Ipv4Binding
                |> Option.filter (fun binding -> PortHold.isHeld binding.PortHold)
                |> Option.map (fun binding -> binding.Endpoint)
            )
            |> Set.ofSeq

        (Kernel.machine system).Connections
        |> Map.toSeq
        |> Seq.collect (fun (_, connection) -> [ connection.ClientAddress ; connection.ServerAddress ])
        |> Seq.filter (fun endpoint -> not (Set.contains endpoint boundEndpoints))
        |> Seq.map (fun endpoint -> endpoint.Port)
        |> Set.ofSeq

    [<TestCaseSource(nameof platforms)>]
    let ``no interleaving of the three choices crashes, and no reserved port is an orphaned connection's``
        (platform : SimulatedUnixPlatform)
        : unit
        =
        let property (cover : string -> unit) (seed : int) : bool =
            let rng = System.Random seed
            let system = systemOn platform (40000us, 40000us + uint16 (rng.Next 4))
            let listener0, system = listener (listenerPort 0) system
            let listener1, system = listener (listenerPort 1) system

            let initial =
                {
                    System = system
                    Sockets = []
                    Listeners = [ listener0 ; listener1 ]
                }

            let steps = 1 + rng.Next 24

            (initial, [ 1..steps ])
            ||> List.fold (fun run _ ->
                let call = nextCall rng run
                labelOf call run |> Option.iter cover
                let run' = execute call run

                match UnixSystem.checkInvariants run'.System with
                | [] -> ()
                | defects -> failwith $"after %A{call}: %A{defects}"

                // Any bound socket's port that is also an orphaned
                // endpoint's must have been an explicit bind, which this
                // generator never makes: so any such overlap is a reserved
                // port that should have been skipped.
                let orphaned = orphanedEndpointPorts run'.System

                let reservedOverlap =
                    SocketTable.all (Kernel.machine run'.System).Sockets
                    |> Map.toList
                    |> List.choose (fun (socketId, socket) ->
                        match socket.Ipv4Binding, socket.Phase with
                        | Some binding, (SocketPhase.Idle | SocketPhase.Listening _) when
                            PortHold.isHeld binding.PortHold
                            && binding.Endpoint.Port <> listenerPort 0
                            && binding.Endpoint.Port <> listenerPort 1
                            && Set.contains binding.Endpoint.Port orphaned
                            ->
                            Some (socketId, binding.Endpoint)
                        | _ -> None
                    )

                match reservedOverlap with
                | [] -> ()
                | overlap -> failwith $"after %A{call}: reserved ports on orphaned endpoints: %A{overlap}"

                // A port a refused connect gave back holds nothing: taking the
                // socket away changes no conflict a new socket's bind meets
                // and no port an allocation chooses.
                for KeyValue (socketId, socket) in SocketTable.all (Kernel.machine run'.System).Sockets do
                    match socket.Ipv4Binding with
                    | Some binding when not (PortHold.isHeld binding.PortHold) ->
                        let machine = Kernel.machine run'.System

                        let without =
                            { machine with
                                Sockets = SocketTable.remove socketId machine.Sockets
                            }

                        if invisibleTo (UnixSystem.nanosecondsSinceBoot run'.System) machine without |> not then
                            failwith
                                $"after %A{call}: socket %O{socketId}, whose port was given back, still holds something"
                    | _ -> ()

                run'
            )
            |> ignore<Run>

            true

        let coverage = CoverageSample.check propertyConfig walkSeed property

        coverage.Count "a refused connect" |> shouldBeGreaterThan 50

        coverage.Count "a call on a socket whose refused connect gave its port back"
        |> shouldBeGreaterThan 10

    /// Linux's search for a port to bind passes over a port another socket
    /// holds, both carrying `SO_REUSEADDR`, though an explicit bind of it
    /// would be admitted beside it (measured, `docs/probes/ephemeral-search`,
    /// row lr/Br): the search never relaxes the bind rule.
    [<Test>]
    let ``Linux bind(0) with SO_REUSEADDR does not share a port another reuse socket holds`` () : unit =
        let system = systemOn SimulatedUnixPlatform.linuxX64 (40000us, 40001us)
        let holder, system = newStream system

        let system =
            match bindWithReuse true holder (loopback 40000us) system with
            | Ok (BindAnswer.Bound _), system -> system
            | other, _ -> failwith $"binding the holder: %A{other}"

        // The control: an explicit bind beside it is admitted.
        let beside, system = newStream system

        match bindWithReuse true beside (loopback 40000us) system with
        | Ok (BindAnswer.Bound _), _ -> ()
        | other, _ -> failwith $"an explicit bind beside the holder: %A{other}"

        match bindWithReuse true beside (loopback 0us) system with
        | Ok (BindAnswer.Bound (SocketAddress.Inet endpoint)), system ->
            endpoint.Port |> shouldEqual 40001us
            noDefects system
        | other, _ -> failwith $"bind(127.0.0.1:0): %A{other}"
