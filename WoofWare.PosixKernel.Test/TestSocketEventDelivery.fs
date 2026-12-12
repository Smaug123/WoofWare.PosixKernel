namespace WoofWare.PosixKernel.Test

open System.Collections.Immutable
open FsUnitTyped
open NUnit.Framework
open WoofWare.PosixKernel

/// The socket readiness delivery, row by measured row: every claim here is a
/// row of the tables in
/// https://github.com/Smaug123/WoofWare.PawPrint/blob/6b4aeb4fce455e8c187157ce020d1058fb0821bf/docs/plans/2026-08-21-socket-readiness-wake.md
/// (probes
/// `et.c`/`order2.c`/`order3.c`/`order4.c`, Linux 6.18.5). A process can see
/// the delivered batches; what it cannot see is the ready list itself — which
/// entries are pending, what consumption removed, where truncation stopped —
/// so those are pinned here.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestSocketEventDelivery =

    let private loopback (port : uint16) : Ipv4Endpoint =
        Ipv4Endpoint.ofParts Ipv4Address.loopback port

    let private inetFamily : int option =
        Some SimulatedUnixPlatform.internetAddressFamily

    /// The events a client registers when it wants every readiness
    /// condition: `EPOLLIN|EPOLLOUT|EPOLLRDHUP`, with the
    /// `EPOLLERR|EPOLLHUP` the kernel adds anyway, edge-triggered.
    let private allInterest : uint32 =
        EpollEvents.In
        ||| EpollEvents.Out
        ||| EpollEvents.RdHup
        ||| EpollEvents.Err
        ||| EpollEvents.Hup
        ||| EpollEvents.EdgeTriggered

    /// Writability alone.
    let private writeInterest : uint32 = EpollEvents.Out ||| EpollEvents.EdgeTriggered

    /// A registration that asks for no condition at all, which is a reachable
    /// state rather than a degenerate one: it still reports the `EPOLLERR` and
    /// `EPOLLHUP` the kernel stores for every registration.
    let private emptyInterest : uint32 = EpollEvents.EdgeTriggered

    let private initialSystem : UnixSystem<int, string, unit> =
        UnixSystem.initial SimulatedUnixPlatform.linuxX64
        |> Launched.boot UnixSystem.pipedStandardStreams 0 (CpuId 0)

    /// `close(2)`. A refusal crashes; an errno comes back, because that is an
    /// answer.
    let private closeFd
        (fd : int)
        (system : UnixSystem<int, string, unit>)
        : Result<UnixSystem<int, string, unit>, UnixError>
        =
        match UnixDescriptor.tryClose (Callers.leader system) fd system with
        | Error refusal -> failwith $"close of fd %d{fd} refused: %s{CloseRefusal.describe refusal}"
        | Ok (SyscallAnswer.Failed error, _) -> Error error
        | Ok (SyscallAnswer.Completed _, system) -> Ok system

    /// `EpollReadyList.drain` against a kernel, with the claim its two readers
    /// exist to satisfy checked on every call: the predicate a parked waiter is
    /// polled against and the drain its woken call performs read the same
    /// annotated walk, so a drain reports something exactly when the predicate
    /// said it would. Nothing else asserts that, and each reader looks correct
    /// alone — a lost wakeup is a waiter that sleeps through an event the drain
    /// would have handed it.
    let private deliverEpollEvents
        (queueId : OpenFileDescriptionId)
        (maxCount : int)
        (kernel : UnixSystem<int, string, unit>)
        : (uint64 * uint32) list * UnixSystem<int, string, unit>
        =
        let predicted = Lone.EpollReadyList.hasDeliverableEvent queueId kernel
        let delivered, system = Lone.EpollReadyList.drain queueId maxCount kernel

        if List.isEmpty delivered = predicted then
            failwith
                $"Lone.EpollReadyList.hasDeliverableEvent answered %b{predicted} of epoll instance %O{queueId}, but draining it reported %d{List.length delivered} events. The two read the same annotated walk, so they cannot disagree."

        delivered, system

    let private hasDeliverableEpollEvents
        (queueId : OpenFileDescriptionId)
        (kernel : UnixSystem<int, string, unit>)
        : bool
        =
        Lone.EpollReadyList.hasDeliverableEvent queueId kernel

    let private addEpoll
        (kernel : UnixSystem<int, string, unit>)
        : int * OpenFileDescriptionId * UnixSystem<int, string, unit>
        =
        let fd, registry =
            FileDescriptorRegistry.createEpoll
                (SimulatedUnixPlatform.flavour (UnixSystem.platform kernel))
                (Lone.fileDescriptors kernel)

        let queueId =
            match FileDescriptorRegistry.tryFindId fd registry with
            | Some id -> id
            | None -> failwith "epoll fd not live"

        fd, queueId, Lone.withFileDescriptors registry kernel

    let private addStream (kernel : UnixSystem<int, string, unit>) : int * SocketId * UnixSystem<int, string, unit> =
        let fd, kernel =
            NewSocket.create SocketDomain.Inet SocketKind.Stream SocketProtocol.Tcp kernel

        let socketId =
            match FileDescriptorRegistry.tryFind fd (Lone.fileDescriptors kernel) with
            | Some description ->
                match description.Target with
                | OpenFileTarget.Socket socketId -> socketId
                | other -> failwith $"expected a socket target, got %O{other}"
            | None -> failwith "socket fd not live"

        fd, socketId, kernel

    /// A listening stream socket at loopback:`port`, backlog 8, empty queue.
    let private addListener
        (port : uint16)
        (kernel : UnixSystem<int, string, unit>)
        : int * SocketId * UnixSystem<int, string, unit>
        =
        let fd, socketId, kernel = addStream kernel

        let kernel =
            Kernel.mapMachine
                (fun machine ->
                    { machine with
                        Sockets =
                            machine.Sockets
                            |> SocketTable.set
                                socketId
                                { UnixMachineState.socket socketId machine with
                                    Addressing =
                                        SocketAddressing.replaceBinding
                                            (Some
                                                {
                                                    Endpoint = loopback port
                                                    LockedAddress = None
                                                    LockedPort = false
                                                    PortHold = PortHold.Reserved
                                                })
                                            (UnixMachineState.socket socketId machine).Addressing
                                    Phase =
                                        SocketPhase.Listening
                                            {
                                                Backlog = 8
                                                Queue = []
                                            }
                                }
                    }
                )
                kernel

        fd, socketId, kernel

    let private register
        (queueFd : int)
        (targetFd : int)
        (data : uint64)
        (kernel : UnixSystem<int, string, unit>)
        : UnixSystem<int, string, unit>
        =
        match
            UnixPoll.tryEpollCtl
                (Callers.leader kernel)
                queueFd
                1
                targetFd
                (EpollEventArgument.Readable (allInterest, data))
                kernel
        with
        | Ok (EpollCtlAnswer.Changed, kernel) -> kernel
        | Ok (EpollCtlAnswer.Failed reason, _) -> failwith $"registration failed: %O{reason}"
        | Error refusal -> failwith $"registration failed: %s{EpollCtlRefusal.describe refusal}"

    let private connect
        (client : SocketId)
        (nonBlocking : bool)
        (dest : Ipv4Endpoint)
        (kernel : UnixSystem<int, string, unit>)
        : SyscallAnswer * UnixSystem<int, string, unit>
        =
        match
            Lone.UnixConnection.connectSocket
                client
                nonBlocking
                16u
                (CopyIn.mapped (UnixSystem.platform kernel) 16u (CopyIn.inet (UnixSystem.platform kernel) dest))
                kernel
        with
        | Ok answer -> answer
        | Error refusal -> failwith $"connect refused: %s{ConnectRefusal.describe refusal}"

    /// The delivered rows' `Data` fields, so a test can assert order without
    /// restating every mask.
    let private dataOf (rows : (uint64 * uint32) list) : uint64 list = rows |> List.map fst

    let private readyOf
        (queueId : OpenFileDescriptionId)
        (kernel : UnixSystem<int, string, unit>)
        : (int * OpenFileDescriptionId) list
        =
        match Map.tryFind queueId (OpenFileTable.descriptions (UnixSystem.openFiles kernel)) with
        | Some description ->
            match description.Target with
            | OpenFileTarget.Epoll queueState -> queueState.Ready
            | other -> failwith $"not an epoll instance: %O{other}"
        | None -> failwith "epoll description not live"

    let private assertSound (kernel : UnixSystem<int, string, unit>) : unit =
        UnixSystem.checkInvariants kernel |> shouldEqual []

        FileDescriptorRegistry.checkInvariants (Lone.fileDescriptors kernel)
        |> shouldEqual []

    // --- rows A-E: what an edge is ---

    /// Row A: an edge whose level has gone away by delivery time reports
    /// nothing, and is consumed — epoll re-polls at delivery.
    [<Test>]
    let ``a stale edge delivers nothing and is consumed`` () : unit =
        let queueFd, queueId, kernel = addEpoll initialSystem
        let listenerFd, listenerId, kernel = addListener 5000us kernel
        let _, clientId, kernel = addStream kernel
        let kernel = register queueFd listenerFd 7UL kernel
        let _, kernel = connect clientId false (loopback 5000us) kernel

        readyOf queueId kernel |> List.length |> shouldEqual 1

        let _, _, kernel = Lone.UnixConnection.acceptConnection listenerId kernel

        let delivered, kernel = deliverEpollEvents queueId 8 kernel
        delivered |> shouldEqual []
        readyOf queueId kernel |> shouldEqual []
        assertSound kernel

    /// Rows B and D: a live edge reports once and only once (B), and a second
    /// connect onto an already-nonempty, already-reported queue is a fresh
    /// edge that reports again (D).
    [<Test>]
    let ``a live edge reports once, and a further connect re-arms the reported queue`` () : unit =
        let queueFd, queueId, kernel = addEpoll initialSystem
        let listenerFd, _, kernel = addListener 5000us kernel
        let _, c1, kernel = addStream kernel
        let _, c2, kernel = addStream kernel
        let kernel = register queueFd listenerFd 7UL kernel
        let _, kernel = connect c1 false (loopback 5000us) kernel

        let delivered, kernel = deliverEpollEvents queueId 8 kernel

        delivered |> shouldEqual [ 7UL, (EpollEvents.In) ]

        // B: the level is still high (queue nonempty), and nothing reports.
        let delivered, kernel = deliverEpollEvents queueId 8 kernel
        delivered |> shouldEqual []

        // D: the second connect is a fresh signal even though the reported
        // mask never changed.
        let _, kernel = connect c2 false (loopback 5000us) kernel
        let delivered, kernel = deliverEpollEvents queueId 8 kernel
        dataOf delivered |> shouldEqual [ 7UL ]
        assertSound kernel

    /// Row C: a drain and a refill entirely between two deliveries reports —
    /// the refill is the edge, whatever the mask did in between.
    [<Test>]
    let ``a drop-then-rise between deliveries reports`` () : unit =
        let queueFd, queueId, kernel = addEpoll initialSystem
        let listenerFd, listenerId, kernel = addListener 5000us kernel
        let _, c1, kernel = addStream kernel
        let _, c2, kernel = addStream kernel
        let kernel = register queueFd listenerFd 7UL kernel
        let _, kernel = connect c1 false (loopback 5000us) kernel
        let delivered, kernel = deliverEpollEvents queueId 8 kernel
        dataOf delivered |> shouldEqual [ 7UL ]

        let _, _, kernel = Lone.UnixConnection.acceptConnection listenerId kernel
        let _, kernel = connect c2 false (loopback 5000us) kernel

        let delivered, kernel = deliverEpollEvents queueId 8 kernel
        dataOf delivered |> shouldEqual [ 7UL ]
        assertSound kernel

    /// Row E: an ADD of an already-ready target is pending from the ADD, with
    /// no signal ever having reached the registration.
    [<Test>]
    let ``an ADD of a ready target is pending immediately`` () : unit =
        let listenerFd, _, kernel = addListener 5000us initialSystem
        let _, c1, kernel = addStream kernel
        let _, kernel = connect c1 false (loopback 5000us) kernel

        // The epoll instance did not exist when the edge arrived.
        let queueFd, queueId, kernel = addEpoll kernel
        let kernel = register queueFd listenerFd 9UL kernel

        hasDeliverableEpollEvents queueId kernel |> shouldEqual true
        let delivered, kernel = deliverEpollEvents queueId 8 kernel
        dataOf delivered |> shouldEqual [ 9UL ]
        assertSound kernel

    /// The complement of row E: an ADD of a target that is not ready pends
    /// nothing, which is what keeps a waiter on the instance parked rather than
    /// spuriously woken.
    [<Test>]
    let ``an ADD of an unready target pends nothing`` () : unit =
        let queueFd, queueId, kernel = addEpoll initialSystem
        let listenerFd, _, kernel = addListener 5000us kernel
        let kernel = register queueFd listenerFd 9UL kernel

        readyOf queueId kernel |> shouldEqual []
        hasDeliverableEpollEvents queueId kernel |> shouldEqual false
        assertSound kernel

    // --- rows F-J, R: order ---

    /// Rows F/G: the batch is in edge-arrival order, not fd or registration
    /// order.
    [<Test>]
    let ``the batch is in edge-arrival order`` () : unit =
        for firstIsL1 in [ true ; false ] do
            let queueFd, queueId, kernel = addEpoll initialSystem
            let l1Fd, _, kernel = addListener 5001us kernel
            let l2Fd, _, kernel = addListener 5002us kernel
            let _, c1, kernel = addStream kernel
            let _, c2, kernel = addStream kernel
            let kernel = register queueFd l1Fd 1UL kernel
            let kernel = register queueFd l2Fd 2UL kernel

            let first, second = if firstIsL1 then 5001us, 5002us else 5002us, 5001us
            let _, kernel = connect c1 false (loopback first) kernel
            let _, kernel = connect c2 false (loopback second) kernel

            let delivered, kernel = deliverEpollEvents queueId 8 kernel

            dataOf delivered
            |> shouldEqual (if firstIsL1 then [ 1UL ; 2UL ] else [ 2UL ; 1UL ])

            assertSound kernel

    /// Row H: a re-signal of an entry already pending does not move it.
    [<Test>]
    let ``a re-signal does not move a pending entry`` () : unit =
        let queueFd, queueId, kernel = addEpoll initialSystem
        let l1Fd, _, kernel = addListener 5001us kernel
        let l2Fd, _, kernel = addListener 5002us kernel
        let _, c1, kernel = addStream kernel
        let _, c2, kernel = addStream kernel
        let _, c3, kernel = addStream kernel
        let kernel = register queueFd l1Fd 1UL kernel
        let kernel = register queueFd l2Fd 2UL kernel

        let _, kernel = connect c1 false (loopback 5002us) kernel
        let _, kernel = connect c2 false (loopback 5001us) kernel
        let _, kernel = connect c3 false (loopback 5002us) kernel

        let delivered, kernel = deliverEpollEvents queueId 8 kernel
        dataOf delivered |> shouldEqual [ 2UL ; 1UL ]
        assertSound kernel

    /// Row I: an ADD-of-ready enters at ADD time, not at its old edge's time.
    [<Test>]
    let ``an ADD of a ready target enters at ADD time`` () : unit =
        let queueFd, queueId, kernel = addEpoll initialSystem
        let l1Fd, _, kernel = addListener 5001us kernel
        let l2Fd, _, kernel = addListener 5002us kernel
        let _, c1, kernel = addStream kernel
        let _, c2, kernel = addStream kernel
        let kernel = register queueFd l1Fd 1UL kernel

        // l2 becomes ready while unregistered, then l1's edge arrives, then
        // l2 is added: l2 reports at its ADD's place, behind l1.
        let _, kernel = connect c1 false (loopback 5002us) kernel
        let _, kernel = connect c2 false (loopback 5001us) kernel
        let kernel = register queueFd l2Fd 2UL kernel

        let delivered, kernel = deliverEpollEvents queueId 8 kernel
        dataOf delivered |> shouldEqual [ 1UL ; 2UL ]
        assertSound kernel

    /// Row J: truncation delivers the prefix, the suffix stays pending in
    /// order, and a drained epoll instance reports nothing further.
    [<Test>]
    let ``truncation keeps the suffix pending in order`` () : unit =
        let queueFd, queueId, kernel = addEpoll initialSystem
        let l1Fd, _, kernel = addListener 5001us kernel
        let l2Fd, _, kernel = addListener 5002us kernel
        let l3Fd, _, kernel = addListener 5003us kernel
        let _, c1, kernel = addStream kernel
        let _, c2, kernel = addStream kernel
        let _, c3, kernel = addStream kernel
        let kernel = register queueFd l1Fd 1UL kernel
        let kernel = register queueFd l2Fd 2UL kernel
        let kernel = register queueFd l3Fd 3UL kernel
        let _, kernel = connect c1 false (loopback 5001us) kernel
        let _, kernel = connect c2 false (loopback 5002us) kernel
        let _, kernel = connect c3 false (loopback 5003us) kernel

        let delivered, kernel = deliverEpollEvents queueId 2 kernel
        dataOf delivered |> shouldEqual [ 1UL ; 2UL ]
        readyOf queueId kernel |> List.length |> shouldEqual 1

        let delivered, kernel = deliverEpollEvents queueId 8 kernel
        dataOf delivered |> shouldEqual [ 3UL ]

        let delivered, kernel = deliverEpollEvents queueId 8 kernel
        delivered |> shouldEqual []
        assertSound kernel

    /// Row R: one signal reaching two registrations of the same socket (a
    /// `dup`) delivers them newest-registered first, whichever fd is which.
    [<Test>]
    let ``same-signal ties deliver newest-registered first`` () : unit =
        for originalFirst in [ true ; false ] do
            let queueFd, queueId, kernel = addEpoll initialSystem
            let listenerFd, _, kernel = addListener 5000us kernel
            let _, c1, kernel = addStream kernel

            let dupFd, kernel =
                match
                    FileDescriptorRegistry.dup
                        (SimulatedUnixPlatform.flavour (UnixSystem.platform kernel))
                        listenerFd
                        (Lone.fileDescriptors kernel)
                with
                | Ok (fd, registry) -> fd, Lone.withFileDescriptors registry kernel
                | Error error -> failwith $"dup failed: %O{error}"

            let kernel =
                if originalFirst then
                    kernel |> register queueFd listenerFd 1UL |> register queueFd dupFd 2UL
                else
                    kernel |> register queueFd dupFd 2UL |> register queueFd listenerFd 1UL

            let _, kernel = connect c1 false (loopback 5000us) kernel

            let delivered, kernel = deliverEpollEvents queueId 8 kernel

            dataOf delivered
            |> shouldEqual (if originalFirst then [ 2UL ; 1UL ] else [ 1UL ; 2UL ])

            assertSound kernel

    // --- rows K-L: MOD ---

    /// Row K: a MOD of a consumed, still-ready target re-arms it.
    [<Test>]
    let ``MOD of a consumed ready target re-arms`` () : unit =
        let queueFd, queueId, kernel = addEpoll initialSystem
        let listenerFd, _, kernel = addListener 5000us kernel
        let _, c1, kernel = addStream kernel
        let kernel = register queueFd listenerFd 7UL kernel
        let _, kernel = connect c1 false (loopback 5000us) kernel
        let delivered, kernel = deliverEpollEvents queueId 8 kernel
        dataOf delivered |> shouldEqual [ 7UL ]

        let kernel =
            match
                UnixPoll.tryEpollCtl
                    (Callers.leader kernel)
                    queueFd
                    3
                    listenerFd
                    (EpollEventArgument.Readable (allInterest, 7UL))
                    kernel
            with
            | Ok (EpollCtlAnswer.Changed, kernel) -> kernel
            | Ok (EpollCtlAnswer.Failed reason, _) -> failwith $"modify failed: %O{reason}"
            | Error refusal -> failwith $"modify failed: %s{EpollCtlRefusal.describe refusal}"

        let delivered, kernel = deliverEpollEvents queueId 8 kernel
        dataOf delivered |> shouldEqual [ 7UL ]
        assertSound kernel

    /// Row L: a MOD of an entry already pending leaves its place alone.
    [<Test>]
    let ``MOD of a pending entry does not move it`` () : unit =
        let queueFd, queueId, kernel = addEpoll initialSystem
        let l1Fd, _, kernel = addListener 5001us kernel
        let l2Fd, _, kernel = addListener 5002us kernel
        let _, c1, kernel = addStream kernel
        let _, c2, kernel = addStream kernel
        let kernel = register queueFd l1Fd 1UL kernel
        let kernel = register queueFd l2Fd 2UL kernel
        let _, kernel = connect c1 false (loopback 5002us) kernel
        let _, kernel = connect c2 false (loopback 5001us) kernel

        let kernel =
            match
                UnixPoll.tryEpollCtl
                    (Callers.leader kernel)
                    queueFd
                    3
                    l2Fd
                    (EpollEventArgument.Readable (allInterest, 2UL))
                    kernel
            with
            | Ok (EpollCtlAnswer.Changed, kernel) -> kernel
            | Ok (EpollCtlAnswer.Failed reason, _) -> failwith $"modify failed: %O{reason}"
            | Error refusal -> failwith $"modify failed: %s{EpollCtlRefusal.describe refusal}"

        let delivered, kernel = deliverEpollEvents queueId 8 kernel
        dataOf delivered |> shouldEqual [ 2UL ; 1UL ]
        assertSound kernel

    // --- row M and interest filtering: the refusal lifecycle ---

    /// Row M: the error's arrival signals, delivery reports the full refusal
    /// level restricted by interest, and the delivering connect's reset
    /// signals again with the idle level.
    [<Test>]
    let ``a refusal delivers its error level once, and the reset re-signals`` () : unit =
        let queueFd, queueId, kernel = addEpoll initialSystem
        let clientFd, clientId, kernel = addStream kernel
        let kernel = register queueFd clientFd 5UL kernel

        // Consume the idle OUT|HUP edge the ADD-of-ready queued.
        let delivered, kernel = deliverEpollEvents queueId 8 kernel

        delivered |> shouldEqual [ 5UL, (EpollEvents.Out ||| EpollEvents.Hup) ]

        // Nothing listens at 5999: the refusal latches and signals.
        let outcome, kernel = connect clientId true (loopback 5999us) kernel

        outcome |> shouldEqual (SyscallAnswer.Failed UnixError.EINPROGRESS)

        let delivered, kernel = deliverEpollEvents queueId 8 kernel

        delivered
        |> shouldEqual
            [
                5UL,
                (EpollEvents.In
                 ||| EpollEvents.Out
                 ||| EpollEvents.RdHup
                 ||| EpollEvents.Hup
                 ||| EpollEvents.Err)
            ]

        let delivered, kernel = deliverEpollEvents queueId 8 kernel
        delivered |> shouldEqual []

        // The delivering connect resets the socket, and the reset signals.
        let outcome, kernel = connect clientId true (loopback 5999us) kernel

        outcome |> shouldEqual (SyscallAnswer.Failed UnixError.ECONNREFUSED)

        let delivered, kernel = deliverEpollEvents queueId 8 kernel

        delivered |> shouldEqual [ 5UL, (EpollEvents.Out ||| EpollEvents.Hup) ]

        assertSound kernel

    /// `getsockopt(SO_ERROR)` through real buffers, answering the value read.
    let private readSocketError
        (fd : int)
        (kernel : UnixSystem<int, string, unit>)
        : int * UnixSystem<int, string, unit>
        =
        let platform = UnixSystem.platform kernel
        let level = SimulatedUnixPlatform.socketOptionLevel platform
        let optionName = SimulatedUnixPlatform.socketErrorOption platform

        match
            Lone.UnixSocket.tryGetsockoptLength
                fd
                level
                optionName
                (UserBuffer.Mapped ())
                (UserBuffer.Mapped ())
                (Some 4u)
                kernel
        with
        | Ok (GetSockOptAnswer.Reported (OptionValue.Copied (OptionValue.Int value)), kernel) -> value, kernel
        | other -> failwith $"getsockopt(SO_ERROR) answered %A{other}"

    /// Taking the refusal with an `SO_ERROR` read lowers the level without
    /// signalling, and the ECONNABORTED connect that follows resets the
    /// socket and signals the idle level, as the delivering connect of row M
    /// does (`consumed-epoll.c` R2).
    [<Test>]
    let ``taking a refusal signals nothing, and the aborting connect re-signals`` () : unit =
        let queueFd, queueId, kernel = addEpoll initialSystem
        let clientFd, clientId, kernel = addStream kernel
        let kernel = register queueFd clientFd 5UL kernel
        let _, kernel = deliverEpollEvents queueId 8 kernel
        let _, kernel = connect clientId true (loopback 5999us) kernel
        let _, kernel = deliverEpollEvents queueId 8 kernel

        let value, kernel = readSocketError clientFd kernel
        value |> shouldEqual 111

        let delivered, kernel = deliverEpollEvents queueId 8 kernel
        delivered |> shouldEqual []

        let outcome, kernel = connect clientId true (loopback 5999us) kernel
        outcome |> shouldEqual (SyscallAnswer.Failed UnixError.ECONNABORTED)

        let delivered, kernel = deliverEpollEvents queueId 8 kernel
        delivered |> shouldEqual [ 5UL, (EpollEvents.Out ||| EpollEvents.Hup) ]

        assertSound kernel

    /// An edge still pending when the refusal is taken reports the level at
    /// collection, which has lost ERR (`consumed-epoll.c` R3).
    [<Test>]
    let ``an edge collected after the refusal is taken reports the level without ERR`` () : unit =
        let queueFd, queueId, kernel = addEpoll initialSystem
        let clientFd, clientId, kernel = addStream kernel
        let kernel = register queueFd clientFd 5UL kernel
        let _, kernel = deliverEpollEvents queueId 8 kernel
        let _, kernel = connect clientId true (loopback 5999us) kernel
        let _, kernel = readSocketError clientFd kernel

        let delivered, kernel = deliverEpollEvents queueId 8 kernel

        delivered
        |> shouldEqual
            [
                5UL, (EpollEvents.In ||| EpollEvents.Out ||| EpollEvents.RdHup ||| EpollEvents.Hup)
            ]

        assertSound kernel

    // --- registration bookkeeping ---

    /// A DEL takes the pending entry with the registration, so a later
    /// delivery cannot report from a key the table no longer holds.
    [<Test>]
    let ``removing a registration removes its pending entry`` () : unit =
        let queueFd, queueId, kernel = addEpoll initialSystem
        let listenerFd, _, kernel = addListener 5000us kernel
        let _, c1, kernel = addStream kernel
        let kernel = register queueFd listenerFd 7UL kernel
        let _, kernel = connect c1 false (loopback 5000us) kernel
        readyOf queueId kernel |> List.length |> shouldEqual 1

        let kernel =
            match
                UnixPoll.tryEpollCtl (Callers.leader kernel) queueFd 2 listenerFd EpollEventArgument.Unreadable kernel
            with
            | Ok (EpollCtlAnswer.Changed, kernel) -> kernel
            | Ok (EpollCtlAnswer.Failed reason, _) -> failwith $"remove failed: %O{reason}"
            | Error refusal -> failwith $"remove failed: %s{EpollCtlRefusal.describe refusal}"

        readyOf queueId kernel |> shouldEqual []
        hasDeliverableEpollEvents queueId kernel |> shouldEqual false
        assertSound kernel

    /// Closing the registered target's last descriptor sweeps its pending
    /// entry with its registration (`eventpoll_release`).
    [<Test>]
    let ``closing the registered target sweeps its pending entry`` () : unit =
        let queueFd, queueId, kernel = addEpoll initialSystem
        let listenerFd, _, kernel = addListener 5000us kernel
        let clientFd, c1, kernel = addStream kernel
        let kernel = register queueFd listenerFd 7UL kernel
        let _, kernel = connect c1 false (loopback 5000us) kernel
        readyOf queueId kernel |> List.length |> shouldEqual 1

        // The client goes first: a listener close over a live queued client
        // refuses (the RST would leave the client unmeasurable), and the
        // queued connection survives its client, so the pending entry is
        // still there to sweep.
        let kernel =
            match closeFd clientFd kernel with
            | Ok kernel -> kernel
            | Error error -> failwith $"close failed: %O{error}"

        readyOf queueId kernel |> List.length |> shouldEqual 1

        let kernel =
            match closeFd listenerFd kernel with
            | Ok kernel -> kernel
            | Error error -> failwith $"close failed: %O{error}"

        readyOf queueId kernel |> shouldEqual []
        hasDeliverableEpollEvents queueId kernel |> shouldEqual false
        assertSound kernel

    /// A failed ADD (EEXIST here) leaves the ordinal counter exactly as it
    /// found it: a failed `epoll_ctl` changes no kernel state.
    [<Test>]
    let ``a failed ADD does not consume an ordinal`` () : unit =
        let queueFd, _, kernel = addEpoll initialSystem
        let listenerFd, _, kernel = addListener 5000us kernel
        let kernel = register queueFd listenerFd 7UL kernel
        let before = (Kernel.machine kernel).NextEventRegistrationOrdinal

        match
            UnixPoll.tryEpollCtl
                (Callers.leader kernel)
                queueFd
                1
                listenerFd
                (EpollEventArgument.Readable (allInterest, 8UL))
                kernel
        with
        | Ok (EpollCtlAnswer.Changed, _) -> failwith "expected EEXIST"
        | Ok (EpollCtlAnswer.Failed reason, _) -> reason |> shouldEqual EpollCtlError.AlreadyRegistered
        | Error refusal -> failwith (EpollCtlRefusal.describe refusal)

        before |> shouldEqual (Kernel.machine kernel).NextEventRegistrationOrdinal

    // --- the peer-close edge ---

    /// The peer's FIN: closing the peer of a registered established socket
    /// signals the survivor, whose level becomes the measured half-closed
    /// IN|OUT|RDHUP (`order3.c` row Q).
    [<Test>]
    let ``closing the peer signals the registered survivor with the half-closed level`` () : unit =
        let queueFd, queueId, kernel = addEpoll initialSystem
        let _, listenerId, kernel = addListener 5000us kernel
        let clientFd, clientId, kernel = addStream kernel
        let _, kernel = connect clientId false (loopback 5000us) kernel
        let serverFd, _, kernel = Lone.UnixConnection.acceptConnection listenerId kernel
        let kernel = register queueFd clientFd 5UL kernel

        // Consume the ADD-of-ready edge (established, live peer: OUT).
        let delivered, kernel = deliverEpollEvents queueId 8 kernel

        delivered |> shouldEqual [ 5UL, (EpollEvents.Out) ]

        let kernel =
            match closeFd serverFd kernel with
            | Ok kernel -> kernel
            | Error error -> failwith $"close failed: %O{error}"

        let delivered, kernel = deliverEpollEvents queueId 8 kernel

        delivered
        |> shouldEqual [ 5UL, (EpollEvents.In ||| EpollEvents.Out ||| EpollEvents.RdHup) ]

        assertSound kernel

    /// The FIN is a *state-change* wake, unkeyed (measured, `order8.c`): it
    /// pends even a registration the half-closed level cannot satisfy, the
    /// entry keeps the FIN's position through a later interest change, and
    /// delivery's re-poll is what filters — so nothing is deliverable until
    /// the interest widens, and once it does the entry delivers ahead of newer
    /// edges.
    ///
    /// The registration asks for nothing at all, which is the strongest
    /// available shape for "pended but not deliverable": there is no level the
    /// re-poll could report under an empty interest, so a pending entry that
    /// survives it is pending for the reason this test claims and not for a
    /// readiness that happened to match.
    [<Test>]
    let ``a peer close pends an interest the half-closed level cannot satisfy, until it widens`` () : unit =
        let queueFd, queueId, kernel = addEpoll initialSystem
        let _, listenerId, kernel = addListener 5000us kernel
        let clientFd, clientId, kernel = addStream kernel
        let _, kernel = connect clientId false (loopback 5000us) kernel
        let serverFd, _, kernel = Lone.UnixConnection.acceptConnection listenerId kernel

        let kernel =
            match
                UnixPoll.tryEpollCtl
                    (Callers.leader kernel)
                    queueFd
                    1
                    clientFd
                    (EpollEventArgument.Readable (emptyInterest, 5UL))
                    kernel
            with
            | Ok (EpollCtlAnswer.Changed, kernel) -> kernel
            | Ok (EpollCtlAnswer.Failed reason, _) -> failwith $"registration failed: %O{reason}"
            | Error refusal -> failwith $"registration failed: %s{EpollCtlRefusal.describe refusal}"

        readyOf queueId kernel |> shouldEqual []

        let kernel =
            match closeFd serverFd kernel with
            | Ok kernel -> kernel
            | Error error -> failwith $"close failed: %O{error}"

        // Pending — the unkeyed wake queued it — but not deliverable: the
        // re-poll reports nothing under CLOSE|ERROR against a level with
        // neither.
        readyOf queueId kernel |> List.length |> shouldEqual 1
        hasDeliverableEpollEvents queueId kernel |> shouldEqual false

        // A newer edge elsewhere, then the widening MOD: the FIN's entry
        // keeps its earlier position and delivers first (`order8.c`).
        let listener2Fd, _, kernel = addListener 5001us kernel
        let _, c2, kernel = addStream kernel
        let kernel = register queueFd listener2Fd 9UL kernel
        let _, kernel = connect c2 false (loopback 5001us) kernel

        let kernel =
            match
                UnixPoll.tryEpollCtl
                    (Callers.leader kernel)
                    queueFd
                    3
                    clientFd
                    (EpollEventArgument.Readable (allInterest, 5UL))
                    kernel
            with
            | Ok (EpollCtlAnswer.Changed, kernel) -> kernel
            | Ok (EpollCtlAnswer.Failed reason, _) -> failwith $"modify failed: %O{reason}"
            | Error refusal -> failwith $"modify failed: %s{EpollCtlRefusal.describe refusal}"

        let delivered, kernel = deliverEpollEvents queueId 8 kernel
        dataOf delivered |> shouldEqual [ 5UL ; 9UL ]
        assertSound kernel

    /// An unregistered peer close proceeds, and a later ADD of the survivor
    /// finds it ready at the half-closed level.
    [<Test>]
    let ``registering a survivor after an unwatched peer close pends the half-closed level`` () : unit =
        let queueFd, queueId, kernel = addEpoll initialSystem
        let _, listenerId, kernel = addListener 5000us kernel
        let clientFd, clientId, kernel = addStream kernel
        let _, kernel = connect clientId false (loopback 5000us) kernel
        let serverFd, _, kernel = Lone.UnixConnection.acceptConnection listenerId kernel

        let kernel =
            match closeFd serverFd kernel with
            | Ok kernel -> kernel
            | Error error -> failwith $"close failed: %O{error}"

        assertSound kernel

        let kernel = register queueFd clientFd 5UL kernel
        let delivered, kernel = deliverEpollEvents queueId 8 kernel

        delivered
        |> shouldEqual [ 5UL, (EpollEvents.In ||| EpollEvents.Out ||| EpollEvents.RdHup) ]

        assertSound kernel

    /// A dying listener resets its queued clients (`tcp-shutdown.c` section Q,
    /// docs/plans/2026-10-08-tcp-shutdown-linger): a registration made before
    /// the close is queued by the reset's edge, and one made after reports the
    /// reset at its ADD, both as the reset level 0x201d.
    [<Test>]
    let ``closing a listener resets its queued clients, before and after a registration`` () : unit =
        let queueFd, queueId, kernel = addEpoll initialSystem
        let listenerFd, _, kernel = addListener 5000us kernel
        let earlyFd, earlyId, kernel = addStream kernel
        let lateFd, lateId, kernel = addStream kernel
        let _, kernel = connect earlyId false (loopback 5000us) kernel
        let _, kernel = connect lateId false (loopback 5000us) kernel
        let kernel = register queueFd earlyFd 1UL kernel

        // Consume the early registration's ADD-of-ready edge, so that only the
        // reset's remains.
        let delivered, kernel = deliverEpollEvents queueId 8 kernel
        dataOf delivered |> shouldEqual [ 1UL ]

        let kernel =
            match closeFd listenerFd kernel with
            | Ok kernel -> kernel
            | Error error -> failwith $"close failed: %O{error}"

        assertSound kernel

        let reset =
            EpollEvents.In
            ||| EpollEvents.Out
            ||| EpollEvents.RdHup
            ||| EpollEvents.Hup
            ||| EpollEvents.Err

        let kernel = register queueFd lateFd 2UL kernel
        let delivered, kernel = deliverEpollEvents queueId 8 kernel
        delivered |> shouldEqual [ 1UL, reset ; 2UL, reset ]
        assertSound kernel

    /// The connect's two edges enter in the measured order (`order7.c`): the
    /// client's completion before the listener's accept edge.
    [<Test>]
    let ``a connect's edges enter client-first`` () : unit =
        let queueFd, queueId, kernel = addEpoll initialSystem
        let listenerFd, _, kernel = addListener 5000us kernel
        let clientFd, clientId, kernel = addStream kernel
        let kernel = register queueFd listenerFd 2UL kernel
        let kernel = register queueFd clientFd 1UL kernel

        // Consume the client's idle ADD-of-ready edge so only the connect's
        // pair remains.
        let delivered, kernel = deliverEpollEvents queueId 8 kernel
        dataOf delivered |> shouldEqual [ 1UL ]

        let _, kernel = connect clientId false (loopback 5000us) kernel

        let delivered, kernel = deliverEpollEvents queueId 8 kernel
        dataOf delivered |> shouldEqual [ 1UL ; 2UL ]
        assertSound kernel

    /// The completion of a connect signals the client it resolved on
    /// (`order3.c` row N's "completion arrived" edge): a pre-registered,
    /// edge-consumed client re-reports once established.
    [<Test>]
    let ``a connect's completion signals the registered client`` () : unit =
        let queueFd, queueId, kernel = addEpoll initialSystem
        let _, _, kernel = addListener 5000us kernel
        let clientFd, clientId, kernel = addStream kernel
        let kernel = register queueFd clientFd 6UL kernel

        // Consume the idle OUT|HUP edge the ADD-of-ready queued.
        let delivered, kernel = deliverEpollEvents queueId 8 kernel
        dataOf delivered |> shouldEqual [ 6UL ]

        let outcome, kernel = connect clientId false (loopback 5000us) kernel
        outcome |> shouldEqual (SyscallAnswer.Completed 0L)

        let delivered, kernel = deliverEpollEvents queueId 8 kernel

        delivered |> shouldEqual [ 6UL, (EpollEvents.Out) ]

        assertSound kernel

    /// A *blocking* connect's refusal delivers inline, and the collapsed
    /// arrival-plus-reset is still a signal: the registered client
    /// re-reports its post-reset idle level.
    [<Test>]
    let ``an inline refusal signals the registered client`` () : unit =
        let queueFd, queueId, kernel = addEpoll initialSystem
        let clientFd, clientId, kernel = addStream kernel
        let kernel = register queueFd clientFd 6UL kernel
        let delivered, kernel = deliverEpollEvents queueId 8 kernel
        dataOf delivered |> shouldEqual [ 6UL ]

        let outcome, kernel = connect clientId false (loopback 5999us) kernel

        outcome |> shouldEqual (SyscallAnswer.Failed UnixError.ECONNREFUSED)

        let delivered, kernel = deliverEpollEvents queueId 8 kernel

        delivered |> shouldEqual [ 6UL, (EpollEvents.Out ||| EpollEvents.Hup) ]

        assertSound kernel

    /// A signal that misses a registration's interest never queues it
    /// (measured, `order6.c`: an IN edge at a WRITE-only registration leaves
    /// no trace), and a later MOD to an interest the level meets enqueues
    /// fresh at MOD time — behind everything queued since the missed edge.
    [<Test>]
    let ``a signal missing the interest leaves no trace, and a later MOD enqueues fresh`` () : unit =
        let queueFd, queueId, kernel = addEpoll initialSystem
        let l1Fd, _, kernel = addListener 5001us kernel
        let l2Fd, _, kernel = addListener 5002us kernel
        let _, c1, kernel = addStream kernel
        let _, c2, kernel = addStream kernel

        // l1 watches WRITE alone: a queued connection raises only IN, and a
        // listener reports no ERR or HUP.
        let kernel =
            match
                UnixPoll.tryEpollCtl
                    (Callers.leader kernel)
                    queueFd
                    1
                    l1Fd
                    (EpollEventArgument.Readable (writeInterest, 1UL))
                    kernel
            with
            | Ok (EpollCtlAnswer.Changed, kernel) -> kernel
            | Ok (EpollCtlAnswer.Failed reason, _) -> failwith $"registration failed: %O{reason}"
            | Error refusal -> failwith $"registration failed: %s{EpollCtlRefusal.describe refusal}"

        let kernel = register queueFd l2Fd 2UL kernel

        let _, kernel = connect c1 false (loopback 5001us) kernel
        readyOf queueId kernel |> shouldEqual []
        hasDeliverableEpollEvents queueId kernel |> shouldEqual false

        let _, kernel = connect c2 false (loopback 5002us) kernel

        let kernel =
            match
                UnixPoll.tryEpollCtl
                    (Callers.leader kernel)
                    queueFd
                    3
                    l1Fd
                    (EpollEventArgument.Readable (allInterest, 1UL))
                    kernel
            with
            | Ok (EpollCtlAnswer.Changed, kernel) -> kernel
            | Ok (EpollCtlAnswer.Failed reason, _) -> failwith $"modify failed: %O{reason}"
            | Error refusal -> failwith $"modify failed: %s{EpollCtlRefusal.describe refusal}"

        let delivered, kernel = deliverEpollEvents queueId 8 kernel
        dataOf delivered |> shouldEqual [ 2UL ; 1UL ]
        assertSound kernel

    /// A listener's data-ready wake is keyed with what `sock_def_readable`
    /// passes, `IN|PRI|RDNORM|RDBAND`, not with the level it leaves: a
    /// registration asking for `PRI` or `RDBAND` alone is queued although a
    /// listener never reports either, and keeps the wake's place through a
    /// later MOD. Measured for every bit below the modes by `epoll-ctl.c`'s
    /// WAKE section: A registered with the bit, B with `IN`; connect to A,
    /// connect to B, MOD A to `IN`, wait. A came first for exactly these four
    /// bits.
    [<Test>]
    let ``a data-ready wake queues exactly the registrations its key meets`` () : unit =
        let keyed =
            Set.ofList [ EpollEvents.In ; EpollEvents.Pri ; EpollEvents.RdNorm ; EpollEvents.RdBand ]

        for bit in 0..27 do
            let mask = 1u <<< bit
            let queueFd, queueId, kernel = addEpoll initialSystem
            let aFd, _, kernel = addListener 5001us kernel
            let bFd, _, kernel = addListener 5002us kernel
            let _, c1, kernel = addStream kernel
            let _, c2, kernel = addStream kernel

            let ctl (op : int) (fd : int) (events : uint32) (data : uint64) kernel =
                match
                    UnixPoll.tryEpollCtl
                        (Callers.leader kernel)
                        queueFd
                        op
                        fd
                        (EpollEventArgument.Readable (events, data))
                        kernel
                with
                | Ok (EpollCtlAnswer.Changed, kernel) -> kernel
                | other -> failwith $"bit %d{bit}: epoll_ctl answered %A{other}"

            let kernel = ctl 1 aFd (mask ||| EpollEvents.EdgeTriggered) 1UL kernel
            let kernel = ctl 1 bFd (EpollEvents.In ||| EpollEvents.EdgeTriggered) 2UL kernel
            let _, kernel = deliverEpollEvents queueId 8 kernel
            let _, kernel = connect c1 false (loopback 5001us) kernel
            let _, kernel = connect c2 false (loopback 5002us) kernel
            let kernel = ctl 3 aFd (EpollEvents.In ||| EpollEvents.EdgeTriggered) 1UL kernel
            let delivered, kernel = deliverEpollEvents queueId 8 kernel

            let expected =
                if Set.contains mask keyed then
                    [ 1UL ; 2UL ]
                else
                    [ 2UL ; 1UL ]

            if dataOf delivered <> expected then
                failwith $"bit %d{bit} (0x%08x{mask}): expected %A{expected}, delivered %A{dataOf delivered}"

            assertSound kernel

    /// The walk re-applies the interest at delivery: an entry queued under a
    /// wide interest and then narrowed while pending keeps its place (row L)
    /// but reports nothing, and is consumed silently.
    [<Test>]
    let ``an interest narrowed while pending is dropped at delivery`` () : unit =
        let queueFd, queueId, kernel = addEpoll initialSystem
        let listenerFd, _, kernel = addListener 5000us kernel
        let _, c1, kernel = addStream kernel
        let kernel = register queueFd listenerFd 6UL kernel
        let _, kernel = connect c1 false (loopback 5000us) kernel
        readyOf queueId kernel |> List.length |> shouldEqual 1

        let kernel =
            match
                UnixPoll.tryEpollCtl
                    (Callers.leader kernel)
                    queueFd
                    3
                    listenerFd
                    (EpollEventArgument.Readable (writeInterest, 6UL))
                    kernel
            with
            | Ok (EpollCtlAnswer.Changed, kernel) -> kernel
            | Ok (EpollCtlAnswer.Failed reason, _) -> failwith $"modify failed: %O{reason}"
            | Error refusal -> failwith $"modify failed: %s{EpollCtlRefusal.describe refusal}"

        readyOf queueId kernel |> List.length |> shouldEqual 1
        hasDeliverableEpollEvents queueId kernel |> shouldEqual false

        let delivered, kernel = deliverEpollEvents queueId 8 kernel
        delivered |> shouldEqual []
        readyOf queueId kernel |> shouldEqual []
        assertSound kernel

    /// Row S: a MOD before the tie-making edge does not move the entry's
    /// place — `RegisteredAt` survives the MOD.
    [<Test>]
    let ``MOD does not move a registration's place in a same-signal tie`` () : unit =
        let queueFd, queueId, kernel = addEpoll initialSystem
        let listenerFd, _, kernel = addListener 5000us kernel
        let _, c1, kernel = addStream kernel

        let dupFd, kernel =
            match
                FileDescriptorRegistry.dup
                    (SimulatedUnixPlatform.flavour (UnixSystem.platform kernel))
                    listenerFd
                    (Lone.fileDescriptors kernel)
            with
            | Ok (fd, registry) -> fd, Lone.withFileDescriptors registry kernel
            | Error error -> failwith $"dup failed: %O{error}"

        let kernel = kernel |> register queueFd listenerFd 1UL |> register queueFd dupFd 2UL

        // Consume the two entries the not-ready listener never queued —
        // nothing pends yet, so nothing to consume; MOD the older entry.
        let kernel =
            match
                UnixPoll.tryEpollCtl
                    (Callers.leader kernel)
                    queueFd
                    3
                    listenerFd
                    (EpollEventArgument.Readable (allInterest, 1UL))
                    kernel
            with
            | Ok (EpollCtlAnswer.Changed, kernel) -> kernel
            | Ok (EpollCtlAnswer.Failed reason, _) -> failwith $"modify failed: %O{reason}"
            | Error refusal -> failwith $"modify failed: %s{EpollCtlRefusal.describe refusal}"

        let _, kernel = connect c1 false (loopback 5000us) kernel

        let delivered, kernel = deliverEpollEvents queueId 8 kernel
        dataOf delivered |> shouldEqual [ 2UL ; 1UL ]
        assertSound kernel

    /// The close-time retention rule (measured, see `open-file-references.c`
    /// section E): every close of an in-flight-waited epoll instance proceeds,
    /// the last one included, because the wait holds the description. Darwin's
    /// kqueue has its own rule, in `TestKqueue`.
    [<Test>]
    let ``closing every descriptor of an in-flight-waited epoll instance proceeds, the last one included`` () : unit =
        let build () =
            let queueFd, queueId, kernel = addEpoll initialSystem

            let dupFd, kernel =
                match
                    FileDescriptorRegistry.dup
                        (SimulatedUnixPlatform.flavour (UnixSystem.platform kernel))
                        queueFd
                        (Lone.fileDescriptors kernel)
                with
                | Ok (fd, registry) -> fd, Lone.withFileDescriptors registry kernel
                | Error error -> failwith $"dup failed: %O{error}"

            let kernel =
                kernel
                |> Threads.spawn 1
                |> Lone.Parking.park
                    1
                    (ParkedSyscall.EpollWait
                        {
                            ParkedEpollWait.Epoll = queueId
                            MaxEvents = 8
                            Buffer = UserBuffer.Mapped ()
                            Deadline = None
                        })

            queueFd, dupFd, kernel

        // Linux: the dup-survived close proceeds...
        let queueFd, dupFd, kernel = build ()

        let kernel =
            match closeFd dupFd kernel with
            | Ok kernel -> kernel
            | Error error -> failwith $"close failed: %O{error}"

        // ...and so does the last one, leaving the epoll instance to the wait.
        match UnixDescriptor.tryClose (Callers.leader kernel) queueFd kernel with
        | Ok (SyscallAnswer.Completed 0L, closed) ->
            OpenFileTable.descriptions (UnixSystem.openFiles closed)
            |> Map.containsKey (
                match Lone.parkedIn 1 closed with
                | Some (ParkedSyscall.EpollWait wait) -> wait.Epoll
                | other -> failwith $"expected the wait to stay parked, got %A{other}"
            )
            |> shouldEqual true

            assertSound closed
        | other -> failwith $"expected the last close to succeed, got %O{other}"

    // --- docs/probes/epoll-modes: level-triggered and one-shot registrations ---

    /// `EPOLL_CTL_ADD` (1) or `EPOLL_CTL_MOD` (3) of `targetFd` with `events`
    /// as given: no `EPOLLET` is added, so a mask without it is
    /// level-triggered.
    let private ctlWith
        (op : int)
        (queueFd : int)
        (targetFd : int)
        (events : uint32)
        (data : uint64)
        (kernel : UnixSystem<int, string, unit>)
        : UnixSystem<int, string, unit>
        =
        match
            UnixPoll.tryEpollCtl
                (Callers.leader kernel)
                queueFd
                op
                targetFd
                (EpollEventArgument.Readable (events, data))
                kernel
        with
        | Ok (EpollCtlAnswer.Changed, kernel) -> kernel
        | Ok (EpollCtlAnswer.Failed reason, _) -> failwith $"epoll_ctl %d{op} of 0x%x{events} failed: %O{reason}"
        | Error refusal -> failwith $"epoll_ctl %d{op} of 0x%x{events} refused: %s{EpollCtlRefusal.describe refusal}"

    let private levelIn : uint32 = EpollEvents.In
    let private oneShotIn : uint32 = EpollEvents.In ||| EpollEvents.OneShot

    /// Listeners on loopback ports 5001, 5002, ... registered in that order
    /// with `modes`, each with its 1-based index as `data`, and a fresh client
    /// for each to connect with: the probe's `l1`, `l2`, ...
    let private listenersWith
        (modes : uint32 list)
        : int * OpenFileDescriptionId * (int * SocketId * uint16) list * UnixSystem<int, string, unit>
        =
        let queueFd, queueId, kernel = addEpoll initialSystem

        let listeners, kernel =
            ((([] : (int * SocketId * uint16) list), kernel), List.indexed modes)
            ||> List.fold (fun (listeners, kernel) (index, events) ->
                let port = 5001us + uint16 index
                let fd, socketId, kernel = addListener port kernel
                let kernel = ctlWith 1 queueFd fd events (uint64 (index + 1)) kernel
                (fd, socketId, port) :: listeners, kernel
            )

        queueFd, queueId, List.rev listeners, kernel

    /// A connect to the listener at `port` from a fresh client: one edge.
    let private edgeAt (port : uint16) (kernel : UnixSystem<int, string, unit>) : UnixSystem<int, string, unit> =
        let _, clientId, kernel = addStream kernel
        snd (connect clientId false (loopback port) kernel)

    /// `accept` on the listener `listenerId`, draining the one connection it
    /// holds.
    let private drainListener
        (listenerId : SocketId)
        (kernel : UnixSystem<int, string, unit>)
        : UnixSystem<int, string, unit>
        =
        let _, _, kernel = Lone.UnixConnection.acceptConnection listenerId kernel
        kernel

    /// Waits of the given `maxevents`, in order, each answering the `data`
    /// of what it reported.
    let private waits
        (queueId : OpenFileDescriptionId)
        (counts : int list)
        (kernel : UnixSystem<int, string, unit>)
        : uint64 list list * UnixSystem<int, string, unit>
        =
        let answers, kernel =
            (([], kernel), counts)
            ||> List.fold (fun (answers, kernel) count ->
                let delivered, kernel = deliverEpollEvents queueId count kernel
                dataOf delivered :: answers, kernel
            )

        assertSound kernel
        List.rev answers, kernel

    /// Section A: a level-triggered registration reports at every wait while
    /// its target is ready, and not once it has been drained.
    [<Test>]
    let ``epoll-modes A: a level-triggered entry reports at every wait until drained`` () : unit =
        let _, queueId, listeners, kernel = listenersWith [ levelIn ]
        let _, l1, port1 = listeners.[0]
        let kernel = edgeAt port1 kernel

        let answers, kernel = waits queueId [ 8 ; 8 ; 8 ; 8 ] kernel
        answers |> shouldEqual [ [ 1UL ] ; [ 1UL ] ; [ 1UL ] ; [ 1UL ] ]

        let answers, kernel = waits queueId [ 8 ; 8 ] (drainListener l1 kernel)
        answers |> shouldEqual [ [] ; [] ]
        readyOf queueId kernel |> shouldEqual []

    /// Section B: a reported level-triggered entry goes back behind the
    /// entries `maxevents` spared, in the order the wait reported them.
    [<Test>]
    let ``epoll-modes B: requeued entries go behind the ones maxevents spared`` () : unit =
        let _, queueId, listeners, kernel = listenersWith [ levelIn ; levelIn ; levelIn ]

        let kernel =
            listeners |> List.fold (fun kernel (_, _, port) -> edgeAt port kernel) kernel

        let answers, _ = waits queueId [ 1 ; 8 ; 8 ; 2 ; 8 ] kernel

        answers
        |> shouldEqual
            [
                [ 1UL ]
                [ 2UL ; 3UL ; 1UL ]
                [ 2UL ; 3UL ; 1UL ]
                [ 2UL ; 3UL ]
                [ 1UL ; 2UL ; 3UL ]
            ]

    /// Section C: an edge-triggered entry between two level-triggered ones is
    /// consumed, and they are not.
    [<Test>]
    let ``epoll-modes C: only the level-triggered entries of a batch come back`` () : unit =
        let _, queueId, listeners, kernel =
            listenersWith [ levelIn ; EpollEvents.In ||| EpollEvents.EdgeTriggered ; levelIn ]

        let kernel =
            listeners |> List.fold (fun kernel (_, _, port) -> edgeAt port kernel) kernel

        let answers, _ = waits queueId [ 8 ; 8 ] kernel
        answers |> shouldEqual [ [ 1UL ; 2UL ; 3UL ] ; [ 1UL ; 3UL ] ]

    /// Section D: a requeued entry is pending, so its target's next wake does
    /// not move it.
    [<Test>]
    let ``epoll-modes D: an edge on a requeued entry leaves its place`` () : unit =
        let _, queueId, listeners, kernel = listenersWith [ levelIn ; levelIn ]

        let kernel =
            listeners |> List.fold (fun kernel (_, _, port) -> edgeAt port kernel) kernel

        let answers, kernel = waits queueId [ 8 ] kernel
        answers |> shouldEqual [ [ 1UL ; 2UL ] ]

        let _, _, port1 = listeners.[0]
        let answers, _ = waits queueId [ 8 ] (edgeAt port1 kernel)
        answers |> shouldEqual [ [ 1UL ; 2UL ] ]

    /// Section E: a requeued entry whose target has been drained is stale at
    /// the next wait, which drops it; its target's next edge queues it afresh.
    [<Test>]
    let ``epoll-modes E: a drained requeued entry is dropped, and its next edge queues it afresh`` () : unit =
        let _, queueId, listeners, kernel =
            listenersWith [ levelIn ; EpollEvents.In ||| EpollEvents.EdgeTriggered ]

        let _, l1, port1 = listeners.[0]
        let _, _, port2 = listeners.[1]

        let answers, kernel = waits queueId [ 8 ] (edgeAt port1 kernel)
        answers |> shouldEqual [ [ 1UL ] ]

        let kernel = kernel |> drainListener l1 |> edgeAt port2
        let answers, kernel = waits queueId [ 8 ] kernel
        answers |> shouldEqual [ [ 2UL ] ]
        readyOf queueId kernel |> shouldEqual []

        let kernel = kernel |> edgeAt port1 |> edgeAt port2
        let answers, _ = waits queueId [ 8 ] kernel
        answers |> shouldEqual [ [ 1UL ; 2UL ] ]

    /// Section F: a one-shot registration, level-triggered or not, reports
    /// once and is then silent, through a fresh edge too, until a MOD re-arms
    /// it; a MOD without `EPOLLONESHOT` makes it an ordinary registration of
    /// its trigger mode.
    [<Test>]
    let ``epoll-modes F: a one-shot entry reports once until a MOD re-arms it`` () : unit =
        for edgeTriggered in [ false ; true ] do
            let mode = if edgeTriggered then EpollEvents.EdgeTriggered else 0u
            let queueFd, queueId, listeners, kernel = listenersWith [ oneShotIn ||| mode ]
            let fd1, _, port1 = listeners.[0]
            let kernel = edgeAt port1 kernel

            let delivered, kernel = deliverEpollEvents queueId 8 kernel
            delivered |> shouldEqual [ 1UL, EpollEvents.In ]

            let answers, kernel = waits queueId [ 8 ] kernel
            answers |> shouldEqual [ [] ]

            let answers, kernel = waits queueId [ 8 ] (edgeAt port1 kernel)
            answers |> shouldEqual [ [] ]

            let kernel = ctlWith 3 queueFd fd1 (oneShotIn ||| mode) 1UL kernel
            let answers, kernel = waits queueId [ 8 ; 8 ] kernel
            answers |> shouldEqual [ [ 1UL ] ; [] ]

            let kernel = ctlWith 3 queueFd fd1 (EpollEvents.In ||| mode) 1UL kernel
            let answers, _ = waits queueId [ 8 ; 8 ] kernel

            answers
            |> shouldEqual (
                if edgeTriggered then
                    [ [ 1UL ] ; [] ]
                else
                    [ [ 1UL ] ; [ 1UL ] ]
            )

    /// Section G: an entry `maxevents` spares is not disarmed, and reports at
    /// the next wait.
    [<Test>]
    let ``epoll-modes G: maxevents spares a one-shot entry armed`` () : unit =
        let _, queueId, listeners, kernel = listenersWith [ oneShotIn ; oneShotIn ]

        let kernel =
            listeners |> List.fold (fun kernel (_, _, port) -> edgeAt port kernel) kernel

        let answers, _ = waits queueId [ 1 ; 1 ; 8 ] kernel
        answers |> shouldEqual [ [ 1UL ] ; [ 2UL ] ; [] ]

    /// Section H: a wait that finds a one-shot entry stale does not disarm it.
    [<Test>]
    let ``epoll-modes H: a stale one-shot entry stays armed`` () : unit =
        let _, queueId, listeners, kernel = listenersWith [ oneShotIn ]
        let _, l1, port1 = listeners.[0]
        let kernel = kernel |> edgeAt port1 |> drainListener l1

        let answers, kernel = waits queueId [ 8 ] kernel
        answers |> shouldEqual [ [] ]

        let answers, _ = waits queueId [ 8 ] (edgeAt port1 kernel)
        answers |> shouldEqual [ [ 1UL ] ]

    /// Section I: the peer's FIN, an unkeyed wake that queues a registration
    /// whatever its interest (`order8.c`), does not queue a disarmed one; the
    /// MOD that re-arms it queues it, behind an edge that came after the FIN.
    [<Test>]
    let ``epoll-modes I: no wake queues a disarmed entry, not even an unkeyed one`` () : unit =
        let queueFd, queueId, kernel = addEpoll initialSystem
        let _, listenerId, kernel = addListener 5000us kernel
        let clientFd, clientId, kernel = addStream kernel
        let _, kernel = connect clientId false (loopback 5000us) kernel
        let serverFd, _, kernel = Lone.UnixConnection.acceptConnection listenerId kernel
        let l2Fd, _, kernel = addListener 5001us kernel

        let clientMask =
            EpollEvents.In
            ||| EpollEvents.RdHup
            ||| EpollEvents.OneShot
            ||| EpollEvents.EdgeTriggered

        let kernel = ctlWith 1 queueFd clientFd clientMask 1UL kernel

        let kernel =
            ctlWith 1 queueFd l2Fd (EpollEvents.In ||| EpollEvents.EdgeTriggered) 2UL kernel

        let delivered, kernel = deliverEpollEvents queueId 8 kernel
        delivered |> shouldEqual []

        let kernel =
            match
                WriteOutcomes.admitThenWrite
                    (Lone.leader kernel)
                    serverFd
                    (UserBuffer.Mapped ())
                    (ImmutableArray.Create 0x78uy)
                    kernel
            with
            | Ok (WriteStep.Returns (WriteAnswer.Completed 1L, kernel)) -> kernel
            | other -> failwith $"the peer's write: %A{other}"

        let delivered, kernel = deliverEpollEvents queueId 8 kernel
        delivered |> shouldEqual [ 1UL, EpollEvents.In ]

        let kernel =
            match closeFd serverFd kernel with
            | Ok kernel -> kernel
            | Error error -> failwith $"close failed: %O{error}"

        readyOf queueId kernel |> shouldEqual []

        let kernel = kernel |> edgeAt 5001us |> ctlWith 3 queueFd clientFd clientMask 1UL

        let delivered, kernel = deliverEpollEvents queueId 8 kernel

        delivered
        |> shouldEqual [ 2UL, EpollEvents.In ; 1UL, EpollEvents.In ||| EpollEvents.RdHup ]

        assertSound kernel

    /// Section J: a MOD that clears `EPOLLONESHOT` on a disarmed entry whose
    /// target is not ready re-arms it without queueing it; its next edge
    /// queues it, level-triggered from then on.
    [<Test>]
    let ``epoll-modes J: a MOD re-arms an idle disarmed entry without queueing it`` () : unit =
        let queueFd, queueId, listeners, kernel = listenersWith [ oneShotIn ]
        let fd1, l1, port1 = listeners.[0]

        let answers, kernel = waits queueId [ 8 ] (edgeAt port1 kernel)
        answers |> shouldEqual [ [ 1UL ] ]

        let kernel = kernel |> drainListener l1 |> ctlWith 3 queueFd fd1 levelIn 1UL
        let answers, kernel = waits queueId [ 8 ] kernel
        answers |> shouldEqual [ [] ]

        let answers, _ = waits queueId [ 8 ; 8 ] (edgeAt port1 kernel)
        answers |> shouldEqual [ [ 1UL ] ; [ 1UL ] ]

    /// What a disarmed registration stores: its mode bits alone, as Linux's
    /// `ep_send_events` leaves `epi->event.events`, and what a MOD then
    /// stores is the MOD's mask with `EPOLLERR` and `EPOLLHUP`, as for any
    /// other.
    [<Test>]
    let ``a disarmed registration keeps only its mode bits until a MOD`` () : unit =
        let queueFd, queueId, listeners, kernel =
            listenersWith [ oneShotIn ||| EpollEvents.EdgeTriggered ||| EpollEvents.Out ]

        let fd1, _, port1 = listeners.[0]

        let storedEvents (kernel : UnixSystem<int, string, unit>) : uint32 =
            let key =
                match FileDescriptorRegistry.tryFindId fd1 (Lone.fileDescriptors kernel) with
                | Some id -> fd1, id
                | None -> failwith "listener fd not live"

            match (Map.find queueId (OpenFileTable.descriptions (UnixSystem.openFiles kernel))).Target with
            | OpenFileTarget.Epoll queueState -> (Map.find key queueState.Registrations).Events
            | other -> failwith $"not an epoll instance: %O{other}"

        let _, kernel = waits queueId [ 8 ] (edgeAt port1 kernel)

        storedEvents kernel
        |> shouldEqual (EpollEvents.OneShot ||| EpollEvents.EdgeTriggered)

        let kernel = ctlWith 3 queueFd fd1 oneShotIn 1UL kernel

        storedEvents kernel
        |> shouldEqual (oneShotIn ||| EpollEvents.Err ||| EpollEvents.Hup)

    // --- forged invariants ---

    /// `checkInvariants` rejects an ordinal at or above the counter, and a
    /// duplicated ordinal.
    [<Test>]
    let ``checkInvariants rejects stale and duplicated registration ordinals`` () : unit =
        let queueFd, queueId, kernel = addEpoll initialSystem
        let l1Fd, _, kernel = addListener 5001us kernel
        let l2Fd, _, kernel = addListener 5002us kernel
        let kernel = register queueFd l1Fd 1UL kernel
        let kernel = register queueFd l2Fd 2UL kernel
        assertSound kernel

        let withOrdinals (first : int64) (second : int64) (counter : int64) : UnixSystem<int, string, unit> =
            let descriptions = OpenFileTable.descriptions (UnixSystem.openFiles kernel)

            let queueState =
                match (Map.find queueId descriptions).Target with
                | OpenFileTarget.Epoll queueState -> queueState
                | other -> failwith $"not an epoll instance: %O{other}"

            let ordinals = [ first ; second ]

            let rewritten =
                queueState.Registrations
                |> Map.toList
                |> List.sortBy (fun (_, registration) -> registration.RegisteredAt)
                |> List.mapi (fun i (key, registration) ->
                    key,
                    { registration with
                        RegisteredAt = ordinals.[i]
                    }
                )
                |> Map.ofList

            (Lone.withFileDescriptors
                (FileDescriptorRegistry.Unchecked.mapDescription
                    queueId
                    (fun description ->
                        { description with
                            Target =
                                OpenFileTarget.Epoll
                                    { queueState with
                                        Registrations = rewritten
                                    }
                        }
                    )
                    (Lone.fileDescriptors kernel))
                (Kernel.mapMachine
                    (fun machine ->
                        { machine with
                            NextEventRegistrationOrdinal = counter
                        }
                    )
                    kernel))

        UnixSystem.checkInvariants (withOrdinals 0L 5L 2L)
        |> shouldEqual [ UnixSystemDefect.EventRegistrationOrdinalNotFresh (2L, queueId, 5L) ]

        UnixSystem.checkInvariants (withOrdinals 0L 0L 2L)
        |> shouldEqual [ UnixSystemDefect.DuplicateEventRegistrationOrdinal 0L ]
