namespace WoofWare.PosixKernel

/// Why this kernel will not release an open file description nothing references
/// any more: what the release would do to an object the description was the
/// last reference to has not been measured.
[<RequireQualifiedAccess>]
type internal DescriptionReleaseRefusal =
    /// The description is the last reference to the connected stream socket
    /// `socket`, whose `SO_LINGER` is on with a time greater than zero, and
    /// `unsent` bytes it wrote to its connection `connection` are still in its
    /// send buffer; under Darwin, the description is also blocking.
    ///
    /// Measured on both, with the peer open and nothing left unread, a real
    /// kernel's close then waits, for up to the linger time, for those bytes
    /// to go: on Linux whether or not the description is non-blocking, on
    /// Darwin only when it is blocking. This kernel models no close that
    /// waits, and refuses whenever bytes are unsent, whatever else the close
    /// would do. With nothing unsent, or through a non-blocking description
    /// under Darwin, the close is the ordinary one.
    | LingeringClose of socket : SocketId * connection : ConnectionId * unsent : int
    /// The description is the last reference to the connected stream socket
    /// `socket`, under Darwin: the socket shut its send side while bytes it
    /// wrote to `connection` were still unsent, so its FIN waits behind them,
    /// the peer's FIN has arrived, and bytes are left unread.
    ///
    /// Measured (`tcp-shutdown-exchange.c` in
    /// docs/plans/2026-10-08-tcp-shutdown-linger, section G), the close then
    /// sends no reset, and neither the rest of the bytes nor the FIN reach the
    /// peer, which reads what it holds and then EAGAIN, still 2 s later: only
    /// a TCP timer ends that, and this kernel keeps none.
    | DarwinCloseBehindQueuedFin of socket : SocketId * connection : ConnectionId
    /// The description is the last reference to the connected stream socket
    /// `socket`, under Darwin, whose `SO_LINGER` is on with a time of zero:
    /// the socket shut its send side while bytes it wrote to `connection`
    /// were still unsent, so its FIN waits behind them, and the peer's FIN
    /// has arrived since.
    ///
    /// Measured (`tcp-shutdown.c` in docs/plans/2026-10-08-tcp-shutdown-linger,
    /// section L, `cqueued-pfin`), the close then sends no reset: the peer
    /// reads what it holds, and then ECONNRESET, once its reads open the
    /// window towards a socket that has gone. This kernel has no reset owed
    /// to whoever next reads (`TcpTransfer.abortRefused`).
    | DarwinAbortBehindQueuedFin of socket : SocketId * connection : ConnectionId

[<RequireQualifiedAccess>]
module internal DescriptionReleaseRefusal =
    /// What this kernel knows about why it cannot release the description. The
    /// client supplies its own half: which call let go of the last reference.
    let describe (refusal : DescriptionReleaseRefusal) : string =
        match refusal with
        | DescriptionReleaseRefusal.DarwinCloseBehindQueuedFin (socket, connection) ->
            $"releasing the last reference destroys socket %O{socket}, which shut its send side while bytes it wrote to connection %O{connection} were unsent, so its FIN still waits behind them; the peer's FIN has arrived, and bytes are left unread. Measured on Darwin, the close then sends no reset, and neither the remaining bytes nor the FIN reach the peer, which reads what it holds and then EAGAIN for at least 2 s: only a TCP timer ends that, and this kernel keeps none."
        | DescriptionReleaseRefusal.DarwinAbortBehindQueuedFin (socket, connection) ->
            $"releasing the last reference destroys socket %O{socket}, whose SO_LINGER is on with a time of zero, and which shut its send side while bytes it wrote to connection %O{connection} were unsent, so its FIN still waits behind them; the peer's FIN has arrived since. Measured on Darwin, the close then sends no reset: the peer reads what it holds and then ECONNRESET, once its reads open the window towards a socket that has gone, and this kernel has no reset owed to whoever next reads."
        | DescriptionReleaseRefusal.LingeringClose (socket, connection, unsent) ->
            $"releasing the last reference destroys socket %O{socket}, whose SO_LINGER is on with a time greater than zero, while %d{unsent} bytes it wrote to connection %O{connection} are still in its send buffer. Measured with the peer open and nothing unread, a real kernel's close then waits, for up to the linger time, for them to reach the peer -- on Linux whatever the description's O_NONBLOCK, on Darwin when the description is blocking -- and this kernel does not model that wait."

    /// Which exception a public entry point raises this refusal as.
    let kind (refusal : DescriptionReleaseRefusal) : RefusalKind =
        match refusal with
        | DescriptionReleaseRefusal.LingeringClose _ -> RefusalKind.Unmodelled
        | DescriptionReleaseRefusal.DarwinCloseBehindQueuedFin _ -> RefusalKind.Unmodelled
        | DescriptionReleaseRefusal.DarwinAbortBehindQueuedFin _ -> RefusalKind.Unmodelled

/// When this kernel frees what nothing references any more: an open file
/// description once no descriptor names it and no syscall in flight holds it,
/// the kernel objects such a description was the last reference to, and an
/// inode once nothing names or holds it.
[<RequireQualifiedAccess>]
module ObjectLifetime =

    /// `frontier` closed under `DirectoryContent.Parent` in `graph`.
    let private climb (graph : VirtualFileSystem) (frontier : InodeNumber list) : Set<InodeNumber> =
        let rec climb (frontier : InodeNumber list) (seen : Set<InodeNumber>) : Set<InodeNumber> =
            match frontier with
            | [] -> seen
            | inode :: rest ->
                if Set.contains inode seen then
                    climb rest seen
                else

                let seen = Set.add inode seen

                match VirtualFileSystem.tryGetContent inode graph with
                | Some (InodeContent.Directory directory) -> climb (directory.Parent :: rest) seen
                // A file or a link records no parent, and a held inode the graph
                // has already forgotten records nothing at all — which is a
                // defect (`UnixSystemDefect.DanglingOpenInode`) rather than
                // something to climb from.
                | Some (InodeContent.RegularFile _)
                | Some (InodeContent.Socket _)
                | Some (InodeContent.Fifo _)
                | Some (InodeContent.CharacterDevice _)
                | Some (InodeContent.Symlink _)
                | None -> climb rest seen

        climb frontier Set.empty

    /// `pinnedInodes` of `machine`, with `graph` as the filesystem the closure
    /// climbs.
    let private pinnedOn (graph : VirtualFileSystem) (machine : UnixMachineState) : Set<InodeNumber> =
        climb graph (Set.toList (UnixMachineState.heldInodes machine))

    /// Whether `inode` is in `pinnedInodes` of `machine`, with `graph` as the
    /// filesystem the closure climbs: in time logarithmic in what the machine
    /// holds, but for a directory it does not hold directly, for which linear
    /// in the directories it holds and their ancestors.
    let internal isPinned (graph : VirtualFileSystem) (inode : InodeNumber) (machine : UnixMachineState) : bool =
        UnixMachineState.holdsDirectly inode machine
        // The closure climbs from a held inode only through directories, so a
        // directory not held itself is pinned exactly when some held
        // directory's ancestors include it. Every directory held directly is
        // among `heldDirectories`, since a description onto a directory is a
        // `Directory` one and a process stands only in a directory
        // (`UnixSystemDefect.DescriptionKindMismatch`,
        // `UnixSystemDefect.CurrentDirectoryIsNotADirectory`).
        || (
            match VirtualFileSystem.tryGetContent inode graph with
            | Some (InodeContent.Directory _) ->
                Set.contains inode (climb graph (UnixMachineState.heldDirectories machine))
            | Some (InodeContent.RegularFile _)
            | Some (InodeContent.Socket _)
            | Some (InodeContent.Fifo _)
            | Some (InodeContent.CharacterDevice _)
            | Some (InodeContent.Symlink _)
            | None -> false
        )

    /// Every inode that must not be freed although no name may reach it: every
    /// process's current directory, every open file description's inode, and
    /// every ancestor of those through `DirectoryContent.Parent`.
    ///
    /// A client uses it to check the filesystem's own rules:
    /// `VirtualFileSystem.checkInvariants (ObjectLifetime.pinnedInodes system)
    /// (UnixSystem.fileSystem system)`, which takes it as `pinned`.
    ///
    /// The ancestors are included because a directory that `rmdir` removed
    /// while something held it keeps its "..", so it keeps its whole ancestor
    /// chain alive. Ancestors that a name still reaches are in the set too,
    /// which does no harm, because `checkInvariants` asks only about inodes
    /// that no name reaches.
    let pinnedInodes<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Set<InodeNumber>
        =
        // Measured on both flavours: with `a/b` and the current directory
        // inside `b`, `rmdir(b)` then `rmdir(a)` both succeed, and `stat("..")`
        // still answers `a`'s inode while `stat("../..")` answers the live
        // grandparent's. Freeing an ancestor of a held orphan would leave a
        // `DirectoryContent.Parent` naming an inode that the graph no longer
        // contains.
        pinnedOn system.Machine.FileSystem system.Machine

    /// Whether `graph` has `inode` and names it nowhere, it is not the root,
    /// and this system holds no reference to it: whether a real kernel would
    /// free it, `graph` being the filesystem.
    let private freeIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (graph : VirtualFileSystem)
        (inode : InodeNumber)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : bool
        =
        // The root is excluded explicitly rather than by the binding count,
        // which is zero for it by construction: nothing holds an entry naming
        // the root (`VirtualFileSystemDefect.RootHasIncomingLink` states that),
        // so the count alone would free the filesystem out from under every
        // path. A process can reach here with it — `close(open("/"))` is an
        // ordinary thing to do.
        inode <> VirtualFileSystem.root graph
        && (VirtualFileSystem.tryGet inode graph).IsSome
        && VirtualFileSystem.bindingCount inode graph = 0
        && not (isPinned graph inode system.Machine)

    /// The directory `inode` records as its parent in `graph`, whose ".."
    /// reference it holds; `None` for anything else.
    let private recordedParentIn (graph : VirtualFileSystem) (inode : InodeNumber) : InodeNumber option =
        match VirtualFileSystem.tryGetContent inode graph with
        | Some (InodeContent.Directory directory) -> Some directory.Parent
        | Some (InodeContent.RegularFile _)
        | Some (InodeContent.Socket _)
        | Some (InodeContent.Fifo _)
        | Some (InodeContent.CharacterDevice _)
        | Some (InodeContent.Symlink _)
        | None -> None

    /// Free `inode` if the filesystem no longer names it and this system holds
    /// no reference to it — what a real kernel does once the last link and the
    /// last descriptor have both gone.
    ///
    /// Total and idempotent: an inode that still has a name, that something
    /// still holds, or that is already gone, is left exactly as it was. Call it
    /// after anything that can drop a reference of either kind — removing a
    /// name, and closing a descriptor — because either may be the one that
    /// finishes the job, and which one that is cannot be known from the call
    /// site. A syscall that removes a name commits through `commitRemoving`
    /// instead, which makes the forgetting part of the removal.
    ///
    /// Freeing a *directory* cascades onto its recorded parent, which the
    /// directory's ".." was the last reference to. So one call collects a whole
    /// orphaned chain, and the caller passes only the inode whose reference it
    /// just dropped.
    let rec internal forgetIfUnheld<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (inode : InodeNumber)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : ProcessView<'Thread, 'Handler, 'Address>
        =
        let graph = system.Machine.FileSystem

        if not (freeIn graph inode system) then
            system
        else

        // Read before the removal, because it is the removal that makes the
        // parent's own reference count drop.
        let parent = recordedParentIn graph inode

        let freed =
            { system with
                Machine =
                    UnixMachineState.commitFileSystem
                        ChangeNotice.Names
                        (VirtualFileSystem.forget inode graph)
                        system.Machine
            }

        // A directory freed here was the last thing holding its parent's ".."
        // reference, so the parent may now be free in turn — the chain a held
        // orphan kept alive is collected as soon as the last holder goes.
        // Terminating: each step has removed one inode, and the root is refused
        // above.
        match parent with
        | None -> freed
        | Some parent -> forgetIfUnheld parent freed

    /// `system` with `mutation`, a change of names that removed a name of
    /// `removed` (an unlink, a `rmdir`, or a rename displacing it), committed,
    /// and `removed` forgotten with it, as one change, if nothing names or
    /// holds it once the name has gone; then, for a directory forgotten so,
    /// its parent if that was the last reference to it (`forgetIfUnheld`).
    ///
    /// One change, so that an inotify watch hears of the inode's going in
    /// Linux's order, before the `IN_DELETE` of the name (measured,
    /// `inotify-probe.c` row D rmdir-watched-dir).
    let internal commitRemoving<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (removed : InodeNumber)
        (mutation : VfsMutation)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : ProcessView<'Thread, 'Handler, 'Address>
        =
        let after = VfsMutation.after mutation

        if not (freeIn after removed system) then
            { system with
                Machine = UnixMachineState.commitFileSystem ChangeNotice.Names mutation system.Machine
            }
        else

        let committed =
            { system with
                Machine =
                    UnixMachineState.commitFileSystem
                        ChangeNotice.Names
                        (mutation |> VfsMutation.andThen (VirtualFileSystem.forget removed after))
                        system.Machine
            }

        match recordedParentIn after removed with
        | None -> committed
        | Some parent -> forgetIfUnheld parent committed

    /// Whether `SO_LINGER` could make this kernel refuse to release the last
    /// reference to `socket` (`DescriptionReleaseRefusal.DarwinAbortBehindQueuedFin`,
    /// `DescriptionReleaseRefusal.LingeringClose`) in some state it can reach
    /// with no descriptor naming it: its `SO_LINGER` is on, whatever the time,
    /// and it is an end of a connection. Whether either refusal is made turns
    /// on the peer, the FINs and the bytes unsent, which can change while a
    /// call holds the socket; nothing can turn the linger on, or make the
    /// socket a connection's end, without a descriptor onto it.
    let internal lingerCanRefuseRelease (socket : SocketDescription) : bool =
        socket.Options.Linger.Enabled && (SocketPhase.connectionEnd socket.Phase).IsSome

    /// Release what the open file description `destroyedDescription` was the
    /// last reference to — its socket and the connections nothing else
    /// references, its pipe once neither end is open, the name of a file it
    /// was opened through, since unlinked (`ChangeNotice.NameReleased`), its
    /// inode once nothing names or holds it, and the directory of the name it
    /// was opened through likewise — in `system`, whose open file table no
    /// longer holds the description. The release of a description onto an
    /// inode is reported to the inotify instances watching it first
    /// (`ChangeNotice.Released`).
    ///
    /// Destroying a connected stream socket's description closes its end of
    /// the connection (`TcpTransfer.close`): the peer gets a FIN, behind
    /// whatever the closer had sent it, or a reset if the closer left bytes
    /// unread, and its waiters the wake that raises. Under `SO_LINGER` {1, 0}
    /// the close is abortive (`TcpTransfer.abort`): a reset, unless both FINs
    /// have arrived, measured on both (`tcp-shutdown.c` section L, in
    /// docs/plans/2026-10-08-tcp-shutdown-linger), and the peer keeps what its
    /// receive buffer holds, then reads ECONNRESET; a server end still in an
    /// accept queue is reset there, and accepted later as a reset socket
    /// (`queued-client-reset.c`). A close that a positive linger time would
    /// make wait is refused (`DescriptionReleaseRefusal.LingeringClose`), and
    /// so are two Darwin closes whose outcome waits on a timer or on the
    /// peer's reads (`DescriptionReleaseRefusal.DarwinCloseBehindQueuedFin`,
    /// `DescriptionReleaseRefusal.DarwinAbortBehindQueuedFin`).
    ///
    /// Destroying a listener's description resets every connection still in
    /// its accept queue, oldest first (`TcpTransfer.abort` of the server
    /// end), whatever the listener's `SO_LINGER`: each client reads
    /// `ECONNRESET`, and its waiters get the reset's wake. The queue goes
    /// with the listener. Measured on both (`tcp-shutdown.c` section Q, and
    /// `listener-reset-order.c` for the order, in
    /// docs/plans/2026-10-08-tcp-shutdown-linger).
    let internal releaseDestroyed<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (destroyedDescription : DestroyedDescription)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<ProcessView<'Thread, 'Handler, 'Address>, DescriptionReleaseRefusal>
        =
        let destroyed = destroyedDescription.Description

        match destroyed.Target with
        // An epoll instance's registrations are its own state, and a kqueue
        // holds none, so neither is the last reference to anything. Nor is an
        // inotify instance: its watches and records go with it.
        | OpenFileTarget.Epoll _
        | OpenFileTarget.Inotify _
        | OpenFileTarget.Kqueue _ -> Ok system
        | OpenFileTarget.File (inode, _)
        | OpenFileTarget.Directory (inode, _)
        | OpenFileTarget.CharacterDevice (inode, _, _) ->
            // The release itself, as Linux's `fsnotify_close` reports it, under
            // the name the description was opened through, before anything the
            // release lets go of goes (measured, `docs/probes/inotify-close`
            // section U).
            let system =
                match destroyedDescription.OpenedThrough with
                | None ->
                    failwith
                        $"ObjectLifetime.releaseDestroyed: the description of %A{destroyed.Target} records no name it was opened through, which every description onto an inode records (FileDescriptorRegistryDefect.OpenedThroughMismatch; this is a bug in this library)."
                | Some through ->
                    { system with
                        Machine =
                            UnixMachineState.commitFileSystem
                                (ChangeNotice.Released (
                                    inode,
                                    through,
                                    FileAccessMode.permitsWrite destroyed.AccessMode
                                ))
                                (VirtualFileSystem.unchanged system.Machine.FileSystem)
                                system.Machine
                    }

            // The description may have been the last holding a name of a file
            // since unlinked, which goes as it does (Linux's dentry): an
            // inotify watch on the file, if it has no link left, hears of its
            // going now, on a build where a file goes with any name whatever
            // else still holds it, and on one where it goes with its last if
            // nothing does (`LinuxFileGoesForInotify`, measured,
            // `inotify-self-probe.c` section N). A directory goes, for
            // inotify, when the graph forgets it.
            let system =
                match destroyed.Target, destroyedDescription.OpenedThrough with
                | (OpenFileTarget.File _ | OpenFileTarget.CharacterDevice _),
                  Some (ReachedThrough.Name (_, true) as through) when
                    not (
                        OpenFileTable.nameHeldElsewhere
                            through
                            destroyedDescription.NameIdentity
                            system.Machine.OpenFiles
                    )
                    ->
                    { system with
                        Machine =
                            UnixMachineState.commitFileSystem
                                (ChangeNotice.NameReleased inode)
                                (VirtualFileSystem.unchanged system.Machine.FileSystem)
                                system.Machine
                    }
                | _ -> system

            // The description may have been the last reference to an inode whose
            // last name went away earlier, which is what keeps `read` on an
            // unlinked descriptor working right up until the descriptor goes;
            // and then to the directory that name was in, which `rmdir` may
            // have removed meanwhile (`UnixMachineState.heldInodes`).
            let system = forgetIfUnheld inode system

            match destroyedDescription.OpenedThrough with
            | Some (ReachedThrough.Name (dentry, _)) -> Ok (forgetIfUnheld dentry.Parent system)
            | Some ReachedThrough.Unnamed
            | None -> Ok system
        | OpenFileTarget.Fifo (inode, _) -> ReservedFifo.fail "ObjectLifetime.releaseDestroyed" inode
        | OpenFileTarget.Pipe (pipeId, _) ->
            // The pipe goes when neither end is open any more: it is the last
            // description onto either end that frees it, not the last onto both.
            // An end the client holds stays open whatever the process releases,
            // so a launched pipe the client drains outlives the process's last
            // reference to it. A client asleep in a write does not: once no
            // reader is left its write fails, and it closes its end.
            let pipe = UnixMachineState.pipe pipeId system.Machine
            let readable = UnixMachineState.pipeEndOpen pipeId pipe PipeEnd.Read system.Machine

            let pipe = if readable then pipe else PipeState.readEndClosed pipe

            if
                readable
                || UnixMachineState.pipeEndOpen pipeId pipe PipeEnd.Write system.Machine
            then
                Ok system
            else
                Ok
                    { system with
                        Machine =
                            { system.Machine with
                                Pipes = Map.remove pipeId system.Machine.Pipes
                                MadePipePages = system.Machine.MadePipePages - PipeState.madePages pipe
                            }
                    }
        | OpenFileTarget.Socket socketId ->

        let dying =
            match SocketTable.tryFind socketId system.Machine.Sockets with
            | Some socket -> socket
            | None ->
                failwith
                    $"ObjectLifetime.releaseDestroyed: the description names socket %O{socketId}, which this system's socket table does not hold. Releasing a description is the only operation here that removes a socket, and it removes it together with the description that named it, so a live description onto an absent socket means the two tables were built out of step. There is nothing to repair it with: the objects this release would have freed cannot be found (this is a bug in this library or in whatever assembled this system)."

        let sockets = SocketTable.remove socketId system.Machine.Sockets

        // A connection lives while any socket phase or accept queue
        // references it. The dying socket may have been the last such
        // reference — directly, or by being the listener whose queue held it
        // (the queue dies with the listener, as Linux's
        // inet_csk_listen_stop discards a closed listener's accept queue).
        let candidates =
            match dying.Phase with
            | SocketPhase.Established (connection, _)
            | SocketPhase.EstablishedPendingReport connection -> [ connection ]
            | SocketPhase.Listening listenState -> ListenState.connections listenState
            | SocketPhase.Idle
            | SocketPhase.Refused _
            | SocketPhase.DatagramPeer _
            // A connect in flight has no connection yet.
            | SocketPhase.Connecting _ -> []

        let stillReferenced (connection : ConnectionId) : bool =
            SocketTable.all sockets
            |> Map.exists (fun _ survivor ->
                match survivor.Phase with
                | SocketPhase.Established (c, _)
                | SocketPhase.EstablishedPendingReport c -> c = connection
                | SocketPhase.Listening listenState -> List.contains connection (ListenState.connections listenState)
                | SocketPhase.Idle
                | SocketPhase.Refused _
                | SocketPhase.DatagramPeer _
                | SocketPhase.Connecting _ -> false
            )

        // What the release does to the dying socket's connections splits by
        // which end is dying. An established end closes its end of the
        // connection (`TcpTransfer.close`): a FIN, or a reset if bytes it had
        // not read remain. Under `SO_LINGER` {1, 0} the close is abortive
        // (`TcpTransfer.abort`); under a positive linger time it would wait
        // for any bytes still in the send buffer, which is refused where a
        // real kernel waits (`DescriptionReleaseRefusal.LingeringClose`). A
        // dying listener
        // resets each connection in its queue, oldest first, as Linux's
        // `inet_csk_listen_stop` and XNU's `soclose` walk the queue from its
        // head, whatever its own linger. The wakes either raises are
        // signalled below, once the socket table reflects the release, so the
        // level a wake filters against is the survivor's new one.
        let closing : Result<(ConnectionId * TcpWake list * TcpTransfer) list, DescriptionReleaseRefusal> =
            match dying.Phase with
            | SocketPhase.Connecting _ -> ReservedConnecting.fail "ObjectLifetime.releaseDestroyed" socketId
            | SocketPhase.Listening listenState ->
                listenState.Queue
                |> List.map (fun queued ->
                    // The server end keeps the SO_REUSEADDR its socket would
                    // have held: the listener's when the connection completed.
                    // It holds the listener's port as an accepted socket would,
                    // and carries the listener's uid (see
                    // `UnixConnection.dropConnection`).
                    let wakes, transfer =
                        TcpTransfer.abort
                            ConnectionEnd.Server
                            queued.ReuseAddress
                            PortHold.Reserved
                            dying.Uid
                            (UnixMachineState.connection queued.Connection system.Machine).Transfer

                    queued.Connection, wakes, transfer
                )
                |> Ok
            | SocketPhase.Idle
            | SocketPhase.Refused _
            | SocketPhase.DatagramPeer _
            | SocketPhase.Established _
            | SocketPhase.EstablishedPendingReport _ ->

            // How the dying socket, which holds a connection end, holds its
            // port, which its closed end keeps.
            let portHold () : PortHold =
                match dying.Ipv4Binding with
                | Some binding -> binding.PortHold
                | None ->
                    failwith
                        $"ObjectLifetime.releaseDestroyed: socket %O{socketId} holds a connection end and no IPv4 binding (this is a bug in this library)."

            match SocketPhase.connectionEnd dying.Phase with
            | None -> Ok []
            | Some (connection, connectionEnd) when dying.Options.Linger.Enabled && dying.Options.Linger.Hundredths = 0L ->
                let transfer = (UnixMachineState.connection connection system.Machine).Transfer

                if TcpTransfer.abortRefused connectionEnd transfer then
                    Error (DescriptionReleaseRefusal.DarwinAbortBehindQueuedFin (socketId, connection))
                else
                    let wakes, transfer =
                        TcpTransfer.abort connectionEnd dying.ReuseAddress (portHold ()) dying.Uid transfer

                    Ok [ connection, wakes, transfer ]
            | Some (connection, connectionEnd) ->
                let transfer = (UnixMachineState.connection connection system.Machine).Transfer
                let unsent = TcpTransfer.unsent connectionEnd transfer

                // Under a positive linger time, a close with bytes still in the
                // send buffer waits for them to go (section G of
                // `tcp-shutdown.c`): on Linux whatever `O_NONBLOCK` is, and on
                // Darwin only through a blocking description, which is the
                // destroyed one, since it is the last reference to the socket.
                let waits =
                    dying.Options.Linger.Enabled
                    && dying.Options.Linger.Hundredths > 0L
                    && unsent > 0
                    && (
                        match SimulatedUnixPlatform.flavour system.Machine.UnixPlatform with
                        | SimulatedUnixFlavour.Linux -> true
                        | SimulatedUnixFlavour.Darwin -> not destroyed.NonBlocking
                    )

                if waits then
                    Error (DescriptionReleaseRefusal.LingeringClose (socketId, connection, unsent))
                elif TcpTransfer.closeRefused connectionEnd transfer then
                    Error (DescriptionReleaseRefusal.DarwinCloseBehindQueuedFin (socketId, connection))
                else
                    let wakes, transfer =
                        TcpTransfer.close connectionEnd dying.ReuseAddress (portHold ()) dying.Uid transfer

                    Ok [ connection, wakes, transfer ]

        match closing with
        | Error refusal -> Error refusal
        | Ok closing ->

        let now = system.Scheduling.NanosecondsSinceBoot

        let connections =
            (system.Machine.Connections, closing)
            ||> List.fold (fun connections (connection, _, transfer) ->
                Map.change connection (Option.map (UnixMachineState.transferredAt now transfer)) connections
            )

        // A connection nothing references any more is forgotten, and an end
        // of it in TIME_WAIT outlives it (`UnixMachineState.forgetConnection`).
        let machine =
            ({ system.Machine with
                Sockets = sockets
                DatagramReceivers = Map.remove socketId system.Machine.DatagramReceivers
                Connections = connections
             },
             candidates)
            ||> List.fold (fun machine connection ->
                if stillReferenced connection then
                    machine
                else
                    UnixMachineState.forgetConnection connection machine
            )

        let released =
            { system with
                Machine = machine
            }

        // Each FIN's or reset's edge, raised now that the survivor's level
        // is the one it leaves, in the order the connections were closed. An
        // epoll registration is queued by its interest and a kqueue
        // registration activated only if its filter is then ready, so a
        // survivor nobody watches records nothing; nor does a server end
        // still queued, which has no socket yet, or a client that has
        // already closed.
        (released, closing)
        ||> List.fold (fun released (connection, wakes, _) -> SocketWake.signalTransfer connection wakes released)
        |> Ok

    /// Destroy each of `descriptions` that nothing references any more — no
    /// descriptor names it, and no syscall in flight holds it
    /// (`OpenFileTable.holdCount`) — releasing what it was the last reference
    /// to (`releaseDestroyed`). A description still referenced, or already
    /// gone, is left as it is.
    ///
    /// What a syscall that held `descriptions` while it slept calls once it has
    /// returned, and its park has let go of the holds it took, so that a
    /// description whose last descriptor closed while it slept goes now, as a
    /// real kernel releases the file when the call drops its reference.
    let private releaseUnreferenced<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (descriptions : OpenFileDescriptionId list)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<ProcessView<'Thread, 'Handler, 'Address>, DescriptionReleaseRefusal>
        =
        (Ok system, List.distinct descriptions)
        ||> List.fold (fun result id ->
            match result with
            | Error refusal -> Error refusal
            | Ok system ->

            match OpenFileTable.destroyIfUnreferenced id system.Machine.OpenFiles with
            | _, None -> Ok system
            | openFiles, Some destroyed ->
                UnixSystemState.mapOpenFiles (fun _ -> openFiles) system
                |> releaseDestroyed destroyed
        )

    /// `releaseUnreferenced`, for the return of a call, none of whose
    /// descriptions can be the last reference to a socket whose release can be
    /// refused: failing loudly, naming `caller`, if one is.
    ///
    /// A socket's release is refused only under `SO_LINGER`, which no
    /// description only calls hold has (`UnixSystemDefect.LingeringSocketHeldOnlyByCalls`),
    /// and under Darwin behind a queued FIN, where a close of the descriptor
    /// a read or write was made through ends the call, so no call holds a
    /// socket nothing names.
    let internal releaseUnreferencedUnrefusable<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : string)
        (descriptions : OpenFileDescriptionId list)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : ProcessView<'Thread, 'Handler, 'Address>
        =
        match releaseUnreferenced descriptions system with
        | Ok released -> released
        | Error refusal ->
            failwith
                $"%s{caller}: releasing the open file descriptions %A{descriptions} as the call returned was refused, but this call holds none that can be the last reference to a socket whose release can be refused (this is a bug in this library): %s{DescriptionReleaseRefusal.describe refusal}"

    /// What `finish` answers for the call `thread` is parked in, with each open
    /// file description that park holds released if nothing references it any
    /// more (`releaseUnreferencedUnrefusable`, naming `caller`), in each system
    /// `returnedIn` hands to its function: as a real kernel's call drops its
    /// reference to each file it found as it returns, so that a description
    /// whose last descriptor closed while the call slept goes then.
    ///
    /// Releases in the system the call answers, not the one it was given, so a
    /// call that sleeps again, whose park still holds the descriptions,
    /// releases none of them. `returnedIn` applies its function to each system
    /// the outcome carries on in, and leaves alone what is not one: a call
    /// paused for a copy from the process's memory, whose system still has the
    /// thread parked, and what a process's end left, which its teardown has
    /// already released. A refusal releases nothing.
    let internal finishReleasingParkWith<'Outcome, 'Refusal, 'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : string)
        (thread : 'Thread)
        (returnedIn :
            (ProcessView<'Thread, 'Handler, 'Address> -> ProcessView<'Thread, 'Handler, 'Address>)
                -> 'Outcome
                -> 'Outcome)
        (finish : ProcessView<'Thread, 'Handler, 'Address> -> Result<'Outcome, 'Refusal>)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<'Outcome, 'Refusal>
        =
        let held =
            match UnixThreadTable.parkedFor thread system.Threads with
            | Some parked -> ParkedSyscall.descriptions parked
            | None -> []

        finish system
        |> Result.map (returnedIn (releaseUnreferencedUnrefusable caller held))

    /// `finishReleasingParkWith`, for a call whose outcome is its answer and
    /// the system it carries on in.
    let internal finishReleasingPark<'Answer, 'Refusal, 'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : string)
        (thread : 'Thread)
        (finish :
            ProcessView<'Thread, 'Handler, 'Address>
                -> Result<'Answer * ProcessView<'Thread, 'Handler, 'Address>, 'Refusal>)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<'Answer * ProcessView<'Thread, 'Handler, 'Address>, 'Refusal>
        =
        let returnedIn
            (release : ProcessView<'Thread, 'Handler, 'Address> -> ProcessView<'Thread, 'Handler, 'Address>)
            (answer : 'Answer, after : ProcessView<'Thread, 'Handler, 'Address>)
            : 'Answer * ProcessView<'Thread, 'Handler, 'Address>
            =
            answer, release after

        finishReleasingParkWith caller thread returnedIn finish system
