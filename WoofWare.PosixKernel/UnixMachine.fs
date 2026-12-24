namespace WoofWare.PosixKernel

open System.Collections.Immutable

/// The kernel-image facts a POSIX simulator owns: the platform it is
/// impersonating, its filesystem, when its clock started, its entropy, its network
/// configuration, its open file descriptions and its socket and pipe tables,
/// what clients draining its pipes have received, and the two numbers a process
/// reads back about the machine it is running on.
///
/// Everything here is state any client of a POSIX simulator would have.
type internal UnixMachineState =
    internal
        {
            /// Every open file description on the machine, whichever process's
            /// descriptors name it, with the state an epoll instance or a kqueue
            /// keeps in its description. A process's descriptor table
            /// (`UnixProcessState.FileDescriptors`) holds only which of these
            /// each descriptor names.
            OpenFiles : OpenFileTable
            /// Every socket on the machine, by identity, with its UDP sockets
            /// indexed by the port each is bound to (`SocketTable`).
            ///
            /// Separate from `OpenFiles` because a socket's lifetime is not
            /// a description's: an `OpenFileTarget.Socket` holds only the
            /// `SocketId`, and this is what it names. Every entry has exactly one
            /// description naming it, enforced in two halves: at least one by
            /// `UnixSystem.checkInvariants` (`UnreferencedSocket`), at most one by
            /// `OpenFileTable.checkInvariants` (`DuplicateSocketId`). A
            /// connection awaiting `accept(2)` is a `TcpConnection` in
            /// `Connections`, not a socket, precisely so this rule can stay
            /// strict.
            Sockets : SocketTable
            /// Every TCP connection the simulated kernel holds: established ends
            /// referenced from a socket's `SocketPhase`, and completed
            /// connections waiting in some listener's accept queue. An entry is
            /// removed when nothing references it any more (`UnixDescriptor.close`).
            Connections : Map<ConnectionId, TcpConnection>
            /// The receive side of every UDP socket on the machine: the
            /// datagrams each holds, what they cost its receive buffer, and
            /// its pending error. A socket's entry is made with it
            /// (`UnixSocket.socket`) and goes with it
            /// (`ObjectLifetime.releaseDestroyed`), and
            /// `UnixSystem.checkInvariants` holds the keys to the UDP sockets
            /// in `Sockets`.
            DatagramReceivers : Map<SocketId, DatagramReceiver>
            /// Under Linux, the receives asleep on each UDP socket that a
            /// datagram's arrival there, or the ICMP error's, has chosen as
            /// the one receive it wakes (`WakePrimitive.DatagramReceivable`),
            /// by the ordinal of the receive's park. A choice is made by
            /// `DatagramDelivery.deliver` and goes with the park it names,
            /// when the call finishes, parks again or ends
            /// (`UnixParkState`). Empty under Darwin, which wakes every
            /// receive, and no socket maps to an empty set.
            ///
            /// The machine's rather than the receiving thread's, because the
            /// send that makes the choice may be another process's call, and
            /// a call changes no other process's state.
            ChosenDatagramReceives : Map<SocketId, Set<ParkOrdinal>>
            /// Which datagrams that reach no socket the machine answers with
            /// an ICMP port-unreachable error, and what it remembers of those
            /// it has answered: a record for the whole machine, which outlives
            /// the socket that sent the datagram.
            PortUnreachableReplies : PortUnreachableReplies
            /// Every TCP connection end in TIME_WAIT whose connection both
            /// sockets have closed, keyed by its own endpoint and its peer's.
            /// An entry is made as the connection is forgotten, for the end
            /// whose FIN was made first, and goes only when a connect takes
            /// its four-tuple over: when TIME_WAIT ends is unmeasured, so past
            /// the window it was measured to last
            /// (`PortHolderRules.timeWaitWindow`) a question it decides is
            /// refused.
            TimeWaits : Map<Ipv4Endpoint * Ipv4Endpoint, TcpTimeWait>
            /// How long TIME_WAIT lasts, and when a connect may take its
            /// four-tuple over: the machine's sysctls, at their measured
            /// defaults (`UnixMachineState.defaultTcpTimeWait`).
            TcpTimeWait : TcpTimeWaitSysctls
            /// The identity the next completed connect will allocate. Monotonic
            /// and never reused, for the same replay-trace reason as
            /// `NextSocketId`.
            NextConnectionId : ConnectionId
            /// The ordinal the next committed event registration records
            /// as its `RegisteredAt`, whether an epoll instance's
            /// (`EpollRegistration`) or a kqueue's (`KqueueRegistration`).
            /// Monotonic, and bumped only when an `EPOLL_CTL_ADD` or the first
            /// `EV_ADD` of a kqueue registration commits, so a failed `epoll_ctl`
            /// leaves the kernel exactly as it found it.
            NextEventRegistrationOrdinal : int64
            /// The kqueue of every Darwin `poll(2)` asleep on the machine, in
            /// whichever process: see `PollQueue`. Made as the call goes to
            /// sleep, and destroyed with the park that names it.
            PollQueues : PollQueueTable
            /// The identity the next sleeping Darwin `poll` gives its kqueue.
            /// Monotonic and never reused, for the replay-trace reason
            /// `NextSocketId` gives.
            NextPollQueueId : PollQueueId
            /// The ordinal the next park of any thread records as its
            /// `ThreadPark.Ordinal`. Monotonic, and bumped only by `Parking.park`.
            ///
            /// The machine's rather than a process's, because what a kernel orders
            /// by park is a wait queue on a kernel object, and processes can share
            /// one.
            NextParkOrdinal : ParkOrdinal
            /// Where the next thread's id comes from, and which ids live threads
            /// hold: see `ThreadIdAllocator`.
            ///
            /// The machine's rather than a process's, because on both flavours the
            /// counter is shared by every process on the machine, and an id one
            /// process's thread holds is not handed to another's. Set by
            /// `UnixBootImage.boot` and `UnixSystem.writePidMaxSysctl`;
            /// advanced only by `UnixThreadLifecycle.spawn`, and an id is freed by its
            /// thread's exit (`UnixThreadLifecycle.exitThread`, and the end of the
            /// process). `UnixSystem.checkInvariants` holds the live ids to the
            /// threads'.
            ThreadIds : ThreadIdAllocator
            /// Where the next process's ID comes from, and the ID of every
            /// process on the machine: see `ProcessIdTable`. A process joins it
            /// when it is launched (`UnixBootImage.boot`, `UnixSystem.launch`)
            /// and leaves it when it ends.
            ProcessIds : ProcessIdTable
            /// For each directory some process stands in, how many processes
            /// do: the reference a current directory holds on its inode.
            ///
            /// The machine's rather than read off each process, because a
            /// directory one process stands in must outlive a removal by
            /// another, whose call reads it here rather than in the other
            /// processes. A launch takes a hold on the process's starting directory, `chdir`
            /// moves one, and the process's end lets its own go. An inode no
            /// process stands in has no entry.
            CurrentDirectories : Map<InodeNumber, int>
            /// The port a `bind(2)` of port 0 will try first.
            ///
            /// A counter rather than a draw from the seeded PRNG. Which port an
            /// ephemeral bind picks is unspecified — Linux randomises within its
            /// range and Darwin ascends — so this kernel owes a process only *a* free
            /// port, and a trace whose ports read 32768, 32769, 32770 is far easier
            /// to follow than one whose ports are scattered. A program may depend on
            /// nothing about the value but that it is non-zero and unprivileged,
            /// which is all the two real kernels agree on.
            NextEphemeralPort : uint16
            /// Range `NextEphemeralPort` sweeps, inclusive at both ends. Host
            /// configuration; see `UnixSystem.defaultEphemeralPortRange`.
            EphemeralPortRange : uint16 * uint16
            /// The lowest port a process without privilege may bind:
            /// Linux's `net.ipv4.ip_unprivileged_port_start`, host
            /// configuration (see `UnixSystem.defaultUnprivilegedPortStart`),
            /// and on Darwin, which has no such setting, always 1024.
            UnprivilegedPortStart : uint16
            /// The value of the `somaxconn` sysctl (`net.core.somaxconn` on
            /// Linux, `kern.ipc.somaxconn` on Darwin): the ceiling `listen(2)`
            /// clamps its backlog to before the accept-queue capacity is derived.
            /// Host configuration with a per-flavour default; see
            /// `UnixBootImage.withSoMaxConn` for the measured clamp rules.
            SoMaxConn : int
            /// The `fs.inotify` sysctls: how many inotify instances and
            /// watches one user may hold, and how many records an instance
            /// queues. Host configuration; see `UnixBootImage.withInotifyLimits`
            /// and `UnixSystem.defaultInotifyLimits`.
            InotifyLimits : InotifyLimits
            /// The send buffer a new TCP socket starts with, in bytes: Darwin's
            /// `net.inet.tcp.sendspace` sysctl, and Linux's `net.ipv4.tcp_wmem`
            /// default. Host configuration with a per-flavour default; see
            /// `UnixBootImage.withTcpSendSpace`. Only the Darwin flavour reads
            /// it, through `TcpBufferSizing`.
            TcpSendSpace : int
            /// The `IPV6_V6ONLY` a new IPv6 socket starts with: Linux's
            /// `net.ipv6.bindv6only` sysctl, Darwin's `net.inet6.ip6.v6only`.
            /// Host configuration, off by default on both (measured); see
            /// `UnixBootImage.withIpv6OnlyByDefault`.
            Ipv6OnlyByDefault : bool
            /// The receive buffer a new TCP socket starts with, in bytes:
            /// Darwin's `net.inet.tcp.recvspace` sysctl, and Linux's
            /// `net.ipv4.tcp_rmem` default (its second value). Host
            /// configuration with a per-flavour default; see
            /// `UnixBootImage.withTcpReceiveSpace`. Both flavours read it,
            /// through `TcpBufferSizing`.
            TcpReceiveSpace : int
            /// The most a TCP socket's send buffer grows to, in bytes: Linux's
            /// `net.ipv4.tcp_wmem` maximum (its third value), which a
            /// connection's send buffer autotunes up to, and Darwin's
            /// `net.inet.tcp.autosndbufmax`. Host configuration with a
            /// per-flavour default; see `UnixBootImage.withTcpSendSpaceMax`.
            /// Only the Linux flavour reads it, through `TcpBufferSizing`.
            TcpSendSpaceMax : int
            /// The receive buffer a new UDP socket starts with, in bytes:
            /// Linux's `net.core.rmem_default` sysctl, Darwin's
            /// `net.inet.udp.recvspace`. Host configuration with a per-flavour
            /// default (`UnixMachineState.defaultUdpReceiveSpace`); see
            /// `UnixBootImage.withUdpReceiveSpace`.
            UdpReceiveSpace : int
            /// The send buffer a new UDP socket starts with, in bytes: Linux's
            /// `net.core.wmem_default` sysctl, and Darwin's
            /// `net.inet.udp.maxdgram`, which is also the largest datagram a
            /// Darwin UDP socket sends. Host configuration with a per-flavour
            /// default (`UnixMachineState.defaultUdpSendSpace`).
            UdpSendSpace : int
            /// The IPv4 addresses this machine holds. Host configuration; see
            /// `UnixSystem.defaultLocalIpv4Addresses`.
            LocalIpv4Addresses : Ipv4Address list
            /// Prefixes this machine has a local route to, which Linux will bind any
            /// address inside and Darwin ignores. See
            /// `UnixSystem.defaultLocalRoutes`.
            LocalRoutes : Ipv4Prefix list
            /// Every pipe with an end open, by identity: an end an open file
            /// description names, or one the client holds (`PipeState.heldByClient`).
            ///
            /// Separate from `OpenFiles` for the reason `Sockets` is: an
            /// `OpenFileTarget.Pipe` holds only the `PipeId`, and both ends' descriptions
            /// name the one pipe. A pipe is in the table exactly while one of its
            /// ends is open (`UnixSystem.checkInvariants` states both halves), and
            /// `UnixDescriptor.close` removes it with the last one.
            Pipes : Map<PipeId, PipeState>
            /// The identity the next pipe will be given, by `UnixPipe.pipe2`.
            /// Monotonic and never reused, for the replay-trace reason
            /// `NextSocketId` gives.
            NextPipeId : PipeId
            /// The inode number the next pipe end will be given, as `fstat(2)`
            /// reports it. Monotonic and never reused: a process can compare the
            /// numbers two descriptors report to decide whether they name one pipe,
            /// so a reused number would make a dead pipe and a live one look the
            /// same.
            NextPipeInode : InodeNumber
            /// The `st_dev` every end of every pipe reports.
            ///
            /// On Linux this is the anonymous device the kernel gave its pipe
            /// filesystem at boot, which depends on what else was mounted before
            /// it: configuration of this machine rather than a fact of the kernel.
            /// On Darwin it is 0 for every pipe on every machine (measured, 27.0.0).
            /// See `UnixBootImage.withPipeDevice`.
            PipeDevice : int64
            /// The identity the next `UnixSocket.socket` will allocate.
            ///
            /// Monotonic, and never reused: no syscall reports a
            /// `SocketId`, but a replay trace does, and reuse would make two
            /// distinct sockets indistinguishable in it.
            NextSocketId : SocketId
            /// What the realtime clock read when this machine booted. The realtime
            /// clock reads this plus `UnixSchedulingState.NanosecondsSinceBoot`.
            ///
            /// So the two clocks cannot drift apart, and the realtime clock never
            /// steps or slews on its own as a real one does under NTP or
            /// `settimeofday`. Set by `UnixBootImage.withBootTime`, which says
            /// what it admits.
            BootTime : UnixTimestamp
            /// The kernel's entropy pool, which every random-bytes syscall draws
            /// from: `getrandom(2)` on Linux, `getentropy(2)` on Darwin. Seeded
            /// at boot from `UnixSystem.defaultEntropySeed`, or the seed
            /// `UnixBootImage.withEntropySeed` set.
            EntropyPool : EntropyPool
            /// Number of logical processors the machine reports to the simulated
            /// process. Deliberately a value in kernel state rather than a host
            /// read: a host read would make a replay depend on the machine that
            /// produced it. Programs size thread pools, partition work, and stripe
            /// arrays off this number, so letting the host leak in here would change
            /// their *control flow* between runs — the single worst kind of
            /// nondeterminism for a simulation whose purpose is bit-for-bit replay.
            ///
            /// Defaults to `UnixSystem.defaultProcessorCount`; a client chooses a
            /// different value with `UnixBootImage.withProcessorCount`, and
            /// `UnixBootImage.boot` refuses anything below 1, since programs
            /// divide by it.
            ProcessorCount : int
            /// The name `gethostname(3)` reports. Machine configuration rather
            /// than a fact of the platform, since two machines running one
            /// kernel image are named apart; never a host read.
            ///
            /// Defaults to `UnixSystem.defaultHostName`; a client chooses a
            /// different name with `UnixBootImage.withHostName`, and
            /// `UnixBootImage.boot` refuses one longer than the flavour holds.
            HostName : UnixByteString
            /// The macOS product version the machine reports. Machine
            /// configuration rather than a fact of the platform, since two
            /// machines running one Darwin kernel can run different macOS
            /// releases (`MacOsProductVersion`).
            ///
            /// Defaults to `MacOsProductVersion.defaultFor` the platform; a client
            /// chooses a different version with
            /// `UnixBootImage.withMacOsProductVersion`, which
            /// `UnixBootImage.boot` refuses on Linux. `None` on Linux, which has none, and on a Darwin machine
            /// whose kernel has no default and whose client chose none.
            MacOsProductVersion : MacOsProductVersion option
            /// Whether this machine's kernel screens a read or write buffer before
            /// it performs the operation, and if so the greatest value
            /// `address + length` may take: the machine's `TASK_SIZE_MAX`.
            ///
            /// Whether it screens is the platform's
            /// `SimulatedUnixPlatform.screensUserBufferUpFront`. The limit is
            /// configuration rather than a constant derived from the platform,
            /// because it varies by *machine* as well as by architecture: 2^47 less
            /// a page with four-level paging on x86-64, 2^56 less a page with
            /// five-level, 2^48 on a 48-bit-VA arm64. Two GitHub runners of the same
            /// image were measured disagreeing, so no value derived from the kernel
            /// could be right everywhere.
            ///
            /// The platform's default, unless `UnixBootImage.withUserAddressLimit`
            /// set another limit that the platform's architecture has. `UnixSystem.checkInvariants` reports a check that
            /// disagrees with the platform (`UnixSystemDefect.UserBufferCheckNotOfPlatform`).
            UserBufferCheck : UserBufferCheck
            /// Unix-shaped platform identity the simulated process reports, as
            /// observed through `uname(2)`, and the flavour every other
            /// platform-dependent answer follows.
            ///
            /// Fixed for the whole run: `UnixSystem.initial` takes it and nothing
            /// changes it afterwards, so a process cannot observe it changing
            /// under it.
            UnixPlatform : SimulatedUnixPlatform
            /// The simulated process's filesystem: every inode a process can reach
            /// through the path syscalls. Read its graph as `FileSystem`.
            ///
            /// Set by `UnixBootImage.withFileSystem`, and changed by
            /// the syscalls that write, create or truncate, each through
            /// `UnixMachineState.commitFileSystem`. It is emulated kernel
            /// state rather than anything read from the host, for the usual reason:
            /// a filesystem read from the host would make a replay depend on the
            /// machine that produced it, and programs branch on what they find.
            CommittedFileSystem : CommittedFileSystem
            /// The mount `FileSystem`'s root filesystem claims to be: its type and
            /// what `statfs(2)` reports about it (see `FileSystemStatistics.ofMount`). Its type also
            /// decides a directory's `st_size`, and where `lseek(2)` with
            /// `SEEK_END` lands on a directory.
            ///
            /// Fixed for the run: this library models no `mount(2)`, so nothing
            /// a process does can change it. The flavour's default, unless
            /// `UnixBootImage.withMount` set another; `UnixBootImage.boot`
            /// refuses a type this machine's flavour cannot report.
            Mount : EmulatedMount
            /// The filesystem mounted at `/dev`, which the kernel mounts at boot
            /// over the root's entry `dev`. What `stat(2)` and `statfs(2)` report
            /// about it and the device nodes on it comes from here.
            ///
            /// Fixed for the run, and derived from the flavour at boot.
            DeviceMount : DeviceFileSystemMount
            /// Linux's `fs.protected_symlinks`, `fs.protected_regular` and
            /// `fs.protected_fifos` sysctls.
            ///
            /// `ProtectedFiles.off`, the kernel's own default, unless
            /// `UnixBootImage.withProtectedFiles` set another. Only
            /// `ProtectedFiles.off` is admitted on Darwin, which has no such
            /// settings (`UnixSystemDefect.ProtectedFilesNotOfFlavour`).
            ProtectedFiles : ProtectedFiles
        }

    /// The inode graph of `CommittedFileSystem`.
    member this.FileSystem : VirtualFileSystem =
        CommittedFileSystem.graph this.CommittedFileSystem

/// What a socket is taking an ephemeral port for, which decides which rule
/// judges what stands in a candidate port's way.
[<RequireQualifiedAccess>]
type internal EphemeralPortUse =
    /// `bind(2)` with port 0, and the implicit bind `listen(2)` performs on a
    /// socket with no port, or a datagram socket's write: the port is
    /// reserved outright (`PortHolderRules.bindSearchMeets`).
    | Reserve
    /// The implicit bind `connect(2)` performs on a socket with no port,
    /// towards `destination` (`PortHolderRules.connectSearchMeets`).
    | ConnectTo of destination : Ipv4Endpoint

/// Constants about the simulated machine: the defaults that a boot image takes
/// for what the client does not configure, the bounds that `UnixBootImage.boot`
/// checks (such as `isProtectedFilesOf`), and a few measured sizes.
///
/// The machine's state itself is internal to this library. A client reads a
/// running machine through `UnixSystem`'s queries.
[<RequireQualifiedAccess>]
module UnixMachineState =

    /// Whether `check` is one a machine on `platform` can have: an up-front
    /// screen exactly where the platform screens, at a limit that machines of the
    /// platform's architecture have been observed to have.
    let isUserBufferCheckOf (platform : SimulatedUnixPlatform) (check : UserBufferCheck) : bool =
        match check with
        | UserBufferCheck.AtCopyTime -> not (SimulatedUnixPlatform.screensUserBufferUpFront platform)
        | UserBufferCheck.BeforeOperation limit ->
            SimulatedUnixPlatform.screensUserBufferUpFront platform
            && ObservedUserAddressLimit.architectureOf limit = Some (SimulatedUnixPlatform.architecture platform)

    /// The latest boot time that `UnixBootImage.boot` accepts, in whole
    /// seconds since the Unix epoch. From any later boot time, the realtime
    /// clock could leave `time_t` if the machine stayed up long enough. It is the
    /// largest `time_t`, less the whole seconds in the longest uptime the clock
    /// can hold (`Int64.MaxValue` nanoseconds), less one more second that the
    /// two nanosecond parts can carry.
    [<Literal>]
    let maxBootTimeSeconds : int64 = 9223372027631403770L

    /// `machine` with the filesystem `mutation` leaves, which must have been
    /// made from `machine.FileSystem`, and the records its changes raise
    /// queued on the inotify instances watching what they changed, the
    /// syscall having reached it as `notice` says
    /// (`CommittedFileSystem.commit`). Every syscall that changes the
    /// filesystem stores its change through here.
    let internal commitFileSystem
        (notice : ChangeNotice)
        (mutation : VfsMutation)
        (machine : UnixMachineState)
        : UnixMachineState
        =
        let committed, openFiles =
            CommittedFileSystem.commit
                notice
                (SimulatedUnixPlatform.fileGoesForInotify machine.UnixPlatform)
                machine.InotifyLimits.MaxQueuedEvents
                mutation
                machine.OpenFiles
                machine.CommittedFileSystem

        { machine with
            CommittedFileSystem = committed
            OpenFiles = openFiles
        }

    /// The filesystem `inode` is on: the root filesystem's mount, or, for an
    /// inode on the device filesystem, tmpfs, which a Linux devtmpfs is
    /// underneath, or Darwin's devfs.
    let internal fileSystemOf (inode : InodeNumber) (machine : UnixMachineState) : InodeFileSystem =
        match VirtualFileSystem.mountedRootOf inode machine.FileSystem, machine.DeviceMount with
        | None, _ -> InodeFileSystem.Typed (EmulatedMount.fileSystemType machine.Mount)
        | Some _, DeviceFileSystemMount.Devtmpfs _ -> InodeFileSystem.Typed EmulatedFileSystemType.Tmpfs
        | Some _, DeviceFileSystemMount.Devfs _ -> InodeFileSystem.Devfs

    /// `machine` after a read of `inode` at `now`: the inode's access time
    /// moved where the rule of the filesystem it is on says it moves
    /// (`AccessTimeUpdate`), and nothing else changed.
    let internal afterRead (inode : InodeNumber) (now : UnixTimestamp) (machine : UnixMachineState) : UnixMachineState =
        let rule =
            match VirtualFileSystem.mountedRootOf inode machine.FileSystem, machine.DeviceMount with
            | None, _ -> AccessTimeUpdate.ofMount machine.Mount
            | Some _, DeviceFileSystemMount.Devtmpfs _ ->
                match
                    (VirtualFileSystem.get "UnixMachineState.afterRead: the inode read" inode machine.FileSystem)
                        .Content
                with
                // Measured (`docs/probes/devtmpfs-times`): no read moves a time
                // of a devtmpfs node; a device's driver, not the filesystem,
                // answers the read.
                | InodeContent.CharacterDevice _ -> AccessTimeUpdate.Never
                // A devtmpfs is mounted `relatime` (`DevtmpfsMount.Flags`), and a
                // listing of one of its directories moves the directory's atime
                // under that rule (`docs/probes/devtmpfs-listing`).
                | _ -> AccessTimeUpdate.Relative
            // Measured on Darwin 27.0 (`docs/probes/devfs-darwin`, TIMES
            // rows): every listing call moved a devfs directory's atime to
            // now, to the microsecond, however recently the last had, and an
            // open or a lookup moved nothing. A read of a node moves its atime
            // the same way (`docs/design/devices-raw/devfs-times.c`).
            | Some _, DeviceFileSystemMount.Devfs _ -> AccessTimeUpdate.Always

        let times =
            (VirtualFileSystem.get "UnixMachineState.afterRead: the inode read" inode machine.FileSystem).Times

        // devfs keeps its times to the microsecond.
        let now =
            match machine.DeviceMount, VirtualFileSystem.mountedRootOf inode machine.FileSystem with
            | DeviceFileSystemMount.Devfs _, Some _ -> UnixTimestamp.truncateToMicroseconds now
            | DeviceFileSystemMount.Devfs _, None
            | DeviceFileSystemMount.Devtmpfs _, _ -> now

        match AccessTimeUpdate.afterRead rule now times with
        | None -> machine
        | Some times ->
            commitFileSystem
                (ChangeNotice.Read inode)
                (VirtualFileSystem.setTimes inode times machine.FileSystem)
                machine

    /// Whether `protection` is something a machine of `flavour` can be
    /// configured with: anything on Linux, and on Darwin, which has none of
    /// these sysctls, only `ProtectedFiles.off`.
    let isProtectedFilesOf (flavour : SimulatedUnixFlavour) (protection : ProtectedFiles) : bool =
        match flavour with
        | SimulatedUnixFlavour.Linux -> true
        | SimulatedUnixFlavour.Darwin -> protection = ProtectedFiles.off

    /// Whether, and where, this machine's kernel screens a read or write buffer
    /// before performing the operation. See `UnixMachineState.UserBufferCheck`.
    let internal userBufferCheck (machine : UnixMachineState) : UserBufferCheck = machine.UserBufferCheck

    /// The platform this machine impersonates, which `UnixSystem.initial` fixed
    /// for the machine's life.
    ///
    /// A process knows its platform by having been built for it, and learns the
    /// kernel's release through `uname(2)`. A client reads it through
    /// `UnixSystem.platform`, to speak to the kernel in the platform's own
    /// numbering.
    let internal platform (machine : UnixMachineState) : SimulatedUnixPlatform = machine.UnixPlatform

    /// The number of logical processors this machine reports to a process. See
    /// `UnixMachineState.ProcessorCount`.
    let internal processorCount (machine : UnixMachineState) : int = machine.ProcessorCount

    /// Whether the machine has the logical processor `cpu`: whether it is in
    /// `[0, ProcessorCount)`.
    let internal hasProcessor (cpu : CpuId) (machine : UnixMachineState) : bool =
        let (CpuId.CpuId index) = cpu
        index >= 0 && index < machine.ProcessorCount

    /// The socket `socketId` names.
    ///
    /// Total, and loudly partial rather than an option: every `SocketId` a
    /// caller can hold came out of an `OpenFileTarget.Socket`, and
    /// `checkInvariants` rejects a machine in which one of those names nothing.
    /// A `None` here would push that impossible case onto every call site.
    let internal socket (socketId : SocketId) (machine : UnixMachineState) : SocketDescription =
        match SocketTable.tryFind socketId machine.Sockets with
        | Some socket -> socket
        | None ->
            failwith
                $"UnixMachineState.socket: %O{socketId} names no socket in this kernel's socket table. Every SocketId reachable by a caller comes from an open file description, and UnixSystemDefect.DanglingSocket exists to make that unreachable, so the system breaks UnixSystem.checkInvariants: this is a bug in this library, or in a caller that assembled the state by hand, rather than anything the simulated process did."

    /// The receive side of the UDP socket `socketId`. Loudly partial, as
    /// `socket` is: `UnixSystem.checkInvariants` holds every UDP socket to
    /// having one.
    let internal datagramReceiver (socketId : SocketId) (machine : UnixMachineState) : DatagramReceiver =
        match Map.tryFind socketId machine.DatagramReceivers with
        | Some receiver -> receiver
        | None ->
            failwith
                $"UnixMachineState.datagramReceiver: %O{socketId} has no receive side in this kernel. Every UDP socket is made with one, and UnixSystemDefect.UdpSocketWithoutReceiver exists to make this unreachable, so the system breaks UnixSystem.checkInvariants: this is a bug in this library, or in a caller that assembled the state by hand."

    /// `machine` with the receive side of the UDP socket `socketId` replaced
    /// by `receiver`. Loudly partial, as `datagramReceiver` is.
    let internal withDatagramReceiver
        (socketId : SocketId)
        (receiver : DatagramReceiver)
        (machine : UnixMachineState)
        : UnixMachineState
        =
        datagramReceiver socketId machine |> ignore

        { machine with
            DatagramReceivers = Map.add socketId receiver machine.DatagramReceivers
        }

    /// The receives asleep on the UDP socket `socketId` that an arrival has
    /// chosen to wake, by park ordinal (`ChosenDatagramReceives`).
    let internal chosenDatagramReceives (socketId : SocketId) (machine : UnixMachineState) : Set<ParkOrdinal> =
        match Map.tryFind socketId machine.ChosenDatagramReceives with
        | Some chosen -> chosen
        | None -> Set.empty

    /// `machine` recording that an arrival at the UDP socket `socketId` has
    /// chosen the receive parked at `ordinal` to wake.
    let internal withDatagramReceiveChosen
        (socketId : SocketId)
        (ordinal : ParkOrdinal)
        (machine : UnixMachineState)
        : UnixMachineState
        =
        { machine with
            ChosenDatagramReceives =
                Map.add
                    socketId
                    (Set.add ordinal (chosenDatagramReceives socketId machine))
                    machine.ChosenDatagramReceives
        }

    /// `machine` with no choice of the receive parked at `ordinal` on the UDP
    /// socket `socketId`, and with no entry for the socket if that was its
    /// last; `machine` itself if it records no such choice.
    let internal withoutDatagramReceiveChosen
        (socketId : SocketId)
        (ordinal : ParkOrdinal)
        (machine : UnixMachineState)
        : UnixMachineState
        =
        match Map.tryFind socketId machine.ChosenDatagramReceives with
        | Some chosen when Set.contains ordinal chosen ->
            let rest = Set.remove ordinal chosen

            { machine with
                ChosenDatagramReceives =
                    if rest.IsEmpty then
                        Map.remove socketId machine.ChosenDatagramReceives
                    else
                        Map.add socketId rest machine.ChosenDatagramReceives
            }
        | Some _
        | None -> machine

    /// A new kqueue for a Darwin `poll` about to sleep, holding `queue`: its
    /// identity, and the machine holding it.
    let internal addPollQueue (queue : PollQueue) (machine : UnixMachineState) : PollQueueId * UnixMachineState =
        let (PollQueueId next) = machine.NextPollQueueId
        let id = PollQueueId next

        id,
        { machine with
            PollQueues = PollQueueTable.add id queue machine.PollQueues
            NextPollQueueId = PollQueueId (next + 1L)
        }

    /// The kqueue `queue` of a sleeping Darwin `poll`. Loudly partial: the
    /// caller read the identity from a park, which holds it.
    let internal pollQueue (queue : PollQueueId) (machine : UnixMachineState) : PollQueue =
        match PollQueueTable.tryFind queue machine.PollQueues with
        | Some found -> found
        | None ->
            failwith
                $"UnixMachineState.pollQueue: %O{queue} is not on the machine, but a park names it, and a park holds its poll's kqueue until it ends (this is a bug in this library, or in a caller that assembled the state by hand)."

    /// The machine with the sleeping Darwin poll's kqueue `queue` replaced by
    /// `state`. Loudly partial, as `pollQueue` is.
    let internal setPollQueue
        (queue : PollQueueId)
        (state : PollQueue)
        (machine : UnixMachineState)
        : UnixMachineState
        =
        { machine with
            PollQueues = PollQueueTable.set queue state machine.PollQueues
        }

    /// Every live open file description on the machine naming `socketId`.
    let internal descriptionsNamingSocket
        (socketId : SocketId)
        (machine : UnixMachineState)
        : Set<OpenFileDescriptionId>
        =
        OpenFileTable.descriptionsNamingSocket socketId machine.OpenFiles

    /// Every live open file description on the machine naming `pipeEnd` of
    /// `pipeId`.
    let internal descriptionsNamingPipeEnd
        (pipeId : PipeId)
        (pipeEnd : PipeEnd)
        (machine : UnixMachineState)
        : Set<OpenFileDescriptionId>
        =
        OpenFileTable.descriptionsNamingPipeEnd pipeId pipeEnd machine.OpenFiles

    /// Whether `pipeEnd` of the pipe `pipeId`, which is `pipe`, is still open:
    /// whether some open file description on the machine names it, or the
    /// client holds it (`PipeState.heldByClient`).
    ///
    /// Read from the count of the descriptions onto each end that the table
    /// keeps with them (`OpenFileTable.describesPipeEnd`), so it cannot
    /// disagree with the table: the
    /// end closes when the last description onto it goes, which is when its
    /// last descriptor closes, or when a call that held it returns after that,
    /// unless the client holds it; and `dup` keeps it open.
    let internal pipeEndOpen
        (pipeId : PipeId)
        (pipe : PipeState)
        (pipeEnd : PipeEnd)
        (machine : UnixMachineState)
        : bool
        =
        PipeState.heldByClient pipeEnd pipe
        || OpenFileTable.describesPipeEnd pipeId pipeEnd machine.OpenFiles

    /// Every inode something on the machine holds a reference to *directly*,
    /// independently of any name the filesystem binds to it: each open file
    /// description onto a file, a directory or a device's node, the directory
    /// of the name each was opened through, and each directory some process
    /// stands in (`CurrentDirectories`).
    ///
    /// The directory of the name a description was opened through is held
    /// because Linux's dentry holds its parent's: measured
    /// (`inotify-dentry-probe.c` section U), a file unlinked while open keeps
    /// the directory it was named in through that directory's `rmdir`, its
    /// watch hearing the file's writes, until the file is closed.
    ///
    /// A real kernel keeps an inode alive while any reference survives. Every
    /// kind of reference a process can *create* must appear here: an omission
    /// makes a live inode look free, and freeing it leaves a descriptor, or a
    /// process standing in it, pointing at nothing. It is not what callers
    /// want, though — see `ObjectLifetime.pinnedInodes`, which adds those the
    /// *filesystem* holds on behalf of these.
    let internal heldInodes (machine : UnixMachineState) : Set<InodeNumber> =
        // An inotify instance's watch does not keep the inode it watches: the
        // watch goes when the inode does.
        OpenFileTable.heldInodes machine.OpenFiles
        |> Set.ofSeq
        |> Set.union (machine.CurrentDirectories |> Map.keys |> Set.ofSeq)

    /// Whether `inode` is in `heldInodes`, in time logarithmic in what the
    /// machine holds.
    let internal holdsDirectly (inode : InodeNumber) (machine : UnixMachineState) : bool =
        OpenFileTable.holdsInode inode machine.OpenFiles
        || Map.containsKey inode machine.CurrentDirectories

    /// The directories of `heldInodes`: each one an open file description is
    /// onto, each holding a name a description was opened through, and each
    /// some process stands in. In time linear in their number.
    let internal heldDirectories (machine : UnixMachineState) : InodeNumber list =
        List.ofSeq (OpenFileTable.heldDirectories machine.OpenFiles)
        @ List.ofSeq (Map.keys machine.CurrentDirectories)

    /// `machine` with one more process standing in `inode`.
    let internal holdCurrentDirectory (inode : InodeNumber) (machine : UnixMachineState) : UnixMachineState =
        let count = Map.tryFind inode machine.CurrentDirectories |> Option.defaultValue 0

        { machine with
            CurrentDirectories = Map.add inode (count + 1) machine.CurrentDirectories
        }

    /// `machine` with one process fewer standing in `inode`. Loudly partial on
    /// an inode no process stands in.
    let internal releaseCurrentDirectory (inode : InodeNumber) (machine : UnixMachineState) : UnixMachineState =
        match Map.tryFind inode machine.CurrentDirectories with
        | None ->
            failwith
                $"UnixMachineState.releaseCurrentDirectory: no process stands in inode %O{inode} (this is a bug in this library)."
        | Some 1 ->
            { machine with
                CurrentDirectories = Map.remove inode machine.CurrentDirectories
            }
        | Some count ->
            { machine with
                CurrentDirectories = Map.add inode (count - 1) machine.CurrentDirectories
            }

    /// The pipe `pipeId` names.
    ///
    /// Loudly partial rather than an option, as `socket` is: every `PipeId` a
    /// caller can hold came out of an `OpenFileTarget.Pipe`, and
    /// `UnixSystem.checkInvariants` rejects a machine in which one of those
    /// names nothing.
    let internal pipe (pipeId : PipeId) (machine : UnixMachineState) : PipeState =
        match Map.tryFind pipeId machine.Pipes with
        | Some pipe -> pipe
        | None ->
            failwith
                $"UnixMachineState.pipe: %O{pipeId} names no pipe in this kernel's pipe table. Every PipeId reachable by a caller comes from an open file description, and UnixSystemDefect.DanglingPipe exists to make that unreachable, so the system breaks UnixSystem.checkInvariants: this is a bug in this library, or in a caller that assembled the state by hand."

    /// The `st_dev` which a pipe reports on a machine of `flavour` whose client
    /// has not configured one: what `UnixBootImage.withPipeDevice None` gives.
    ///
    /// On Linux, 0xc: the pipe filesystem's device on the Linux 6.18.5 machine
    /// its pipes were measured on. Any other small number would do as well,
    /// since each boot numbers it afresh. On Darwin, 0, which is what every
    /// Darwin pipe reports.
    let defaultPipeDevice (flavour : SimulatedUnixFlavour) : int64 =
        match flavour with
        | SimulatedUnixFlavour.Linux -> 0xcL
        | SimulatedUnixFlavour.Darwin -> 0L

    /// The connection `connectionId` names.
    ///
    /// Total, and loudly partial rather than an option: every `ConnectionId` a
    /// caller can hold came out of a socket phase or an accept queue, and
    /// `checkInvariants` rejects a machine in which one of those dangles.
    let internal connection (connectionId : ConnectionId) (machine : UnixMachineState) : TcpConnection =
        match Map.tryFind connectionId machine.Connections with
        | Some connection -> connection
        | None ->
            failwith
                $"UnixMachineState.connection: %O{connectionId} names no connection in this kernel's connection table. UnixSystemDefect.DanglingConnection and DanglingQueuedConnection exist to make this unreachable, so the system breaks UnixSystem.checkInvariants: this is a bug in this library, or in a caller that assembled the state by hand."

    /// `connection` carrying `transfer`, which a call made at `now` by the
    /// kernel clock left it: if that completed the exchange of FINs, it did so
    /// at `now`.
    let internal transferredAt (now : int64) (transfer : TcpTransfer) (connection : TcpConnection) : TcpConnection =
        { connection with
            Transfer = transfer
            FinsExchangedAt =
                match connection.FinsExchangedAt with
                | Some exchanged -> Some exchanged
                | None when TcpTransfer.exchangeComplete transfer -> Some now
                | None -> None
        }

    /// `connectionId`'s entry in the connection table, with the bytes and end
    /// states it carries replaced by `transfer`, which a call made at `now` by
    /// the kernel clock left (`transferredAt`). Loudly partial, as
    /// `connection` is.
    let internal withTransfer
        (now : int64)
        (connectionId : ConnectionId)
        (transfer : TcpTransfer)
        (machine : UnixMachineState)
        : UnixMachineState
        =
        let existing = connection connectionId machine

        { machine with
            Connections = Map.add connectionId (transferredAt now transfer existing) machine.Connections
        }

    /// The socket that is the `connectionEnd` end of `connectionId`
    /// (`SocketPhase.connectionEnd`), if one is: none for a server end still
    /// in a listener's accept queue, nor for an end whose socket has closed.
    let internal socketHoldingEnd
        (connectionId : ConnectionId)
        (connectionEnd : ConnectionEnd)
        (machine : UnixMachineState)
        : SocketId option
        =
        SocketTable.all machine.Sockets
        |> Map.tryFindKey (fun _ socket -> SocketPhase.connectionEnd socket.Phase = Some (connectionId, connectionEnd))

    /// The readiness a socket presents right now, before any waiter's interest
    /// mask is applied. Every row is measured on Linux 6.18.5 — `masks.c`
    /// (docs/plans/2026-08-21-socket-readiness-wake) through level-triggered
    /// `epoll_wait` with timeout 0, and `pollmask.c`
    /// (docs/plans/2026-08-23-socket-poll) through `poll(2)` with timeout 0,
    /// which agree on every phase, and `consumed-epoll.c` and `soerror.c`
    /// (docs/probes/so-error) for a refusal an `SO_ERROR` read has taken.
    ///
    /// A connected TCP socket's level is read off its connection's bytes and
    /// end states (`TcpTransfer`), so on Linux alone: it uses Linux's
    /// writability rule.
    ///
    /// Darwin has no measured rows and needs none: both waiters refuse that
    /// flavour before reaching here — epoll, which Darwin does not have, and
    /// `UnixPoll.poll` — and Darwin's kqueue reads its own filters'
    /// readiness (`DarwinReadiness`), not this.
    ///
    /// Defined only for a socket `LinuxReadiness.modelsSocket` accepts, and
    /// failing for a `SOCK_SEQPACKET` one, whose epoll level is unmeasured.
    let internal socketReadinessLevel (socketId : SocketId) (machine : UnixMachineState) : ReadinessLevel =
        let target = socket socketId machine

        match target.Phase with
        | SocketPhase.Connecting _ -> ReservedConnecting.fail "UnixMachineState.socketReadinessLevel" socketId
        | SocketPhase.Listening listenState ->
            { ReadinessLevel.none with
                In = not (List.isEmpty listenState.Queue)
            }
        | SocketPhase.Idle
        | SocketPhase.DatagramPeer _ ->
            match target.Kind with
            | SocketKind.Stream ->
                // A datagram socket never enters `DatagramPeer` with a
                // Stream kind, so this arm is `Idle` only.
                { ReadinessLevel.none with
                    Out = true
                    Hup = true
                }
            | SocketKind.Datagram when SocketTable.receivesDatagrams target ->
                // Measured (`udp-transfer.c` G1 to G4, L1 and L5, in
                // docs/plans/2026-10-18-udp-data-path): OUT always, since a
                // UDP send never waits; IN while a datagram is queued; ERR
                // while an ICMP error is pending, whatever is queued.
                let receiver = datagramReceiver socketId machine

                { ReadinessLevel.none with
                    In = not (DatagramReceiver.isEmpty receiver)
                    Out = true
                    Err = DatagramReceiver.errorPending receiver
                }
            | SocketKind.Datagram ->
                { ReadinessLevel.none with
                    Out = true
                }
            | SocketKind.SeqPacket ->
                // On Linux `poll(2)` reports OUT|HUP|WRNORM|WRBAND for a
                // fresh SOCK_SEQPACKET (docs/plans/2026-08-23-socket-poll/pollgaps.c,
                // and docs/plans/2026-08-23-posix-kernel-extraction/poll-alphabet.c
                // for the WRNORM and WRBAND bits). That row is the whole answer
                // only while `listen`, `connect` and `accept` keep refusing the
                // kind (their `UnmeasuredKind` refusals), which is what confines
                // such a socket to `Idle`. What `epoll_wait` reports would only
                // be *inferred* from the two waiters sharing one poll handler,
                // and every other row here is measured through both; answering
                // here makes epoll delivery answer too. So both waiters refuse
                // the kind first (`PollRefusal.UnmeasuredSocketKind`,
                // `EpollCtlRefusal.UnmeasuredSocketKind`).
                failwith
                    $"UnixMachineState.socketReadinessLevel: socket %O{socketId} is %O{target.Kind}, whose readiness is measured for poll but not for epoll, so it is not modelled. `UnixPoll.poll` and `UnixPoll.epollCtl` both refuse such a socket (LinuxReadiness.modelsSocket) before asking, so this is a bug in this library, or in a caller that asked about a socket LinuxReadiness.modelsSocket rejects. Take an epoll measurement (an et.c-style probe on an AF_UNIX seqpacket socket) before modelling the kind."
        | SocketPhase.EstablishedPendingReport _
        | SocketPhase.Established _ ->
            let connectionId, connectionEnd =
                match SocketPhase.connectionEnd target.Phase with
                | Some held -> held
                | None ->
                    failwith
                        $"UnixMachineState.socketReadinessLevel: socket %O{socketId} is in %A{target.Phase}, which holds no connection end (this is a bug in this library)."

            let transfer = (connection connectionId machine).Transfer
            let inbound = TcpTransfer.towards connectionEnd transfer
            let unread = ByteQueue.length inbound.Receiving > 0

            // `tcp_poll`, every row measured (`tcp-transfer.c`, section S, and
            // `tcp-shutdown.c`, sections S and T, on Linux 6.18.5): IN with
            // bytes unread, OUT while the send buffer is at most two thirds
            // full. A receive side shut by the peer's FIN (`order3.c` row Q)
            // or the socket's own `SHUT_RD` adds IN and RDHUP; a send side
            // shut adds OUT whatever the buffer holds, since a write then
            // fails at once; and both shut add HUP. A reset adds all of
            // those, and ERR while its error is pending.
            match inbound.Receiver with
            | TcpEndState.Open _ ->
                let receiveShut = TcpTransfer.receiveShut connectionEnd transfer
                let sendShut = TcpTransfer.sendShut connectionEnd transfer

                { ReadinessLevel.none with
                    In = unread || receiveShut
                    Out = sendShut || TcpTransfer.linuxSendable connectionEnd transfer
                    RdHup = receiveShut
                    Hup = receiveShut && sendShut
                }
            | TcpEndState.Reset errorPending ->
                {
                    In = true
                    Out = true
                    RdHup = true
                    Hup = true
                    Err = errorPending
                }
            | TcpEndState.Closed _ ->
                failwith
                    $"UnixMachineState.socketReadinessLevel: socket %O{socketId} is the %A{connectionEnd} end of %O{connectionId}, which the connection records as closed (this is a bug in this library: UnixSystem.checkInvariants reports it as ConnectionEndClosedUnderSocket)."

        | SocketPhase.Refused RefusalError.Pending ->
            {
                In = true
                Out = true
                RdHup = true
                Hup = true
                Err = true
            }
        | SocketPhase.Refused RefusalError.Reported ->
            // An `SO_ERROR` read took the refusal: everything the pending
            // level holds but ERR (`consumed-epoll.c` R1).
            {
                In = true
                Out = true
                RdHup = true
                Hup = true
                Err = false
            }

    /// Whether a reset has reached `connection`, which then no longer
    /// occupies its four-tuple: measured on both (`reset-tuple.c` in
    /// docs/plans/2026-10-07-tcp-byte-transfer), a fresh socket bound to the
    /// surviving end's address connects to the same destination once a reset
    /// has reached it, though not after a FIN.
    let internal resetReleasedTuple (connection : TcpConnection) : bool =
        [ ConnectionEnd.Client ; ConnectionEnd.Server ]
        |> List.exists (fun connectionEnd ->
            match (TcpTransfer.towards connectionEnd connection.Transfer).Receiver with
            | TcpEndState.Reset _ -> true
            | TcpEndState.Open _
            | TcpEndState.Closed _ -> false
        )

    /// Whether `connectionEnd` of `connection` is done with its endpoint, as
    /// far as the connection can tell: a reset has reached the connection
    /// (`resetReleasedTuple`), or the end's FIN, made after the peer's had
    /// arrived, has itself arrived (`TcpTransfer.passiveFinArrived`), or,
    /// under Darwin, the end's socket closed under `SO_LINGER` {1, 0} once
    /// both FINs had arrived (`TcpTransfer.abortReleased`). That is
    /// so whether the end's socket is open or has closed, and the last may
    /// happen after the close, at the read by the peer that lets the FIN
    /// through. A Linux socket still open keeps an explicitly bound port
    /// regardless (`PortHolderRules.openEndKeepsPort`).
    ///
    /// Measured on both: a fresh socket binds the survivor's exact endpoint
    /// once a reset has reached it, at either end (`reset-binding.c` in
    /// docs/plans/2026-10-07-tcp-byte-transfer), and the endpoint of a socket
    /// that closed over unread bytes (`reset-closer.c`, beside it); and binds
    /// the endpoint of an end whose passive FIN has arrived, open or closed
    /// (`tcp-shutdown.c` in docs/plans/2026-10-08-tcp-shutdown-linger,
    /// section F, and `bind-held-endpoint.c` beside it). After a FIN made
    /// first, or one still queued, it cannot, unless, under Darwin, the end
    /// closed under linger zero after the exchange (section L,
    /// `bothfin-cfirst`).
    let private endpointReleased (connectionEnd : ConnectionEnd) (connection : TcpConnection) : bool =
        resetReleasedTuple connection
        || TcpTransfer.passiveFinArrived connectionEnd connection.Transfer
        || TcpTransfer.abortReleased connectionEnd connection.Transfer

    /// An end in TIME_WAIT, as a port holder.
    let internal timeWaitHolder (timeWait : TcpTimeWait) : PortHolder =
        {
            Endpoint = timeWait.Local
            Kind = PortHolderKind.TimeWait timeWait.EnteredAt
            Claim = PortClaim.ofPortHold timeWait.PortHold
            ReuseAddress = timeWait.ReuseAddress
            Peer = Some timeWait.Remote
            Owner = PortHolderOwner.ClosedSocket timeWait.SocketUid
        }

    /// What a socket in `phase` is, as a port holder.
    let private holderKind (socketId : SocketId) (phase : SocketPhase) : PortHolderKind =
        match phase with
        | SocketPhase.Listening _ -> PortHolderKind.Listener
        | SocketPhase.Refused _ -> PortHolderKind.Refused
        | SocketPhase.Idle -> PortHolderKind.Idle
        | SocketPhase.DatagramPeer _ -> PortHolderKind.DatagramPeer
        | SocketPhase.Established _
        | SocketPhase.EstablishedPendingReport _ -> PortHolderKind.ConnectionEnd
        // Linux hashes a connect in flight by its four-tuple, as it does an
        // established end; how that holds the endpoint against a bind is
        // unmeasured.
        | SocketPhase.Connecting _ -> ReservedConnecting.fail "UnixMachineState.portHolders" socketId

    /// Everything on `machine` that holds a port of `transport`'s, or a TCP
    /// four-tuple, in the way of a bind, a listen, a search or a connect made
    /// on the socket `asking`: every other socket bound at an IPv4 endpoint
    /// and not connected, and for a stream socket every end of every TCP
    /// connection, whether a socket holds it, its socket has closed, or it
    /// waits in an accept queue, and every end in TIME_WAIT whose connection
    /// is gone (`TimeWaits`). No such call is made on a connected socket.
    ///
    /// Ports are per transport: a UDP socket takes a port a TCP socket
    /// holds.
    let internal portHolders
        (asking : SocketId)
        (transport : SocketKind)
        (machine : UnixMachineState)
        : PortHolder list
        =
        let flavour = SimulatedUnixPlatform.flavour machine.UnixPlatform

        let unconnected =
            SocketTable.all machine.Sockets
            |> Map.toList
            |> List.choose (fun (socketId, socket) ->
                match socket.Ipv4Binding, SocketPhase.connectionEnd socket.Phase with
                | Some binding, None when socketId <> asking && socket.Kind = transport ->
                    Some
                        {
                            Endpoint = binding.Endpoint
                            Kind = holderKind socketId socket.Phase
                            Claim = PortClaim.ofPortHold binding.PortHold
                            ReuseAddress = socket.ReuseAddress
                            Peer = None
                            Owner = PortHolderOwner.Socket socket.Uid
                        }
                | _ -> None
            )

        let connectionEnds =
            match transport with
            | SocketKind.Datagram
            | SocketKind.SeqPacket -> []
            | SocketKind.Stream ->

            let socketsByEnd : Map<ConnectionId * ConnectionEnd, SocketId * SocketDescription> =
                SocketTable.all machine.Sockets
                |> Map.toList
                |> List.choose (fun (socketId, socket) ->
                    SocketPhase.connectionEnd socket.Phase
                    |> Option.map (fun held -> held, (socketId, socket))
                )
                |> Map.ofList

            machine.Connections
            |> Map.toList
            |> List.collect (fun (connectionId, connection) ->
                let tupleHeld = not (resetReleasedTuple connection)

                [
                    ConnectionEnd.Client, connection.ClientAddress, connection.ServerAddress
                    ConnectionEnd.Server, connection.ServerAddress, connection.ClientAddress
                ]
                |> List.choose (fun (connectionEnd, local, remote) ->
                    let peer = if tupleHeld then Some remote else None
                    let released = endpointReleased connectionEnd connection

                    match Map.tryFind (connectionId, connectionEnd) socketsByEnd with
                    | Some (socketId, socket) ->
                        let binding =
                            match socket.Ipv4Binding with
                            | Some binding -> binding
                            | None ->
                                failwith
                                    $"UnixMachineState.portHolders: socket %O{socketId} holds the %A{connectionEnd} end of %O{connectionId} and no IPv4 binding (this is a bug in this library)."

                        Some
                            {
                                Endpoint = local
                                Kind = PortHolderKind.ConnectionEnd
                                Claim =
                                    if
                                        released && not (PortHolderRules.openEndKeepsPort flavour binding.LockedPort)
                                    then
                                        PortClaim.Released
                                    else
                                        PortClaim.ofPortHold binding.PortHold
                                ReuseAddress = socket.ReuseAddress
                                Peer = peer
                                Owner = PortHolderOwner.Socket socket.Uid
                            }
                    | None ->

                    match (TcpTransfer.towards connectionEnd connection.Transfer).Receiver with
                    | TcpEndState.Closed (reuseAddress, portHold, uid) ->
                        Some
                            {
                                Endpoint = local
                                Kind = PortHolderKind.ConnectionEnd
                                Claim =
                                    if released then
                                        PortClaim.Released
                                    else
                                        PortClaim.ofPortHold portHold
                                ReuseAddress = reuseAddress
                                Peer = peer
                                Owner = PortHolderOwner.ClosedSocket uid
                            }
                    // A server end in an accept queue, whose listener's own
                    // binding holds the port; or an end a reset reached,
                    // which holds nothing.
                    | TcpEndState.Open _
                    | TcpEndState.Reset _ ->
                        peer
                        |> Option.map (fun peer ->
                            {
                                Endpoint = local
                                Kind = PortHolderKind.ConnectionEnd
                                Claim = PortClaim.Released
                                ReuseAddress = false
                                Peer = Some peer
                                Owner = PortHolderOwner.NoSocket
                            }
                        )
                )
            )

        let timeWaits =
            match transport with
            | SocketKind.Datagram
            | SocketKind.SeqPacket -> []
            | SocketKind.Stream -> machine.TimeWaits |> Map.toList |> List.map (snd >> timeWaitHolder)

        unconnected @ connectionEnds @ timeWaits

    /// What an end in TIME_WAIT on `machine` is judged by, at `now` by the
    /// kernel clock (`UnixSchedulingState.NanosecondsSinceBoot`).
    let internal timeWaitClock (now : int64) (machine : UnixMachineState) : TimeWaitClock =
        {
            Now = now
            Sysctls = machine.TcpTimeWait
        }

    /// Whether anything else holding a port stands in the way of `socket`'s
    /// `bind(2)` of `candidate` at `now` (`PortHolderRules.bindVerdict`).
    let internal bindingConflicts
        (now : int64)
        (socketId : SocketId)
        (socket : SocketDescription)
        (candidate : Ipv4Binding)
        (machine : UnixMachineState)
        : PortVerdict
        =
        let flavour = SimulatedUnixPlatform.flavour machine.UnixPlatform
        let clock = timeWaitClock now machine

        portHolders socketId socket.Kind machine
        |> Seq.map (fun holder ->
            PortHolderRules.bindVerdict flavour clock holder candidate.Endpoint socket.ReuseAddress socket.Uid
        )
        |> PortVerdict.ofAll

    /// Whether anything else holding a port stands in the way of `listen(2)`
    /// at `now` on `socket`, already bound at `bound` and not yet listening
    /// (`PortHolderRules.listenVerdict`).
    let internal listenConflicts
        (now : int64)
        (socketId : SocketId)
        (socket : SocketDescription)
        (bound : Ipv4Binding)
        (machine : UnixMachineState)
        : PortVerdict
        =
        let flavour = SimulatedUnixPlatform.flavour machine.UnixPlatform
        let clock = timeWaitClock now machine

        portHolders socketId socket.Kind machine
        |> Seq.map (fun holder -> PortHolderRules.listenVerdict flavour clock holder bound.Endpoint socket.ReuseAddress)
        |> PortVerdict.ofAll

    /// Whether a TCP SYN from `socketId` towards `destination`, where nothing
    /// listens, is dropped rather than answered with a reset
    /// (`PortHolderRules.dropsSyn`).
    let internal synDropped (socketId : SocketId) (destination : Ipv4Endpoint) (machine : UnixMachineState) : bool =
        let flavour = SimulatedUnixPlatform.flavour machine.UnixPlatform

        portHolders socketId SocketKind.Stream machine
        |> List.exists (fun holder -> PortHolderRules.dropsSyn flavour holder destination)

    /// Whether a TCP connection occupies the four-tuple between `source` and
    /// `destination`, in either orientation: one of its ends occupies it each
    /// way round (`PortHolderRules.occupiesFourTuple`). One a reset has
    /// reached does not, nor does an end in TIME_WAIT, whose connection is
    /// gone (`timeWaitOn`).
    let internal fourTupleOccupied
        (socketId : SocketId)
        (source : Ipv4Endpoint)
        (destination : Ipv4Endpoint)
        (machine : UnixMachineState)
        : bool
        =
        portHolders socketId SocketKind.Stream machine
        |> List.exists (fun holder ->
            holder.Kind = PortHolderKind.ConnectionEnd
            && PortHolderRules.occupiesFourTuple holder source destination
        )

    /// The end in TIME_WAIT at `local`, towards `remote`, as a port holder, if
    /// there is one.
    let internal timeWaitOn
        (local : Ipv4Endpoint)
        (remote : Ipv4Endpoint)
        (machine : UnixMachineState)
        : PortHolder option
        =
        Map.tryFind (local, remote) machine.TimeWaits |> Option.map timeWaitHolder

    /// `machine` with the end in TIME_WAIT at `local`, towards `remote`, gone,
    /// as a connect that takes its four-tuple over ends it; as it was if there
    /// is none.
    let internal endTimeWait
        (local : Ipv4Endpoint)
        (remote : Ipv4Endpoint)
        (machine : UnixMachineState)
        : UnixMachineState
        =
        { machine with
            TimeWaits = Map.remove (local, remote) machine.TimeWaits
        }

    /// Hands out the lowest free port at or after the cursor, sweeping the
    /// range once and wrapping, as the binding `candidate` makes of it, on
    /// behalf of `socket`, at `now` by the kernel clock. `purpose` decides
    /// what makes a port free. A connect's search may take over the
    /// four-tuple of an end in TIME_WAIT, which the connect then ends.
    ///
    /// `Ok None` when a full sweep finds nothing, which the caller answers:
    /// see `SimulatedUnixPlatform.ephemeralPortsExhausted`. An error where
    /// whether the first port the sweep cannot rule out is free depends on an
    /// end in TIME_WAIT this kernel cannot judge.
    let internal allocateEphemeralPort
        (now : int64)
        (purpose : EphemeralPortUse)
        (socketId : SocketId)
        (socket : SocketDescription)
        (candidate : uint16 -> Ipv4Binding)
        (machine : UnixMachineState)
        : Result<(Ipv4Binding * UnixMachineState) option, TimeWaitRefusal>
        =
        let low, high = machine.EphemeralPortRange
        let width = int high - int low + 1
        let flavour = SimulatedUnixPlatform.flavour machine.UnixPlatform
        let clock = timeWaitClock now machine

        let verdict (holder : PortHolder) (binding : Ipv4Binding) : PortVerdict =
            match purpose with
            | EphemeralPortUse.Reserve ->
                PortHolderRules.bindSearchVerdict flavour clock socket.Kind holder binding.Endpoint socket.ReuseAddress
            | EphemeralPortUse.ConnectTo destination ->
                PortHolderRules.connectSearchVerdict
                    flavour
                    clock
                    socket.Kind
                    holder
                    binding.Endpoint
                    destination
                    socket.ReuseAddress

        // Each holder by its endpoint's port, the only port a rule finds it in
        // the way of, worked out once for the sweep rather than once for each
        // port it considers.
        let holdersAt =
            lazy
                (portHolders socketId socket.Kind machine
                 |> List.groupBy (fun holder -> holder.Endpoint.Port)
                 |> Map.ofList)

        let judge (port : uint16) : Ipv4Binding * PortVerdict =
            let binding = candidate port

            if binding.Endpoint.Port <> port then
                failwith
                    $"UnixMachineState.allocateEphemeralPort: the candidate binding for port %d{port} names port %d{binding.Endpoint.Port} instead (this is a bug in this library)."

            let standing = holdersAt.Force () |> Map.tryFind port |> Option.defaultValue []
            binding, standing |> Seq.map (fun holder -> verdict holder binding) |> PortVerdict.ofAll

        let rec sweep
            (remaining : int)
            (port : uint16)
            : Result<(Ipv4Binding * UnixMachineState) option, TimeWaitRefusal>
            =
            if remaining = 0 then
                Ok None
            else

            let next = if port = high then low else port + 1us

            match judge port with
            | _, PortVerdict.InTheWay -> sweep (remaining - 1) next
            | _, PortVerdict.Undetermined refusal -> Error refusal
            | binding, PortVerdict.Clear ->
                Ok (
                    Some (
                        binding,
                        { machine with
                            NextEphemeralPort = next
                        }
                    )
                )

        // A cursor outside the range can only come from a hand-built machine;
        // start from the bottom rather than sweeping from nowhere.
        let start =
            if machine.NextEphemeralPort < low || machine.NextEphemeralPort > high then
                low
            else
                machine.NextEphemeralPort

        sweep width start

    /// `machine` with the connection `connectionId` forgotten, as when
    /// neither of its ends has a socket or a place in an accept queue any
    /// more, and each end of it in TIME_WAIT recorded in `TimeWaits`: an end
    /// whose FIN was made first, both FINs having arrived
    /// (`TcpTransfer.timeWait`), unless a reset reached the connection or a
    /// Darwin close under `SO_LINGER` {1, 0} freed the end
    /// (`TcpTransfer.abortReleased`). It entered TIME_WAIT when both FINs had
    /// arrived (`TcpConnection.FinsExchangedAt`).
    let internal forgetConnection (connectionId : ConnectionId) (machine : UnixMachineState) : UnixMachineState =
        let forgotten = connection connectionId machine

        let timeWaits =
            if resetReleasedTuple forgotten then
                []
            else

            [
                ConnectionEnd.Client, forgotten.ClientAddress, forgotten.ServerAddress
                ConnectionEnd.Server, forgotten.ServerAddress, forgotten.ClientAddress
            ]
            |> List.choose (fun (connectionEnd, local, remote) ->
                if
                    not (TcpTransfer.timeWait connectionEnd forgotten.Transfer)
                    || TcpTransfer.abortReleased connectionEnd forgotten.Transfer
                then
                    None
                else

                match (TcpTransfer.towards connectionEnd forgotten.Transfer).Receiver, forgotten.FinsExchangedAt with
                | TcpEndState.Closed (reuseAddress, portHold, uid), Some exchanged ->
                    Some
                        {
                            Local = local
                            Remote = remote
                            ReuseAddress = reuseAddress
                            PortHold = portHold
                            SocketUid = uid
                            EnteredAt = exchanged
                        }
                | other, exchanged ->
                    failwith
                        $"UnixMachineState.forgetConnection: the %A{connectionEnd} end of %O{connectionId} is in TIME_WAIT as it is forgotten, but it is %A{other} and the exchange of FINs completed at %A{exchanged} (this is a bug in this library)."
            )

        { machine with
            Connections = Map.remove connectionId machine.Connections
            TimeWaits =
                (machine.TimeWaits, timeWaits)
                ||> List.fold (fun timeWaits timeWait -> Map.add (timeWait.Local, timeWait.Remote) timeWait timeWaits)
        }

    /// The TIME_WAIT sysctls' defaults on each flavour, measured on the
    /// probe machines (2026-10-14): `net.inet.tcp.msl` reads 15000 (ms) on
    /// Darwin 27.0.0, and `net.ipv4.tcp_tw_reuse_delay` reads 1000 (ms), with
    /// `net.ipv4.tcp_tw_reuse` at 2, on the Linux 6.18.5 container
    /// (`docs/probes/time-wait`).
    let internal defaultTcpTimeWait (flavour : SimulatedUnixFlavour) : TcpTimeWaitSysctls =
        match flavour with
        | SimulatedUnixFlavour.Linux -> TcpTimeWaitSysctls.Linux 1_000_000_000L
        | SimulatedUnixFlavour.Darwin -> TcpTimeWaitSysctls.Darwin 15_000_000_000L

    /// The `somaxconn` sysctl's default on each flavour: what a machine has when
    /// the client does not configure it, or configures it with
    /// `UnixBootImage.withSoMaxConn None`. Measured on the
    /// probe machines (2026-08-21): `net.core.somaxconn` reads 4096 on the
    /// Linux 6.18 container (the machine default since 5.4) and
    /// `kern.ipc.somaxconn` reads 128 on macOS 26.
    let defaultSoMaxConn (flavour : SimulatedUnixFlavour) : int =
        match flavour with
        | SimulatedUnixFlavour.Linux -> 4096
        | SimulatedUnixFlavour.Darwin -> 128

    /// The TCP send buffer sysctl's default on each flavour: what a machine has
    /// when the client does not configure it, or configures it with
    /// `UnixBootImage.withTcpSendSpace None`. Measured on the
    /// probe machines (2026-10-02): `net.inet.tcp.sendspace` reads 131072 on
    /// Darwin 27.0.0, and `net.ipv4.tcp_wmem` reads `4096 16384 4194304` on
    /// the Linux 6.18.5 container, whose middle value a fresh TCP socket's
    /// `SO_SNDBUF` reports.
    let defaultTcpSendSpace (flavour : SimulatedUnixFlavour) : int =
        match flavour with
        | SimulatedUnixFlavour.Linux -> 16384
        | SimulatedUnixFlavour.Darwin -> 131072

    /// The UDP receive buffer sysctl's default on each flavour, measured on
    /// the probe machines (2026-10-18, `udp-transfer.c` section H0 in
    /// docs/plans/2026-10-18-udp-data-path): `net.core.rmem_default` reads
    /// 212992 on the Linux 6.18.5 container, and `net.inet.udp.recvspace`
    /// 786896 on Darwin 27.0.0, as a fresh UDP socket's `SO_RCVBUF` reports.
    /// GitHub's `ubuntu-24.04` runners configure Linux's as 1048576.
    let internal defaultUdpReceiveSpace (flavour : SimulatedUnixFlavour) : int =
        match flavour with
        | SimulatedUnixFlavour.Linux -> 212992
        | SimulatedUnixFlavour.Darwin -> 786896

    /// The UDP send buffer sysctl's default on each flavour, measured on the
    /// probe machines (2026-10-18, `udp-transfer.c` section H0 in
    /// docs/plans/2026-10-18-udp-data-path): `net.core.wmem_default` reads
    /// 212992 on the Linux 6.18.5 container, and `net.inet.udp.maxdgram` 9216
    /// on Darwin 27.0.0, as a fresh UDP socket's `SO_SNDBUF` reports.
    let internal defaultUdpSendSpace (flavour : SimulatedUnixFlavour) : int =
        match flavour with
        | SimulatedUnixFlavour.Linux -> 212992
        | SimulatedUnixFlavour.Darwin -> 9216

    /// The TCP receive buffer sysctl's default on each flavour: what a machine
    /// has when the client does not configure it, or configures it with
    /// `UnixBootImage.withTcpReceiveSpace None`. Measured on
    /// the probe machines (2026-10-07): `net.inet.tcp.recvspace` reads 131072
    /// on Darwin 27.0.0, and `net.ipv4.tcp_rmem` reads `4096 131072 9042912`
    /// on the Linux 6.18.5 container, whose middle value a fresh TCP socket's
    /// `SO_RCVBUF` reports.
    let defaultTcpReceiveSpace (flavour : SimulatedUnixFlavour) : int =
        match flavour with
        | SimulatedUnixFlavour.Linux -> 131072
        | SimulatedUnixFlavour.Darwin -> 131072

    /// The default on each flavour of the ceiling to which a TCP send buffer
    /// autotunes: what a machine has when the client does not configure it, or
    /// configures it with `UnixBootImage.withTcpSendSpaceMax None`. Measured on
    /// the probe machines (2026-10-07): `net.ipv4.tcp_wmem` reads
    /// `4096 16384 4194304` on the Linux 6.18.5 container, and a connection's
    /// `SO_SNDBUF` grows to its last value as a writer fills it;
    /// `net.inet.tcp.autosndbufmax` reads 4194304 on Darwin 27.0.0.
    let defaultTcpSendSpaceMax (flavour : SimulatedUnixFlavour) : int =
        match flavour with
        | SimulatedUnixFlavour.Linux -> 4194304
        | SimulatedUnixFlavour.Darwin -> 4194304

    /// The receive pipe of a Darwin machine's route to 127.0.0.1, in bytes:
    /// three times the loopback interface's MTU of 16384, as the send pipe
    /// is. A connection's handshake grows a receive buffer smaller than this
    /// to it (measured, `tcp-transfer.c` section C: a listener's `SO_RCVBUF` of
    /// 4096 or of 16384 both end as the same buffer on the accepted socket),
    /// and routes to the machine's other addresses have none.
    let darwinLoopbackReceivePipe : int = 49152

    /// The send pipe of a Darwin machine's route to 127.0.0.1, in bytes: three
    /// times the loopback interface's MTU of 16384. A connection's handshake
    /// grows a send buffer smaller than this to it (measured,
    /// `kevent-write-data.c` section B), and routes to the machine's other
    /// addresses have none, so below it a buffer's size depends on the route.
    let darwinLoopbackSendPipe : int = 49152

    /// The most a Darwin socket buffer can hold, in bytes: the default of the
    /// `kern.ipc.maxsockbuf` sysctl, measured on Darwin 27.0.0. Darwin caps any
    /// buffer at it, and answers ERANGE for a larger `net.inet.tcp.sendspace`,
    /// so `UnixBootImage.boot` refuses one for a Darwin machine.
    let darwinSocketBufferMax : int = 8388608

    /// The realtime clock's reading, to the nanosecond, on `machine` when
    /// `scheduling` is how long it has been up: `BootTime` plus
    /// `UnixSchedulingState.NanosecondsSinceBoot`.
    ///
    /// This is the instant the kernel stamps on an inode it changes.
    /// `clock_gettime(CLOCK_REALTIME)` reports the same clock, but at the
    /// granularity its flavour reports it at; see `UnixClock.clockGettime`.
    let internal realtime (scheduling : UnixSchedulingState) (machine : UnixMachineState) : UnixTimestamp =
        let sinceBoot = scheduling.NanosecondsSinceBoot

        // Both unreachable through the public API, which sets these only through
        // `withBootTime` and `advanceClock`; checked because the carry below is only sound when each
        // operand is inside the range those two admit.
        if sinceBoot < 0L then
            failwith
                $"UnixMachineState.realtime: the machine has been up for %d{sinceBoot} ns, which is negative. No uptime can be; the machine was assembled without advanceClock."

        let bootSeconds = UnixTimestamp.seconds machine.BootTime

        if bootSeconds < 0L || bootSeconds > maxBootTimeSeconds then
            failwith
                $"UnixMachineState.realtime: the machine booted at %O{machine.BootTime}, outside the [0, %d{maxBootTimeSeconds}] seconds withBootTime admits; the machine was assembled without it."

        let nanoseconds =
            int64 (UnixTimestamp.nanoseconds machine.BootTime)
            + sinceBoot % UnixTimestamp.nanosecondsPerSecond

        let carry = nanoseconds / UnixTimestamp.nanosecondsPerSecond

        UnixTimestamp.createOrFail
            "UnixMachineState.realtime"
            (bootSeconds + sinceBoot / UnixTimestamp.nanosecondsPerSecond + carry)
            (int (nanoseconds % UnixTimestamp.nanosecondsPerSecond))

    /// `machine` with the pipe `pipeId`, one the process made, reporting
    /// `status`. Loudly partial: this kernel holds no status for a pipe the
    /// process was launched with.
    let internal withMadePipeStatus
        (pipeId : PipeId)
        (status : PipeStatus)
        (machine : UnixMachineState)
        : UnixMachineState
        =
        let piped = pipe pipeId machine

        match piped.Origin with
        | PipeOrigin.Launched (endpoint, _) ->
            failwith
                $"UnixMachineState.withMadePipeStatus: pipe %O{pipeId} was launched as %O{endpoint}, and this kernel holds no status for it (this is a bug in the caller)."
        | PipeOrigin.Made _ ->
            { machine with
                Pipes =
                    Map.add
                        pipeId
                        { piped with
                            Origin = PipeOrigin.Made status
                        }
                        machine.Pipes
            }

    /// `machine` with the timestamps of the pipe `pipeId` passed through
    /// `touch`, if this kernel holds them: it holds none for a pipe the process
    /// was launched with, whose timestamps are the launcher's.
    let private withPipeTimes
        (pipeId : PipeId)
        (touch : PipeTimes -> PipeTimes)
        (machine : UnixMachineState)
        : UnixMachineState
        =
        match (pipe pipeId machine).Origin with
        | PipeOrigin.Launched _ -> machine
        | PipeOrigin.Made status ->
            withMadePipeStatus
                pipeId
                { status with
                    Times = touch status.Times
                }
                machine

    /// What a read reaching `pipeId`'s read operation, or ending a sleep on it,
    /// does to its timestamps: on Darwin, moves the read end's `st_atime` to
    /// now, the instant `scheduling` says; on Linux, nothing.
    let internal touchedByPipeRead
        (pipeId : PipeId)
        (scheduling : UnixSchedulingState)
        (machine : UnixMachineState)
        : UnixMachineState
        =
        match SimulatedUnixPlatform.flavour machine.UnixPlatform with
        | SimulatedUnixFlavour.Linux -> machine
        | SimulatedUnixFlavour.Darwin ->
            let now = realtime scheduling machine

            withPipeTimes
                pipeId
                (fun times ->
                    { times with
                        ReadEndAccess = now
                    }
                )
                machine

    /// What a write reaching `pipeId`'s write operation, or ending a sleep on
    /// it, does to its timestamps: on Darwin, moves `st_mtime` and `st_ctime`
    /// of both ends to now, the instant `scheduling` says; on Linux, nothing.
    let internal touchedByPipeWrite
        (pipeId : PipeId)
        (scheduling : UnixSchedulingState)
        (machine : UnixMachineState)
        : UnixMachineState
        =
        match SimulatedUnixPlatform.flavour machine.UnixPlatform with
        | SimulatedUnixFlavour.Linux -> machine
        | SimulatedUnixFlavour.Darwin ->
            let now = realtime scheduling machine

            withPipeTimes
                pipeId
                (fun times ->
                    { times with
                        Modification = now
                        StatusChange = now
                    }
                )
                machine

/// What a Linux machine's settings allow its pipes, which this library holds at
/// their defaults.
[<RequireQualifiedAccess>]
module internal PipeLimits =
    // Read from Linux 6.18.5 by `docs/probes/pipe-size`, which found each to bind
    // where this says.

    /// `/proc/sys/fs/pipe-max-size`: the most bytes a pipe can be given room for
    /// without `CAP_SYS_RESOURCE`.
    [<Literal>]
    let LinuxMaxSize : uint32 = 1048576u

    /// `/proc/sys/fs/pipe-user-pages-soft`: how many pages one user's pipes may
    /// have before a new one is given two of them rather than sixteen, and none
    /// may be given more than it has.
    [<Literal>]
    let LinuxUserPages : int64 = 16384L

    /// Why this kernel will not say what becomes of a pipe that takes the
    /// machine's pipes to `pages` pages, more than `LinuxUserPages`.
    let describeUserPages (pages : int64) : string =
        $"the machine's pipes would have %d{pages} pages, which is more than the 16384 that /proc/sys/fs/pipe-user-pages-soft allows one user by default. Measured, a user past that is given pipes of two pages rather than sixteen, and may not make one larger; this kernel does not model whose each pipe's pages are."

    /// The pages the machine's pipes have between them, whoever made each: on
    /// Darwin, none, since nothing there counts them.
    ///
    /// A launched pipe that no open file description names any more is not
    /// counted. The machine keeps the pipe for what the client has read of it,
    /// but its client, at end of file, has nothing to keep it open for.
    let linuxPages (machine : UnixMachineState) : int64 =
        match SimulatedUnixPlatform.flavour machine.UnixPlatform with
        | SimulatedUnixFlavour.Darwin -> 0L
        | SimulatedUnixFlavour.Linux ->

        let named (pipeId : PipeId) : bool =
            OpenFileTable.describesPipeEnd pipeId PipeEnd.Read machine.OpenFiles
            || OpenFileTable.describesPipeEnd pipeId PipeEnd.Write machine.OpenFiles

        (0L, machine.Pipes)
        ||> Map.fold (fun pages pipeId pipe ->
            match PipeBuffer.linuxPages pipe.Buffer with
            | Some held when named pipeId -> pages + int64 held
            | Some _
            | None -> pages
        )
