namespace WoofWare.PosixKernel

open System.Collections.Immutable

/// Which syscall is copying a `struct sockaddr` in.
[<RequireQualifiedAccess>]
type internal SockaddrCopySyscall =
    /// `bind(2)`.
    | Bind
    /// `connect(2)`.
    | Connect

/// Whether a syscall taking a `struct sockaddr` reaches the point at which the
/// kernel copies it in, as `UnixSocket.tryAdmitSockaddrCopy` answers it: the
/// step before the copy that `UnixSocket.bind` and `UnixConnection.connect`
/// turn into a `CallProgress`.
///
/// It matters more here than for a
/// write, because whether the copy happens at all is a measured per-flavour rule
/// rather than a length test -- Darwin's `getsockaddr` reads nothing at a length
/// too short to reach `sa_family`, and Linux's `move_addr_to_kernel` reads at
/// any positive length.
///
/// Shared by `bind(2)` and `connect(2)`, which were measured to judge the
/// length and the copy alike, but not always in the same place: Linux's
/// `connect` copies the sockaddr in before it asks whether the descriptor is a
/// socket, where its `bind` and both of Darwin's ask first.
[<RequireQualifiedAccess>]
type internal SockaddrCopyAdmission =
    /// Answered without the sockaddr being read at all -- a bad descriptor, a
    /// non-socket, a length the copy helper rejects outright, or a faulting
    /// address.
    ///
    /// Always a failure: every screen that precedes the copy is one that can
    /// only refuse, which is why this carries an errno rather than an outcome.
    | Answered of error : UnixError
    /// The copy is reached: it takes exactly the first `length` bytes of the
    /// caller's buffer, which may be none. Pass every one of them to the
    /// syscall, which decodes them itself.
    ///
    /// Every one, and not only those of the fields the syscall goes on to
    /// read: both kernels copy the whole declared length before they look at
    /// any field, so a fault anywhere in those bytes is EFAULT, whichever field
    /// it lies in. A caller that cannot say whether its buffer holds that many
    /// bytes has no answer to give, and should refuse rather than guess.
    | Transfer of length : int

/// Why this kernel will not answer a syscall that copies a `struct sockaddr` in.
///
/// Distinct from an errno: an errno is an answer, and these are the inputs for
/// which this library has measured what real kernels do and found no single
/// answer to give.
[<RequireQualifiedAccess>]
type internal SockaddrCopyRefusal =
    /// The descriptor is a socket in a domain whose addresses this kernel does
    /// not model, so there is no address to read out of the caller's sockaddr
    /// even if the call would otherwise succeed.
    | UnmodelledDomain of socket : SocketId * domain : SocketDomain
    /// The descriptor is an IPv6 socket of a kind other than a stream, whose
    /// addresses this kernel does not model: it models an IPv6 socket only as
    /// a TCP one talking IPv4 through v4-mapped addresses.
    | UnmodelledInet6Kind of socket : SocketId * kind : SocketKind
    /// An IPv6 socket on Darwin, and a length too short to reach the end of
    /// `sin6_addr`. Darwin reads the address with the missing bytes as zero
    /// rather than rejecting the length (measured: a v4-mapped loopback cut to
    /// 23 bytes connects to `127.0.0.0`), and which lengths it rejects is not
    /// measured.
    | DarwinShortInet6Sockaddr of socket : SocketId * declaredLength : uint32
    /// The kernel copies the sockaddr in, and the buffer has no answer at that
    /// step.
    ///
    /// A `BufferRefusal` rather than a case of its own, unlike `accept`'s
    /// copy-*out* fault: nothing has been consumed by the time this copy
    /// happens, so an unmapped buffer is an ordinary EFAULT and only the two
    /// classifications a client cannot represent are left over.
    | Buffer of BufferRefusal

[<RequireQualifiedAccess>]
module internal SockaddrCopyRefusal =
    /// What this kernel knows about why it cannot answer. The client supplies
    /// its own half -- which entry point, which argument, and how a caller could
    /// have come by such a socket or such a buffer.
    let describe (refusal : SockaddrCopyRefusal) : string =
        match refusal with
        | SockaddrCopyRefusal.Buffer refusal -> BufferRefusal.describe refusal
        | SockaddrCopyRefusal.UnmodelledDomain (socket, domain) ->
            $"the descriptor is socket %O{socket}, whose domain is %O{domain}. This kernel models a transport address only for IPv4, which an IPv6 stream socket reaches through v4-mapped addresses; a Unix-domain socket's address is a *path* in the filesystem rather than a transport endpoint, so there is nothing to truncate or widen into an answer."
        | SockaddrCopyRefusal.UnmodelledInet6Kind (socket, kind) ->
            $"the descriptor is socket %O{socket}, an IPv6 %O{kind} socket. This kernel models an IPv6 socket only as a stream socket talking IPv4 through v4-mapped addresses; an IPv6 datagram socket's addresses are not modelled."
        | SockaddrCopyRefusal.DarwinShortInet6Sockaddr (socket, declaredLength) ->
            $"the descriptor is IPv6 socket %O{socket}, and the sockaddr is declared %d{declaredLength} bytes long, short of the 24 that reach the end of sin6_addr. Darwin reads such an address with its missing bytes as zero rather than rejecting the length, and which lengths it does reject is unmeasured."

    /// Which exception a public entry point raises this refusal as.
    let kind (refusal : SockaddrCopyRefusal) : RefusalKind =
        match refusal with
        | SockaddrCopyRefusal.UnmodelledDomain _ -> RefusalKind.Unmodelled
        | SockaddrCopyRefusal.UnmodelledInet6Kind _ -> RefusalKind.Unmodelled
        | SockaddrCopyRefusal.DarwinShortInet6Sockaddr _ -> RefusalKind.Unmodelled
        | SockaddrCopyRefusal.Buffer refusal -> BufferRefusal.kind refusal

/// What a `bind(2)` answered.
[<RequireQualifiedAccess>]
type BindAnswer =
    /// The socket is bound. `address` is where, as `getsockname(2)` would
    /// report it at once, and so in the socket's own family: a dual-mode IPv6
    /// socket bound to an IPv4 address answers it v4-mapped
    /// (`::ffff:a.b.c.d`), as a `SocketAddress.Inet6`.
    ///
    /// Not necessarily what the caller asked for: a request for port 0 asks
    /// for any free port, and this is the one allocated.
    | Bound of address : SocketAddress
    /// The call failed with this errno. Nothing changed: the socket is bound,
    /// or not, exactly as it was.
    | Failed of error : UnixError

/// Why this kernel will not answer a `bind`.
[<RequireQualifiedAccess>]
type internal BindRefusal =
    /// The screens every sockaddr-taking call shares had no answer.
    | Copy of SockaddrCopyRefusal
    /// The caller asked to bind a broadcast or multicast address, and the bind
    /// would succeed.
    ///
    /// Refused rather than recorded: this library models no group membership
    /// and no interface to receive or broadcast on, so nothing downstream could
    /// honour the binding. Every bind of such an address that fails is answered
    /// with its measured errno.
    | UnmodelledMulticast of socket : SocketId * address : Ipv4Address
    /// The bind asked for any free port and every port in the ephemeral range is
    /// taken, on a Darwin socket or a datagram socket: Linux answers a stream
    /// socket's `EADDRINUSE`. Darwin answers `EADDRNOTAVAIL`, measured, but
    /// this kernel's search can pass over a port Darwin's would take; what a
    /// datagram socket's bind answers is unmeasured.
    | EphemeralPortsExhausted of range : uint16 * uint16
    /// An IPv6 socket asked to bind an address this kernel cannot hold for
    /// it, and nothing judged before the address answers: a native IPv6
    /// address (`::`, `::1`, ...), which needs an IPv6 transport, or on a
    /// socket with `IPV6_V6ONLY` off the v4-mapped wildcard `::ffff:0.0.0.0`,
    /// whose conflicts with other sockets Darwin decides differently from the
    /// IPv4 wildcard's (measured). `address` is `sin6_addr`.
    | UnmodelledIpv6Address of socket : SocketId * address : Ipv6Address
    /// Whether an end in TIME_WAIT stands in the bind's way, or in the way of
    /// the port its search would take, is unmeasured.
    | TimeWait of refusal : TimeWaitRefusal

[<RequireQualifiedAccess>]
module internal BindRefusal =
    /// What this kernel knows about why it cannot bind. The client supplies its
    /// own half -- which entry point asked, and which descriptor.
    let describe (refusal : BindRefusal) : string =
        match refusal with
        | BindRefusal.Copy refusal -> SockaddrCopyRefusal.describe refusal
        | BindRefusal.UnmodelledMulticast (socket, address) ->
            $"socket %O{socket} asked to bind %s{Ipv4Address.toString address}, a broadcast or multicast address, and the bind would succeed. This kernel models no group membership and no interface to receive or broadcast on, so nothing could honour such a binding. Model multicast and broadcast before binding either."
        | BindRefusal.EphemeralPortsExhausted (low, high) ->
            $"every port in the ephemeral range %d{low}-%d{high} is taken, so this bind of port 0 has no answer here. Darwin answers EADDRNOTAVAIL (measured), but this kernel's search can pass over a port Darwin's would take, and what a Darwin datagram socket's bind answers is unmeasured. Widen the range."
        | BindRefusal.UnmodelledIpv6Address (socket, address) ->
            $"IPv6 socket %O{socket} asked to bind [%s{Ipv6Address.toString address}]. This kernel has no IPv6 transport, so it binds an IPv6 socket only to a specific v4-mapped address (::ffff:a.b.c.d). A native address needs IPv6, and the mapped wildcard ::ffff:0.0.0.0 (and ::, which also takes it) conflicts with other sockets by rules Darwin does not share with the IPv4 wildcard."
        | BindRefusal.TimeWait refusal -> TimeWaitRefusal.describe refusal

    /// Which exception a public entry point raises this refusal as.
    let kind (refusal : BindRefusal) : RefusalKind =
        match refusal with
        | BindRefusal.Copy inner -> SockaddrCopyRefusal.kind inner
        | BindRefusal.UnmodelledMulticast _ -> RefusalKind.Unmodelled
        | BindRefusal.EphemeralPortsExhausted _ -> RefusalKind.Unmodelled
        | BindRefusal.UnmodelledIpv6Address _ -> RefusalKind.Unmodelled
        | BindRefusal.TimeWait refusal -> TimeWaitRefusal.kind refusal

/// What a `listen(2)` answered.
[<RequireQualifiedAccess>]
type ListenAnswer =
    /// The socket is listening. `address` is where it is bound, which for a
    /// socket that had no address is the one this call gave it, as
    /// `getsockname(2)` would report it at once, and so in the socket's own
    /// family, as for `BindAnswer.Bound`.
    | Listening of address : SocketAddress
    /// The call failed with this errno, and nothing changed.
    | Failed of error : UnixError

/// Why this kernel will not answer a `listen`.
[<RequireQualifiedAccess>]
type internal ListenRefusal =
    /// The descriptor is a socket in a domain whose addresses this kernel does
    /// not model, so the implicit bind below has no address to give it.
    | UnmodelledDomain of socket : SocketId * domain : SocketDomain
    /// The descriptor is a socket of a kind whose `listen(2)` answer is
    /// unmeasured: `SOCK_SEQPACKET` does accept connections, but that has not
    /// been measured.
    | UnmeasuredKind of socket : SocketId * kind : SocketKind
    /// The descriptor is a stream socket in a phase whose `listen(2)` answer is
    /// unmeasured -- plausibly `EISCONN` for a connected one.
    | UnmeasuredPhase of socket : SocketId * phase : SocketPhase
    /// The socket held no port, so this call binds one, and under Darwin every
    /// port in the ephemeral range is taken. Darwin answers `EADDRNOTAVAIL`,
    /// measured, but this kernel's search can pass over a port Darwin's would
    /// take.
    | EphemeralPortsExhausted of range : uint16 * uint16
    /// An IPv6 socket. Measured, a listener with `IPV6_V6ONLY` off accepts
    /// IPv4 connections and reports their peers v4-mapped, but this kernel
    /// models no IPv6 listener: no accepted IPv6 socket, and no implicit bind
    /// to `::`.
    | Ipv6Listener of socket : SocketId
    /// Whether an end in TIME_WAIT stands in the listen's way, or in the way
    /// of the port its search would take, is unmeasured.
    | TimeWait of refusal : TimeWaitRefusal

[<RequireQualifiedAccess>]
module internal ListenRefusal =
    /// What this kernel knows about why it will not listen. The client supplies
    /// its own half -- which entry point asked, and which descriptor.
    let describe (refusal : ListenRefusal) : string =
        match refusal with
        | ListenRefusal.UnmodelledDomain (socket, domain) ->
            $"the descriptor is socket %O{socket}, whose domain is %O{domain}. A `listen` on an unbound socket binds it, and a Unix-domain socket's address is a *path* in the filesystem rather than a transport endpoint, which this kernel does not model."
        | ListenRefusal.UnmeasuredKind (socket, kind) ->
            $"the descriptor is socket %O{socket}, which is a %O{kind} socket, and what `listen(2)` answers for one is unmeasured. Measure it rather than guessing: SOCK_SEQPACKET does accept connections, so a guess of EOPNOTSUPP there would be a wrong answer rather than an approximate one."
        | ListenRefusal.UnmeasuredPhase (socket, phase) ->
            $"the descriptor is socket %O{socket}, a stream socket in %A{phase}, and what `listen(2)` answers for one is unmeasured -- plausibly EISCONN for a connected socket. Measure it rather than guessing."
        | ListenRefusal.EphemeralPortsExhausted (low, high) ->
            $"this socket holds no port, so `listen(2)` binds one, and every port in the ephemeral range %d{low}-%d{high} is taken. Darwin answers EADDRNOTAVAIL (measured), but this kernel's search can pass over a port Darwin's would take. Widen the range."
        | ListenRefusal.Ipv6Listener socket ->
            $"socket %O{socket} is an IPv6 socket, and this kernel models no IPv6 listener. A dual-mode listener's accepted sockets and the v4-mapped peers accept reports for them are measured but not modelled, and an unbound one would bind to ::, which takes IPv6 addresses this kernel has no transport for."
        | ListenRefusal.TimeWait refusal -> TimeWaitRefusal.describe refusal

    /// Which exception a public entry point raises this refusal as.
    let kind (refusal : ListenRefusal) : RefusalKind =
        match refusal with
        | ListenRefusal.UnmodelledDomain _ -> RefusalKind.Unmodelled
        | ListenRefusal.UnmeasuredKind _ -> RefusalKind.Unmodelled
        | ListenRefusal.UnmeasuredPhase _ -> RefusalKind.Unmodelled
        | ListenRefusal.EphemeralPortsExhausted _ -> RefusalKind.Unmodelled
        | ListenRefusal.Ipv6Listener _ -> RefusalKind.Unmodelled
        | ListenRefusal.TimeWait refusal -> TimeWaitRefusal.kind refusal

/// What `getsockname(2)` reports about a socket's own address, or
/// `getpeername(2)` about its peer's: the two share every rule past the choice
/// of address.
[<RequireQualifiedAccess ; NoComparison>]
type GetSockNameAnswer =
    // The store order below is measured for getsockname and getpeername, with a
    // struct sockaddr_in and a struct sockaddr_in6, on Linux 6.12.111, 6.17.13
    // and 6.18.5 and Darwin 27.2.0 (docs/probes/overlapping-output-order).
    /// The process's call returns 0. This library has stored nothing: the
    /// client stores `copiedOut` at the start of the process's address buffer,
    /// and `reportedLength` in the process's length cell (see "What every
    /// client does" in the README).
    ///
    /// `copiedOut` is the address laid out as the platform's socket address
    /// structure for the socket's family (a `struct sockaddr_in` for an IPv4
    /// socket, a `struct sockaddr_in6` for an IPv6 one), cut to the length that
    /// the process declared. It may be empty. `reportedLength` is the size of
    /// the whole structure, which can exceed the declared length: see
    /// `UnixSocket.getsockname`.
    ///
    /// When the buffer and the cell overlap, the store that the kernel makes
    /// second wins the bytes they share. Linux from 6.18 stores the length
    /// first, so the address wins. Darwin, and Linux before 6.18, store the
    /// address first, so the length wins. This is the order which
    /// `SimulatedUnixPlatform.getSockNameFaultLength` describes for a copy that
    /// faults. This library does not choose an order for the client.
    | Reported of copiedOut : ImmutableArray<byte> * reportedLength : int
    /// The process's call returns -1 and sets errno to `error`.
    ///
    /// When `lengthOverwritten` is `Some`, the kernel wrote that length to the
    /// process's length cell before it found the fault, and the client stores
    /// it there even though the call failed. `None` means that the cell keeps
    /// what it held. `GetSockNameFaultLength` says which kernels write the
    /// length first.
    | Failed of error : UnixError * lengthOverwritten : int option

/// Why this kernel will not answer a `getsockname` or a `getpeername`.
[<RequireQualifiedAccess>]
type internal GetSockNameRefusal =
    /// The destination has no answer at the step the call reached.
    | Buffer of BufferRefusal
    /// A socket in an address family whose addresses this kernel does not
    /// model: any such socket for `getsockname`, and a connected one for
    /// `getpeername`. Not an errno: a real kernel in this family answers, and
    /// every value this one could report would be invented.
    | UnmodelledDomain of socket : SocketId * domain : SocketDomain
    /// An IPv6 socket of a kind other than a stream, whose addresses this
    /// kernel does not model.
    | UnmodelledInet6Kind of socket : SocketId * kind : SocketKind

[<RequireQualifiedAccess>]
module internal GetSockNameRefusal =
    /// What this kernel knows about why it cannot answer. The client supplies
    /// its own half -- which entry point, which descriptor, and how a caller
    /// could have come by such a socket.
    let describe (refusal : GetSockNameRefusal) : string =
        match refusal with
        | GetSockNameRefusal.Buffer refusal -> BufferRefusal.describe refusal
        | GetSockNameRefusal.UnmodelledDomain (socket, domain) ->
            $"the descriptor is socket %O{socket}, whose domain is %O{domain}. This kernel models a socket address only for IPv4, and for an IPv6 stream socket talking IPv4 through v4-mapped addresses; a Unix-domain socket's is a *path* in the filesystem rather than a transport endpoint, so there is nothing to truncate or widen into an answer."
        | GetSockNameRefusal.UnmodelledInet6Kind (socket, kind) ->
            $"the descriptor is socket %O{socket}, an IPv6 %O{kind} socket. This kernel models an IPv6 socket's address only for a stream socket talking IPv4 through v4-mapped addresses."

    /// Which exception a public entry point raises this refusal as.
    let kind (refusal : GetSockNameRefusal) : RefusalKind =
        match refusal with
        | GetSockNameRefusal.Buffer refusal -> BufferRefusal.kind refusal
        | GetSockNameRefusal.UnmodelledDomain _ -> RefusalKind.Unmodelled
        | GetSockNameRefusal.UnmodelledInet6Kind _ -> RefusalKind.Unmodelled

/// Why this kernel will not answer a `setsockopt(2)` or a `getsockopt(2)`.
[<RequireQualifiedAccess>]
type internal SocketOptionRefusal =
    /// The `level` and `optionName` name an option this kernel does not model,
    /// in the simulated platform's numbering.
    ///
    /// Not `ENOPROTOOPT`, which is a real kernel's answer for an option *it*
    /// does not know. These are options a real kernel does know, or numbers this
    /// library has not measured a real kernel's answer for.
    | UnmodelledOption of socket : SocketId * level : int * optionName : int
    /// A `setsockopt` of an option that only `getsockopt` has. Both flavours
    /// answer `ENOPROTOOPT` (measured, `docs/probes/socket-type`), but where that
    /// comes among the call's other checks has not been.
    | SetOfFixedOption of socket : SocketId * level : int * optionName : int
    /// A buffer the call reaches has no answer at the step it is reached.
    | Buffer of BufferRefusal
    /// A Linux `SO_LINGER` set turning lingering on with a negative `l_linger`.
    ///
    /// Linux reads `l_linger` as unsigned, so a negative one is more than its
    /// largest timeout, and it stores that largest timeout instead. What
    /// `getsockopt` then reads back is that timeout divided by the kernel's
    /// tick rate (`CONFIG_HZ`) and cut to an `int`, and the tick rate is a fact
    /// of the kernel's build that this library does not model.
    | NegativeLingerTime of socket : SocketId * seconds : int
    /// A `SO_RCVTIMEO` or `SO_SNDTIMEO` set to a timeout this library cannot hold: more than
    /// an `int64` of nanoseconds, or, under Linux, a negative one, or one
    /// that is not a whole number of milliseconds.
    ///
    /// Linux rounds a timeout up to its tick (`CONFIG_HZ`), a fact of the
    /// kernel's build that this library does not model. No tick in common use
    /// is shorter than a millisecond, and one of a millisecond leaves a whole
    /// number of them as it is.
    | UnmodelledTimeout of socket : SocketId * seconds : int64 * microseconds : int64
    /// A Linux `getsockopt` of a timeout that is not a whole number of
    /// seconds. What it reads back is the timeout rounded up to the kernel's
    /// tick, so depends on the tick unless it is a whole number of seconds.
    | TimeoutReadBack of socket : SocketId * microseconds : int64
    /// A Linux `SO_REUSEADDR` set changing the flag of a connected TCP socket
    /// whose end is in `TIME_WAIT`: its FIN, made before the peer's had
    /// arrived, has arrived, and so has the peer's.
    ///
    /// Linux copies the flag into the end's `TIME_WAIT` record as the end
    /// enters it, and judges a bind of the endpoint by that copy, whether the
    /// socket stays open or closes; a later change does not reach it
    /// (measured, `bind-late-reuse.c` in
    /// docs/plans/2026-10-08-tcp-shutdown-linger). This kernel judges such an
    /// end by the socket's flag, which agrees only while it has not changed.
    /// An explicitly bound Linux socket in `TIME_WAIT` leaves both the socket
    /// and its `TIME_WAIT` record holding the port, and with this refusal
    /// their flags agree; that is inferred from Linux's source, not measured.
    | LinuxReuseAddressInTimeWait of socket : SocketId
    /// A Linux `IPV6_V6ONLY` set turning on a dual-mode socket whose refused
    /// connect gave back a port no `bind(2)` chose.
    ///
    /// Linux takes it (measured, `docs/probes/v6only-after-refusal`), and the
    /// socket it leaves is IPv6-only while it still reports, and keeps the
    /// address of, the v4-mapped binding its connect resolved. This kernel
    /// keeps an IPv6-only socket's binding only for an address it could bind,
    /// so it cannot represent that socket.
    | Ipv6OnlyOnGivenBackPort of socket : SocketId

[<RequireQualifiedAccess>]
module internal SocketOptionRefusal =
    /// What this kernel knows about why it cannot answer. The client supplies
    /// its own half -- which entry point asked, and which argument.
    let describe (refusal : SocketOptionRefusal) : string =
        match refusal with
        | SocketOptionRefusal.Buffer refusal -> BufferRefusal.describe refusal
        | SocketOptionRefusal.UnmodelledOption (socket, level, optionName) ->
            $"socket %O{socket} was asked about option %d{optionName} at level %d{level}. This kernel models SO_REUSEADDR, SO_RCVTIMEO, SO_SNDTIMEO, SO_LINGER (and Darwin's SO_LINGER_SEC) at SOL_SOCKET, TCP_NODELAY at IPPROTO_TCP, IPV6_V6ONLY at IPPROTO_IPV6 and, on an IPv4 UDP socket, IP_PKTINFO at IPPROTO_IP for setsockopt(2) and getsockopt(2), and SO_ERROR, SO_TYPE, SO_ACCEPTCONN and Linux's SO_DOMAIN and SO_PROTOCOL at SOL_SOCKET for getsockopt(2) alone. A real kernel either knows this option, in which case its value is socket state nothing here holds, or answers an errno nobody has measured for it; ENOPROTOOPT would be a guess either way. Model the option before asking for it."
        | SocketOptionRefusal.SetOfFixedOption (socket, level, optionName) ->
            $"socket %O{socket} was asked to set option %d{optionName} at level %d{level}, which states a fact about the socket that nothing changes. A real kernel answers ENOPROTOOPT, but this library has not measured whether it does so before or after it looks at the option's value and length, so it cannot say which failure a call with several has."
        | SocketOptionRefusal.LinuxReuseAddressInTimeWait socket ->
            $"socket %O{socket} is one end of a TCP connection in TIME_WAIT, and the call would change its SO_REUSEADDR. Measured on Linux, a bind of the endpoint is judged by the flag the end had when it entered TIME_WAIT, whether the socket stays open or closes, and a later change does not reach it. This kernel does not keep that copy: it judges the end by the socket's flag, which agrees only while the flag is unchanged."
        | SocketOptionRefusal.Ipv6OnlyOnGivenBackPort socket ->
            $"socket %O{socket} is a dual-mode IPv6 socket whose refused connect gave back a port no bind(2) chose, and the call would set IPV6_V6ONLY. Linux takes it (measured), leaving an IPv6-only socket that still holds the v4-mapped address its connect resolved, which this kernel cannot represent."
        | SocketOptionRefusal.NegativeLingerTime (socket, seconds) ->
            $"socket %O{socket} was asked to linger for %d{seconds} seconds. Linux reads l_linger as unsigned and stores its largest timeout for this, and what getsockopt(2) then reads back is that timeout over the kernel's tick rate, CONFIG_HZ, which this library does not model."
        | SocketOptionRefusal.UnmodelledTimeout (socket, seconds, microseconds) ->
            $"socket %O{socket} was asked to give a sleeping call a timeout of %d{seconds} seconds and %d{microseconds} microseconds. This library holds a timeout of at most Int64.MaxValue nanoseconds. Linux rounds one up to its tick, CONFIG_HZ, which this library does not model, so there it holds only whole milliseconds, which a tick of a millisecond leaves alone; nor does it model a Linux socket given a negative timeout, which never waits."
        | SocketOptionRefusal.TimeoutReadBack (socket, microseconds) ->
            $"socket %O{socket} has a timeout of %d{microseconds} microseconds, and Linux reads back a timeout rounded up to its tick, CONFIG_HZ, which this library does not model. Only a whole number of seconds reads back the same whatever the tick."

    /// Which exception a public entry point raises this refusal as.
    let kind (refusal : SocketOptionRefusal) : RefusalKind =
        match refusal with
        | SocketOptionRefusal.UnmodelledOption _ -> RefusalKind.Unmodelled
        | SocketOptionRefusal.SetOfFixedOption _ -> RefusalKind.Unmodelled
        | SocketOptionRefusal.Buffer refusal -> BufferRefusal.kind refusal
        | SocketOptionRefusal.NegativeLingerTime _ -> RefusalKind.Unmodelled
        | SocketOptionRefusal.UnmodelledTimeout _ -> RefusalKind.Unmodelled
        | SocketOptionRefusal.TimeoutReadBack _ -> RefusalKind.Unmodelled
        | SocketOptionRefusal.LinuxReuseAddressInTimeWait _ -> RefusalKind.Unmodelled
        | SocketOptionRefusal.Ipv6OnlyOnGivenBackPort _ -> RefusalKind.Unmodelled

/// What Darwin's `proc_pidfdinfo(PROC_PIDFDSOCKETINFO)` says a socket is: four
/// fields of its `struct socket_info`, in Darwin's own numbering.
///
/// The structure has many others, which this library does not state. A client
/// refuses a process that reads one, rather than leave it zero.
type ProcSocketInfo =
    {
        /// `soi_family`: `AF_INET`, `AF_INET6` or `AF_UNIX`.
        SoiFamily : int
        /// `soi_type`: `SOCK_STREAM` or `SOCK_DGRAM`.
        SoiType : int
        /// `soi_protocol`: `IPPROTO_TCP` or `IPPROTO_UDP`, whatever protocol
        /// `socket(2)` was given, and 0 for an `AF_UNIX` socket.
        SoiProtocol : int
        /// `soi_options`: `SO_ACCEPTCONN` if the socket is listening, with
        /// `SO_REUSEADDR` and `SO_LINGER` if those are set.
        SoiOptions : int
    }

/// What Darwin's `proc_pidfdinfo(PROC_PIDFDSOCKETINFO)` answers.
[<RequireQualifiedAccess>]
type ProcSocketInfoAnswer =
    /// The client stores the structure into the process's buffer, and the
    /// process's call returns the structure's size.
    | Reported of info : ProcSocketInfo
    /// The process's call returns 0 with errno set to `error`, and the client
    /// writes nothing.
    | Failed of error : UnixError

/// Why this kernel will not answer a `proc_pidfdinfo`.
[<RequireQualifiedAccess>]
type internal ProcSocketInfoRefusal =
    /// This flavour has no such call: only Darwin does.
    | NoSuchCall of flavour : SimulatedUnixFlavour

[<RequireQualifiedAccess>]
module internal ProcSocketInfoRefusal =
    /// What this kernel knows about why it will not answer. A client adds which
    /// entry point asked.
    let describe (refusal : ProcSocketInfoRefusal) : string =
        match refusal with
        | ProcSocketInfoRefusal.NoSuchCall flavour ->
            $"%O{flavour} has no proc_pidfdinfo; it is Darwin's. Linux answers getsockopt(2) for a socket's SO_DOMAIN, SO_TYPE, SO_PROTOCOL and SO_ACCEPTCONN."

    /// Which exception a public entry point raises this refusal as.
    let kind (refusal : ProcSocketInfoRefusal) : RefusalKind =
        match refusal with
        | ProcSocketInfoRefusal.NoSuchCall _ -> RefusalKind.NotOnPlatform

/// Whether a `setsockopt(2)` reaches the point at which the kernel copies the
/// option's value in, as `UnixSocket.tryAdmitSetSockOpt` answers it: the step
/// before the copy that `UnixSocket.setsockopt` turns into a `CallProgress`.
/// The counterpart of `SockaddrCopyAdmission`.
[<RequireQualifiedAccess>]
type internal SetSockOptAdmission =
    /// Answered without the value's contents deciding anything: unread, or for
    /// Linux's `SO_LINGER` with a length from 4 to 7, and its `SO_RCVTIMEO`
    /// and `SO_SNDTIMEO` with one from 4 to 15, an `int` read and then ignored. Always a failure, for the same reason
    /// `SockaddrCopyAdmission.Answered` is.
    | Answered of error : UnixError
    /// The copy is reached: it takes exactly `length` bytes from the start of
    /// the caller's value buffer, whatever length the caller declared. They are
    /// a C `int`, for `SO_LINGER` a `struct linger` of two, or for a timeout
    /// a `struct timeval`, in the simulated machine's byte order
    /// (`SimulatedUnixPlatform.encodeCInt`); but for Linux's `IP_PKTINFO` with a
    /// length from 1 to 3, one byte, which is the value.
    | Transfer of length : int
    /// The call goes on without reading the value buffer at all: Linux's
    /// `IPV6_V6ONLY` through a null pointer, and its `IP_PKTINFO` with a length
    /// of 0, each of which it takes as 0 (measured). Pass no value.
    | NoCopy

/// What a `setsockopt(2)` answered.
[<RequireQualifiedAccess>]
type SetSockOptAnswer =
    /// The option now holds the value the caller asked for.
    | Set
    /// The call failed with this errno, and the option keeps the value it had.
    | Failed of error : UnixError

/// Whether a `getsockopt(2)` reaches the point at which the kernel reads the
/// caller's length cell, as `UnixSocket.tryAdmitGetSockOpt` answers it: the
/// step before the copy that `UnixSocket.getsockopt` turns into a
/// `CallProgress`.
[<RequireQualifiedAccess>]
type internal GetSockOptAdmission =
    /// Answered without the length cell being read at all. Always a failure.
    | Answered of error : UnixError
    /// The kernel reads the caller's length cell: a `socklen_t`, four bytes in
    /// the simulated machine's byte order. Pass what it holds.
    | ReadLength
    /// The kernel reads the option without ever reading the caller's length
    /// cell, then writes a length of 0 back to it. Pass no length. Darwin's
    /// answer for a null value buffer.
    | SkipLength

/// The two stores of a `getsockopt(2)` that succeeded, in the order the kernel
/// makes them: `copiedOut` at the start of the process's value buffer, and
/// its length, `copiedOut.Length` as a `socklen_t`, in the process's length
/// cell. The client makes them in this order, so that where the value buffer
/// and the cell overlap, the bytes they share end as the kernel leaves them.
///
/// `copiedOut` is the start of the option's value, cut to the length that the
/// process declared. The value is a C `int`, for `SO_LINGER` a
/// `struct linger`, or for a timeout a `struct timeval`, in the simulated
/// machine's byte order. When `copiedOut`
/// is empty, the value buffer stays as it was, the length stored is 0, and
/// the order makes no difference.
[<RequireQualifiedAccess ; NoComparison>]
type GetSockOptStores =
    // Measured on Linux 6.12.111, 6.17.13 and 6.18.5 and Darwin 27.2.0
    // (docs/probes/overlapping-output-order): Darwin stores the value first
    // for every option; Linux stores the value first for SO_REUSEADDR,
    // SO_ERROR and SO_LINGER, and the length first for TCP_NODELAY,
    // TCP_FASTOPEN (docs/probes/socket-extras), IP_PKTINFO
    // (docs/probes/packet-info) and IPV6_V6ONLY.
    /// The kernel stores the value, then the length, so the length wins the
    /// bytes the two share.
    | ValueThenLength of copiedOut : ImmutableArray<byte>
    /// The kernel stores the length, then the value, so the value wins the
    /// bytes the two share.
    | LengthThenValue of copiedOut : ImmutableArray<byte>

/// What a `getsockopt(2)` answered.
[<RequireQualifiedAccess ; NoComparison>]
type GetSockOptAnswer =
    /// The process's call returns 0. This library has stored nothing: the
    /// client makes `stores`, in their order (see "What every client does" in
    /// the README).
    | Reported of stores : GetSockOptStores
    /// The process's call returns -1 and sets errno to `error`. The value
    /// buffer stays as it was.
    ///
    /// When `lengthOverwritten` is `Some`, the kernel stored that length in the
    /// process's length cell before its store of the value faulted, and the
    /// client stores it there even though the call failed. Only an option
    /// whose successful call answers `GetSockOptStores.LengthThenValue` does
    /// this.
    ///
    /// A call that fails while copying out has still read the option. For
    /// `SO_ERROR`, that read takes the pending error: see
    /// `UnixSocket.getsockopt`.
    | Failed of error : UnixError * lengthOverwritten : uint32 option

/// Why this library will not answer a `socket(2)`.
///
/// Distinct from an errno: each case is a request whose real answer depends on
/// something this library does not model, or that names a socket it does not
/// model. Each carries the caller's arguments as they were passed.
[<RequireQualifiedAccess>]
type internal SocketRefusal =
    /// A descriptor the call would make lies at or above the bound this kernel
    /// assumes the process's `RLIMIT_NOFILE` reaches.
    | DescriptorLimit of DescriptorLimitRefusal
    /// A protocol family other than `AF_UNIX`, `AF_INET` and `AF_INET6` that
    /// the simulated kernel has, or on Linux may have depending on how it was
    /// built. This library models no socket in it.
    | UnmodelledDomain of domain : int
    /// `SOCK_RAW` in an internet domain, or Linux's `SOCK_PACKET` under
    /// `AF_INET`, which asks for a packet socket. This library models no raw
    /// socket, and which of them a real kernel creates depends on the caller's
    /// privilege.
    | RawSocket of domain : int * socketType : int * protocol : int
    /// An ICMP datagram socket: `IPPROTO_ICMP` under `AF_INET`, or
    /// `IPPROTO_ICMPV6` under `AF_INET6`. This library does not model one.
    ///
    /// Darwin creates one for any caller, and Linux only for a caller whose
    /// group the system's `net.ipv4.ping_group_range` setting admits.
    | IcmpDatagram of domain : int * protocol : int
    /// On Linux, a request whose answer depends on which protocols the kernel
    /// was built with or has modules for: SCTP, MPTCP, SMC, L2TP and UDP-Lite.
    /// Depending on that, a real kernel creates a socket this library does not
    /// model, or refuses with one errno or another.
    | BuildDependentProtocol of domain : int * socketType : int * protocol : int

[<RequireQualifiedAccess>]
module internal SocketRefusal =
    /// What this kernel knows about why it cannot answer, for a client composing
    /// a diagnostic.
    let describe (refusal : SocketRefusal) : string =
        match refusal with
        | SocketRefusal.DescriptorLimit refusal -> DescriptorLimitRefusal.describe refusal
        | SocketRefusal.UnmodelledDomain domain ->
            $"domain %d{domain} names a protocol family other than AF_UNIX, AF_INET and AF_INET6, which the simulated kernel has (or, on Linux, may have, depending on how it was built). This kernel models no socket in it."
        | SocketRefusal.RawSocket (domain, socketType, protocol) ->
            $"domain %d{domain}, type 0x%x{socketType}, protocol %d{protocol} asks for a raw or packet socket. This kernel models none, and which of them a real kernel creates depends on the caller's privilege, which this kernel does not model either."
        | SocketRefusal.IcmpDatagram (domain, protocol) ->
            $"domain %d{domain}, protocol %d{protocol} asks for an ICMP datagram socket, which this kernel does not model. Darwin creates one for any caller; Linux creates one only for a group its net.ipv4.ping_group_range setting admits."
        | SocketRefusal.BuildDependentProtocol (domain, socketType, protocol) ->
            $"domain %d{domain}, type 0x%x{socketType}, protocol %d{protocol}: what Linux answers depends on which protocols the kernel was built with or has modules for (SCTP, MPTCP, SMC, L2TP, UDP-Lite), and this kernel models none of them."

    /// Which exception a public entry point raises this refusal as.
    let kind (refusal : SocketRefusal) : RefusalKind =
        match refusal with
        | SocketRefusal.DescriptorLimit _ -> RefusalKind.Unmodelled
        | SocketRefusal.UnmodelledDomain _ -> RefusalKind.Unmodelled
        | SocketRefusal.RawSocket _ -> RefusalKind.Unmodelled
        | SocketRefusal.IcmpDatagram _ -> RefusalKind.Unmodelled
        | SocketRefusal.BuildDependentProtocol _ -> RefusalKind.Unmodelled

/// What `socket(2)` decided, before any allocation.
[<RequireQualifiedAccess>]
type private SocketDecoding =
    | Creates of domain : SocketDomain * kind : SocketKind * protocol : SocketProtocol * nonBlocking : bool
    | Fails of UnixError
    | Refused of SocketRefusal

/// What the copy-in of a `struct sockaddr` does, judged before anyone needs its
/// bytes.
[<RequireQualifiedAccess>]
type private SockaddrCopyStep =
    /// The length or the copy has an errno of its own.
    | Answered of error : UnixError
    /// The copy has no answer for this buffer.
    | Refused of BufferRefusal
    /// The copy takes `length` bytes without fault. `bytesAvailable` is whether
    /// the caller can produce them.
    | Copies of length : int * bytesAvailable : bool

/// What a Darwin protocol switch entry does when `socket(2)` selects it.
[<RequireQualifiedAccess>]
type private DarwinAttach =
    | Creates of SocketKind
    | Raw
    | IcmpDatagram
    | NotSupported

/// A `bind(2)` that has stopped at the point where the kernel copies the
/// process's `struct sockaddr` in. `UnixSocket.bind` answers one.
///
/// To finish the call, the client reads the bytes that
/// `PausedBind.copyRange` names from the process's address buffer, and passes
/// them to `UnixSocket.bindWithAddress`.
///
/// This value holds the whole system as it stood when the call stopped, and
/// `bindWithAddress` answers a system built from that one. So the client
/// resumes the call before it does anything else to the system: anything done
/// in between is lost (see "What every client does" in the README).
[<NoEquality ; NoComparison>]
type PausedBind<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality> =
    private
        {
            Fd : int
            Address : UserBuffer<'Address>
            DeclaredLength : uint32
            Range : CopyRange
            /// The system the call was made in: everything a `bind` does before
            /// the copy is a question.
            System : ProcessView<'Thread, 'Handler, 'Address>
        }

[<RequireQualifiedAccess>]
module PausedBind =
    /// Which bytes of the process's address buffer the kernel copies, and so
    /// which bytes `UnixSocket.bindWithAddress` takes: the first
    /// `declaredLength` bytes, since the kernel copies the whole declared
    /// length before it looks at any field. Never empty: a `bind` that copies
    /// nothing answers without stopping.
    let copyRange<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (paused : PausedBind<'Thread, 'Handler, 'Address>)
        : CopyRange
        =
        paused.Range

/// A `setsockopt(2)` that has stopped at the point where the kernel copies the
/// option's value in. `UnixSocket.setsockopt` answers one.
///
/// To finish the call, the client reads the bytes that
/// `PausedSetSockOpt.copyRange` names from the process's value buffer, and
/// passes them to `UnixSocket.setsockoptWithValue`.
///
/// This value holds the whole system as it stood when the call stopped, and
/// `setsockoptWithValue` answers a system built from that one. So the client
/// resumes the call before it does anything else to the system: anything done
/// in between is lost (see "What every client does" in the README).
[<NoEquality ; NoComparison>]
type PausedSetSockOpt<'Thread, 'Handler, 'Address
    when 'Thread : comparison and 'Handler : equality and 'Address : equality> =
    private
        {
            Fd : int
            Level : int
            OptionName : int
            Value : UserBuffer<'Address>
            OptionLength : uint32
            Range : CopyRange
            /// The system the call was made in: everything a `setsockopt` does
            /// before the copy is a question.
            System : ProcessView<'Thread, 'Handler, 'Address>
        }

[<RequireQualifiedAccess>]
module PausedSetSockOpt =
    /// Which bytes of the process's value buffer the kernel copies, and so
    /// which bytes `UnixSocket.setsockoptWithValue` takes. They start at the
    /// beginning of the buffer and are the size of the option's value,
    /// whatever length the process declared: a C `int`, for `SO_LINGER` a
    /// `struct linger` of two `int`s, or for a timeout a `struct timeval`,
    /// in the simulated machine's byte order
    /// (`SimulatedUnixPlatform.encodeCInt`). But of a Linux `IP_PKTINFO`
    /// declared shorter than an `int` it is the first byte alone, which is then
    /// the value.
    let copyRange<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (paused : PausedSetSockOpt<'Thread, 'Handler, 'Address>)
        : CopyRange
        =
        paused.Range

/// A `getsockopt(2)` that has stopped at the point where the kernel reads the
/// process's length cell. `UnixSocket.getsockopt` answers one.
///
/// To finish the call, the client reads the cell, a `socklen_t` of four bytes
/// in the simulated machine's byte order, from the process's memory, and
/// passes its value to `UnixSocket.getsockoptWithLength`.
///
/// This value holds the whole system as it stood when the call stopped, and
/// `getsockoptWithLength` answers a system built from that one. So the client
/// resumes the call before it does anything else to the system: anything done
/// in between is lost (see "What every client does" in the README).
[<NoEquality ; NoComparison>]
type PausedGetSockOpt<'Thread, 'Handler, 'Address
    when 'Thread : comparison and 'Handler : equality and 'Address : equality> =
    private
        {
            Fd : int
            Level : int
            OptionName : int
            Value : UserBuffer<'Address>
            Length : UserBuffer<'Address>
            /// The system the call was made in: everything a `getsockopt` does
            /// before reading the cell is a question.
            System : ProcessView<'Thread, 'Handler, 'Address>
        }

[<RequireQualifiedAccess>]
module UnixSocket =

    /// What the copy-in of `declaredLength` bytes of a `struct sockaddr_in`
    /// from `destination` does, on `platform`. Knows nothing of the descriptor,
    /// as the kernels' copy helpers do not.
    let private sockaddrCopyStep
        (platform : SimulatedUnixPlatform)
        (destination : UserBuffer<'Address>)
        (declaredLength : uint32)
        : SockaddrCopyStep
        =
        let exactSize = SimulatedUnixPlatform.internetSocketAddressSize

        // The oversized-length rejection happens in the copy helper before any
        // byte moves, so it precedes every buffer answer below.
        match SimulatedUnixPlatform.bindAddressLength platform exactSize declaredLength with
        | BindLengthVerdict.RejectedBeforeCopy error -> SockaddrCopyStep.Answered error
        | BindLengthVerdict.Accepted
        | BindLengthVerdict.Invalid ->

        // Past that verdict the length is at most 255 on either flavour.
        let length = int declaredLength
        let familyField = SimulatedUnixPlatform.sockaddrFamilyField platform
        let reachesFamily = SockaddrFamilyField.reachedBy familyField length

        // Whether the kernel touches the caller's buffer at all. Linux's
        // `move_addr_to_kernel` copies at any positive length; Darwin's
        // `getsockaddr` reads nothing at a length that does not reach
        // `sa_family`, which is why a stray pointer is answerable there and not
        // here.
        let copies =
            length > 0
            && match SimulatedUnixPlatform.flavour platform with
               | SimulatedUnixFlavour.Linux -> true
               | SimulatedUnixFlavour.Darwin -> reachesFamily

        if not copies then
            SockaddrCopyStep.Copies (0, true)
        else

        match destination with
        | UserBuffer.Unmapped _ -> SockaddrCopyStep.Answered UnixError.EFAULT
        | UserBuffer.Addressless -> SockaddrCopyStep.Refused BufferRefusal.AddresslessAtTransfer
        | UserBuffer.Opaque -> SockaddrCopyStep.Copies (length, false)
        | UserBuffer.Mapped _ -> SockaddrCopyStep.Copies (length, true)

    /// The screen every sockaddr-taking call makes of the socket it has found,
    /// for a sockaddr declared `declaredLength` bytes long: this kernel reads a
    /// sockaddr for an IPv4 socket, and for an IPv6 stream socket at a length
    /// it has an answer for.
    let internal screenSockaddrSocket
        (platform : SimulatedUnixPlatform)
        (socketId : SocketId)
        (socket : SocketDescription)
        (declaredLength : uint32)
        : Result<unit, SockaddrCopyRefusal>
        =
        match socket.Domain with
        | SocketDomain.Unix -> Error (SockaddrCopyRefusal.UnmodelledDomain (socketId, socket.Domain))
        | SocketDomain.Inet -> Ok ()
        | SocketDomain.Inet6 ->

        match socket.Kind with
        | SocketKind.Datagram
        | SocketKind.SeqPacket -> Error (SockaddrCopyRefusal.UnmodelledInet6Kind (socketId, socket.Kind))
        | SocketKind.Stream ->

        match
            SimulatedUnixPlatform.flavour platform,
            SimulatedUnixPlatform.internetV6AddressLength platform declaredLength
        with
        | SimulatedUnixFlavour.Darwin, BindLengthVerdict.Invalid ->
            Error (SockaddrCopyRefusal.DarwinShortInet6Sockaddr (socketId, declaredLength))
        | _ -> Ok ()

    /// Everything `bind(2)` or `connect(2)` decides before the kernel copies the
    /// caller's sockaddr in: the step before the copy that `bind` and
    /// `UnixConnection.connect` answer as a `CallProgress`. Changes nothing.
    let internal tryAdmitSockaddrCopy<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (syscall : SockaddrCopySyscall)
        (fd : int)
        (destination : UserBuffer<'Address>)
        (declaredLength : uint32)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<SockaddrCopyAdmission, SockaddrCopyRefusal>
        =
        let answered (error : UnixError) : Result<SockaddrCopyAdmission, SockaddrCopyRefusal> =
            Ok (SockaddrCopyAdmission.Answered error)

        let platform = system.Machine.UnixPlatform
        let copy = lazy (sockaddrCopyStep platform destination declaredLength)

        // Measured (`socket-address-length.c`): Linux's `connect` copies the
        // sockaddr in straight after it has looked the descriptor up, before it
        // asks whether it names a socket, so on a pipe, a file or an epoll
        // descriptor the length's EINVAL and the copy's EFAULT come before
        // ENOTSOCK -- and before anything about a socket's domain. Its `bind`,
        // and Darwin's `bind` and `connect`, answer ENOTSOCK at every length.
        let copiesBeforeTheSocket =
            syscall = SockaddrCopySyscall.Connect
            && SimulatedUnixPlatform.flavour platform = SimulatedUnixFlavour.Linux

        // An errno or a refusal the copy has of its own, for a call that judges
        // the copy here.
        let copyFailure () : Result<SockaddrCopyAdmission, SockaddrCopyRefusal> option =
            match copy.Force () with
            | SockaddrCopyStep.Answered error -> Some (answered error)
            | SockaddrCopyStep.Refused refusal -> Some (Error (SockaddrCopyRefusal.Buffer refusal))
            | SockaddrCopyStep.Copies _ -> None

        // The descriptor is looked up first: measured on both flavours, a closed
        // descriptor answers EBADF at every length and through every buffer.
        match FileDescriptorRegistry.tryFind fd (UnixSystemState.fileDescriptors system) with
        | None -> answered (UnixError.EBADF)
        | Some description ->

        match (if copiesBeforeTheSocket then copyFailure () else None) with
        | Some failure -> failure
        | None ->

        match description.Target with
        | OpenFileTarget.File _
        | OpenFileTarget.Directory _
        | OpenFileTarget.CharacterDevice _
        | OpenFileTarget.Fifo _
        | OpenFileTarget.Inotify _
        | OpenFileTarget.Pipe _
        | OpenFileTarget.Kqueue _
        | OpenFileTarget.Epoll _ -> answered (UnixError.ENOTSOCK)
        | OpenFileTarget.Socket socketId ->

        match
            screenSockaddrSocket platform socketId (UnixMachineState.socket socketId system.Machine) declaredLength
        with
        | Error refusal -> Error refusal
        | Ok () ->

        match copy.Force () with
        | SockaddrCopyStep.Answered error -> answered error
        | SockaddrCopyStep.Refused refusal -> Error (SockaddrCopyRefusal.Buffer refusal)
        | SockaddrCopyStep.Copies (length, false) when length > 0 ->
            Error (SockaddrCopyRefusal.Buffer BufferRefusal.OpaqueAtTransfer)
        | SockaddrCopyStep.Copies (length, _) -> Ok (SockaddrCopyAdmission.Transfer length)

    /// How many bytes the copy-in of a `struct sockaddr` declared `declaredLength`
    /// long takes from real storage on `platform`: what `tryAdmitSockaddrCopy`
    /// answers `Transfer` with for a mapped buffer, or 0 where the length is
    /// rejected before anything is copied.
    let internal mappedCopyLength (platform : SimulatedUnixPlatform) (declaredLength : uint32) : int =
        match sockaddrCopyStep platform (UserBuffer.Mapped ()) declaredLength with
        | SockaddrCopyStep.Copies (length, _) -> length
        | SockaddrCopyStep.Answered _ -> 0
        | SockaddrCopyStep.Refused refusal ->
            failwith
                $"UnixSocket.mappedCopyLength: a copy from real storage was refused (%O{refusal}), which only a buffer naming no storage can be (this is a bug in this library)."

    // `<sys/socket.h>` and `<netinet/in.h>`: these numbers are the same on both
    // flavours. `AF_INET6` is not, and is `SimulatedUnixPlatform`'s.
    [<Literal>]
    let private AfUnspec = 0

    [<Literal>]
    let private AfUnix = 1

    [<Literal>]
    let private SockStream = 1

    [<Literal>]
    let private SockDgram = 2

    [<Literal>]
    let private SockRaw = 3

    [<Literal>]
    let private SockSeqPacket = 5

    [<Literal>]
    let private IpProtoIcmp = 1

    [<Literal>]
    let private IpProtoTcp = 6

    [<Literal>]
    let private IpProtoUdp = 17

    [<Literal>]
    let private IpProtoIcmpV6 = 58

    /// The condition a protocol number names, for a socket whose selection has
    /// already accepted that number.
    let private requestedProtocol (protocol : int) : SocketProtocol =
        match protocol with
        | IpProtoTcp -> SocketProtocol.Tcp
        | IpProtoUdp -> SocketProtocol.Udp
        | _ -> SocketProtocol.Default

    // Linux's rules are `__sys_socket`, `__sock_create`, `unix_create` and
    // `inet_create`/`inet6_create`, none of which is architecture-specific, and
    // every answer below was measured on Linux 6.18.5 aarch64 at euid 1000 and
    // again as root, by
    // `docs/plans/2026-08-23-posix-kernel-extraction/socket-arguments.c`, over
    // every domain in [-2, 63] and a few beyond, every type in [0, 15] with and
    // without flag bits, and every protocol in [-2, 300] and a few beyond. (An
    // x86-64 build of the probe under Rosetta answered identically, but that is
    // the same aarch64 kernel behind an x86-64 ABI.) The sweep is checked in,
    // and `TestSocketSyscall` holds this function to it;
    // `TestSocketSyscallAgainstHost` repeats the answered calls on whatever
    // kernel runs the suite, which in CI is x86-64.

    /// Linux's `SOCK_NONBLOCK` and `SOCK_CLOEXEC`, which are `O_NONBLOCK` and
    /// `O_CLOEXEC`: `asm-generic/fcntl.h`'s values, which x86-64 and aarch64
    /// both use. Measured on aarch64 only.
    [<Literal>]
    let private LinuxSockNonBlock = OpenFlagNumbering.LinuxNonBlock

    [<Literal>]
    let private LinuxSockCloExec = OpenFlagNumbering.LinuxCloseOnExec

    /// `SOCK_TYPE_MASK`: the bits of the type word that name a type rather than
    /// a flag.
    [<Literal>]
    let private LinuxSockTypeMask = 0xf

    /// `SOCK_PACKET`, the obsolete way to ask `AF_INET` for a packet socket.
    [<Literal>]
    let private LinuxSockPacket = 10

    /// `SOCK_MAX`: one past `SOCK_PACKET`.
    [<Literal>]
    let private LinuxSockMax = 11

    /// `AF_MAX`, which is `NPROTO`: one past the highest family number Linux
    /// has assigned.
    [<Literal>]
    let private LinuxAfMax = 46

    /// `IPPROTO_MAX`: one past `IPPROTO_MPTCP`.
    [<Literal>]
    let private LinuxIpProtoMax = 263

    let private decodeLinux
        (platform : SimulatedUnixPlatform)
        (domain : int)
        (socketType : int)
        (protocol : int)
        : SocketDecoding
        =
        let flags = socketType &&& ~~~LinuxSockTypeMask
        let baseType = socketType &&& LinuxSockTypeMask
        let nonBlocking = flags &&& LinuxSockNonBlock <> 0
        let inet6 = SimulatedUnixPlatform.internetV6AddressFamily platform

        let internet (icmp : int) : SocketDecoding =
            if protocol < 0 || protocol >= LinuxIpProtoMax then
                SocketDecoding.Fails UnixError.EINVAL
            else

            let shape (kind : SocketKind) : SocketDecoding =
                let domain =
                    if domain = SimulatedUnixPlatform.internetAddressFamily then
                        SocketDomain.Inet
                    else
                        SocketDomain.Inet6

                SocketDecoding.Creates (domain, kind, requestedProtocol protocol, nonBlocking)

            let buildDependent () : SocketDecoding =
                SocketDecoding.Refused (SocketRefusal.BuildDependentProtocol (domain, socketType, protocol))

            // The protocols a type's switch holds, each tried in turn, with 0
            // taking the type's first. Absent protocols are EPROTONOSUPPORT, and
            // a type with no protocols at all is ESOCKTNOSUPPORT. Beside the ones
            // modelled, a kernel may register SCTP (132, stream and seqpacket),
            // SMC (256) and MPTCP (262) for streams, and L2TP (115) and UDP-Lite
            // (136) for datagrams, depending on how it was built.
            match baseType with
            | SockStream ->
                match protocol with
                | 0
                | IpProtoTcp -> shape SocketKind.Stream
                | 132
                | 256
                | 262 -> buildDependent ()
                | _ -> SocketDecoding.Fails UnixError.EPROTONOSUPPORT
            | SockDgram ->
                match protocol with
                | 0
                | IpProtoUdp -> shape SocketKind.Datagram
                | _ when protocol = icmp -> SocketDecoding.Refused (SocketRefusal.IcmpDatagram (domain, protocol))
                | 115
                | 136 -> buildDependent ()
                | _ -> SocketDecoding.Fails UnixError.EPROTONOSUPPORT
            | SockRaw ->
                // The raw switch entry matches any protocol but 0, and only
                // then is the caller's privilege checked.
                if protocol = 0 then
                    SocketDecoding.Fails UnixError.EPROTONOSUPPORT
                else
                    SocketDecoding.Refused (SocketRefusal.RawSocket (domain, socketType, protocol))
            // SCTP is the only protocol a seqpacket switch ever holds, so
            // whether it is there decides every answer: a socket for 0 or 132,
            // and EPROTONOSUPPORT against ESOCKTNOSUPPORT for the rest.
            | SockSeqPacket -> buildDependent ()
            | _ -> SocketDecoding.Fails UnixError.ESOCKTNOSUPPORT

        if flags &&& ~~~(LinuxSockNonBlock ||| LinuxSockCloExec) <> 0 then
            SocketDecoding.Fails UnixError.EINVAL
        elif domain < 0 || domain >= LinuxAfMax then
            SocketDecoding.Fails UnixError.EAFNOSUPPORT
        elif baseType >= LinuxSockMax then
            SocketDecoding.Fails UnixError.EINVAL
        elif
            domain = SimulatedUnixPlatform.internetAddressFamily
            && baseType = LinuxSockPacket
        then
            // `__sock_create` redirects this to `AF_PACKET`, whose sockets need
            // `CAP_NET_RAW` whatever the protocol: measured, every protocol is
            // EPERM at euid 1000, out-of-range ones included, and every one
            // creates a socket as root.
            SocketDecoding.Refused (SocketRefusal.RawSocket (domain, socketType, protocol))
        elif domain = AfUnix then
            // `unix_create` accepts `PF_UNIX` as well as 0, and discards it:
            // `getsockopt(SO_PROTOCOL)` reads 0 for both. It checks the
            // protocol before the type.
            if protocol <> 0 && protocol <> AfUnix then
                SocketDecoding.Fails UnixError.EPROTONOSUPPORT
            else

            match baseType with
            | SockStream ->
                SocketDecoding.Creates (SocketDomain.Unix, SocketKind.Stream, SocketProtocol.Default, nonBlocking)
            // A `SOCK_RAW` request makes a datagram socket: `SO_TYPE` reads
            // `SOCK_DGRAM` for it.
            | SockDgram
            | SockRaw ->
                SocketDecoding.Creates (SocketDomain.Unix, SocketKind.Datagram, SocketProtocol.Default, nonBlocking)
            | SockSeqPacket ->
                SocketDecoding.Creates (SocketDomain.Unix, SocketKind.SeqPacket, SocketProtocol.Default, nonBlocking)
            | _ -> SocketDecoding.Fails UnixError.ESOCKTNOSUPPORT
        elif domain = SimulatedUnixPlatform.internetAddressFamily then
            internet IpProtoIcmp
        elif domain = inet6 then
            internet IpProtoIcmpV6
        elif domain = AfUnspec then
            SocketDecoding.Fails UnixError.EAFNOSUPPORT
        else
            // Every other number below `AF_MAX` is a family Linux has assigned,
            // and whether this kernel has it depends on how it was built and
            // which modules it can load: EAFNOSUPPORT if not.
            SocketDecoding.Refused (SocketRefusal.UnmodelledDomain domain)

    // Darwin's rule is `socreate_internal` over each domain's protocol switch.
    // With a protocol, it takes the entry of exactly that protocol and type, or
    // for `SOCK_RAW` the domain's catch-all raw entry; without one, the first
    // entry of that type. Finding nothing, it answers EAFNOSUPPORT for a domain
    // it does not have, EPROTOTYPE for a protocol it has under some other type,
    // and EPROTONOSUPPORT otherwise. Darwin has no type flags: every bit of the
    // type word must match an entry.
    //
    // Measured on Darwin 27.0.0 (arm64) at euid 501 by the same probe and sweep
    // as Linux's, and checked in beside it. The switches below are that
    // measurement's: every protocol that answered EPROTOTYPE under some type,
    // at the type that did not. Only the order of the first two entries of a
    // type matters, and that is `in_proto.c`'s and `in6_proto.c`'s.

    let private darwinUnixSwitch : (int * int * DarwinAttach) list =
        [
            SockStream, 0, DarwinAttach.Creates SocketKind.Stream
            SockDgram, 0, DarwinAttach.Creates SocketKind.Datagram
        ]

    let private darwinInetSwitch : (int * int * DarwinAttach) list =
        [
            SockDgram, IpProtoUdp, DarwinAttach.Creates SocketKind.Datagram
            SockStream, IpProtoTcp, DarwinAttach.Creates SocketKind.Stream
            SockRaw, 255, DarwinAttach.Raw
            SockRaw, IpProtoIcmp, DarwinAttach.Raw
            SockDgram, IpProtoIcmp, DarwinAttach.IcmpDatagram
            SockRaw, 2, DarwinAttach.Raw
            SockRaw, 4, DarwinAttach.Raw
            SockRaw, 41, DarwinAttach.Raw
            SockRaw, 47, DarwinAttach.Raw
            // ESP and AH answer EOPNOTSUPP rather than EPERM at euid 501.
            SockRaw, 50, DarwinAttach.Raw
            SockRaw, 51, DarwinAttach.Raw
            SockRaw, 0, DarwinAttach.Raw
        ]

    let private darwinInet6Switch : (int * int * DarwinAttach) list =
        [
            // A placeholder entry with no type, which only a request for type 0
            // and protocol 41 selects: measured, that is EOPNOTSUPP.
            0, 41, DarwinAttach.NotSupported
            SockDgram, IpProtoUdp, DarwinAttach.Creates SocketKind.Datagram
            SockStream, IpProtoTcp, DarwinAttach.Creates SocketKind.Stream
            SockRaw, 255, DarwinAttach.Raw
            SockRaw, IpProtoIcmpV6, DarwinAttach.Raw
            SockDgram, IpProtoIcmpV6, DarwinAttach.IcmpDatagram
            SockRaw, 4, DarwinAttach.Raw
            SockRaw, 41, DarwinAttach.Raw
            // Routing, fragment, ESP, AH and destination-options headers
            // answer EOPNOTSUPP rather than EPERM at euid 501.
            SockRaw, 43, DarwinAttach.Raw
            SockRaw, 44, DarwinAttach.Raw
            SockRaw, 50, DarwinAttach.Raw
            SockRaw, 51, DarwinAttach.Raw
            SockRaw, 60, DarwinAttach.Raw
            SockRaw, 0, DarwinAttach.Raw
        ]

    /// The families Darwin has besides the three modelled: `AF_ROUTE`,
    /// `AF_NDRV`, `AF_KEY`, `AF_SYSTEM`, 34, `AF_MULTIPATH` and `AF_VSOCK`.
    let private darwinOtherDomains : Set<int> =
        Set.ofList [ 17 ; 27 ; 29 ; 32 ; 34 ; 39 ; 40 ]

    let private decodeDarwin
        (platform : SimulatedUnixPlatform)
        (domain : int)
        (socketType : int)
        (protocol : int)
        : SocketDecoding
        =
        let inet6 = SimulatedUnixPlatform.internetV6AddressFamily platform

        let select (switch : (int * int * DarwinAttach) list) (socketDomain : SocketDomain) : SocketDecoding =
            let selected =
                if protocol <> 0 then
                    switch
                    |> List.tryFind (fun (entryType, entryProtocol, _) ->
                        entryProtocol = protocol && entryType = socketType
                    )
                    |> Option.orElse (
                        if socketType = SockRaw then
                            switch
                            |> List.tryFind (fun (entryType, entryProtocol, _) ->
                                entryType = SockRaw && entryProtocol = 0
                            )
                        else
                            None
                    )
                else
                    // An entry with no type is never the first of a type.
                    switch
                    |> List.tryFind (fun (entryType, _, _) -> entryType <> 0 && entryType = socketType)

            match selected with
            | Some (_, _, DarwinAttach.Creates kind) ->
                SocketDecoding.Creates (socketDomain, kind, requestedProtocol protocol, false)
            | Some (_, _, DarwinAttach.Raw) ->
                SocketDecoding.Refused (SocketRefusal.RawSocket (domain, socketType, protocol))
            | Some (_, _, DarwinAttach.IcmpDatagram) ->
                SocketDecoding.Refused (SocketRefusal.IcmpDatagram (domain, protocol))
            | Some (_, _, DarwinAttach.NotSupported) -> SocketDecoding.Fails UnixError.EOPNOTSUPP
            | None ->
                if
                    protocol <> 0
                    && switch |> List.exists (fun (_, entryProtocol, _) -> entryProtocol = protocol)
                then
                    SocketDecoding.Fails UnixError.EPROTOTYPE
                else
                    SocketDecoding.Fails UnixError.EPROTONOSUPPORT

        if domain = AfUnix then
            select darwinUnixSwitch SocketDomain.Unix
        elif domain = SimulatedUnixPlatform.internetAddressFamily then
            select darwinInetSwitch SocketDomain.Inet
        elif domain = inet6 then
            select darwinInet6Switch SocketDomain.Inet6
        elif Set.contains domain darwinOtherDomains then
            SocketDecoding.Refused (SocketRefusal.UnmodelledDomain domain)
        else
            SocketDecoding.Fails UnixError.EAFNOSUPPORT

    /// Allocate a fresh socket and a fresh descriptor onto it.
    ///
    /// One operation for both allocations, rather than a socket-table insert
    /// beside a separate `FileDescriptorRegistry.createSocket`, because the two
    /// must agree: the identity this mints is the identity the description
    /// names, and splitting them would let a caller do one without the other.
    let private allocate<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (domain : SocketDomain)
        (kind : SocketKind)
        (protocol : SocketProtocol)
        (nonBlocking : bool)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : int * ProcessView<'Thread, 'Handler, 'Address>
        =
        let socketId = system.Machine.NextSocketId
        let (SocketId raw) = socketId

        let fd, registry =
            FileDescriptorRegistry.createSocket
                (SimulatedUnixPlatform.flavour system.Machine.UnixPlatform)
                socketId
                (UnixSystemState.fileDescriptors system)

        let registry =
            if nonBlocking then
                FileDescriptorRegistry.setNonBlocking fd true registry
            else
                registry

        let socket =
            {
                Addressing = SocketAddressing.initial domain system.Machine.Ipv6OnlyByDefault
                Kind = kind
                Protocol = protocol
                ReuseAddress = false
                Options = SocketOptions.initial
                Phase = SocketPhase.Idle
                Drained = false
                UnsentAtRefusal = 0
                // Measured (`docs/probes/socket-creator-uid`, CREATE rows on
                // Linux; `docs/probes/darwin-root/bind-uids.c`, CRED rows on
                // Darwin): the effective uid at socket(2), which a later change
                // of the process's credentials leaves alone.
                Uid = system.Process.Credentials.EffectiveUser
            }

        // A UDP socket's receive side is made with it.
        let receivers =
            if SocketTable.receivesDatagrams socket then
                Map.add
                    socketId
                    (DatagramReceiver.create
                        (SimulatedUnixPlatform.datagramReceiveRules system.Machine.UnixPlatform)
                        system.Machine.UdpReceiveSpace)
                    system.Machine.DatagramReceivers
            else
                system.Machine.DatagramReceivers

        fd,
        { system with
            Machine =
                { system.Machine with
                    Sockets = SocketTable.set socketId socket system.Machine.Sockets
                    DatagramReceivers = receivers
                    NextSocketId = SocketId (raw + 1L)
                }
        }
        |> UnixSystemState.withFileDescriptors registry

    /// `trySocket` once `Entry` has admitted its caller.
    let private trySocketIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (domain : int)
        (socketType : int)
        (protocol : int)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<DescriptorAnswer * ProcessView<'Thread, 'Handler, 'Address>, SocketRefusal>
        =
        // Measured (`fcntl-dup.c`, LIMIT rows): with no descriptor left below
        // the limit, Darwin answers EMFILE ahead of every screen of the three
        // numbers, and Linux answers those screens first.
        let room =
            FileDescriptorRegistry.room
                (SimulatedUnixPlatform.descriptorBound system.Machine.UnixPlatform)
                0
                1
                (UnixSystemState.fileDescriptors system)

        match SimulatedUnixPlatform.flavour system.Machine.UnixPlatform, room with
        | SimulatedUnixFlavour.Darwin, Error refusal -> Error (SocketRefusal.DescriptorLimit refusal)
        | SimulatedUnixFlavour.Darwin, Ok ()
        | SimulatedUnixFlavour.Linux, _ ->

        let decoding =
            match SimulatedUnixPlatform.flavour system.Machine.UnixPlatform with
            | SimulatedUnixFlavour.Linux -> decodeLinux system.Machine.UnixPlatform domain socketType protocol
            | SimulatedUnixFlavour.Darwin -> decodeDarwin system.Machine.UnixPlatform domain socketType protocol

        match decoding with
        | SocketDecoding.Refused refusal -> Error refusal
        | SocketDecoding.Fails error -> Ok (DescriptorAnswer.Failed error, system)
        | SocketDecoding.Creates (socketDomain, kind, socketProtocol, nonBlocking) ->
            match room with
            | Error refusal -> Error (SocketRefusal.DescriptorLimit refusal)
            | Ok () ->

            let fd, system = allocate socketDomain kind socketProtocol nonBlocking system

            // Only Linux has `SOCK_CLOEXEC`; the Darwin decoder has refused
            // every type carrying its bit.
            let closeOnExec =
                match SimulatedUnixPlatform.flavour system.Machine.UnixPlatform with
                | SimulatedUnixFlavour.Linux -> socketType &&& LinuxSockCloExec <> 0
                | SimulatedUnixFlavour.Darwin -> false

            if closeOnExec then
                let registry =
                    FileDescriptorRegistry.setFlags
                        fd
                        (DescriptorFlags.closingOnExec (SimulatedUnixPlatform.flavour system.Machine.UnixPlatform) true)
                        (UnixSystemState.fileDescriptors system)

                Ok (DescriptorAnswer.Returned fd, UnixSystemState.withFileDescriptors registry system)
            else
                Ok (DescriptorAnswer.Returned fd, system)

    /// `socket`, with a refusal answered as the `Error` rather than raised.
    let internal trySocket<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (domain : int)
        (socketType : int)
        (protocol : int)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<DescriptorAnswer * UnixSystem<'Thread, 'Handler, 'Address>, SocketRefusal>
        =
        Entry.call
            "UnixSocket.socket"
            CallerRequirement.Running
            caller
            (Shape.result Shape.withSystem)
            (trySocketIn domain socketType protocol)
            system

    /// `socket(2)`: create a socket in `domain`, of `socketType`, speaking
    /// `protocol`, and a descriptor onto it: the lowest one not in use.
    ///
    /// All three numbers are the simulated flavour's own, as a caller of its
    /// libc would pass them: `AF_INET6` is 10 on Linux and 30 on Darwin.
    /// `socketType` may carry Linux's `SOCK_NONBLOCK`, which makes the new open
    /// file description non-blocking, and `SOCK_CLOEXEC`, which gives the new
    /// descriptor `FD_CLOEXEC`. Darwin has neither flag, and a type carrying
    /// either bit names no type.
    ///
    /// The sockets created are stream and datagram sockets in `AF_INET` and
    /// `AF_INET6` (TCP and UDP), and in `AF_UNIX` stream and datagram sockets,
    /// and on Linux seqpacket ones. Linux makes an `AF_UNIX` `SOCK_RAW` request
    /// a datagram socket. Anything else is the errno the flavour answers, or is
    /// refused where that answer depends on what this kernel does not model. A
    /// failure changes nothing.
    let socket<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (domain : int)
        (socketType : int)
        (protocol : int)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : DescriptorAnswer * UnixSystem<'Thread, 'Handler, 'Address>
        =
        trySocket caller domain socketType protocol system
        |> Refusal.orRaise "UnixSocket.socket" SocketRefusal.kind SocketRefusal.describe

    /// The errno `bind(2)` answers for `fault` on `platform`.
    let private bindFaultError (platform : SimulatedUnixPlatform) (fault : BindFault) : UnixError =
        match fault with
        // `RejectedBeforeCopy` never reaches the fault order: the admission
        // answers it before anything is read.
        | BindFault.Length -> UnixError.EINVAL
        | BindFault.AlreadyBound -> UnixError.EINVAL
        | BindFault.Family -> UnixError.EAFNOSUPPORT
        | BindFault.AddressNotLocal -> UnixError.EADDRNOTAVAIL
        | BindFault.PrivilegedPort -> UnixError.EACCES
        | BindFault.AddressInUse -> UnixError.EADDRINUSE
        | BindFault.Ipv6Only -> SimulatedUnixPlatform.ipv6OnlyBindError platform

    /// An address `getsockname(2)` or `getpeername(2)` reports for a socket
    /// whose transport is IPv4: the IPv4 endpoint itself, or that endpoint as
    /// an IPv6 socket presents it.
    [<RequireQualifiedAccess>]
    type private PresentedName =
        | Ipv4 of Ipv4Endpoint
        | Ipv6 of Ipv6Endpoint

    /// The address `getsockname(2)` or `getpeername(2)` on `socket` reports
    /// for the IPv4 transport `endpoint`, in the socket's own family: the
    /// endpoint from an IPv4 socket, and from an IPv6 stream socket the
    /// endpoint's address as `SimulatedUnixPlatform.presentedIpv6Address`
    /// presents it, which depends on whether the socket's connection failed.
    /// A refusal for a socket whose addresses this kernel does not model.
    let private presentedName
        (machine : UnixMachineState)
        (socketId : SocketId)
        (socket : SocketDescription)
        (endpoint : Ipv4Endpoint)
        : Result<PresentedName, GetSockNameRefusal>
        =
        match socket.Domain, socket.Kind with
        | SocketDomain.Unix, _ -> Error (GetSockNameRefusal.UnmodelledDomain (socketId, socket.Domain))
        | SocketDomain.Inet, _ -> Ok (PresentedName.Ipv4 endpoint)
        | SocketDomain.Inet6, SocketKind.Stream ->
            let resetReached (connection : ConnectionId) (connectionEnd : ConnectionEnd) : bool =
                TcpTransfer.hasBeenReset connectionEnd (UnixMachineState.connection connection machine).Transfer

            let connectionFailed =
                match socket.Phase with
                | SocketPhase.Connecting _ -> ReservedConnecting.fail "UnixSocket.getsockname" socketId
                | SocketPhase.Refused _ -> true
                | SocketPhase.Established (connection, connectionEnd) -> resetReached connection connectionEnd
                | SocketPhase.EstablishedPendingReport connection -> resetReached connection ConnectionEnd.Client
                | SocketPhase.Idle
                | SocketPhase.Listening _
                | SocketPhase.DatagramPeer _ -> false

            // A socket whose transport is IPv4 reports a zero flow info and
            // scope id: measured for `getpeername` on both, after a connect
            // that passed a non-zero one of each
            // (`docs/probes/dual-mode/dual-mode.c`, A11 and A12).
            Ok (
                PresentedName.Ipv6
                    {
                        Address =
                            SimulatedUnixPlatform.presentedIpv6Address
                                machine.UnixPlatform
                                connectionFailed
                                endpoint.Address
                        Port = endpoint.Port
                        FlowInfo = 0u
                        ScopeId = 0u
                    }
            )
        | SocketDomain.Inet6, (SocketKind.Datagram | SocketKind.SeqPacket) ->
            Error (GetSockNameRefusal.UnmodelledInet6Kind (socketId, socket.Kind))

    /// The address a `bind(2)` or `listen(2)` answers once it has bound the
    /// socket `socketId` at the IPv4 `endpoint`: `getsockname(2)`'s, so that an
    /// answer is in the socket's own family. `machine` holds the socket as the
    /// call leaves it.
    let private answeredAddress
        (call : string)
        (machine : UnixMachineState)
        (socketId : SocketId)
        (endpoint : Ipv4Endpoint)
        : SocketAddress
        =
        match presentedName machine socketId (UnixMachineState.socket socketId machine) endpoint with
        | Ok (PresentedName.Ipv4 endpoint) -> SocketAddress.Inet endpoint
        | Ok (PresentedName.Ipv6 endpoint) -> SocketAddress.Inet6 endpoint
        | Error refusal ->
            failwith
                $"UnixSocket.%s{call}: socket %O{socketId} is bound, and yet getsockname would not report its address: %s{GetSockNameRefusal.describe refusal} %s{call} refuses every such socket before binding it, so this is a bug in this library."

    /// Whether `bind(2)` finds `socket` already bound. Linux's `inet_bind`
    /// judges `inet_num`, the port the socket holds, not its address: a
    /// datagram socket whose dissolve left it half-bound (`127.0.0.1:0`)
    /// rebinds, measured on both addresses and both kinds of port, and so does
    /// a stream socket whose refused connect gave its port back. Darwin judges
    /// the port the socket reports (`SimulatedUnixPlatform.bindJudgesHeldPort`).
    let private alreadyBound (platform : SimulatedUnixPlatform) (socket : SocketDescription) : bool =
        socket.Ipv4Binding
        |> Option.exists (fun binding ->
            binding.Endpoint.Port <> 0us
            && (PortHold.isHeld binding.PortHold
                || not (SimulatedUnixPlatform.bindJudgesHeldPort platform))
        )

    /// Whether `bind(2)` keeps `port` from an unprivileged caller, at the
    /// wildcard address or another (`wildcard`): a port below the machine's
    /// unprivileged port start, measured on Linux at every value from 0 to
    /// 32768 (`docs/probes/unprivileged-port-start`). Port 0 asks for an
    /// allocation rather than a number, so no limit applies to it.
    let private privilegedPortFault<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        (port : uint16)
        (wildcard : bool)
        : bool
        =
        port > 0us
        && port < system.Machine.UnprivilegedPortStart
        && SimulatedUnixPlatform.privilegedPortGuards system.Machine.UnixPlatform wildcard
        && UnixProcessState.callerPrivilege system.Process = CallerPrivilege.Unprivileged

    /// Whether anything else holding a port stands in the way of `socket`'s
    /// `bind(2)` of `candidate`: never for port 0, whose search is what keeps
    /// the port it picks free, nor for no address; a socket a Linux dissolve
    /// left half-bound at `address:0` reserves no port, so comparing two zero
    /// ports would refuse a bind that succeeds.
    let private addressInUse<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        (socketId : SocketId)
        (socket : SocketDescription)
        (candidate : Ipv4Binding option)
        : PortVerdict
        =
        match candidate with
        | Some binding when binding.Endpoint.Port <> 0us ->
            UnixMachineState.bindingConflicts
                system.Scheduling.NanosecondsSinceBoot
                socketId
                socket
                binding
                system.Machine
        | Some _
        | None -> PortVerdict.Clear

    /// `bind(2)` once every fault has been ruled out: give `socketId` the IPv4
    /// `binding`, choosing a port for it if it asks for port 0.
    let private bindAt<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (socketId : SocketId)
        (socket : SocketDescription)
        (binding : Ipv4Binding)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<BindAnswer * ProcessView<'Thread, 'Handler, 'Address>, BindRefusal>
        =
        match
            (if binding.Endpoint.Port > 0us then
                 Ok (Some (binding, system.Machine))
             else
                 let candidate (port : uint16) : Ipv4Binding =
                     { binding with
                         Endpoint =
                             { binding.Endpoint with
                                 Port = port
                             }
                     }

                 UnixMachineState.allocateEphemeralPort
                     system.Scheduling.NanosecondsSinceBoot
                     EphemeralPortUse.Reserve
                     socketId
                     socket
                     candidate
                     system.Machine)
        with
        | Error refusal -> Error (BindRefusal.TimeWait refusal)
        | Ok None ->
            match
                SimulatedUnixPlatform.ephemeralPortsExhausted system.Machine.UnixPlatform EphemeralSearchCall.Bind
            with
            | Some error -> Ok (BindAnswer.Failed error, system)
            | None -> Error (BindRefusal.EphemeralPortsExhausted system.Machine.EphemeralPortRange)
        | Ok (Some (bound, machine)) ->

        // From `machine` rather than `system.Machine`: the ephemeral allocator
        // advanced the cursor, and that advance is part of this bind.
        let system =
            { system with
                Machine = machine
            }
            |> fun system ->
                { system with
                    Machine =
                        { system.Machine with
                            Sockets =
                                SocketTable.set
                                    socketId
                                    { socket with
                                        Addressing = SocketAddressing.replaceBinding (Some bound) socket.Addressing
                                    }
                                    system.Machine.Sockets
                        }
                }

        let system =
            if SocketTable.receivesDatagrams socket then
                { system with
                    Machine =
                        UnixMachineState.withDatagramReceiver
                            socketId
                            (DatagramReceiver.bound
                                bound.Endpoint.Address
                                (UnixMachineState.datagramReceiver socketId system.Machine))
                            system.Machine
                }
            else
                system

        Ok (BindAnswer.Bound (answeredAddress "bind" system.Machine socketId bound.Endpoint), system)

    /// `bind(2)` past the copy: what it answers for the sockaddr `copied`
    /// decodes to, on `fd`, which `tryAdmitSockaddrCopy` has taken as far as the
    /// copy.
    let internal bindDecoded<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (fd : int)
        (declaredLength : uint32)
        (copied : CopiedInternetSockaddr)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<BindAnswer * ProcessView<'Thread, 'Handler, 'Address>, BindRefusal>
        =
        let family = copied.Family
        let endpoint = copied.Endpoint

        // The admission has classified the descriptor as an IPv4 socket, or it
        // would not have reached the copy.
        let socketId =
            match FileDescriptorRegistry.tryFindTarget fd (UnixSystemState.fileDescriptors system) with
            | Some (OpenFileTarget.Socket socketId) -> socketId
            | other ->
                failwith
                    $"UnixSocket.bind: fd %d{fd} names %A{other}, yet the sockaddr admission reached the copy, which it does only for a socket (this is a bug in this library)."

        let socket = UnixMachineState.socket socketId system.Machine

        let withSocket (socket : SocketDescription) (system : ProcessView<'Thread, 'Handler, 'Address>) =
            { system with
                Machine =
                    { system.Machine with
                        Sockets = SocketTable.set socketId socket system.Machine.Sockets
                    }
            }

        let platform = system.Machine.UnixPlatform

        // Asked again rather than carried out of the admission: the admission
        // answers the *outright* rejection, and this is the same verdict read
        // for the fault set, where a length that is merely not a `sockaddr_in`
        // ranks against the other faults rather than pre-empting them.
        let lengthFault =
            SimulatedUnixPlatform.bindAddressLength
                platform
                SimulatedUnixPlatform.internetSocketAddressSize
                declaredLength
            <> BindLengthVerdict.Accepted

        // Darwin's stream bind rules out a broadcast or multicast address with
        // the family (`SimulatedUnixPlatform.bindGroupAddressRule`), reading
        // `sin_addr` with every byte past the copy as zero.
        let groupAddressRejectedWithTheFamily =
            SimulatedUnixPlatform.bindGroupAddressRule platform socket.Kind copied.ZeroFilledAddress = Some
                BindGroupAddressRule.RejectedWithTheFamily

        let familyFault =
            match family with
            // Unreadable: no family to disagree with, and the length fault fires
            // instead.
            | None -> false
            | Some family when family = SimulatedUnixPlatform.internetAddressFamily ->
                // Measured (`sockaddr-bind-ladder.c`, M): at every length the
                // copy takes from 5, so before the length is judged.
                groupAddressRejectedWithTheFamily
            | Some 0 ->
                // AF_UNSPEC is two different rules. Linux accepts the blob only
                // when the address is all-zero, and answers EAFNOSUPPORT
                // otherwise; Darwin reads the address and port out of it and
                // binds them, exactly as for AF_INET, except that it judges a
                // group address only once the length has passed. All measured
                // (`sockaddr-bind-ladder.c`, M and Z).
                match SimulatedUnixPlatform.flavour platform with
                | SimulatedUnixFlavour.Darwin -> groupAddressRejectedWithTheFamily && not lengthFault
                | SimulatedUnixFlavour.Linux ->
                    match endpoint with
                    | Some endpoint -> endpoint.Address <> Ipv4Address.any
                    | None -> false
            // Darwin's datagram bind takes `AF_INET6`'s number on an IPv4
            // socket and reads the blob as a `sockaddr_in`, at every length and
            // in every state (`sockaddr-bind-ladder.c`, G, S and Z); its stream
            // bind and Linux's answer EAFNOSUPPORT.
            | Some family when
                family = SimulatedUnixPlatform.internetV6AddressFamily platform
                && SimulatedUnixPlatform.flavour platform = SimulatedUnixFlavour.Darwin
                && socket.Kind = SocketKind.Datagram
                ->
                false
            | Some _ -> true

        let candidate =
            endpoint
            |> Option.map (fun endpoint ->
                {
                    Endpoint = endpoint
                    // bind(2)'s own address is locked: a Linux refusal delivery
                    // reverts a later connect's source resolution back to
                    // exactly this.
                    LockedAddress = Some endpoint.Address
                    LockedPort = endpoint.Port <> 0us
                    PortHold = PortHold.Reserved
                }
            )

        let addressNotLocalFault =
            match endpoint with
            | None -> false
            | Some endpoint ->
                SimulatedUnixPlatform.bindAddressFaults
                    platform
                    socket.Kind
                    system.Machine.LocalIpv4Addresses
                    system.Machine.LocalRoutes
                    endpoint.Address

        let privilegedPortFault =
            match endpoint with
            | None -> false
            | Some endpoint -> privilegedPortFault system endpoint.Port (endpoint.Address = Ipv4Address.any)

        let inUse = addressInUse system socketId socket candidate

        let addressInUseFault = inUse <> PortVerdict.Clear

        let faults =
            [
                BindFault.Length, lengthFault
                BindFault.Family, familyFault
                BindFault.AddressNotLocal, addressNotLocalFault
                BindFault.PrivilegedPort, privilegedPortFault
                BindFault.AlreadyBound, alreadyBound platform socket
                BindFault.AddressInUse, addressInUseFault
            ]
            |> List.choose (fun (fault, holds) -> if holds then Some fault else None)
            |> Set.ofList

        match SimulatedUnixPlatform.firstBindFault platform faults, endpoint with
        // A group address the platform would bind: refused at the point the bind
        // would succeed, since every failure before it has a measured answer.
        | None, Some endpoint when SimulatedUnixPlatform.isBroadcastOrMulticast endpoint.Address ->
            Error (BindRefusal.UnmodelledMulticast (socketId, endpoint.Address))
        | fault, _ ->

        match fault, inUse with
        | Some BindFault.AddressInUse, PortVerdict.Undetermined refusal -> Error (BindRefusal.TimeWait refusal)
        | Some fault, _ -> Ok (BindAnswer.Failed (bindFaultError platform fault), system)
        | None, _ ->

        let binding =
            match candidate with
            | Some binding -> binding
            | None ->
                failwith
                    $"UnixSocket.bind: no fault was reported for fd %d{fd} and yet the sockaddr was too short to read an address from (declared length %d{declaredLength}). The length fault should have fired (this is a bug in this library)."

        bindAt socketId socket binding system

    /// `bind(2)` past the copy on an IPv6 stream socket, for the
    /// `struct sockaddr_in6` `copied` decodes to. The socket's binding is an
    /// IPv4 one, which it presents v4-mapped; a v4-mapped binding conflicts
    /// with other sockets exactly as the IPv4 address would, measured on both
    /// flavours against every combination of `SO_REUSEADDR` and listening
    /// (`docs/probes/dual-mode/dual-mode.c`, C).
    let internal bindDecodedV6<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (socketId : SocketId)
        (declaredLength : uint32)
        (copied : CopiedInternetV6Sockaddr)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<BindAnswer * ProcessView<'Thread, 'Handler, 'Address>, BindRefusal>
        =
        let socket = UnixMachineState.socket socketId system.Machine
        let platform = system.Machine.UnixPlatform
        let flavour = SimulatedUnixPlatform.flavour platform
        let inet6 = SimulatedUnixPlatform.internetV6AddressFamily platform

        let mapped =
            match copied.Destination with
            | Some (Ipv6Destination.V4Mapped endpoint) -> Some endpoint
            | Some (Ipv6Destination.Native _)
            | None -> None

        let lengthFault =
            SimulatedUnixPlatform.internetV6AddressLength platform declaredLength
            <> BindLengthVerdict.Accepted

        let familyFault =
            match flavour, copied.Family with
            | _, None -> false
            | SimulatedUnixFlavour.Linux, Some family -> family <> inet6
            // Darwin reads `AF_UNSPEC` as `AF_INET6`, and rules a broadcast or
            // multicast address out with the family, in every state and
            // whatever `IPV6_V6ONLY` is (measured, B1, F4, F7 and F10).
            | SimulatedUnixFlavour.Darwin, Some family ->
                (family <> inet6 && family <> 0)
                || mapped
                   |> Option.exists (fun endpoint -> SimulatedUnixPlatform.isBroadcastOrMulticast endpoint.Address)

        let privilegedPortFault =
            match copied.Destination with
            | Some (Ipv6Destination.V4Mapped endpoint) ->
                privilegedPortFault system endpoint.Port (endpoint.Address = Ipv4Address.any)
            | Some (Ipv6Destination.Native endpoint) ->
                privilegedPortFault system endpoint.Port (endpoint.Address = Ipv6Address.any)
            | None -> false

        let ipv6OnlyFault =
            match socket.Addressing with
            | SocketAddressing.Inet6V6Only _ -> mapped.IsSome
            | SocketAddressing.Inet _
            | SocketAddressing.Inet6DualMode _
            | SocketAddressing.Unix _ -> false

        let alreadyBoundFault = alreadyBound platform socket

        let addressNotLocalFault =
            match mapped with
            | Some endpoint ->
                SimulatedUnixPlatform.bindAddressFaults
                    platform
                    socket.Kind
                    system.Machine.LocalIpv4Addresses
                    system.Machine.LocalRoutes
                    endpoint.Address
            | None -> false

        let candidate =
            mapped
            |> Option.map (fun endpoint ->
                {
                    Endpoint = endpoint
                    LockedAddress = Some endpoint.Address
                    LockedPort = endpoint.Port <> 0us
                    PortHold = PortHold.Reserved
                }
            )

        let inUse = addressInUse system socketId socket candidate
        let addressInUseFault = inUse <> PortVerdict.Clear

        let faults =
            [
                BindFault.Length, lengthFault
                BindFault.Family, familyFault
                BindFault.PrivilegedPort, privilegedPortFault
                BindFault.Ipv6Only, ipv6OnlyFault
                BindFault.AlreadyBound, alreadyBoundFault
                BindFault.AddressNotLocal, addressNotLocalFault
                BindFault.AddressInUse, addressInUseFault
            ]
            |> List.choose (fun (fault, holds) -> if holds then Some fault else None)
            |> Set.ofList

        let first =
            SimulatedUnixPlatform.bindV6FaultOrder platform
            |> List.tryFind (fun fault -> Set.contains fault faults)

        // An address this kernel cannot bind the socket to, which only the
        // faults judged before the address are known to precede.
        let unmodelled =
            match copied.Destination, socket.Addressing with
            | Some (Ipv6Destination.Native endpoint), _ -> Some endpoint.Address
            | Some (Ipv6Destination.V4Mapped endpoint), SocketAddressing.Inet6DualMode _ when
                endpoint.Address = Ipv4Address.any
                ->
                Some (Ipv6Address.v4Mapped Ipv4Address.any)
            | Some (Ipv6Destination.V4Mapped _), _
            | None, _ -> None

        // The length and the family are judged before the address is looked
        // at, measured on both; nothing else is known to precede the address
        // of a bind this kernel cannot make.
        let judgedBeforeTheAddress (fault : BindFault) : bool =
            fault = BindFault.Length || fault = BindFault.Family

        match first, unmodelled with
        | Some fault, _ when judgedBeforeTheAddress fault ->
            Ok (BindAnswer.Failed (bindFaultError platform fault), system)
        | _, Some address -> Error (BindRefusal.UnmodelledIpv6Address (socketId, address))
        | Some BindFault.AddressInUse, None ->
            match inUse with
            | PortVerdict.Undetermined refusal -> Error (BindRefusal.TimeWait refusal)
            | PortVerdict.InTheWay
            | PortVerdict.Clear -> Ok (BindAnswer.Failed (bindFaultError platform BindFault.AddressInUse), system)
        | Some fault, None -> Ok (BindAnswer.Failed (bindFaultError platform fault), system)
        | None, None ->

        match candidate with
        | None ->
            failwith
                $"UnixSocket.bind: no fault was reported for IPv6 socket %O{socketId} and yet the sockaddr was too short to read an address from (declared length %d{declaredLength}). The length fault should have fired (this is a bug in this library)."
        // Linux binds a v4-mapped group address on a socket with IPV6_V6ONLY
        // off (measured, B1 and F10), which this kernel cannot honour.
        | Some binding when SimulatedUnixPlatform.isBroadcastOrMulticast binding.Endpoint.Address ->
            Error (BindRefusal.UnmodelledMulticast (socketId, binding.Endpoint.Address))
        | Some binding -> bindAt socketId socket binding system

    /// A `bind` through `fd`, given the bytes `tryAdmitSockaddrCopy` said the
    /// kernel copies: the step `bindWithAddress` takes. It runs the admission
    /// again itself, and fails loudly unless `copied` is exactly what that
    /// copies.
    let internal tryBindBytes<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (fd : int)
        (destination : UserBuffer<'Address>)
        (declaredLength : uint32)
        (copied : ImmutableArray<byte>)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<BindAnswer * ProcessView<'Thread, 'Handler, 'Address>, BindRefusal>
        =
        match tryAdmitSockaddrCopy SockaddrCopySyscall.Bind fd destination declaredLength system with
        | Error refusal -> Error (BindRefusal.Copy refusal)
        | Ok (SockaddrCopyAdmission.Answered error) ->
            CopyRange.require "UnixSocket.bind" (CopyRange.fromStart 0) copied
            Ok (BindAnswer.Failed error, system)
        | Ok (SockaddrCopyAdmission.Transfer length) ->
            CopyRange.require "UnixSocket.bind" (CopyRange.fromStart length) copied

            // The admission has classified the descriptor as a socket it reads
            // a sockaddr for, or it would not have reached the copy.
            let socketId =
                match FileDescriptorRegistry.tryFindTarget fd (UnixSystemState.fileDescriptors system) with
                | Some (OpenFileTarget.Socket socketId) -> socketId
                | other ->
                    failwith
                        $"UnixSocket.bind: fd %d{fd} names %A{other}, yet the sockaddr admission reached the copy, which it does only for a socket (this is a bug in this library)."

            match (UnixMachineState.socket socketId system.Machine).Domain with
            | SocketDomain.Inet6 ->
                bindDecodedV6
                    socketId
                    declaredLength
                    (SimulatedUnixPlatform.decodeInternetV6Sockaddr system.Machine.UnixPlatform copied)
                    system
            | SocketDomain.Inet
            | SocketDomain.Unix ->
                bindDecoded
                    fd
                    declaredLength
                    (SimulatedUnixPlatform.decodeInternetSockaddr system.Machine.UnixPlatform copied)
                    system

    /// `tryListen` once `Entry` has admitted its caller.
    let private tryListenIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (fd : int)
        (backlog : int)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<ListenAnswer * ProcessView<'Thread, 'Handler, 'Address>, ListenRefusal>
        =
        match FileDescriptorRegistry.tryFindTarget fd (UnixSystemState.fileDescriptors system) with
        | None -> Ok (ListenAnswer.Failed UnixError.EBADF, system)
        | Some target ->

        match target with
        | OpenFileTarget.File _
        | OpenFileTarget.Directory _
        | OpenFileTarget.CharacterDevice _
        | OpenFileTarget.Fifo _
        | OpenFileTarget.Inotify _
        | OpenFileTarget.Pipe _
        | OpenFileTarget.Kqueue _
        | OpenFileTarget.Epoll _ -> Ok (ListenAnswer.Failed UnixError.ENOTSOCK, system)
        | OpenFileTarget.Socket socketId ->

        let socket = UnixMachineState.socket socketId system.Machine

        match socket.Addressing with
        | SocketAddressing.Inet6DualMode _
        | SocketAddressing.Inet6V6Only _ -> Error (ListenRefusal.Ipv6Listener socketId)
        | SocketAddressing.Unix _ -> Error (ListenRefusal.UnmodelledDomain (socketId, socket.Domain))
        | SocketAddressing.Inet binding ->

        match socket.Kind with
        | SocketKind.Datagram -> Ok (ListenAnswer.Failed UnixError.EOPNOTSUPP, system)
        | SocketKind.SeqPacket -> Error (ListenRefusal.UnmeasuredKind (socketId, socket.Kind))
        | SocketKind.Stream ->

        // Split out rather than matched in place: a refusal in a `failwith`
        // types as anything, but a refusal that is a value has to be produced
        // before the rest of the function continues.
        match socket.Phase with
        // Measured on both, whatever bound the socket, and whether or not
        // anything has reported the refusal (`docs/probes/refused-connect-port`,
        // the rows ending in 3).
        | SocketPhase.Refused _ -> Ok (ListenAnswer.Failed UnixError.EINVAL, system)
        | _ ->

        let unmeasuredPhase =
            match socket.Phase with
            | SocketPhase.Idle
            | SocketPhase.Listening _ -> None
            | phase -> Some phase

        match unmeasuredPhase with
        | Some phase -> Error (ListenRefusal.UnmeasuredPhase (socketId, phase))
        | None ->

        // On Linux two sockets carrying SO_REUSEADDR may share an endpoint until
        // one of them listens, and the second `listen(2)` is then EADDRINUSE;
        // Darwin asks nothing of a socket that already has a port
        // (`PortHolderRules.listenMeets`). A socket already listening is not
        // screened again on either: its listen only updates the backlog, even
        // while a connection it accepted holds its port (`relisten-held.c` in
        // docs/plans/2026-10-08-tcp-shutdown-linger).
        let rescreened =
            match binding with
            | Some binding when PortHold.isHeld binding.PortHold && not (SocketPhase.isListening socket.Phase) ->
                UnixMachineState.listenConflicts
                    system.Scheduling.NanosecondsSinceBoot
                    socketId
                    socket
                    binding
                    system.Machine
            | Some _
            | None -> PortVerdict.Clear

        match rescreened with
        | PortVerdict.InTheWay -> Ok (ListenAnswer.Failed UnixError.EADDRINUSE, system)
        | PortVerdict.Undetermined refusal -> Error (ListenRefusal.TimeWait refusal)
        | PortVerdict.Clear ->

        match
            (match binding with
             | Some binding when PortHold.isHeld binding.PortHold -> Ok (Some (binding, system.Machine))
             | Some released ->
                 // A Linux refused connect gave the port back: listen binds a
                 // new one at the binding's address, as for a socket with no
                 // port (measured, `docs/probes/refused-connect-port`, the rows
                 // ending in 3). Darwin's refused socket never listens.
                 let candidate (port : uint16) : Ipv4Binding =
                     { released with
                         Endpoint =
                             { released.Endpoint with
                                 Port = port
                             }
                         PortHold = PortHold.Reserved
                     }

                 UnixMachineState.allocateEphemeralPort
                     system.Scheduling.NanosecondsSinceBoot
                     EphemeralPortUse.Reserve
                     socketId
                     socket
                     candidate
                     system.Machine
             | None ->
                 // `listen(2)` on an unbound socket binds it to the wildcard and
                 // an ephemeral port. Measured on both.
                 let candidate (port : uint16) : Ipv4Binding =
                     {
                         Endpoint = Ipv4Endpoint.ofParts Ipv4Address.any port
                         // This implicit bind runs no `bind(2)`, so nothing is
                         // locked.
                         LockedAddress = None
                         LockedPort = false
                         PortHold = PortHold.Reserved
                     }

                 UnixMachineState.allocateEphemeralPort
                     system.Scheduling.NanosecondsSinceBoot
                     EphemeralPortUse.Reserve
                     socketId
                     socket
                     candidate
                     system.Machine)
        with
        | Error refusal -> Error (ListenRefusal.TimeWait refusal)
        | Ok None ->
            match
                SimulatedUnixPlatform.ephemeralPortsExhausted system.Machine.UnixPlatform EphemeralSearchCall.Listen
            with
            | Some error -> Ok (ListenAnswer.Failed error, system)
            | None -> Error (ListenRefusal.EphemeralPortsExhausted system.Machine.EphemeralPortRange)
        | Ok (Some (bound, machine)) ->

        let listenPhase =
            match socket.Phase with
            | SocketPhase.Listening listenState ->
                SocketPhase.Listening
                    { listenState with
                        Backlog = backlog
                    }
            | _ ->
                SocketPhase.Listening
                    {
                        Backlog = backlog
                        Queue = []
                    }

        let system =
            { system with
                Machine =
                    { machine with
                        Sockets =
                            SocketTable.set
                                socketId
                                { socket with
                                    Addressing = SocketAddressing.Inet (Some bound)
                                    Phase = listenPhase
                                }
                                machine.Sockets
                    }
            }

        Ok (ListenAnswer.Listening (answeredAddress "listen" system.Machine socketId bound.Endpoint), system)

    /// `listen`, with a refusal answered as the `Error` rather than raised.
    let internal tryListen<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (backlog : int)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<ListenAnswer * UnixSystem<'Thread, 'Handler, 'Address>, ListenRefusal>
        =
        Entry.call
            "UnixSocket.listen"
            CallerRequirement.Running
            caller
            (Shape.result Shape.withSystem)
            (tryListenIn fd backlog)
            system

    /// `listen(2)`: make `fd` a passive socket, and give it an address if it has
    /// none.
    ///
    /// Every `backlog` succeeds, 0, -1 and `INT_MAX` included, and the socket
    /// records it as given (`ListenState.Backlog`). A later `connect` derives
    /// from it how many completed connections the accept queue holds: see
    /// `ListenState.Backlog`.
    ///
    /// A second `listen` on a listening socket keeps the queue and replaces
    /// the backlog.
    let listen<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (backlog : int)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : ListenAnswer * UnixSystem<'Thread, 'Handler, 'Address>
        =
        tryListen caller fd backlog system
        |> Refusal.orRaise "UnixSocket.listen" ListenRefusal.kind ListenRefusal.describe

    /// The tail `getsockname(2)` and `getpeername(2)` share, once the call has
    /// an address to report, `whole` being its whole `struct sockaddr_in` or
    /// `struct sockaddr_in6`: the declared length's screen, then the copy out
    /// of the first `min(declaredLength, whole.Length)` bytes. Measured to
    /// agree between the two calls on both flavours
    /// (`socket-address-length.c`, every row it asks both), and for an IPv6
    /// socket at the lengths `docs/probes/dual-mode/dual-mode.c` asks (A).
    let private reportAddress<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (whole : byte[])
        (destination : UserBuffer<'Address>)
        (declaredLength : uint32)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<GetSockNameAnswer, GetSockNameRefusal>
        =
        // Measured (`socket-address-length.c`): Linux's `move_addr_to_user`
        // reads the cell as an `int` and answers EINVAL for a negative one,
        // whatever the destination, and stores nothing in the cell.
        if
            SimulatedUnixPlatform.flavour system.Machine.UnixPlatform = SimulatedUnixFlavour.Linux
            && int declaredLength < 0
        then
            Ok (GetSockNameAnswer.Failed (UnixError.EINVAL, None))
        else

        let reportedLength = whole.Length

        // A call that may write nothing never consults the destination at all,
        // so a declared length of zero succeeds through an address naming no
        // storage -- measured on both flavours, and on both it still reports the
        // full 16. There is no up-front address screen to fail either: that is
        // why an `Addressless` destination is refused at the transfer below and
        // not here.
        let reported () : Result<GetSockNameAnswer, GetSockNameRefusal> =
            Ok (
                GetSockNameAnswer.Reported (
                    ImmutableArray.Create<byte> (whole, 0, int (min declaredLength (uint32 whole.Length))),
                    reportedLength
                )
            )

        if declaredLength = 0u then
            reported ()
        else

        match destination with
        | UserBuffer.Opaque -> Error (GetSockNameRefusal.Buffer BufferRefusal.OpaqueAtTransfer)
        | UserBuffer.Addressless -> Error (GetSockNameRefusal.Buffer BufferRefusal.AddresslessAtTransfer)
        | UserBuffer.Unmapped _ ->
            let overwritten =
                match SimulatedUnixPlatform.getSockNameFaultLength system.Machine.UnixPlatform with
                | GetSockNameFaultLength.Untouched -> None
                | GetSockNameFaultLength.AlreadyReported -> Some reportedLength

            Ok (GetSockNameAnswer.Failed (UnixError.EFAULT, overwritten))
        | UserBuffer.Mapped _ -> reported ()

    /// The whole socket address a `getsockname(2)` or `getpeername(2)` on
    /// `socket` reports for the IPv4 `endpoint`: `presentedName`'s address,
    /// laid out as this platform's `struct sockaddr_in` or `struct sockaddr_in6`.
    let private encodeName
        (machine : UnixMachineState)
        (socketId : SocketId)
        (socket : SocketDescription)
        (endpoint : Ipv4Endpoint)
        : Result<byte[], GetSockNameRefusal>
        =
        match presentedName machine socketId socket endpoint with
        | Error refusal -> Error refusal
        | Ok (PresentedName.Ipv4 endpoint) ->
            Ok (SimulatedUnixPlatform.encodeInternetSockaddr machine.UnixPlatform endpoint)
        | Ok (PresentedName.Ipv6 endpoint) ->
            Ok (SimulatedUnixPlatform.encodeInternetV6Sockaddr machine.UnixPlatform endpoint)

    /// `tryGetsockname` once `Entry` has admitted its caller.
    let private tryGetsocknameIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (fd : int)
        (destination : UserBuffer<'Address>)
        (declaredLength : uint32)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<GetSockNameAnswer, GetSockNameRefusal>
        =
        // The descriptor is classified before the destination is looked at, and
        // that ordering is measured rather than assumed: with a closed
        // descriptor or a non-socket one, an unmapped, read-only or null
        // destination still answers EBADF or ENOTSOCK on both flavours, at every
        // declared length probed. Both leave the caller's length cell alone
        // there, which is why neither reports one.
        match FileDescriptorRegistry.tryFindTarget fd (UnixSystemState.fileDescriptors system) with
        | None -> Ok (GetSockNameAnswer.Failed (UnixError.EBADF, None))
        | Some target ->

        match target with
        | OpenFileTarget.File _
        | OpenFileTarget.Directory _
        | OpenFileTarget.CharacterDevice _
        | OpenFileTarget.Fifo _
        | OpenFileTarget.Inotify _
        | OpenFileTarget.Pipe _
        | OpenFileTarget.Kqueue _
        | OpenFileTarget.Epoll _ -> Ok (GetSockNameAnswer.Failed (UnixError.ENOTSOCK, None))
        | OpenFileTarget.Socket socketId ->

        let socket = UnixMachineState.socket socketId system.Machine

        // An unbound socket reports its family and nothing else: the wildcard
        // address and port zero. Measured on both flavours -- a fresh AF_INET
        // socket reads back sixteen bytes whose only content is the family, and
        // on Darwin the `sa_len` byte its layout puts in front of it, and a
        // fresh AF_INET6 one twenty-eight (`docs/probes/dual-mode/`, A1).
        let endpoint =
            match socket.Ipv4Binding with
            | Some binding -> binding.Endpoint
            | None -> Ipv4Endpoint.ofParts Ipv4Address.any 0us

        match encodeName system.Machine socketId socket endpoint with
        | Error refusal -> Error refusal
        | Ok whole -> reportAddress whole destination declaredLength system

    /// `getsockname`, with a refusal answered as the `Error` rather than raised.
    let internal tryGetsockname<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (destination : UserBuffer<'Address>)
        (declaredLength : uint32)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<GetSockNameAnswer, GetSockNameRefusal>
        =
        Entry.call
            "UnixSocket.getsockname"
            CallerRequirement.Running
            caller
            Shape.answer
            (tryGetsocknameIn fd destination declaredLength)
            system

    /// `getsockname(2)`: report the local address of the socket that `fd`
    /// names.
    ///
    /// `destination` is the client's description of the process's address
    /// buffer (see `UserBuffer`). `declaredLength` is the 32-bit value that
    /// the client read from the process's length cell before making this
    /// call. This library has no way to hear that the length cell itself is
    /// NULL or unreadable, so a client facing such a cell has no answer to
    /// give from this function.
    ///
    /// The answer carries the bytes and the length that the client stores
    /// into the process's memory (`GetSockNameAnswer.Reported`); this library
    /// stores nothing. `declaredLength` limits how many bytes are stored in
    /// the buffer, but **not the length reported**. For an IPv4 socket, a call
    /// declaring 8 stores eight bytes and reports 16, and one declaring 128
    /// stores 16 and reports 16.
    ///
    /// Linux reads `declaredLength` as an `int`, and answers `EINVAL` for a
    /// negative one before it writes to the buffer or the cell. Darwin reads it
    /// as a `socklen_t`, so no length is an error there.
    ///
    /// Changes nothing, and so returns no system.
    let getsockname<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (destination : UserBuffer<'Address>)
        (declaredLength : uint32)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : GetSockNameAnswer
        =
        tryGetsockname caller fd destination declaredLength system
        |> Refusal.orRaise "UnixSocket.getsockname" GetSockNameRefusal.kind GetSockNameRefusal.describe

    /// `tryGetpeername` once `Entry` has admitted its caller.
    let private tryGetpeernameIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (fd : int)
        (destination : UserBuffer<'Address>)
        (declaredLength : uint32)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<GetSockNameAnswer, GetSockNameRefusal>
        =
        // EBADF and ENOTSOCK come first, the destination untouched, exactly as
        // for `getsockname`: measured in `socket-address-length.c`, O1 and O2.
        match FileDescriptorRegistry.tryFindTarget fd (UnixSystemState.fileDescriptors system) with
        | None -> Ok (GetSockNameAnswer.Failed (UnixError.EBADF, None))
        | Some target ->

        match target with
        | OpenFileTarget.File _
        | OpenFileTarget.Directory _
        | OpenFileTarget.CharacterDevice _
        | OpenFileTarget.Fifo _
        | OpenFileTarget.Inotify _
        | OpenFileTarget.Pipe _
        | OpenFileTarget.Kqueue _
        | OpenFileTarget.Epoll _ -> Ok (GetSockNameAnswer.Failed (UnixError.ENOTSOCK, None))
        | OpenFileTarget.Socket socketId ->

        let socket = UnixMachineState.socket socketId system.Machine
        let notConnected = Ok (GetSockNameAnswer.Failed (UnixError.ENOTCONN, None))

        let reportPeer (peer : Ipv4Endpoint) : Result<GetSockNameAnswer, GetSockNameRefusal> =
            match encodeName system.Machine socketId socket peer with
            | Error refusal -> Error refusal
            | Ok whole -> reportAddress whole destination declaredLength system

        // Measured in `docs/probes/getpeername/getpeername.c` on both flavours.
        match socket.Phase with
        | SocketPhase.Connecting _ -> ReservedConnecting.fail "UnixSocket.getpeername" socketId
        | SocketPhase.Idle
        | SocketPhase.Listening _ -> notConnected
        | SocketPhase.Refused _ ->
            match SimulatedUnixPlatform.flavour system.Machine.UnixPlatform with
            | SimulatedUnixFlavour.Linux -> notConnected
            | SimulatedUnixFlavour.Darwin -> Ok (GetSockNameAnswer.Failed (UnixError.EINVAL, None))
        // Linux's `inet_getname` reports no peer whose port is 0, and Darwin
        // never connects a datagram socket to one.
        | SocketPhase.DatagramPeer (SocketAddress.Inet peer) when peer.Port = 0us -> notConnected
        | SocketPhase.DatagramPeer (SocketAddress.Inet peer) -> reportPeer peer
        | SocketPhase.DatagramPeer (SocketAddress.Inet6 _ | SocketAddress.Unix _) ->
            failwith
                $"UnixSocket.getpeername: socket %O{socketId} holds the datagram peer %A{socket.Phase}, which is not an IPv4 one, but this kernel connects only an IPv4 datagram socket: the sockaddr screen refuses an IPv6 or Unix-domain one first (this is a bug in this library)."
        | SocketPhase.EstablishedPendingReport _
        | SocketPhase.Established _ ->
            let connectionId, connectionEnd =
                match SocketPhase.connectionEnd socket.Phase with
                | Some held -> held
                | None ->
                    failwith
                        $"UnixSocket.getpeername: socket %O{socketId} is in %A{socket.Phase}, which holds no connection end (this is a bug in this library)."

            let connection = UnixMachineState.connection connectionId system.Machine

            let transfer = connection.Transfer
            let flavour = SimulatedUnixPlatform.flavour system.Machine.UnixPlatform
            let darwinNoPeer = Ok (GetSockNameAnswer.Failed (UnixError.EINVAL, None))

            // A reset leaves no peer, whether or not its error has been taken:
            // the measured rows T8 and T9. A FIN leaves the peer (T6, T7). On
            // Linux so does an exchange of FINs once both have arrived, which
            // leaves both ends in `TCP_CLOSE` (`inet_getname`); on Darwin an
            // end that can neither send nor receive any more answers EINVAL,
            // as after a reset (`getpeername1`), whichever way each side was
            // shut. Measured on both (`tcp-shutdown.c` in
            // docs/plans/2026-10-08-tcp-shutdown-linger, section F's open
            // rows).
            match (TcpTransfer.towards connectionEnd transfer).Receiver with
            | TcpEndState.Reset _ ->
                match flavour with
                | SimulatedUnixFlavour.Linux -> notConnected
                | SimulatedUnixFlavour.Darwin -> darwinNoPeer
            | TcpEndState.Open _ ->
                match flavour with
                | SimulatedUnixFlavour.Linux when TcpTransfer.exchangeComplete transfer -> notConnected
                | SimulatedUnixFlavour.Darwin when
                    TcpTransfer.receiveShut connectionEnd transfer
                    && TcpTransfer.sendShut connectionEnd transfer
                    ->
                    darwinNoPeer
                | SimulatedUnixFlavour.Linux
                | SimulatedUnixFlavour.Darwin ->
                    match connectionEnd with
                    | ConnectionEnd.Client -> reportPeer connection.ServerAddress
                    | ConnectionEnd.Server -> reportPeer connection.ClientAddress
            | TcpEndState.Closed _ ->
                failwith
                    $"UnixSocket.getpeername: socket %O{socketId} is the %A{connectionEnd} end of %O{connectionId}, which the connection records as closed (this is a bug in this library: UnixSystem.checkInvariants reports it as ConnectionEndClosedUnderSocket)."

    /// `getpeername`, with a refusal answered as the `Error` rather than raised.
    let internal tryGetpeername<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (destination : UserBuffer<'Address>)
        (declaredLength : uint32)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<GetSockNameAnswer, GetSockNameRefusal>
        =
        Entry.call
            "UnixSocket.getpeername"
            CallerRequirement.Running
            caller
            Shape.answer
            (tryGetpeernameIn fd destination declaredLength)
            system

    /// `getpeername(2)`: report the address of the peer to which the socket
    /// `fd` is connected.
    ///
    /// A connected stream socket reports the other end of its connection, and
    /// goes on reporting it after that end closes with a FIN. A connected
    /// datagram socket reports its default peer. The parameters and the
    /// answer are exactly as for `getsockname`: the client passes the value it
    /// read from the process's length cell, this library cannot hear that the
    /// cell is NULL or unreadable, the client stores what the answer carries,
    /// and `declaredLength` does not limit the length reported.
    ///
    /// A socket without a peer answers `ENOTCONN` in every address family,
    /// before the declared length is checked. Such sockets include one never
    /// connected, a listener, and a datagram socket connected to port 0 (which
    /// Linux allows). A socket whose connect failed with `ECONNREFUSED` has no
    /// peer either, whether the connect answered it or answered `EINPROGRESS`
    /// with it pending, nor does a connected socket that a reset reached, whether
    /// or not its error has been read: these answer `ENOTCONN` on Linux and
    /// `EINVAL` on Darwin, which answers `EINVAL` for any socket that can
    /// neither send nor receive.
    ///
    /// When this library has answered a connect with `EINPROGRESS` and the
    /// connection succeeded, it has already completed, so `getpeername`
    /// reports the peer at once. Darwin answers `ENOTCONN` until the loopback handshake lands,
    /// and this library does not model that delay.
    ///
    /// Changes nothing, and so returns no system.
    let getpeername<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (destination : UserBuffer<'Address>)
        (declaredLength : uint32)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : GetSockNameAnswer
        =
        tryGetpeername caller fd destination declaredLength system
        |> Refusal.orRaise "UnixSocket.getpeername" GetSockNameRefusal.kind GetSockNameRefusal.describe

    /// `sizeof(int)`: the size of every option's value here but `SO_LINGER`'s
    /// and the timeouts'.
    let private optionIntSize : int = 4

    /// `sizeof(struct linger)`: two `int`s, `l_onoff` then `l_linger`, on both.
    let private lingerSize : int = 8

    /// `sizeof(struct timeval)` on both: `tv_sec` in the first eight bytes, and
    /// `tv_usec` from the ninth, which is eight bytes on Linux and four on
    /// Darwin, with four of padding.
    let private timevalSize : int = 16

    /// The options this kernel models, each named once its number has been
    /// decoded under the simulated platform.
    [<RequireQualifiedAccess>]
    type private ModelledOption =
        | ReuseAddress
        /// `SO_ERROR`, which `getsockopt(2)` reads and nothing sets.
        | Error
        | NoDelay
        | Ipv6Only
        /// `SO_LINGER`, whose `l_linger` is in each kernel's own unit: seconds on
        /// Linux, hundredths of a second on Darwin.
        | Linger
        /// Darwin's `SO_LINGER_SEC`: `SO_LINGER` in seconds.
        | LingerSeconds
        /// `SO_RCVTIMEO`.
        | ReceiveTimeout
        /// `SO_SNDTIMEO`.
        | SendTimeout
        /// `SO_TYPE`, which `getsockopt(2)` reads and nothing sets, as with the
        /// three below.
        | Type
        /// `SO_ACCEPTCONN`: whether the socket is listening.
        | AcceptsConnections
        /// Linux's `SO_DOMAIN`.
        | Domain
        /// Linux's `SO_PROTOCOL`.
        | Protocol
        /// Linux's `TCP_FASTOPEN`, which `getsockopt(2)` alone models.
        | FastOpen
        /// `IP_PKTINFO`, which is modelled for an IPv4 UDP socket alone.
        | PacketInformation

    let private optionSize (option : ModelledOption) : int =
        match option with
        | ModelledOption.Linger
        | ModelledOption.LingerSeconds -> lingerSize
        | ModelledOption.ReceiveTimeout
        | ModelledOption.SendTimeout -> timevalSize
        | ModelledOption.ReuseAddress
        | ModelledOption.Error
        | ModelledOption.NoDelay
        | ModelledOption.Ipv6Only
        | ModelledOption.Type
        | ModelledOption.AcceptsConnections
        | ModelledOption.Domain
        | ModelledOption.Protocol
        | ModelledOption.FastOpen
        | ModelledOption.PacketInformation -> optionIntSize

    let private decodeOption
        (platform : SimulatedUnixPlatform)
        (level : int)
        (optionName : int)
        : ModelledOption option
        =
        if level = SimulatedUnixPlatform.socketOptionLevel platform then
            if optionName = SimulatedUnixPlatform.reuseAddressOption platform then
                Some ModelledOption.ReuseAddress
            elif optionName = SimulatedUnixPlatform.socketErrorOption platform then
                Some ModelledOption.Error
            elif optionName = SimulatedUnixPlatform.lingerOption platform then
                Some ModelledOption.Linger
            elif Some optionName = SimulatedUnixPlatform.lingerSecondsOption platform then
                Some ModelledOption.LingerSeconds
            elif optionName = SimulatedUnixPlatform.receiveTimeoutOption platform then
                Some ModelledOption.ReceiveTimeout
            elif optionName = SimulatedUnixPlatform.sendTimeoutOption platform then
                Some ModelledOption.SendTimeout
            elif optionName = SimulatedUnixPlatform.socketTypeOption platform then
                Some ModelledOption.Type
            elif optionName = SimulatedUnixPlatform.acceptsConnectionsOption platform then
                Some ModelledOption.AcceptsConnections
            elif Some optionName = SimulatedUnixPlatform.socketDomainOption platform then
                Some ModelledOption.Domain
            elif Some optionName = SimulatedUnixPlatform.socketProtocolOption platform then
                Some ModelledOption.Protocol
            else
                None
        elif
            level = SimulatedUnixPlatform.tcpOptionLevel platform
            && optionName = SimulatedUnixPlatform.noDelayOption platform
        then
            Some ModelledOption.NoDelay
        elif
            level = SimulatedUnixPlatform.tcpOptionLevel platform
            && Some optionName = SimulatedUnixPlatform.fastOpenOption platform
        then
            Some ModelledOption.FastOpen
        elif
            level = SimulatedUnixPlatform.ipv6OptionLevel platform
            && optionName = SimulatedUnixPlatform.ipv6OnlyOption platform
        then
            Some ModelledOption.Ipv6Only
        elif
            level = SimulatedUnixPlatform.ipv4OptionLevel platform
            && optionName = SimulatedUnixPlatform.packetInformationOption platform
        then
            Some ModelledOption.PacketInformation
        else
            None

    /// Whether this kernel models `option` for `socket`: it does every option for
    /// every socket, but for `IP_PKTINFO`.
    let private isModelledFor (option : ModelledOption) (socket : SocketDescription) : bool =
        match option with
        | ModelledOption.PacketInformation ->
            match socket.Domain, socket.Kind with
            | SocketDomain.Inet, SocketKind.Datagram -> true
            | _ -> false
        | _ -> true

    /// The number `socket(2)` takes for this socket's domain.
    let private familyNumber (platform : SimulatedUnixPlatform) (socket : SocketDescription) : int =
        match socket.Domain with
        | SocketDomain.Inet -> SimulatedUnixPlatform.internetAddressFamily
        | SocketDomain.Inet6 -> SimulatedUnixPlatform.internetV6AddressFamily platform
        | SocketDomain.Unix -> AfUnix

    /// The number `socket(2)` takes for this socket's type, on both flavours.
    let private typeNumber (socket : SocketDescription) : int =
        match socket.Kind with
        | SocketKind.Stream -> SockStream
        | SocketKind.Datagram -> SockDgram
        | SocketKind.SeqPacket -> SockSeqPacket

    /// The protocol a kernel says this socket speaks. Measured
    /// (`docs/probes/socket-type`): an internet socket made with protocol 0
    /// reports the one it was given, and an `AF_UNIX` socket 0 always.
    let private protocolNumber (socket : SocketDescription) : int =
        match socket.Domain, socket.Kind with
        | SocketDomain.Unix, _ -> 0
        | (SocketDomain.Inet | SocketDomain.Inet6), SocketKind.Stream -> IpProtoTcp
        | (SocketDomain.Inet | SocketDomain.Inet6), SocketKind.Datagram -> IpProtoUdp
        | (SocketDomain.Inet | SocketDomain.Inet6), SocketKind.SeqPacket ->
            failwith
                "UnixSocket: an internet SOCK_SEQPACKET socket, which `socket` never creates (this is a bug in this library, or in a caller that assembled the state by hand)."

    let private isListening (socket : SocketDescription) : bool =
        match socket.Phase with
        | SocketPhase.Listening _ -> true
        | _ -> false

    [<RequireQualifiedAccess>]
    type private OptionCall =
        | Set
        | Get

    /// What a call about `option` answers on a socket whose domain or kind the
    /// option does not apply to, or `None` where it applies. Every row is
    /// measured (`docs/probes/sockopt-options/`, D and K), and the two kernels
    /// differ, as do the two directions on each: each layer of Linux's protocol
    /// stack answers a level that is not its own with its own errno.
    let private kindError
        (flavour : SimulatedUnixFlavour)
        (call : OptionCall)
        (option : ModelledOption)
        (socketId : SocketId)
        (socket : SocketDescription)
        : UnixError option
        =
        match option with
        | ModelledOption.ReuseAddress
        | ModelledOption.Error
        | ModelledOption.Linger
        | ModelledOption.LingerSeconds
        | ModelledOption.ReceiveTimeout
        | ModelledOption.SendTimeout
        | ModelledOption.Type
        | ModelledOption.Domain
        | ModelledOption.Protocol
        // It reaches here only on a socket that has it (`isModelledFor`).
        | ModelledOption.PacketInformation -> None
        // Measured (`docs/probes/socket-type`): Darwin has no such option, for any
        // socket.
        | ModelledOption.AcceptsConnections ->
            match flavour with
            | SimulatedUnixFlavour.Linux -> None
            | SimulatedUnixFlavour.Darwin -> Some UnixError.ENOPROTOOPT
        // Linux's, for `FastOpen`, are those of the level (measured,
        // `docs/probes/socket-extras` section F).
        | ModelledOption.FastOpen
        | ModelledOption.NoDelay ->
            match socket.Domain, socket.Kind, flavour with
            | (SocketDomain.Inet | SocketDomain.Inet6), SocketKind.Stream, _ -> None
            | SocketDomain.Inet, _, SimulatedUnixFlavour.Linux ->
                match call with
                | OptionCall.Set -> Some UnixError.ENOPROTOOPT
                | OptionCall.Get -> Some UnixError.EOPNOTSUPP
            | SocketDomain.Inet6, _, SimulatedUnixFlavour.Linux -> Some UnixError.ENOPROTOOPT
            | (SocketDomain.Inet | SocketDomain.Inet6), _, SimulatedUnixFlavour.Darwin -> Some UnixError.EINVAL
            | SocketDomain.Unix, _, SimulatedUnixFlavour.Linux -> Some UnixError.EOPNOTSUPP
            | SocketDomain.Unix, kind, SimulatedUnixFlavour.Darwin ->
                match call, kind with
                | OptionCall.Set, _ -> Some UnixError.EOPNOTSUPP
                | OptionCall.Get, SocketKind.Datagram -> Some UnixError.EINVAL
                | OptionCall.Get, SocketKind.Stream ->
                    // Measured on a stream socket with no peer; this kernel
                    // connects no Unix-domain socket, so every one has none.
                    match socket.Phase with
                    | SocketPhase.Idle -> Some UnixError.ENOTCONN
                    | phase ->
                        failwith
                            $"UnixSocket: Unix-domain socket %O{socketId} is in %A{phase}, which this kernel never puts one in (this is a bug in this library, or in a caller that assembled the state by hand)."
                | OptionCall.Get, SocketKind.SeqPacket ->
                    failwith
                        $"UnixSocket: socket %O{socketId} is a Darwin SOCK_SEQPACKET socket, which `socket` never creates (this is a bug in this library, or in a caller that assembled the state by hand)."
        | ModelledOption.Ipv6Only ->
            match socket.Domain, flavour with
            | SocketDomain.Inet6, _ -> None
            | SocketDomain.Inet, SimulatedUnixFlavour.Linux ->
                match call with
                | OptionCall.Set -> Some UnixError.ENOPROTOOPT
                | OptionCall.Get -> Some UnixError.EOPNOTSUPP
            | SocketDomain.Inet, SimulatedUnixFlavour.Darwin -> Some UnixError.EINVAL
            | SocketDomain.Unix, _ -> Some UnixError.EOPNOTSUPP

    /// The descriptor screens `setsockopt(2)` and `getsockopt(2)` share, which
    /// both flavours make ahead of anything about the option: EBADF, then
    /// ENOTSOCK.
    let private socketOf<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (fd : int)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<SocketId, UnixError>
        =
        match FileDescriptorRegistry.tryFindTarget fd (UnixSystemState.fileDescriptors system) with
        | None -> Error UnixError.EBADF
        | Some (OpenFileTarget.File _)
        | Some (OpenFileTarget.Directory _)
        | Some (OpenFileTarget.CharacterDevice _)
        | Some (OpenFileTarget.Fifo _)
        | Some (OpenFileTarget.Inotify _)
        | Some (OpenFileTarget.Pipe _)
        | Some (OpenFileTarget.Kqueue _)
        | Some (OpenFileTarget.Epoll _) -> Error UnixError.ENOTSOCK
        | Some (OpenFileTarget.Socket socketId) -> Ok socketId

    /// Everything `setsockopt(2)` decides before the kernel copies the option's
    /// value in: the step before the copy that `setsockopt` answers as a
    /// `CallProgress`. Changes nothing.
    let internal tryAdmitSetSockOpt<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (fd : int)
        (level : int)
        (optionName : int)
        (value : UserBuffer<'Address>)
        (optionLength : uint32)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<SetSockOptAdmission, SocketOptionRefusal>
        =
        let platform = system.Machine.UnixPlatform
        let flavour = SimulatedUnixPlatform.flavour platform
        let answered (error : UnixError) = Ok (SetSockOptAdmission.Answered error)

        // Darwin's `setsockopt` compares the value pointer with NULL before it
        // looks at the descriptor, whatever the option: measured EFAULT on a
        // closed descriptor, on a pipe, at an unknown level, and for an option
        // the socket's kind does not have. It asks only when the declared
        // length is non-zero.
        let darwinNullScreen : Result<UnixError option, SocketOptionRefusal> =
            match flavour with
            | SimulatedUnixFlavour.Linux -> Ok None
            | SimulatedUnixFlavour.Darwin ->
                if optionLength = 0u then
                    Ok None
                else
                    match value with
                    | UserBuffer.Unmapped 0UL -> Ok (Some UnixError.EFAULT)
                    | UserBuffer.Addressless -> Error (SocketOptionRefusal.Buffer BufferRefusal.AddresslessAtScreen)
                    | UserBuffer.Unmapped _
                    | UserBuffer.Mapped _
                    | UserBuffer.Opaque -> Ok None

        match darwinNullScreen with
        | Error refusal -> Error refusal
        | Ok (Some error) -> answered error
        | Ok None ->

        match socketOf fd system with
        | Error error -> answered error
        | Ok socketId ->

        // Linux reads the length as an `int` and refuses a negative one before
        // it dispatches on the option: measured EINVAL at an unknown level too,
        // and for an option the socket's kind does not have. Darwin reads it as
        // the `socklen_t` it is, so the same bits are a length of more than two
        // gigabytes there.
        if flavour = SimulatedUnixFlavour.Linux && int optionLength < 0 then
            answered UnixError.EINVAL
        else

        match decodeOption platform level optionName with
        | None
        | Some (ModelledOption.Error | ModelledOption.FastOpen) ->
            Error (SocketOptionRefusal.UnmodelledOption (socketId, level, optionName))
        | Some (ModelledOption.Type | ModelledOption.AcceptsConnections | ModelledOption.Domain | ModelledOption.Protocol) ->
            Error (SocketOptionRefusal.SetOfFixedOption (socketId, level, optionName))
        | Some option ->

        let socket = UnixMachineState.socket socketId system.Machine

        if not (isModelledFor option socket) then
            Error (SocketOptionRefusal.UnmodelledOption (socketId, level, optionName))
        else

        // Darwin refuses every option modelled here on a socket that can
        // neither send nor receive any more, ahead of the length and the copy:
        // measured EINVAL after a refused connect, whether or not the refusal
        // is still pending, even through an unmapped value, and after a reset
        // reached a connected socket, but not after a FIN, which shuts only
        // the receive side (`reset-binding.c`); and once the socket has shut
        // its send side as well (`tcp-shutdown.c`, section L, where
        // `SO_LINGER` answers EINVAL once both ends have shut writing). Linux
        // takes the option in every phase.
        let darwinShutDown =
            flavour = SimulatedUnixFlavour.Darwin
            && match socket.Phase with
               // No Darwin connect is left in flight.
               | SocketPhase.Connecting _ -> ReservedConnecting.fail "UnixSocket.setsockopt" socketId
               | SocketPhase.Refused _ -> true
               | SocketPhase.Established (connectionId, connectionEnd) ->
                   let transfer = (UnixMachineState.connection connectionId system.Machine).Transfer

                   match (TcpTransfer.towards connectionEnd transfer).Receiver with
                   | TcpEndState.Reset _ -> true
                   | TcpEndState.Open _ ->
                       TcpTransfer.receiveShut connectionEnd transfer
                       && TcpTransfer.sendShut connectionEnd transfer
                   | TcpEndState.Closed _ -> false
               | SocketPhase.Idle
               | SocketPhase.Listening _
               | SocketPhase.EstablishedPendingReport _
               | SocketPhase.DatagramPeer _ -> false

        if darwinShutDown then
            answered UnixError.EINVAL
        else

        // An option the socket does not have is answered ahead of the length
        // and the copy on both: measured through a short length and through an
        // unmapped value.
        match kindError flavour OptionCall.Set option socketId socket with
        | Some error -> answered error
        | None ->

        // Linux's IPv4 layer takes an option's value from its first byte if it is
        // given fewer than an `int`'s, and as 0 if it is given none (measured,
        // `docs/probes/packet-info` section O).
        let bytewise =
            flavour = SimulatedUnixFlavour.Linux
            && option = ModelledOption.PacketInformation
            && optionLength < uint32 optionIntSize

        let size = if bytewise then 1 else optionSize option

        // Darwin's IPv6 layer takes exactly an `int` for IPV6_V6ONLY, and every
        // other option here at least its size, all before it copies anything.
        // Linux's socket layer first takes an `int` for every option it holds,
        // and only then asks `SO_LINGER` for the rest of its `struct linger`,
        // and the timeouts for that of their `struct timeval`: so a length from
        // 4 to 7 through a faulting buffer answers EFAULT there, and through
        // real storage EINVAL. Measured at every length from 0 to 9, at 16, and
        // at 2^31 and its neighbours, and for a timeout at lengths from 0
        // to 17 and the same (`docs/probes/socket-timeout`, section L).
        let screenedLength, fullLength =
            match flavour, option with
            | SimulatedUnixFlavour.Darwin, ModelledOption.Ipv6Only -> optionLength = uint32 size, true
            | SimulatedUnixFlavour.Darwin, _ -> optionLength >= uint32 size, true
            | SimulatedUnixFlavour.Linux,
              (ModelledOption.Linger | ModelledOption.LingerSeconds | ModelledOption.ReceiveTimeout | ModelledOption.SendTimeout) ->
                optionLength >= uint32 optionIntSize, optionLength >= uint32 size
            | SimulatedUnixFlavour.Linux, ModelledOption.PacketInformation -> true, true
            | SimulatedUnixFlavour.Linux, _ -> optionLength >= uint32 size, true

        if not screenedLength then
            answered UnixError.EINVAL
        else if

            bytewise && optionLength = 0u
        then
            Ok SetSockOptAdmission.NoCopy
        else

        match flavour, option, value with
        // Linux's IPv6 layer takes a null value as 0 rather than copying it:
        // measured, the set succeeds and the option reads back 0.
        | SimulatedUnixFlavour.Linux, ModelledOption.Ipv6Only, UserBuffer.Unmapped 0UL -> Ok SetSockOptAdmission.NoCopy
        | _, _, UserBuffer.Unmapped _ -> answered UnixError.EFAULT
        | _, _, UserBuffer.Opaque -> Error (SocketOptionRefusal.Buffer BufferRefusal.OpaqueAtTransfer)
        | _, _, UserBuffer.Addressless -> Error (SocketOptionRefusal.Buffer BufferRefusal.AddresslessAtTransfer)
        | _, _, UserBuffer.Mapped _ ->
            if fullLength then
                Ok (SetSockOptAdmission.Transfer size)
            else
                answered UnixError.EINVAL

    /// A `setsockopt`, given the bytes `tryAdmitSetSockOpt` said the kernel
    /// copies, or `None` where it copies none: the step `setsockoptWithValue`
    /// takes. It runs the admission again itself, and fails loudly unless
    /// `supplied` is exactly what that copies.
    let internal trySetsockoptBytes<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (fd : int)
        (level : int)
        (optionName : int)
        (value : UserBuffer<'Address>)
        (optionLength : uint32)
        (supplied : ImmutableArray<byte> option)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<SetSockOptAnswer * ProcessView<'Thread, 'Handler, 'Address>, SocketOptionRefusal>
        =
        let neverRead (reason : string) =
            if supplied.IsSome then
                failwith
                    $"UnixSocket.setsockopt: the caller supplied a value that the kernel never reads, because %s{reason} (this is a bug in the caller)."

        // Everything after the admission, given the bytes the copy took, or
        // `None` where the kernel copies nothing.
        let proceed
            (copied : ImmutableArray<byte> option)
            : Result<SetSockOptAnswer * ProcessView<'Thread, 'Handler, 'Address>, SocketOptionRefusal>
            =
            let platform = system.Machine.UnixPlatform
            let flavour = SimulatedUnixPlatform.flavour platform

            let socketId =
                match socketOf fd system with
                | Ok socketId -> socketId
                | Error error ->
                    failwith
                        $"UnixSocket.setsockopt: fd %d{fd} answers %O{error}, yet the admission reached the copy (this is a bug in this library)."

            let socket = UnixMachineState.socket socketId system.Machine

            let option =
                match decodeOption platform level optionName with
                | Some option -> option
                | None ->
                    failwith
                        $"UnixSocket.setsockopt: option %d{optionName} at level %d{level} is not modelled, yet the admission reached the copy (this is a bug in this library)."

            let field (offset : int) : int =
                match copied with
                | Some bytes -> SimulatedUnixPlatform.decodeCInt platform bytes offset
                | None -> 0

            // The socket as the call would leave it, or the answer it gives
            // instead.
            let changed : Result<SocketDescription, Result<UnixError, SocketOptionRefusal>> =
                match option with
                | ModelledOption.Error
                | ModelledOption.Type
                | ModelledOption.AcceptsConnections
                | ModelledOption.Domain
                | ModelledOption.Protocol
                | ModelledOption.FastOpen ->
                    failwith
                        $"UnixSocket.setsockopt: %A{option}, which nothing sets, passed the admission, which refuses it (this is a bug in this library)."
                | ModelledOption.ReuseAddress ->
                    Ok
                        { socket with
                            ReuseAddress = field 0 <> 0
                        }
                | ModelledOption.NoDelay ->
                    Ok
                        { socket with
                            Options =
                                { socket.Options with
                                    NoDelay = field 0 <> 0
                                }
                        }
                | ModelledOption.PacketInformation ->
                    let value =
                        match copied with
                        | Some bytes when bytes.Length = 1 -> int bytes.[0]
                        | _ -> field 0

                    Ok
                        { socket with
                            Options =
                                { socket.Options with
                                    PacketInformation = value <> 0
                                }
                        }
                | ModelledOption.Ipv6Only ->
                    let hasAddress =
                        SocketAddressing.isBound socket.Addressing
                        || match socket.Phase with
                           | SocketPhase.Idle -> false
                           | SocketPhase.Listening _
                           | SocketPhase.EstablishedPendingReport _
                           | SocketPhase.Established _
                           | SocketPhase.Refused _
                           | SocketPhase.DatagramPeer _
                           // A connect binds its source before it sends.
                           | SocketPhase.Connecting _ -> true

                    // A port a refused connect gave back. Linux judges the
                    // option by the port the socket holds (`inet_num`), so it
                    // takes the option then (measured,
                    // `docs/probes/v6only-after-refusal`); Darwin answers
                    // EINVAL there too, but at the admission, which refuses
                    // every option on a refused socket, so only a Linux
                    // socket reaches here with such a port.
                    let portGivenBack =
                        socket.Ipv4Binding
                        |> Option.exists (fun binding -> not (PortHold.isHeld binding.PortHold))

                    match socket.Addressing with
                    | SocketAddressing.Inet6DualMode _ when portGivenBack ->
                        if field 0 <> 0 then
                            Error (Error (SocketOptionRefusal.Ipv6OnlyOnGivenBackPort socketId))
                        else
                            // Dual-mode it was, and dual-mode it stays.
                            Ok socket
                    | SocketAddressing.Inet6DualMode _
                    | SocketAddressing.Inet6V6Only _ when hasAddress -> Error (Ok UnixError.EINVAL)
                    // Unbound, so the move between the two cases carries no
                    // binding.
                    | SocketAddressing.Inet6DualMode _
                    | SocketAddressing.Inet6V6Only _ ->
                        Ok
                            { socket with
                                Addressing =
                                    if field 0 <> 0 then
                                        SocketAddressing.Inet6V6Only None
                                    else
                                        SocketAddressing.Inet6DualMode None
                            }
                    | SocketAddressing.Inet _
                    | SocketAddressing.Unix _ ->
                        failwith
                            $"UnixSocket.setsockopt: IPV6_V6ONLY reached socket %O{socketId}, which is %A{socket.Addressing}, though the option applies to no such socket and its errno is answered first (this is a bug in this library)."
                | ModelledOption.Linger
                | ModelledOption.LingerSeconds ->
                    let onOff = field 0
                    let linger = field optionIntSize

                    let stored (hundredths : int64) =
                        Ok
                            { socket with
                                Options =
                                    { socket.Options with
                                        Linger =
                                            {
                                                Enabled = onOff <> 0
                                                Hundredths = hundredths
                                            }
                                    }
                            }

                    match flavour, option with
                    | SimulatedUnixFlavour.Linux, ModelledOption.LingerSeconds ->
                        failwith
                            "UnixSocket.setsockopt: decoded SO_LINGER_SEC under Linux, which has no such option (this is a bug in this library)."
                    | SimulatedUnixFlavour.Linux, _ ->
                        if onOff = 0 then
                            // Measured: the time set alongside is dropped, and
                            // the one set before is kept.
                            stored socket.Options.Linger.Hundredths
                        elif linger < 0 then
                            Error (Error (SocketOptionRefusal.NegativeLingerTime (socketId, linger)))
                        else
                            stored (int64 linger * 100L)
                    | SimulatedUnixFlavour.Darwin, _ ->
                        // `so_linger` is sixteen bits of hundredths of a second.
                        // Turning lingering on screens the time as given, in its
                        // own unit, against what fits: measured EDOM at -1 and
                        // at 32768 hundredths (328 seconds), and at seconds
                        // whose product with 100 wraps into range. Any other set
                        // stores the product as a 32-bit `int` would hold it, cut
                        // to sixteen bits: measured at the wraps of both.
                        let scale, limit =
                            match option with
                            | ModelledOption.LingerSeconds -> 100, 32767 / 100
                            | _ -> 1, 32767

                        if onOff <> 0 && (linger < 0 || linger > limit) then
                            Error (Ok UnixError.EDOM)
                        else
                            stored (int64 (int16 (linger * scale)))
                | ModelledOption.ReceiveTimeout
                | ModelledOption.SendTimeout ->
                    let bytes =
                        match copied with
                        | Some bytes -> bytes
                        | None ->
                            failwith
                                "UnixSocket.setsockopt: a timeout reached its value with nothing copied, though the kernel copies one through every buffer (this is a bug in this library)."

                    let seconds = SimulatedUnixPlatform.decodeInt64 platform bytes 0

                    // Darwin's is an `int`, whose padding it ignores (measured,
                    // `docs/probes/socket-timeout`, section L).
                    let microseconds =
                        match flavour with
                        | SimulatedUnixFlavour.Linux -> SimulatedUnixPlatform.decodeInt64 platform bytes 8
                        | SimulatedUnixFlavour.Darwin -> int64 (SimulatedUnixPlatform.decodeCInt platform bytes 8)

                    let stored (timeout : SocketTimeout) =
                        Ok
                            { socket with
                                Options =
                                    if option = ModelledOption.SendTimeout then
                                        { socket.Options with
                                            SendTimeout = timeout
                                        }
                                    else
                                        { socket.Options with
                                            ReceiveTimeout = timeout
                                        }
                            }

                    // Whether the timeout fits in an `int64` of nanoseconds.
                    let fits =
                        let nanosecondsPerSecond = 1_000_000_000L
                        let whole = System.Int64.MaxValue / nanosecondsPerSecond

                        seconds < whole
                        || (seconds = whole
                            && microseconds * 1000L <= System.Int64.MaxValue % nanosecondsPerSecond)

                    let unmodelled =
                        Error (Error (SocketOptionRefusal.UnmodelledTimeout (socketId, seconds, microseconds)))

                    // Measured (`docs/probes/socket-timeout`, section O).
                    if microseconds < 0L || microseconds >= 1_000_000L then
                        Error (Ok UnixError.EDOM)
                    elif seconds < 0L then
                        match flavour with
                        | SimulatedUnixFlavour.Darwin -> Error (Ok UnixError.EDOM)
                        | SimulatedUnixFlavour.Linux -> unmodelled
                    elif seconds = 0L && microseconds = 0L then
                        stored SocketTimeout.Unlimited
                    elif not fits || (flavour = SimulatedUnixFlavour.Linux && microseconds % 1000L <> 0L) then
                        unmodelled
                    else
                        stored (SocketTimeout.After (seconds * 1_000_000L + microseconds))

            match changed with
            | Error (Ok error) -> Ok (SetSockOptAnswer.Failed error, system)
            | Error (Error refusal) -> Error refusal
            | Ok updated ->

            // Linux's TIME_WAIT record keeps the SO_REUSEADDR its end had on
            // entering it (`bind-late-reuse.c`); Darwin answers EINVAL above,
            // the socket being shut both ways.
            let inTimeWait =
                flavour = SimulatedUnixFlavour.Linux
                && match SocketPhase.connectionEnd socket.Phase with
                   | Some (connectionId, connectionEnd) ->
                       TcpTransfer.timeWait
                           connectionEnd
                           (UnixMachineState.connection connectionId system.Machine).Transfer
                   | None -> false

            if inTimeWait && updated.ReuseAddress <> socket.ReuseAddress then
                Error (SocketOptionRefusal.LinuxReuseAddressInTimeWait socketId)
            else

            let system =
                { system with
                    Machine =
                        { system.Machine with
                            Sockets = SocketTable.set socketId updated system.Machine.Sockets
                        }
                }

            Ok (SetSockOptAnswer.Set, system)

        match tryAdmitSetSockOpt fd level optionName value optionLength system with
        | Error refusal ->
            neverRead "the call is refused before the copy"
            Error refusal
        | Ok (SetSockOptAdmission.Answered error) ->
            neverRead $"the call answers %O{error} before the copy"
            Ok (SetSockOptAnswer.Failed error, system)
        | Ok SetSockOptAdmission.NoCopy ->
            neverRead "the kernel takes this value as 0 without copying it"
            proceed None
        | Ok (SetSockOptAdmission.Transfer length) ->
            match supplied with
            | None ->
                failwith
                    "UnixSocket.setsockopt: the kernel copies the option's value in, but the caller supplied none (this is a bug in the caller)."
            | Some bytes when bytes.IsDefault || bytes.Length <> length ->
                failwith
                    $"UnixSocket.setsockopt: the kernel copies %d{length} bytes of the option's value, but the caller supplied %d{(if bytes.IsDefault then 0 else bytes.Length)} (this is a bug in the caller)."
            | Some _ -> proceed supplied

    /// Everything `getsockopt(2)` decides before the kernel reads the caller's
    /// length cell: the step before the copy that `getsockopt` answers as a
    /// `CallProgress`. Changes nothing.
    let internal tryAdmitGetSockOpt<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (fd : int)
        (level : int)
        (optionName : int)
        (value : UserBuffer<'Address>)
        (length : UserBuffer<'Address>)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<GetSockOptAdmission, SocketOptionRefusal>
        =
        let flavour = SimulatedUnixPlatform.flavour system.Machine.UnixPlatform

        // Unlike `setsockopt`, the descriptor comes first on both flavours:
        // measured EBADF and ENOTSOCK through a null length cell.
        match socketOf fd system with
        | Error error -> Ok (GetSockOptAdmission.Answered error)
        | Ok socketId ->

        match decodeOption system.Machine.UnixPlatform level optionName with
        | None -> Error (SocketOptionRefusal.UnmodelledOption (socketId, level, optionName))
        | Some option ->

        let socket = UnixMachineState.socket socketId system.Machine

        if not (isModelledFor option socket) then
            Error (SocketOptionRefusal.UnmodelledOption (socketId, level, optionName))
        else

        let kind = kindError flavour OptionCall.Get option socketId socket

        // Linux answers an option the socket does not have before it reads
        // the cell, measured through a null one. Darwin reads the cell first
        // where it reads it at all, and `getsockopt` answers the option after.
        match flavour, kind with
        | SimulatedUnixFlavour.Linux, Some error -> Ok (GetSockOptAdmission.Answered error)
        | _ ->

        // Darwin reads the length cell only for a non-null value buffer:
        // measured, a null one with a null or an unmapped cell answers EFAULT
        // having taken a pending `SO_ERROR`, which a non-null one does not, and
        // answers an option the socket does not have whatever the cell is.
        match flavour, value with
        | SimulatedUnixFlavour.Darwin, UserBuffer.Unmapped 0UL -> Ok GetSockOptAdmission.SkipLength
        | SimulatedUnixFlavour.Darwin, UserBuffer.Addressless ->
            Error (SocketOptionRefusal.Buffer BufferRefusal.AddresslessAtScreen)
        | _ ->

        // Measured EFAULT on both for a null and for an unmapped cell, with
        // neither buffer written, and for `SO_ERROR` with a pending refusal
        // left pending.
        match length with
        | UserBuffer.Unmapped _ -> Ok (GetSockOptAdmission.Answered UnixError.EFAULT)
        | UserBuffer.Opaque -> Error (SocketOptionRefusal.Buffer BufferRefusal.OpaqueAtTransfer)
        | UserBuffer.Addressless -> Error (SocketOptionRefusal.Buffer BufferRefusal.AddresslessAtTransfer)
        | UserBuffer.Mapped _ -> Ok GetSockOptAdmission.ReadLength

    /// A `getsockopt`, given the `socklen_t` read out of the caller's length
    /// cell where `tryAdmitGetSockOpt` said the kernel reads it, or `None`
    /// where it does not: the step `getsockoptWithLength` takes. It runs the
    /// admission again itself, and fails loudly unless `declaredLength` is
    /// present exactly when that reads the cell.
    let internal tryGetsockoptLength<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (fd : int)
        (level : int)
        (optionName : int)
        (value : UserBuffer<'Address>)
        (length : UserBuffer<'Address>)
        (declaredLength : uint32 option)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<GetSockOptAnswer * ProcessView<'Thread, 'Handler, 'Address>, SocketOptionRefusal>
        =
        let lengthNeverRead (reason : string) =
            if declaredLength.IsSome then
                failwith
                    $"UnixSocket.getsockopt: the caller supplied a length that the kernel never reads, because %s{reason} (this is a bug in the caller)."

        // Everything after the admission, given the length the caller read
        // out of its cell, or `None` where the kernel never reads the cell.
        let proceed
            (declaredLength : uint32 option)
            : Result<GetSockOptAnswer * ProcessView<'Thread, 'Handler, 'Address>, SocketOptionRefusal>
            =
            let platform = system.Machine.UnixPlatform
            let flavour = SimulatedUnixPlatform.flavour platform

            let socketId =
                match socketOf fd system with
                | Ok socketId -> socketId
                | Error error ->
                    failwith
                        $"UnixSocket.getsockopt: fd %d{fd} answers %O{error}, yet the admission let the call proceed (this is a bug in this library)."

            let socket = UnixMachineState.socket socketId system.Machine

            let option =
                match decodeOption platform level optionName with
                | Some option -> option
                | None ->
                    failwith
                        $"UnixSocket.getsockopt: option %d{optionName} at level %d{level} is not modelled, yet the admission let the call proceed (this is a bug in this library)."

            match kindError flavour OptionCall.Get option socketId socket with
            // Darwin, whichever value buffer: measured, the cell keeps what the
            // caller put there.
            | Some error -> Ok (GetSockOptAnswer.Failed (error, None), system)
            | None ->

            // Linux's socket layer and TCP read the length as an `int`:
            // measured EINVAL at -1 and at 2^31, with neither buffer written.
            // Its IPv6 layer reads it as unsigned, so the same bits are a long
            // length there; so does Darwin everywhere.
            let negativeRefused =
                match flavour, option with
                | SimulatedUnixFlavour.Linux, ModelledOption.Ipv6Only -> false
                | SimulatedUnixFlavour.Linux, _ -> true
                | SimulatedUnixFlavour.Darwin, _ -> false

            match declaredLength with
            | Some declaredLength when negativeRefused && int declaredLength < 0 ->
                Ok (GetSockOptAnswer.Failed (UnixError.EINVAL, None), system)
            | _ ->

            let flag (isSet : bool) (whenSet : int) : int = if isSet then whenSet else 0

            let ints (values : int list) : ImmutableArray<byte> =
                values
                |> List.collect (SimulatedUnixPlatform.encodeCInt platform >> List.ofArray)
                |> ImmutableArray.CreateRange

            let linger = socket.Options.Linger
            let enabled = flag linger.Enabled 1

            let timeval (microseconds : int64) : ImmutableArray<byte> =
                // Darwin's `int` of microseconds, and its padding, which reads
                // back as zero (measured), are Linux's eight bytes: the
                // presets are all little-endian.
                Array.append
                    (SimulatedUnixPlatform.encodeInt64 platform (microseconds / 1_000_000L))
                    (SimulatedUnixPlatform.encodeInt64 platform (microseconds % 1_000_000L))
                |> ImmutableArray.CreateRange

            let timeout =
                match option with
                | ModelledOption.ReceiveTimeout -> socket.Options.ReceiveTimeout
                | ModelledOption.SendTimeout -> socket.Options.SendTimeout
                | _ -> SocketTimeout.Unlimited

            // What a copy-out of the value is refused for: Linux reports a
            // timeout rounded up to its tick, which only a whole second is
            // whatever the tick.
            let copyOutRefusal : SocketOptionRefusal option =
                match flavour, timeout with
                | SimulatedUnixFlavour.Linux, SocketTimeout.After microseconds when microseconds % 1_000_000L <> 0L ->
                    Some (SocketOptionRefusal.TimeoutReadBack (socketId, microseconds))
                | _ -> None

            let encoded, system =
                match option with
                | ModelledOption.ReuseAddress ->
                    // Darwin's `so_options & SO_REUSEADDR`, which is the option's
                    // bit; Linux's `sk_reuse`, which a set stores as 1 whatever
                    // non-zero value it was given. Both measured.
                    let whenSet =
                        match flavour with
                        | SimulatedUnixFlavour.Linux -> 1
                        | SimulatedUnixFlavour.Darwin -> SimulatedUnixPlatform.reuseAddressOption platform

                    ints [ flag socket.ReuseAddress whenSet ], system
                | ModelledOption.NoDelay ->
                    // Linux's `!!(nonagle & TCP_NAGLE_OFF)`; Darwin's
                    // `t_flags & TF_NODELAY`, whose bit is 4. Both measured.
                    let whenSet =
                        match flavour with
                        | SimulatedUnixFlavour.Linux -> 1
                        | SimulatedUnixFlavour.Darwin -> 4

                    ints [ flag socket.Options.NoDelay whenSet ], system
                | ModelledOption.Ipv6Only ->
                    let ipv6Only =
                        match socket.Addressing with
                        | SocketAddressing.Inet6V6Only _ -> true
                        | SocketAddressing.Inet _
                        | SocketAddressing.Inet6DualMode _
                        | SocketAddressing.Unix _ -> false

                    ints [ flag ipv6Only 1 ], system
                | ModelledOption.Linger ->
                    match flavour with
                    | SimulatedUnixFlavour.Linux -> ints [ enabled ; int (linger.Hundredths / 100L) ], system
                    | SimulatedUnixFlavour.Darwin -> ints [ enabled ; int linger.Hundredths ], system
                | ModelledOption.LingerSeconds -> ints [ enabled ; int (linger.Hundredths / 100L) ], system
                | ModelledOption.ReceiveTimeout
                | ModelledOption.SendTimeout ->
                    match timeout with
                    | SocketTimeout.Unlimited -> timeval 0L, system
                    | SocketTimeout.After microseconds -> timeval microseconds, system
                | ModelledOption.Type -> ints [ typeNumber socket ], system
                | ModelledOption.AcceptsConnections -> ints [ flag (isListening socket) 1 ], system
                | ModelledOption.Domain -> ints [ familyNumber platform socket ], system
                | ModelledOption.Protocol -> ints [ protocolNumber socket ], system
                // The length of a listener's queue of fast opens, which is 0
                // until it is set (measured, `docs/probes/socket-extras` section
                // F, in every state of a TCP socket, with
                // `net.ipv4.tcp_fastopen` at its default of 1; a machine that
                // sets 0x400 in it gives every listener one).
                | ModelledOption.FastOpen -> ints [ 0 ], system
                | ModelledOption.PacketInformation ->
                    let value = ints [ flag socket.Options.PacketInformation 1 ]

                    // Linux's IPv4 layer gives a buffer shorter than an `int` one
                    // byte, for a value that fits in it (measured,
                    // `docs/probes/packet-info` section O).
                    match flavour, declaredLength with
                    | SimulatedUnixFlavour.Linux, Some length when length < uint32 optionIntSize ->
                        ImmutableArray.Create (value, 0, 1), system
                    | _ -> value, system
                | ModelledOption.Error ->
                    match socket.Phase with
                    | SocketPhase.Connecting _ -> ReservedConnecting.fail "UnixSocket.getsockopt" socketId
                    | SocketPhase.Refused RefusalError.Pending ->
                        // Both kernels take the error before the copy-out, so a
                        // read that then faults has still taken it: measured
                        // through a null and an unmapped value buffer, through a
                        // null value buffer and a faulting length cell on Darwin,
                        // and at lengths 0 and 2.
                        let refusal =
                            UnixError.toRawErrnoUnder
                                (SimulatedUnixPlatform.rawErrnoNumbering platform)
                                UnixError.ECONNREFUSED

                        let system =
                            { system with
                                Machine =
                                    { system.Machine with
                                        Sockets =
                                            SocketTable.set
                                                socketId
                                                { socket with
                                                    Phase = SocketPhase.Refused RefusalError.Reported
                                                }
                                                system.Machine.Sockets
                                    }
                            }

                        ints [ refusal ], system
                    // A connected socket's pending error is its connection's
                    // (`TcpTransfer.takeError`): a reset's, which the read takes
                    // before the copy-out as a refusal's is (measured,
                    // `tcp-transfer.c` section S: ECONNRESET, or on Linux EPIPE
                    // after a FIN, then 0).
                    | SocketPhase.EstablishedPendingReport _
                    | SocketPhase.Established _ ->
                        match SocketPhase.connectionEnd socket.Phase with
                        | None ->
                            failwith
                                $"UnixSocket.getsockopt: socket %O{socketId} is in %A{socket.Phase}, which holds no connection end (this is a bug in this library)."
                        | Some (connectionId, connectionEnd) ->
                            let error, transfer =
                                TcpTransfer.takeError
                                    connectionEnd
                                    (UnixMachineState.connection connectionId system.Machine).Transfer

                            let reported =
                                match error with
                                | None -> 0
                                | Some error ->
                                    UnixError.toRawErrnoUnder
                                        (SimulatedUnixPlatform.rawErrnoNumbering platform)
                                        (TcpError.toUnixError error)

                            ints [ reported ],
                            { system with
                                Machine =
                                    UnixMachineState.withTransfer
                                        system.Scheduling.NanosecondsSinceBoot
                                        connectionId
                                        transfer
                                        system.Machine
                            }
                    // A UDP socket's pending error is an ICMP error's, which
                    // the read takes before the copy-out as a refusal's is,
                    // connected or not (measured, `udp-error.c` Y5 and Y7 in
                    // docs/plans/2026-10-18-udp-data-path: ECONNREFUSED, then
                    // 0, through a null value buffer and at length 0 too).
                    | SocketPhase.Idle
                    | SocketPhase.DatagramPeer _ when SocketTable.receivesDatagrams socket ->
                        match
                            DatagramReceiver.takeError (UnixMachineState.datagramReceiver socketId system.Machine)
                        with
                        | None, _ -> ints [ 0 ], system
                        | Some error, after ->
                            ints
                                [
                                    UnixError.toRawErrnoUnder (SimulatedUnixPlatform.rawErrnoNumbering platform) error
                                ],
                            { system with
                                Machine = UnixMachineState.withDatagramReceiver socketId after system.Machine
                            }
                    | SocketPhase.Idle
                    | SocketPhase.Listening _
                    | SocketPhase.Refused RefusalError.Reported
                    | SocketPhase.DatagramPeer _ -> ints [ 0 ], system

            // Linux's TCP, IPv4 and IPv6 layers store the length before they copy the
            // value; its socket layer, and Darwin everywhere, copy the value
            // first. Measured through overlapping buffers
            // (docs/probes/overlapping-output-order, and docs/probes/socket-extras
            // for TCP_FASTOPEN and docs/probes/packet-info for IP_PKTINFO), and through a null and an
            // unmapped value buffer at lengths 1 to 16, where a value that
            // faults leaves the length stored.
            let lengthFirst =
                match flavour with
                | SimulatedUnixFlavour.Darwin -> false
                | SimulatedUnixFlavour.Linux ->

                match option with
                | ModelledOption.NoDelay
                | ModelledOption.FastOpen
                | ModelledOption.PacketInformation
                | ModelledOption.Ipv6Only -> true
                | ModelledOption.ReuseAddress
                | ModelledOption.Error
                | ModelledOption.Linger
                | ModelledOption.LingerSeconds
                | ModelledOption.ReceiveTimeout
                | ModelledOption.SendTimeout
                | ModelledOption.Type
                | ModelledOption.AcceptsConnections
                | ModelledOption.Domain
                | ModelledOption.Protocol -> false

            let reported (copiedOut : ImmutableArray<byte>) : GetSockOptAnswer =
                if lengthFirst then
                    GetSockOptAnswer.Reported (GetSockOptStores.LengthThenValue copiedOut)
                else
                    GetSockOptAnswer.Reported (GetSockOptStores.ValueThenLength copiedOut)

            match declaredLength with
            | None ->
                // Darwin, through a null value buffer: nothing is copied, and the
                // length written back is 0, whatever the cell held (measured at
                // 2, 4 and -1) -- unless the cell faults.
                match length with
                | UserBuffer.Mapped _ -> Ok (reported ImmutableArray.Empty, system)
                | UserBuffer.Unmapped _ -> Ok (GetSockOptAnswer.Failed (UnixError.EFAULT, None), system)
                | UserBuffer.Opaque -> Error (SocketOptionRefusal.Buffer BufferRefusal.OpaqueAtTransfer)
                | UserBuffer.Addressless -> Error (SocketOptionRefusal.Buffer BufferRefusal.AddresslessAtTransfer)
            | Some declaredLength ->

            let count = int (min declaredLength (uint32 encoded.Length))

            if count = 0 then
                Ok (reported ImmutableArray.Empty, system)
            else

            match value with
            // Measured on both: EFAULT. Linux copies through a null value buffer
            // like any other address; Darwin never reaches here with one.
            | UserBuffer.Unmapped _ ->
                let overwritten = if lengthFirst then Some (uint32 count) else None
                Ok (GetSockOptAnswer.Failed (UnixError.EFAULT, overwritten), system)
            | UserBuffer.Opaque -> Error (SocketOptionRefusal.Buffer BufferRefusal.OpaqueAtTransfer)
            | UserBuffer.Addressless -> Error (SocketOptionRefusal.Buffer BufferRefusal.AddresslessAtTransfer)
            | UserBuffer.Mapped _ ->
                match copyOutRefusal with
                | Some refusal -> Error refusal
                | None -> Ok (reported (ImmutableArray.Create (encoded, 0, count)), system)

        match tryAdmitGetSockOpt fd level optionName value length system with
        | Error refusal ->
            lengthNeverRead "the call is refused before it would"
            Error refusal
        | Ok (GetSockOptAdmission.Answered error) ->
            lengthNeverRead $"the call answers %O{error} first"
            Ok (GetSockOptAnswer.Failed (error, None), system)
        | Ok GetSockOptAdmission.SkipLength ->
            lengthNeverRead "this flavour does not read it through a null value buffer"
            proceed None
        | Ok GetSockOptAdmission.ReadLength ->
            match declaredLength with
            | Some _ -> proceed declaredLength
            | None ->
                failwith
                    "UnixSocket.getsockopt: the kernel reads the caller's length cell, but the caller supplied no length (this is a bug in the caller)."

    /// `tryBind` once `Entry` has admitted its caller.
    let private tryBindIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (fd : int)
        (address : UserBuffer<'Address>)
        (declaredLength : uint32)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedBind<'Thread, 'Handler, 'Address>,
                  BindAnswer * ProcessView<'Thread, 'Handler, 'Address>
               >,
              BindRefusal
           >
        =
        match tryAdmitSockaddrCopy SockaddrCopySyscall.Bind fd address declaredLength system with
        | Error refusal -> Error (BindRefusal.Copy refusal)
        | Ok (SockaddrCopyAdmission.Answered _) ->
            tryBindBytes fd address declaredLength ImmutableArray.Empty system
            |> Result.map CallProgress.Answered
        // A copy of nothing reads nothing, so there is nothing to stop for.
        | Ok (SockaddrCopyAdmission.Transfer 0) ->
            tryBindBytes fd address declaredLength ImmutableArray.Empty system
            |> Result.map CallProgress.Answered
        | Ok (SockaddrCopyAdmission.Transfer length) ->
            {
                Fd = fd
                Address = address
                DeclaredLength = declaredLength
                Range = CopyRange.fromStart length
                System = system
            }
            |> CallProgress.NeedsCopyIn
            |> Ok

    /// `bind`, with a refusal answered as the `Error` rather than raised.
    let internal tryBind<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (address : UserBuffer<'Address>)
        (declaredLength : uint32)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<PausedBind<'Thread, 'Handler, 'Address>, BindAnswer * UnixSystem<'Thread, 'Handler, 'Address>>,
              BindRefusal
           >
        =
        Entry.call
            "UnixSocket.bind"
            CallerRequirement.Running
            caller
            (Shape.result (Shape.progress Shape.withSystem))
            (tryBindIn fd address declaredLength)
            system

    /// <summary>
    /// `bind(2)`: give `fd` the local address held in the process's
    /// `struct sockaddr`, which the process declared to be `declaredLength`
    /// bytes long.
    /// </summary>
    /// <remarks>
    /// `address` is the client's description of the process's address buffer
    /// (see `UserBuffer`), not the address itself. The kernel copies the whole
    /// declared length before it looks at any field, so a fault anywhere in
    /// those bytes is `EFAULT`. The client therefore passes
    /// `UserBuffer.Mapped` only when every one of the `declaredLength` bytes
    /// is readable, and `UserBuffer.Unmapped` when any of them is not.
    ///
    /// Every answer that the call gives before the kernel copies the sockaddr
    /// in comes first, as `CallProgress.Answered`, with the system unchanged: a
    /// bad descriptor, a non-socket, a length that the copy rejects outright,
    /// or a faulting address. Otherwise the call stops at the copy
    /// (`CallProgress.NeedsCopyIn`). The client then reads the bytes that
    /// `PausedBind.copyRange` names and passes them to `bindWithAddress`, which
    /// decodes the family, port and address itself. Darwin copies nothing at a
    /// length too short to reach `sa_family`, and Linux copies at any positive
    /// length; a call that copies nothing does not stop.
    ///
    /// `declaredLength` is the process's 32-bit length exactly as passed. Linux
    /// reads it as an `int` and Darwin as a `socklen_t`, so the platforms
    /// disagree about whether a length at or above 2^31 is negative.
    ///
    /// Which existing bindings the new one conflicts with depends on
    /// `SO_REUSEADDR` as `setsockopt` last left it, on this socket and on the
    /// others. Both flavours answer `EADDRINUSE` for two sockets on one port
    /// with overlapping addresses (the wildcard overlaps every address), and
    /// relax that under `SO_REUSEADDR` in different ways. Linux relaxes it when
    /// both sockets set the flag and the bound one is not listening. Darwin
    /// relaxes it when the new socket sets the flag, whatever the bound one
    /// does, for an address that differs from the bound one's (the wildcard
    /// beside a specific address, listening or not) and for the exact endpoint
    /// of an established connection. Linux's `listen` is judged by the same
    /// rule.
    ///
    /// Answers where the socket ended up, which for a request of port 0 is a
    /// port this kernel chose.
    /// </remarks>
    let bind<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (address : UserBuffer<'Address>)
        (declaredLength : uint32)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : CallProgress<PausedBind<'Thread, 'Handler, 'Address>, BindAnswer * UnixSystem<'Thread, 'Handler, 'Address>>
        =
        tryBind caller fd address declaredLength system
        |> Refusal.orRaise "UnixSocket.bind" BindRefusal.kind BindRefusal.describe

    /// `tryBindWithAddress` before `Entry.resume` hands back the system it
    /// answers in.
    let private tryBindWithAddressIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (copied : ImmutableArray<byte>)
        (paused : PausedBind<'Thread, 'Handler, 'Address>)
        : Result<BindAnswer * ProcessView<'Thread, 'Handler, 'Address>, BindRefusal>
        =
        CallProgress.requirePaused "UnixSocket.bindWithAddress" "UnixSocket.bind" paused
        CopyRange.require "UnixSocket.bindWithAddress" paused.Range copied
        tryBindBytes paused.Fd paused.Address paused.DeclaredLength copied paused.System

    /// `bindWithAddress`, with a refusal answered as the `Error` rather than raised.
    let internal tryBindWithAddress<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (copied : ImmutableArray<byte>)
        (paused : PausedBind<'Thread, 'Handler, 'Address>)
        : Result<BindAnswer * UnixSystem<'Thread, 'Handler, 'Address>, BindRefusal>
        =
        Entry.resume (Shape.result Shape.withSystem) (tryBindWithAddressIn copied paused)

    /// <summary>
    /// Finish the `bind` that `paused` holds. `copied` is exactly the bytes that
    /// `PausedBind.copyRange` names, read by the client from the process's
    /// address buffer; the kernel reads the family, port and address from
    /// them. See `bind`.
    /// </summary>
    /// <remarks>
    /// The answer's system is built from the one `paused` holds, so the client
    /// calls this before doing anything else to the system (see `PausedBind`).
    /// </remarks>
    /// <exception cref="T:System.InvalidOperationException">`copied` is not exactly `PausedBind.copyRange`'s `ByteCount` long.</exception>
    let bindWithAddress<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (copied : ImmutableArray<byte>)
        (paused : PausedBind<'Thread, 'Handler, 'Address>)
        : BindAnswer * UnixSystem<'Thread, 'Handler, 'Address>
        =
        tryBindWithAddress copied paused
        |> Refusal.orRaise "UnixSocket.bindWithAddress" BindRefusal.kind BindRefusal.describe

    /// `trySetsockopt` once `Entry` has admitted its caller.
    let private trySetsockoptIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (fd : int)
        (level : int)
        (optionName : int)
        (value : UserBuffer<'Address>)
        (optionLength : uint32)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedSetSockOpt<'Thread, 'Handler, 'Address>,
                  SetSockOptAnswer * ProcessView<'Thread, 'Handler, 'Address>
               >,
              SocketOptionRefusal
           >
        =
        match tryAdmitSetSockOpt fd level optionName value optionLength system with
        | Error refusal -> Error refusal
        | Ok (SetSockOptAdmission.Answered _)
        | Ok SetSockOptAdmission.NoCopy ->
            trySetsockoptBytes fd level optionName value optionLength None system
            |> Result.map CallProgress.Answered
        | Ok (SetSockOptAdmission.Transfer length) ->
            {
                Fd = fd
                Level = level
                OptionName = optionName
                Value = value
                OptionLength = optionLength
                Range = CopyRange.fromStart length
                System = system
            }
            |> CallProgress.NeedsCopyIn
            |> Ok

    /// `setsockopt`, with a refusal answered as the `Error` rather than raised.
    let internal trySetsockopt<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (level : int)
        (optionName : int)
        (value : UserBuffer<'Address>)
        (optionLength : uint32)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedSetSockOpt<'Thread, 'Handler, 'Address>,
                  SetSockOptAnswer * UnixSystem<'Thread, 'Handler, 'Address>
               >,
              SocketOptionRefusal
           >
        =
        Entry.call
            "UnixSocket.setsockopt"
            CallerRequirement.Running
            caller
            (Shape.result (Shape.progress Shape.withSystem))
            (trySetsockoptIn fd level optionName value optionLength)
            system

    /// <summary>
    /// `setsockopt(2)`: set the socket option `optionName` at `level` to the
    /// value held in the process's value buffer, which the process declared to
    /// be `optionLength` bytes long.
    /// </summary>
    /// <remarks>
    /// `value` is the client's description of the process's value buffer (see
    /// `UserBuffer`), not the value itself.
    ///
    /// Every answer that the call gives before the kernel copies the value in
    /// comes first, as `CallProgress.Answered`, with the system unchanged. So
    /// does the answer of a call that copies no value at all, such as Linux's
    /// `IPV6_V6ONLY` through a null pointer, which Linux takes as 0. Otherwise
    /// the call stops at the copy (`CallProgress.NeedsCopyIn`). The client then
    /// reads the bytes that `PausedSetSockOpt.copyRange` names and passes them
    /// to `setsockoptWithValue`, which finishes the call.
    ///
    /// `level` and `optionName` are in the simulated platform's own numbering;
    /// `SimulatedUnixPlatform`'s `socketOptionLevel`, `tcpOptionLevel`,
    /// `ipv4OptionLevel` and `ipv6OptionLevel`, with the option names beside them, name the pairs
    /// modelled. Setting `SO_ERROR` is refused as an unmodelled option: both
    /// kernels answer ENOPROTOOPT, but where among the other screens is
    /// unmeasured. `optionLength` is the process's `socklen_t` exactly as
    /// passed: the platforms disagree about whether a length at or above 2^31
    /// is negative.
    ///
    /// What each option takes, measured on both (`docs/probes/sockopt-options/`):
    ///
    /// - `SO_REUSEADDR`, `TCP_NODELAY` and `IPV6_V6ONLY`: any non-zero `int`
    ///   sets the option and zero clears it. `IPV6_V6ONLY` changes only on a
    ///   socket with no address: once it is bound, listening or connected, the
    ///   set answers EINVAL on both, after the copy.
    /// - `SO_LINGER` takes a `struct linger`. On Linux an `l_onoff` of zero
    ///   turns lingering off and keeps the linger time, and a non-zero one
    ///   turns it on with `l_linger` seconds; a negative time is refused. On
    ///   Darwin, `l_linger` is hundredths of a second (`SO_LINGER_SEC` takes
    ///   seconds); a set turning lingering on answers EDOM, changing nothing,
    ///   unless the time is between 0 and 32767 hundredths, and every other
    ///   set stores the time cut to sixteen bits, whatever `l_onoff` is.
    /// - `SO_RCVTIMEO` and `SO_SNDTIMEO` take a `struct timeval`, sixteen
    ///   bytes on both, whose
    ///   `tv_usec` is eight bytes on Linux and four on Darwin, and `{0, 0}`
    ///   means no timeout (`docs/probes/socket-timeout`). A `tv_usec` outside
    ///   0 to 999999 answers EDOM, and so does a negative `tv_sec` on Darwin.
    ///   Refused: a timeout of more than `Int64.MaxValue` nanoseconds; and on
    ///   Linux, a negative `tv_sec`, and a timeout that is not a whole number
    ///   of milliseconds, which Linux rounds up to its tick, a fact of the
    ///   kernel's build that this library does not model.
    /// - `IP_PKTINFO` takes an `int`, any but zero setting it; Linux takes a value
    ///   shorter than that from its first byte, and one of no bytes as 0. It is
    ///   modelled on an IPv4 UDP socket alone, and what it does is
    ///   `UnixReadWrite.recvmsg`'s to say.
    ///
    /// `SO_RCVTIMEO` bounds each call that goes to sleep receiving from the
    /// socket, and on Linux in `accept`, from then on, and `SO_SNDTIMEO` each
    /// that goes to sleep sending; one already asleep keeps the timeout it has.
    /// The timeout is counted on Linux from when the call was made, and on Darwin
    /// from when it last went to sleep. A receive sleeps again when another
    /// takes what woke it, and a write whenever it has filled the room it was
    /// given. Its passing wakes the thread, and the call's finishing function
    /// says what the call then answers: EAGAIN if nothing else has happened
    /// (or, for a write that has taken some of its bytes, their count), and
    /// otherwise what `finishRead`, `finishWrite`, `finishSendFile` and
    /// `UnixConnection.finishAccept` say. On Linux a signal that interrupts a
    /// call with a timeout ends it with EINTR even under a handler installed
    /// with `SA_RESTART`.
    ///
    /// A Linux `sendfile` that would sleep on a socket with an `SO_SNDTIMEO` is
    /// refused: Linux gives each piece of the file a timeout of its own, and how
    /// it cuts the file up is not modelled.
    ///
    /// `TCP_NODELAY` has no observable effect, since a loopback transfer is
    /// delivered at once whatever its size. `SO_LINGER`'s effect on `close`
    /// belongs with `close`: with a time of zero, the close of a connected
    /// socket is abortive, a reset unless both FINs have arrived. A close it
    /// would make wait is refused: with a positive time, for bytes still in
    /// the send buffer, on Linux whatever `O_NONBLOCK` is and on Darwin
    /// through a blocking description; and so is Darwin's close under a time
    /// of zero after its own FIN, still queued, met the peer's, whose reset
    /// waits on the peer's reads. So is any close of its last descriptor
    /// while a call in flight that the close does not end holds it, whatever
    /// the time. Every other close is the one it would be anyway: a FIN, or a
    /// reset if bytes were left unread.
    ///
    /// An option persists until the next `setsockopt` of it, and no later
    /// failure of another call undoes it. A change on a listener does not reach
    /// a connection already waiting to be accepted: the socket `accept(2)`
    /// makes for one holds the options the listener had when it completed (see
    /// `QueuedConnection`). A Linux change of `SO_REUSEADDR` on a connected
    /// socket in `TIME_WAIT` is refused: Linux judges a later bind of the
    /// endpoint by the flag as it stood when the end entered `TIME_WAIT`, and
    /// this kernel by the socket's flag, which agrees only while it has not
    /// changed.
    /// </remarks>
    let setsockopt<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (level : int)
        (optionName : int)
        (value : UserBuffer<'Address>)
        (optionLength : uint32)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : CallProgress<
              PausedSetSockOpt<'Thread, 'Handler, 'Address>,
              SetSockOptAnswer * UnixSystem<'Thread, 'Handler, 'Address>
           >
        =
        trySetsockopt caller fd level optionName value optionLength system
        |> Refusal.orRaise "UnixSocket.setsockopt" SocketOptionRefusal.kind SocketOptionRefusal.describe

    /// `trySetsockoptWithValue` before `Entry.resume` hands back the system it
    /// answers in.
    let private trySetsockoptWithValueIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (copied : ImmutableArray<byte>)
        (paused : PausedSetSockOpt<'Thread, 'Handler, 'Address>)
        : Result<SetSockOptAnswer * ProcessView<'Thread, 'Handler, 'Address>, SocketOptionRefusal>
        =
        CallProgress.requirePaused "UnixSocket.setsockoptWithValue" "UnixSocket.setsockopt" paused
        CopyRange.require "UnixSocket.setsockoptWithValue" paused.Range copied

        trySetsockoptBytes
            paused.Fd
            paused.Level
            paused.OptionName
            paused.Value
            paused.OptionLength
            (Some copied)
            paused.System

    /// `setsockoptWithValue`, with a refusal answered as the `Error` rather than raised.
    let internal trySetsockoptWithValue<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (copied : ImmutableArray<byte>)
        (paused : PausedSetSockOpt<'Thread, 'Handler, 'Address>)
        : Result<SetSockOptAnswer * UnixSystem<'Thread, 'Handler, 'Address>, SocketOptionRefusal>
        =
        Entry.resume (Shape.result Shape.withSystem) (trySetsockoptWithValueIn copied paused)

    /// <summary>
    /// Finish the `setsockopt` that `paused` holds. `copied` is exactly the
    /// bytes that `PausedSetSockOpt.copyRange` names, read by the client from
    /// the process's value buffer: the option's value. See `setsockopt`.
    /// </summary>
    /// <remarks>
    /// The answer's system is built from the one `paused` holds, so the client
    /// calls this before doing anything else to the system (see
    /// `PausedSetSockOpt`).
    /// </remarks>
    /// <exception cref="T:System.InvalidOperationException">`copied` is not exactly `PausedSetSockOpt.copyRange`'s `ByteCount` long.</exception>
    let setsockoptWithValue<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (copied : ImmutableArray<byte>)
        (paused : PausedSetSockOpt<'Thread, 'Handler, 'Address>)
        : SetSockOptAnswer * UnixSystem<'Thread, 'Handler, 'Address>
        =
        trySetsockoptWithValue copied paused
        |> Refusal.orRaise "UnixSocket.setsockoptWithValue" SocketOptionRefusal.kind SocketOptionRefusal.describe

    /// `tryGetsockopt` once `Entry` has admitted its caller.
    let private tryGetsockoptIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (fd : int)
        (level : int)
        (optionName : int)
        (value : UserBuffer<'Address>)
        (length : UserBuffer<'Address>)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedGetSockOpt<'Thread, 'Handler, 'Address>,
                  GetSockOptAnswer * ProcessView<'Thread, 'Handler, 'Address>
               >,
              SocketOptionRefusal
           >
        =
        match tryAdmitGetSockOpt fd level optionName value length system with
        | Error refusal -> Error refusal
        | Ok (GetSockOptAdmission.Answered _)
        | Ok GetSockOptAdmission.SkipLength ->
            tryGetsockoptLength fd level optionName value length None system
            |> Result.map CallProgress.Answered
        | Ok GetSockOptAdmission.ReadLength ->
            {
                Fd = fd
                Level = level
                OptionName = optionName
                Value = value
                Length = length
                System = system
            }
            |> CallProgress.NeedsCopyIn
            |> Ok

    /// `getsockopt`, with a refusal answered as the `Error` rather than raised.
    let internal tryGetsockopt<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (level : int)
        (optionName : int)
        (value : UserBuffer<'Address>)
        (length : UserBuffer<'Address>)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedGetSockOpt<'Thread, 'Handler, 'Address>,
                  GetSockOptAnswer * UnixSystem<'Thread, 'Handler, 'Address>
               >,
              SocketOptionRefusal
           >
        =
        Entry.call
            "UnixSocket.getsockopt"
            CallerRequirement.Running
            caller
            (Shape.result (Shape.progress Shape.withSystem))
            (tryGetsockoptIn fd level optionName value length)
            system

    /// <summary>
    /// `getsockopt(2)`: read the socket option `optionName` at `level` into
    /// the process's value buffer, whose length the process keeps in its
    /// length cell.
    /// </summary>
    /// <remarks>
    /// `value` and `length` are the client's descriptions of the process's
    /// value buffer and length cell (see `UserBuffer`), not their contents.
    /// The answer carries what the client stores into them, and in which order
    /// (`GetSockOptAnswer`); this library stores nothing.
    ///
    /// Every answer that the call gives before the kernel reads the length
    /// cell comes first, as `CallProgress.Answered`. So does the answer of a
    /// call that never reads the cell: Darwin's for a null value buffer, which
    /// reads the option and has the client store a length of 0 in the cell.
    /// Otherwise the call stops at the read of the cell
    /// (`CallProgress.NeedsCopyIn`). The client then reads the `socklen_t` in
    /// the cell and passes it to `getsockoptWithLength`, which finishes the
    /// call. The bytes copied out are the first that many bytes of the option's
    /// value, and at most its size; their count is the length stored back in
    /// the cell.
    ///
    /// `level` and `optionName` are numbered as for `setsockopt`.
    ///
    /// What each option reads, measured on both (`docs/probes/sockopt-options/`):
    ///
    /// - `SO_REUSEADDR` is 0 when the option is clear; when it is set, Linux
    ///   reports 1 and Darwin reports the option's own number, 4.
    /// - `TCP_NODELAY` is 0 when clear; when set, Linux reports 1 and Darwin 4,
    ///   its flag's bit.
    /// - Linux's `TCP_FASTOPEN` is 0, since setting it is refused, and this
    ///   machine's `net.ipv4.tcp_fastopen` is the default, 1, with which no
    ///   listener takes fast opens unless asked to.
    /// - `IPV6_V6ONLY` is 0 or 1.
    /// - `IP_PKTINFO` is 0 or 1, which Linux gives a buffer shorter than an `int`
    ///   as a single byte.
    /// - `SO_LINGER` is a `struct linger` whose `l_onoff` is 0 or 1 and whose
    ///   `l_linger` is the time in seconds on Linux, in hundredths of a second
    ///   on Darwin, and in seconds through Darwin's `SO_LINGER_SEC` (the
    ///   hundredths over 100, rounded toward zero).
    /// - `SO_RCVTIMEO` and `SO_SNDTIMEO` are a `struct timeval`, `{0, 0}` for no timeout. Linux
    ///   reads back the timeout rounded up to its tick, which this library does
    ///   not model, so there only a whole number of seconds is reported, and
    ///   copying out any other is refused.
    /// - `SO_ERROR` is the raw ECONNREFUSED that a refused connection left
    ///   pending (`SocketPhase.Refused RefusalError.Pending`), the raw error
    ///   that a reset left pending on a connected socket, the raw ECONNREFUSED
    ///   that an ICMP port-unreachable error left pending on a UDP socket, and
    ///   0 otherwise. Reading a pending error takes it, whether or not the
    ///   copy-out then succeeds: a socket in `SocketPhase.Refused` is left
    ///   `Refused RefusalError.Reported`, and a connected or UDP socket is left
    ///   with nothing pending. Only a call that fails before reading the option leaves the
    ///   error pending: one answered before the cell is read, or a Linux one
    ///   declaring a negative length.
    ///
    /// Reading any option but `SO_ERROR` changes nothing.
    /// </remarks>
    let getsockopt<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (level : int)
        (optionName : int)
        (value : UserBuffer<'Address>)
        (length : UserBuffer<'Address>)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : CallProgress<
              PausedGetSockOpt<'Thread, 'Handler, 'Address>,
              GetSockOptAnswer * UnixSystem<'Thread, 'Handler, 'Address>
           >
        =
        tryGetsockopt caller fd level optionName value length system
        |> Refusal.orRaise "UnixSocket.getsockopt" SocketOptionRefusal.kind SocketOptionRefusal.describe

    /// `tryGetsockoptWithLength` before `Entry.resume` hands back the system it
    /// answers in.
    let private tryGetsockoptWithLengthIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (declaredLength : uint32)
        (paused : PausedGetSockOpt<'Thread, 'Handler, 'Address>)
        : Result<GetSockOptAnswer * ProcessView<'Thread, 'Handler, 'Address>, SocketOptionRefusal>
        =
        CallProgress.requirePaused "UnixSocket.getsockoptWithLength" "UnixSocket.getsockopt" paused

        tryGetsockoptLength
            paused.Fd
            paused.Level
            paused.OptionName
            paused.Value
            paused.Length
            (Some declaredLength)
            paused.System

    /// `getsockoptWithLength`, with a refusal answered as the `Error` rather than raised.
    let internal tryGetsockoptWithLength<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (declaredLength : uint32)
        (paused : PausedGetSockOpt<'Thread, 'Handler, 'Address>)
        : Result<GetSockOptAnswer * UnixSystem<'Thread, 'Handler, 'Address>, SocketOptionRefusal>
        =
        Entry.resume (Shape.result Shape.withSystem) (tryGetsockoptWithLengthIn declaredLength paused)

    /// Finish the `getsockopt` that `paused` holds. `declaredLength` is the
    /// `socklen_t` that the client read from the process's length cell. See
    /// `getsockopt`.
    ///
    /// The answer's system is built from the one `paused` holds, so the client
    /// calls this before doing anything else to the system (see
    /// `PausedGetSockOpt`).
    let getsockoptWithLength<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (declaredLength : uint32)
        (paused : PausedGetSockOpt<'Thread, 'Handler, 'Address>)
        : GetSockOptAnswer * UnixSystem<'Thread, 'Handler, 'Address>
        =
        tryGetsockoptWithLength declaredLength paused
        |> Refusal.orRaise "UnixSocket.getsockoptWithLength" SocketOptionRefusal.kind SocketOptionRefusal.describe

    /// `tryProcPidFdSocketInfo` once `Entry` has admitted its caller.
    let private tryProcPidFdSocketInfoIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (fd : int)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<ProcSocketInfoAnswer, ProcSocketInfoRefusal>
        =
        let platform = system.Machine.UnixPlatform

        match SimulatedUnixPlatform.flavour platform with
        | SimulatedUnixFlavour.Linux -> Error (ProcSocketInfoRefusal.NoSuchCall SimulatedUnixFlavour.Linux)
        | SimulatedUnixFlavour.Darwin ->

        match socketOf fd system with
        | Error error -> Ok (ProcSocketInfoAnswer.Failed error)
        | Ok socketId ->

        let socket = UnixMachineState.socket socketId system.Machine
        let flag (isSet : bool) (number : int) : int = if isSet then number else 0

        Ok (
            ProcSocketInfoAnswer.Reported
                {
                    SoiFamily = familyNumber platform socket
                    SoiType = typeNumber socket
                    SoiProtocol = protocolNumber socket
                    SoiOptions =
                        flag (isListening socket) (SimulatedUnixPlatform.acceptsConnectionsOption platform)
                        ||| flag socket.ReuseAddress (SimulatedUnixPlatform.reuseAddressOption platform)
                        ||| flag socket.Options.Linger.Enabled (SimulatedUnixPlatform.lingerOption platform)
                }
        )

    /// `procPidFdSocketInfo`, with a refusal answered as the `Error` rather than raised.
    let internal tryProcPidFdSocketInfo<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<ProcSocketInfoAnswer, ProcSocketInfoRefusal>
        =
        Entry.call
            "UnixSocket.procPidFdSocketInfo"
            CallerRequirement.Running
            caller
            Shape.answer
            (tryProcPidFdSocketInfoIn fd)
            system

    /// Darwin's `proc_pidfdinfo(getpid(), fd, PROC_PIDFDSOCKETINFO, ...)`: what
    /// the caller's descriptor `fd` says its socket is.
    ///
    /// A descriptor the process does not have open is `EBADF`, and one that is not
    /// a socket is `ENOTSOCK`.
    ///
    /// This function takes no buffer: the client stores the answer in the
    /// process's, whose size the client checks. It answers for the calling
    /// process's descriptors alone.
    ///
    /// Throws `PlatformNotSupportedException` on Linux, which has no such call.
    let procPidFdSocketInfo<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : ProcSocketInfoAnswer
        =
        tryProcPidFdSocketInfo caller fd system
        |> Refusal.orRaise "UnixSocket.procPidFdSocketInfo" ProcSocketInfoRefusal.kind ProcSocketInfoRefusal.describe
