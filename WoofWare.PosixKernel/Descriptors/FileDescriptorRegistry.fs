namespace WoofWare.PosixKernel

/// Identity of an open file description. Never visible to a process: no modelled
/// syscall reports one (Linux's `kcmp(2)`, which would, is not modelled), so
/// this exists purely to let two file descriptors denote the *same* open file
/// description rather than two equal copies of one.
[<Struct>]
type OpenFileDescriptionId =
    | OpenFileDescriptionId of value : int64

    override this.ToString () : string =
        match this with
        | OpenFileDescriptionId value -> string<int64> value

/// Identity of a socket. The simulated process never sees one:
/// `UnixPathResolution.fstat` refuses a socket, so no modelled syscall reports
/// a socket's identity.
///
/// It is deliberately *not* an inode number, although Linux puts sockets on
/// `sockfs` and gives each one an inode: a Darwin `AF_INET` socket reports
/// `st_dev` and `st_ino` of 0, so no number exists on which both platforms
/// agree. It is the key of the machine's socket table, which a client reads
/// with `UnixSystem.socket`, and it keeps two sockets from contending under
/// `flock` (see `OpenFileObject.Socket`). It is a sibling of
/// `OpenFileDescriptionId`, not of `InodeNumber`.
[<Struct>]
type SocketId =
    | SocketId of value : int64

    override this.ToString () : string =
        match this with
        | SocketId value -> string<int64> value

/// Identity of one TCP connection — the kernel object a completed loopback
/// handshake creates. Never visible to a process.
///
/// Distinct from either endpoint's `SocketId`, because a connection can
/// outlive the sockets that made it. When the connecting socket closes while
/// its connection waits in a listener's accept queue, the connection can still
/// be accepted, and `accept(2)` returns a working descriptor onto it. The
/// server end has no socket at all until that accept. The kernel keeps its
/// connections in a table of its own, which a client does not read.
[<Struct>]
type ConnectionId =
    | ConnectionId of value : int64

    override this.ToString () : string =
        match this with
        | ConnectionId value -> string<int64> value

/// Which end of a TCP connection a socket is.
///
/// Recorded by the call that makes the socket an end, rather than inferred
/// from its binding: a socket connected to its own address has the same
/// address at both ends.
[<RequireQualifiedAccess>]
type ConnectionEnd =
    /// The connecting socket: the one whose `connect(2)` opened the
    /// connection.
    | Client
    /// The socket that `accept(2)` made for the connection.
    | Server

/// Identity of a pipe. Never visible to the simulated process: `fstat` reports
/// the inode numbers the pipe table mints for it, which are a separate thing.
///
/// Its jobs are to be what the pipe table keys on, and what both ends of one
/// pipe share, so that they contend under `flock` (see `OpenFileObject.Pipe`).
[<Struct>]
type PipeId =
    | PipeId of value : int64

    override this.ToString () : string =
        match this with
        | PipeId value -> string<int64> value

/// Which end of a pipe a descriptor names.
[<RequireQualifiedAccess>]
type PipeEnd =
    /// The end `read(2)` takes bytes from: the first descriptor `pipe(2)` returns.
    | Read
    /// The end `write(2)` puts bytes into: the second descriptor `pipe(2)`
    /// returns.
    | Write

/// The communication domain of a socket this kernel can create.
///
/// Only the domains a socket can actually *be*, so this is narrower than any
/// `AF_*` list: `UnixSocket.socket` answers or refuses every other domain
/// before a socket exists.
[<RequireQualifiedAccess>]
type SocketDomain =
    /// `AF_INET`.
    | Inet
    /// `AF_INET6`.
    | Inet6
    /// `AF_UNIX`.
    | Unix

/// The communication semantics of a socket this kernel can create: what
/// `getsockopt(SO_TYPE)` would report for it.
///
/// No `SOCK_RAW`: an internet raw socket is one `UnixSocket.socket` refuses,
/// and Linux makes an `AF_UNIX` `SOCK_RAW` request into a `SOCK_DGRAM` socket.
[<RequireQualifiedAccess>]
type SocketKind =
    /// `SOCK_STREAM`.
    | Stream
    /// `SOCK_DGRAM`.
    | Datagram
    /// `SOCK_SEQPACKET`. Reachable only in the `AF_UNIX` domain under the Linux
    /// flavour.
    | SeqPacket

/// The protocol a socket was asked for.
///
/// Holds no numbering of its own: `UnixSocket.socket` reads the caller's
/// protocol number in the simulated flavour's numbering, and this is the
/// condition that number named.
[<RequireQualifiedAccess>]
type SocketProtocol =
    /// The default protocol for this domain and kind: the caller passed 0, or,
    /// on Linux, named `AF_UNIX`'s only protocol.
    | Default
    /// TCP.
    | Tcp
    /// UDP.
    | Udp

/// How a socket holds the port its binding names.
[<RequireQualifiedAccess>]
type PortHold =
    /// The port is reserved outright: `bind(2)` chose it, or the implicit bind
    /// of a `listen(2)`, or of a datagram socket's `connect(2)` or write, or it
    /// is the port of the listener an accepted socket came from.
    | Reserved
    /// A stream socket's `connect(2)` chose the port by its own implicit bind,
    /// for the four-tuple it connects. Linux's search for another connect's
    /// port shares such a port towards another destination, where it passes
    /// over a reserved one.
    | Connected
    /// A TCP connect that met `ECONNREFUSED` gave the port back: on Linux
    /// unless `bind(2)` chose the port (`InetBinding.LockedPort`), and on
    /// Darwin whatever chose it. `getsockname` goes on reporting the port, but
    /// the socket no longer keeps other sockets off it. A Linux socket that has
    /// given its port back binds, listens and connects as a socket without a
    /// port does, choosing a new port at its binding's address.
    | GivenBack

[<RequireQualifiedAccess>]
module internal PortHold =
    /// Whether the socket holds the port at all, against other sockets'
    /// binds and against a search for a free port.
    let isHeld (hold : PortHold) : bool =
        match hold with
        | PortHold.Reserved
        | PortHold.Connected -> true
        | PortHold.GivenBack -> false

/// The local address an IP socket holds, once `bind(2)` — or a call that binds
/// implicitly — has given it one. Generic in the family's endpoint and address,
/// so that one definition serves IPv4 and IPv6 and an IPv4 binding cannot hold
/// an IPv6 address: see `Ipv4Binding` and `Ipv6Binding`.
type InetBinding<'Endpoint, 'Address> =
    {
        /// Where the socket is bound, with any source-address resolution a
        /// connect performed already applied: a wildcard-bound or unbound IPv4
        /// socket that connects over loopback reads back 127.0.0.1 here.
        Endpoint : 'Endpoint
        /// The address the process's own `bind(2)` gave the socket, or `None`
        /// when the binding arose implicitly (a connect or listen minted it).
        /// This is the kernel state that Linux calls SOCK_BINDADDR_LOCK. When
        /// `ECONNREFUSED` reaches a Linux connect, Linux reverts `Endpoint`'s
        /// address to this one (the wildcard when `None`) and keeps the port.
        /// Darwin keeps the resolved address.
        LockedAddress : 'Address option
        /// Whether the process's own `bind(2)` chose the port: true only when it
        /// asked for a non-zero one. The kernel state Linux calls
        /// SOCK_BINDPORT_LOCK: a datagram `connect(AF_UNSPEC)` there keeps a
        /// locked port and drops an unlocked one, measured
        /// (`docs/probes/udp-connect/dissolve.py`), so a socket bound to
        /// `0.0.0.0:5555` dissolves to `0.0.0.0:5555` where one bound to
        /// `0.0.0.0:0` dissolves to nothing.
        LockedPort : bool
        /// How the socket holds `Endpoint`'s port: reserved, chosen by a
        /// stream connect for its four-tuple, or given back by a connect that
        /// met `ECONNREFUSED`.
        PortHold : PortHold
    }

/// An IPv4 socket's local address: the binding of an `AF_INET` socket, and the
/// transport of a dual-mode `AF_INET6` one bound to a v4-mapped address.
type Ipv4Binding = InetBinding<Ipv4Endpoint, Ipv4Address>

/// An IPv6 socket's native local address. This kernel has no IPv6 transport, so
/// no socket holds one yet.
type Ipv6Binding = InetBinding<Ipv6Endpoint, Ipv6Address>

/// A dual-mode `AF_INET6` socket's local address (one with `IPV6_V6ONLY` off).
[<RequireQualifiedAccess>]
type DualModeBinding =
    /// Bound to a v4-mapped address (`::ffff:a.b.c.d`): the socket's transport
    /// is IPv4, and this is its IPv4 binding, which the socket presents to a
    /// process as the v4-mapped IPv6 address.
    | Mapped of Ipv4Binding
    /// Bound to a native IPv6 address. This kernel has no IPv6 transport, so no
    /// socket holds one yet.
    | Native of Ipv6Binding

/// `SO_LINGER` as a socket holds it.
type SocketLinger =
    {
        /// `l_onoff`: whether a close lingers at all.
        Enabled : bool
        /// `l_linger`, in hundredths of a second, kept whether or not `Enabled`
        /// is. Darwin keeps it at this resolution in sixteen bits, and a set
        /// stores the low sixteen bits of what it computes (measured); Linux
        /// keeps whole seconds, so its value here is always a multiple of 100.
        Hundredths : int64
    }

/// How long a call that sleeps on a socket waits: a socket's `SO_RCVTIMEO` or
/// `SO_SNDTIMEO`.
[<RequireQualifiedAccess>]
type SocketTimeout =
    /// It waits for ever: what a socket starts with, and what setting `{0, 0}`
    /// says.
    | Unlimited
    /// It stops waiting after this many microseconds: more than 0, and few
    /// enough to count in nanoseconds in an `int64`.
    | After of microseconds : int64

/// When a call asleep on a socket stops waiting, by the socket's timeout.
[<RequireQualifiedAccess>]
type SocketDeadline =
    /// Never: the socket had no timeout.
    | Never
    /// At this instant, in nanoseconds since boot.
    | At of nanosecondsSinceBoot : int64
    /// The socket had a timeout, but it ends past the last instant the clock can
    /// represent (`Int64.MaxValue` nanoseconds since boot), so it never passes,
    /// and `UnixWait.deadlines` holds no deadline for it. It is a call with a
    /// timeout all the same: under Linux, a signal whose handler was installed
    /// with `SA_RESTART` still ends it with `EINTR`.
    | BeyondClock

[<RequireQualifiedAccess>]
module internal SocketDeadline =
    /// The instant at which the call gives up, if the clock ever reaches it.
    let instant (deadline : SocketDeadline) : int64 option =
        match deadline with
        | SocketDeadline.At instant -> Some instant
        | SocketDeadline.Never
        | SocketDeadline.BeyondClock -> None

    /// When a sleep begun at `now`, in nanoseconds since boot, under `timeout`
    /// gives up.
    let ofTimeout (now : int64) (timeout : SocketTimeout) : SocketDeadline =
        match timeout with
        | SocketTimeout.Unlimited -> SocketDeadline.Never
        | SocketTimeout.After microseconds ->
            let nanoseconds = Checked.(*) microseconds 1000L

            if now > System.Int64.MaxValue - nanoseconds then
                SocketDeadline.BeyondClock
            else
                SocketDeadline.At (now + nanoseconds)

/// Socket options that `setsockopt(2)` sets and `getsockopt(2)` reads. The
/// socket keeps `SO_REUSEADDR` in `SocketDescription.ReuseAddress` and
/// `IPV6_V6ONLY` in its `SocketAddressing` instead.
///
/// The socket that `accept(2)` returns has the listener's options as they
/// were when its connection completed: see `QueuedConnection`.
type SocketOptions =
    {
        /// `TCP_NODELAY`, which turns Nagle's algorithm off. It has no
        /// observable effect here: a loopback transfer is delivered at once
        /// whatever its size, so there is nothing for the algorithm to hold
        /// back.
        NoDelay : bool
        /// `SO_LINGER`, which changes what a close of a connected socket does.
        /// With lingering on and a time of zero, the close is usually
        /// abortive: a reset. `UnixSocket.setsockopt` states the rules in
        /// full, including the closes that this library refuses.
        Linger : SocketLinger
        /// `SO_RCVTIMEO`, which bounds a receive that sleeps on the socket, and
        /// a Linux accept. A Darwin accept ignores it.
        ReceiveTimeout : SocketTimeout
        /// `SO_SNDTIMEO`, which bounds a write, a send or a Darwin `sendfile`
        /// that sleeps on the socket.
        SendTimeout : SocketTimeout
        /// `IP_PKTINFO`, which has a `recvmsg` say where each datagram was sent
        /// and which interface it came by. Only an IPv4 UDP socket has it on.
        PacketInformation : bool
    }

[<RequireQualifiedAccess>]
module internal SocketOptions =
    /// What a socket starts with on both kernels, measured: every option off,
    /// a linger time of zero, and no timeout. `IPV6_V6ONLY` is not here but in
    /// the socket's `SocketAddressing`.
    let initial : SocketOptions =
        {
            NoDelay = false
            Linger =
                {
                    Enabled = false
                    Hundredths = 0L
                }
            ReceiveTimeout = SocketTimeout.Unlimited
            SendTimeout = SocketTimeout.Unlimited
            PacketInformation = false
        }

/// A completed connection waiting in a listener's accept queue, with the options
/// the socket `accept(2)` makes for it will hold.
///
/// Measured on both flavours, a connection's server end takes its copy of the
/// listener's options when the connection completes, not at the accept
/// (`docs/plans/2026-10-08-tcp-shutdown-linger/queued-options.c`): a change to
/// the listener's options while the connection waits leaves this alone.
///
/// Holds no `IPV6_V6ONLY`: a listener cannot change it (EINVAL once a socket
/// has an address), so the accepted socket takes the listener's at the accept.
type QueuedConnection =
    {
        /// The connection.
        Connection : ConnectionId
        /// The `SO_REUSEADDR` the accepted socket will hold: the listener's when
        /// the connection completed.
        ReuseAddress : bool
        /// The other options the accepted socket will hold: the listener's when
        /// the connection completed, except that under Darwin a listener
        /// lingering for no time gave it a linger of 120 seconds, and none
        /// gives it a timeout.
        Options : SocketOptions
        /// Whether the accepted socket will be drained
        /// (`SocketDescription.Drained`): whether the listener was when the
        /// connection completed.
        Drained : bool
    }

/// What `listen(2)` gave a socket: the backlog it was called with, and the
/// queue from which `accept(2)` takes completed connections.
type ListenState =
    {
        /// The backlog that the process passed to `listen(2)`, exactly as
        /// passed. `UnixConnection.connect` derives from it how many completed
        /// connections the accept queue holds, using the machine's
        /// `somaxconn` (`UnixSystem.soMaxConn`, set by
        /// `UnixBootImage.withSoMaxConn`):
        ///
        /// - Linux holds `backlog + 1` connections. A negative backlog, or one
        ///   above `somaxconn`, counts as `somaxconn`, so the queue then holds
        ///   `somaxconn + 1`.
        /// - Darwin holds `backlog` connections. A backlog of 0 or less, or one
        ///   above `somaxconn`, counts as `somaxconn`, so `listen(fd, 0)`
        ///   holds `somaxconn` connections, not none.
        ///
        /// A connect to a listener whose queue is full is refused.
        Backlog : int
        /// Completed connections not yet accepted, oldest first. `accept(2)`
        /// takes from the head, so it returns connections in the order in
        /// which their connects completed.
        Queue : QueuedConnection list
    }

[<RequireQualifiedAccess>]
module internal ListenState =
    /// The connections the accept queue holds, oldest first.
    let connections (listenState : ListenState) : ConnectionId list =
        listenState.Queue |> List.map (fun queued -> queued.Connection)

/// Whether the `ECONNREFUSED` that ended a connect is still waiting to be
/// reported. The kernels keep it in a slot of its own beside the socket's
/// state (Linux's `sk_err`, Darwin's `so_error`), and this library keeps it in
/// `SocketPhase.Refused`.
[<RequireQualifiedAccess>]
type RefusalError =
    /// ECONNREFUSED is pending, and an `SO_ERROR` read will report it.
    | Pending
    /// The ECONNREFUSED has been reported, by a blocking connect or by an
    /// `SO_ERROR` read, and nothing is pending.
    | Reported

/// A TCP connect in flight: what a socket in `SocketPhase.Connecting` holds.
///
/// Its representation is internal, so a later version may change what it
/// holds without breaking a client; a client builds none. Nothing in this
/// version makes one: see `SocketPhase.Connecting`.
[<RequireQualifiedAccess>]
type ConnectAttempt =
    internal
        {
            // What else it must hold is the design of the connect that stays in
            // flight: the SYN retransmit schedule (the attempt, the next
            // deadline), and what readiness and `SO_ERROR` report meanwhile
            // (`docs/probes/connect-park`, rows T2 and T3).
            /// Where the connect is aimed.
            Destination : SocketAddress
        }

/// Where a socket is in its connection lifecycle. One value, rather than an
/// `IsListening` flag beside a connection field, because the states are
/// mutually exclusive in the kernel being modelled: a listening socket cannot
/// also be connected, and two fields would represent that conjunction only to
/// forbid it by invariant.
///
/// What a refused socket's later connects answer is measured:
/// `probe3.c`/`probe4.c` on Linux (2026-08-21; see
/// https://github.com/Smaug123/WoofWare.PawPrint/blob/6b4aeb4fce455e8c187157ce020d1058fb0821bf/docs/plans/2026-08-21-socket-connect.md
/// for the full table), and Darwin
/// 27.0.0 (2026-09-25).
[<RequireQualifiedAccess>]
type SocketPhase =
    /// Fresh from `socket(2)`, dissolved by a Linux `AF_UNSPEC` connect, or
    /// reset when `ECONNREFUSED` reached a Linux connect. Whether the socket is
    /// bound is recorded in `SocketDescription.Addressing`, not here.
    | Idle
    /// `listen(2)` has been called.
    | Listening of ListenState
    /// A non-blocking connect completed, and no later connect has reported
    /// that completion yet: the next `connect(2)` answers SUCCESS exactly
    /// once (Linux; Darwin never enters this state — its retry answers
    /// EISCONN directly, so its non-blocking completion goes straight to
    /// `Established`).
    ///
    /// Only `connect(2)` enters it, so the socket is the connection's
    /// `ConnectionEnd.Client`.
    | EstablishedPendingReport of connection : ConnectionId
    /// Connected, as the given end of the connection. `connect(2)` answers
    /// EISCONN.
    | Established of connection : ConnectionId * connectionEnd : ConnectionEnd
    /// A connect met `ECONNREFUSED`. (This is the errno, not a refusal by this
    /// library.)
    ///
    /// After a non-blocking connect, the `ECONNREFUSED` is `Pending`, and an
    /// `SO_ERROR` read reports it and leaves it `Reported`. A blocking connect
    /// reports it as the call's own errno: Darwin's socket is then here with
    /// the error `Reported`, and Linux's goes to `Idle` instead.
    ///
    /// On Linux the next `connect(2)` resets the socket to `Idle`, wherever it
    /// is aimed, and answers ECONNREFUSED if the error is `Pending` and
    /// ECONNABORTED if it is `Reported`. Darwin's `connect(2)` never resets
    /// it: every one answers EISCONN, whatever the destination, and the socket
    /// stays here.
    | Refused of error : RefusalError
    /// A datagram socket's default peer, which `connect(2)` on the socket set.
    /// A `write` or `send` on the socket sends to the peer, and the socket
    /// receives only datagrams whose source is the peer. A later connect
    /// changes the peer, and a Linux `AF_UNSPEC` connect dissolves it, which
    /// returns the socket to `Idle`.
    ///
    /// The peer is in the socket's own family, which
    /// `UnixSystem.checkInvariants` checks. This kernel connects only an IPv4
    /// datagram socket, so the peer is always a `SocketAddress.Inet`.
    | DatagramPeer of peer : SocketAddress
    /// A TCP connect is in flight: under Linux, one to a listener whose accept
    /// queue was full, which retransmits its SYN until the listener has room.
    /// A non-blocking connect leaves the socket here, answering `EINPROGRESS`,
    /// and so does a blocking one a signal interrupts without `SA_RESTART`;
    /// either completes at a later retransmit.
    ///
    /// Reserved: nothing puts a socket here yet, because this library refuses a
    /// connect to a full listener (it throws `UnmodelledException`, and does
    /// not answer `ECONNREFUSED`). `UnixSystem.checkInvariants` reports a
    /// socket here as a defect.
    | Connecting of attempt : ConnectAttempt

[<RequireQualifiedAccess>]
module SocketPhase =
    /// Whether `listen(2)` has been called: the reading `bind(2)`'s conflict
    /// rule takes.
    let isListening (phase : SocketPhase) : bool =
        match phase with
        | SocketPhase.Listening _ -> true
        | SocketPhase.Idle
        | SocketPhase.EstablishedPendingReport _
        | SocketPhase.Established _
        | SocketPhase.Refused _
        | SocketPhase.DatagramPeer _
        | SocketPhase.Connecting _ -> false

    /// The connection of which a connected stream socket is one end, and which
    /// end: `EstablishedPendingReport` is the connecting socket's end
    /// (`ConnectionEnd.Client`), because only `connect(2)` enters it.
    ///
    /// `None` in every phase without a connection of its own. A listener is
    /// one of those: the connections in its queue are not its own ends.
    let connectionEnd (phase : SocketPhase) : (ConnectionId * ConnectionEnd) option =
        match phase with
        | SocketPhase.Established (connection, connectionEnd) -> Some (connection, connectionEnd)
        | SocketPhase.EstablishedPendingReport connection -> Some (connection, ConnectionEnd.Client)
        | SocketPhase.Idle
        | SocketPhase.Listening _
        | SocketPhase.Refused _
        | SocketPhase.DatagramPeer _
        // A connect in flight has no connection yet.
        | SocketPhase.Connecting _ -> None

/// The loud failure of a call that meets a socket in `SocketPhase.Connecting`,
/// which is reserved, where what the call does to a connect in flight is
/// behaviour this library does not model.
[<RequireQualifiedAccess>]
module internal ReservedConnecting =
    /// `call` met the socket `socket`, which is in `SocketPhase.Connecting`.
    let fail (call : string) (socket : SocketId) : 'a =
        failwith
            $"%s{call}: socket %O{socket} has a connect in flight, and what this call does to one is not modelled. Nothing in this version puts a socket in SocketPhase.Connecting, which is reserved until a connect to a full listener is modelled, and UnixSystem.checkInvariants reports a socket in it as ReservedSocketPhase (this is a bug in this library, or in a caller that assembled the state by hand)."

    /// `call` met a socket in `SocketPhase.Connecting`, without its identity.
    let failOfPhase (call : string) : 'a =
        failwith
            $"%s{call}: a socket has a connect in flight, and what this call does to one is not modelled. Nothing in this version puts a socket in SocketPhase.Connecting, which is reserved until a connect to a full listener is modelled, and UnixSystem.checkInvariants reports a socket in it as ReservedSocketPhase (this is a bug in this library, or in a caller that assembled the state by hand)."

/// A socket's domain, with its `IPV6_V6ONLY` where it is an IPv6 socket, and
/// the local address it holds, typed in the domain's own addresses.
///
/// One value rather than three fields because they constrain one another.
/// `IPV6_V6ONLY` changes only while a socket has no address (measured: EINVAL
/// once it has one), so `setsockopt(2)` moves between the two IPv6 cases only
/// without a binding.
///
/// This kernel has no IPv6 transport and binds no Unix-domain socket. An IPv6
/// socket talks only to IPv4 peers, through v4-mapped addresses
/// (`::ffff:a.b.c.d`), and only with `IPV6_V6ONLY` off. So the bindings of
/// `Inet6V6Only` and `Unix`, and `DualModeBinding.Native`, are never held yet:
/// `UnixSystem.checkInvariants` reports a socket holding one.
[<RequireQualifiedAccess>]
type SocketAddressing =
    /// `AF_INET`, and where it is bound, if anywhere.
    | Inet of binding : Ipv4Binding option
    /// `AF_INET6` with `IPV6_V6ONLY` off, and where it is bound, if anywhere.
    | Inet6DualMode of binding : DualModeBinding option
    /// `AF_INET6` with `IPV6_V6ONLY` on, and where it is bound, if anywhere.
    /// Every address it could hold is a native IPv6 one, so it is never bound
    /// yet.
    | Inet6V6Only of binding : Ipv6Binding option
    /// `AF_UNIX`, and the name it is bound to, if any. Never bound yet.
    | Unix of name : UnixSocketName option

[<RequireQualifiedAccess>]
module SocketAddressing =
    /// The domain `socket(2)` was given.
    let domain (addressing : SocketAddressing) : SocketDomain =
        match addressing with
        | SocketAddressing.Inet _ -> SocketDomain.Inet
        | SocketAddressing.Inet6DualMode _
        | SocketAddressing.Inet6V6Only _ -> SocketDomain.Inet6
        | SocketAddressing.Unix _ -> SocketDomain.Unix

    /// Whether the socket holds a local address, in any family.
    let internal isBound (addressing : SocketAddressing) : bool =
        match addressing with
        | SocketAddressing.Inet binding -> binding.IsSome
        | SocketAddressing.Inet6DualMode binding -> binding.IsSome
        | SocketAddressing.Inet6V6Only binding -> binding.IsSome
        | SocketAddressing.Unix name -> name.IsSome

    /// The IPv4 binding the socket holds, if it holds one: an `AF_INET`
    /// socket's binding, or a dual-mode socket's `DualModeBinding.Mapped` one.
    /// `None` for a socket bound in any other way, as well as for an unbound
    /// one: see `isBound`.
    let internal ipv4Binding (addressing : SocketAddressing) : Ipv4Binding option =
        match addressing with
        | SocketAddressing.Inet binding -> binding
        | SocketAddressing.Inet6DualMode (Some (DualModeBinding.Mapped binding)) -> Some binding
        | SocketAddressing.Inet6DualMode (Some (DualModeBinding.Native _))
        | SocketAddressing.Inet6DualMode None
        | SocketAddressing.Inet6V6Only _
        | SocketAddressing.Unix _ -> None

    /// What a new socket in `domain` starts with: no address, and on an IPv6
    /// socket the `IPV6_V6ONLY` the machine's sysctl gives
    /// (`ipv6OnlyByDefault`, which `UnixBootImage.withIpv6OnlyByDefault` sets).
    let initial (domain : SocketDomain) (ipv6OnlyByDefault : bool) : SocketAddressing =
        match domain with
        | SocketDomain.Inet -> SocketAddressing.Inet None
        | SocketDomain.Inet6 when ipv6OnlyByDefault -> SocketAddressing.Inet6V6Only None
        | SocketDomain.Inet6 -> SocketAddressing.Inet6DualMode None
        | SocketDomain.Unix -> SocketAddressing.Unix None

    /// The same socket bound at the IPv4 `binding` instead, or unbound for
    /// `None`. A dual-mode socket holds an IPv4 binding as
    /// `DualModeBinding.Mapped`.
    ///
    /// An `Inet6V6Only` or `Unix` socket has nowhere to hold an IPv4 binding,
    /// so giving one a binding throws, as a bug in the caller, which should
    /// have answered for the socket before it reached an IPv4 binding.
    let internal replaceBinding (binding : Ipv4Binding option) (addressing : SocketAddressing) : SocketAddressing =
        match addressing, binding with
        | SocketAddressing.Inet _, _ -> SocketAddressing.Inet binding
        | SocketAddressing.Inet6DualMode _, _ ->
            SocketAddressing.Inet6DualMode (binding |> Option.map DualModeBinding.Mapped)
        | SocketAddressing.Inet6V6Only _, None -> SocketAddressing.Inet6V6Only None
        | SocketAddressing.Unix _, None -> SocketAddressing.Unix None
        | (SocketAddressing.Inet6V6Only _ | SocketAddressing.Unix _), Some binding ->
            failwith
                $"SocketAddressing.replaceBinding: %A{addressing} has no IPv4 transport, so it cannot be bound at %s{Ipv4Endpoint.toString binding.Endpoint} (this is a bug in the caller)."

/// A socket, as the emulated kernel's socket table holds it.
///
/// Carries no identity of its own: the table is keyed by `SocketId`, so a field
/// here would be a second copy of the key, free to disagree with it.
type SocketDescription =
    {
        /// The domain given to `socket(2)`, fixed for the socket's life, with
        /// its `IPV6_V6ONLY` and its local address. Unbound until `bind(2)` or
        /// a call that binds implicitly.
        Addressing : SocketAddressing
        /// The socket's type, as `getsockopt(SO_TYPE)` reports it, and likewise
        /// fixed. Not always the type `socket(2)` was asked for: see `SocketKind`.
        Kind : SocketKind
        /// The protocol given to `socket(2)`, likewise fixed.
        Protocol : SocketProtocol
        /// Whether `SO_REUSEADDR` is set on this socket. `setsockopt(2)` sets
        /// and clears it at any point in the socket's life, `getsockopt(2)`
        /// reads it back, and `accept(2)` gives the socket it returns the
        /// listener's value as it was when its connection completed.
        ///
        /// Its effect is on which bindings conflict, which `bind(2)` and Linux's
        /// `listen(2)` decide from the value each socket holds at the time of
        /// the call rather than when it was bound. See `UnixSocket.bind`.
        ReuseAddress : bool
        /// The other options this kernel stores for the socket. See
        /// `SocketOptions`.
        Options : SocketOptions
        /// Where this socket is in its connection lifecycle: idle, listening
        /// (with the accept queue), connected, or stopped by `ECONNREFUSED`.
        ///
        /// `bind(2)` reads it too: on both flavours, a listening socket's
        /// address conflicts with a second bind, where a socket that is only
        /// bound may not.
        Phase : SocketPhase
        /// Under Darwin, whether a close has drained the socket: xnu's
        /// `SS_DRAINING`, which a close of a descriptor sets when an `accept(2)`,
        /// a read or write of a connection, or a receive on a UDP socket, is
        /// asleep through it, or a sleeping `select(2)` watches it. That ends
        /// every such accept, read, write or receive asleep on the socket, through
        /// whichever descriptor, but only the selects that watch the descriptor
        /// closed: one that watches a duplicate of it sleeps on. A socket is
        /// drained from its `accept(2)`, too, if the listener was drained when the
        /// connection completed.
        /// Never under Linux, whose close ends no call.
        ///
        /// It lasts for the socket's life. On a listener, a second `listen(2)`
        /// changing nothing, an accept that finds a connection queued takes
        /// it, and one that would sleep answers `ECONNABORTED` as soon as
        /// anything wakes it, a connection or a signal. On an end of a
        /// connection, a read or a write that would sleep answers `EBADF`
        /// instead, a write having first taken the room there was, and one
        /// that finds bytes, a FIN or room for all it writes answers as it
        /// would have. On a UDP socket, a receive that would sleep answers
        /// `EBADF` instead, and one that finds a datagram or the error takes
        /// it.
        Drained : bool
        /// How many bytes of data a Darwin `connectx(2)` left in the send buffer of
        /// the socket when its connection was refused, which `EVFILT_WRITE` counts as
        /// taken for the rest of the socket's life. 0 but in `SocketPhase.Refused`.
        UnsentAtRefusal : int
        /// The uid the kernel holds this socket to, fixed for its life: XNU's
        /// `so_cred`, Linux's `sk_uid`. It is the effective uid of the process
        /// that made the socket with `socket(2)`, whatever that process's
        /// credentials become later. An accepted socket carries its
        /// listener's uid on Darwin, and on Linux the effective uid of the
        /// process that accepted it, as it was then.
        ///
        /// Darwin's `bind(2)` consults it: see `UnixSocket.bind`. Linux
        /// consults it only for `SO_REUSEPORT`, which this kernel does not
        /// model.
        Uid : UserId
    }

    /// The domain given to `socket(2)`.
    member this.Domain : SocketDomain = SocketAddressing.domain this.Addressing

    /// The IPv4 binding this socket holds, if it holds one. See
    /// `SocketAddressing.ipv4Binding`.
    member internal this.Ipv4Binding : Ipv4Binding option =
        SocketAddressing.ipv4Binding this.Addressing

/// What an open file description refers to, for deciding whether two `flock(2)`
/// locks can contend: two descriptions' locks can contend only when their
/// objects are equal, and then do when their owners differ and their modes
/// conflict.
///
/// This is the contention key, not a general identity. Every Linux epoll and
/// inotify instance is `AnonymousInode`, because they all share one inode, so
/// equal objects do not mean the same instance. To tell two epoll or inotify
/// instances apart, compare their `OpenFileDescriptionId`s; a socket or a pipe
/// is identified by the `SocketId` or `PipeId` in its `OpenFileTarget`. For a
/// file, `File`'s inode is the identity: two separate `open`s of one file,
/// even through different hard links, give different descriptions but the
/// same inode.
[<RequireQualifiedAccess>]
type OpenFileObject =
    /// A regular file, directory, or anything else `open(2)` returned a
    /// descriptor for, identified by the inode it resolved to at open time.
    /// Not by path: renaming or deleting the path leaves this description
    /// naming the same file, which is what a real kernel does.
    | File of inode : InodeNumber
    /// A file on Linux's `anon_inodefs`: an epoll instance or an inotify
    /// instance, and `eventfd`, `timerfd` and `signalfd` live here too.
    ///
    /// **Payload-free on purpose, and it is a `flock` fact rather than an
    /// aesthetic one.** Every anon-inode file in a process shares a *single*
    /// inode, so they all contend with one another. Measured on Linux 6.18.5:
    /// two `epoll_create1` descriptors and an `eventfd` all report
    /// `st_dev=13, st_ino=15`; `flock(LOCK_EX|LOCK_NB)` succeeds on the first
    /// and returns `EWOULDBLOCK` on either of the others; and releasing the
    /// first lets the second take it.
    ///
    /// So giving each epoll instance its own identity here would be wrong in a way a
    /// process can see: this kernel would grant two exclusive locks where Linux
    /// grants one. `OpenFileObject` is the contention key (see this type's
    /// summary), not a general-purpose identity — code that wants to tell two
    /// epoll instances apart wants `OpenFileDescriptionId`, which is what
    /// `ParkedEpollWait` keys on.
    ///
    /// Not the answer for a socket: Linux puts those on `sockfs` with an inode
    /// each, not on `anon_inodefs`. See `Socket`.
    | AnonymousInode
    /// One Darwin kqueue, identified by the open file description `kqueue()`
    /// made for it: a kqueue is reached through that description and the
    /// descriptors `dup(2)` makes for it, and through nothing else.
    ///
    /// Not `AnonymousInode`, which is a fact about Linux's `anon_inodefs`.
    /// Nothing contends on this: measured, `flock` on a kqueue is ENOTSUP for
    /// every operation, which `UnixDescriptor.flock` refuses to answer ahead
    /// of any contention test.
    | Kqueue of kqueue : OpenFileDescriptionId
    /// One socket. Carries an identity, and that is a `flock` fact rather than
    /// an aesthetic one — it is exactly where a socket differs from
    /// `AnonymousInode` above. Measured on Linux 6.18.5: two `socket(2)` calls
    /// report distinct `st_ino` (4127 and 4130, both `st_dev` 8), and
    /// `flock(LOCK_EX|LOCK_NB)` succeeds on *both*, where two epoll instances
    /// contend. A payload-free case here would grant one exclusive lock where
    /// Linux grants two.
    ///
    /// Darwin never reaches this: measured, `flock` on any socket there is
    /// ENOTSUP, which `UnixDescriptor.flock` refuses to answer ahead of any
    /// contention test.
    | Socket of SocketId
    /// One pipe, both of its ends together. Measured on Linux 6.18.5: with
    /// `LOCK_EX|LOCK_NB` held through a pipe's read end, the same request
    /// through its write end is `EWOULDBLOCK`, while another pipe's read end
    /// takes the lock. So the pipe, not the end, is what contends.
    ///
    /// Darwin never reaches this: measured, `flock` on any pipe there is
    /// ENOTSUP, which `UnixDescriptor.flock` refuses to answer ahead of any
    /// contention test.
    | Pipe of PipeId

/// The mode of an advisory whole-file lock taken by `flock(2)`. "No lock" is
/// the absence of one of these (`OpenFileDescription.Flock` is an option).
[<RequireQualifiedAccess>]
type FlockMode =
    /// `LOCK_SH`. Any number of descriptions may hold this on one file at once.
    | Shared
    /// `LOCK_EX`. Excludes every other description's lock on the same file,
    /// shared or exclusive.
    | Exclusive

/// Linux's `<sys/epoll.h>` event bits: what `epoll_ctl(2)` reads in
/// `struct epoll_event.events` and `epoll_wait(2)` writes back.
///
/// The readiness bits below 0x10000 are numbered as Linux's `<poll.h>` numbers
/// the `POLL*` condition of the same name. The top four are not conditions but
/// modes of the registration, which the kernel keeps in the same word.
[<RequireQualifiedAccess>]
module EpollEvents =
    /// `EPOLLIN`.
    [<Literal>]
    let In : uint32 = 0x0001u

    /// `EPOLLPRI`.
    [<Literal>]
    let Pri : uint32 = 0x0002u

    /// `EPOLLOUT`.
    [<Literal>]
    let Out : uint32 = 0x0004u

    /// `EPOLLERR`. Reported whether or not a registration asked for it.
    [<Literal>]
    let Err : uint32 = 0x0008u

    /// `EPOLLHUP`. Reported whether or not a registration asked for it.
    [<Literal>]
    let Hup : uint32 = 0x0010u

    /// `EPOLLRDNORM`.
    [<Literal>]
    let RdNorm : uint32 = 0x0040u

    /// `EPOLLRDBAND`.
    [<Literal>]
    let RdBand : uint32 = 0x0080u

    /// `EPOLLWRNORM`.
    [<Literal>]
    let WrNorm : uint32 = 0x0100u

    /// `EPOLLWRBAND`.
    [<Literal>]
    let WrBand : uint32 = 0x0200u

    /// `EPOLLMSG`.
    [<Literal>]
    let Msg : uint32 = 0x0400u

    /// `EPOLLRDHUP`.
    [<Literal>]
    let RdHup : uint32 = 0x2000u

    /// `EPOLLEXCLUSIVE`: wake one of several epoll instances registered on the same
    /// target rather than all of them.
    [<Literal>]
    let Exclusive : uint32 = 0x10000000u

    /// `EPOLLWAKEUP`: hold a wakeup source while an event is pending.
    [<Literal>]
    let WakeUp : uint32 = 0x20000000u

    /// `EPOLLONESHOT`: disarm the registration once it has reported.
    [<Literal>]
    let OneShot : uint32 = 0x40000000u

    /// `EPOLLET`: report readiness edges rather than a level.
    [<Literal>]
    let EdgeTriggered : uint32 = 0x80000000u

/// The five readiness conditions a socket presents right now, before any
/// waiter's request is applied.
///
/// Shared by both waiters this kernel models, because on Linux they read the
/// same thing: `poll(2)` and epoll's `ep_item_poll` both take their mask from
/// the file's own `->poll` handler, and measurement agrees on every phase
/// (docs/plans/2026-08-23-socket-poll, and `epoll-ctl.c` in
/// docs/plans/2026-08-23-posix-kernel-extraction). The handler also sets
/// `*NORM` and `*BAND` bits, which follow from these five and the socket's
/// kind; `UnixPoll` states the full mask in Linux's numbering.
type ReadinessLevel =
    {
        /// `EPOLLIN`.
        In : bool
        /// `EPOLLOUT`.
        Out : bool
        /// `EPOLLRDHUP`.
        RdHup : bool
        /// `EPOLLHUP`.
        Hup : bool
        /// `EPOLLERR`.
        Err : bool
    }

[<RequireQualifiedAccess>]
module ReadinessLevel =
    let none : ReadinessLevel =
        {
            In = false
            Out = false
            RdHup = false
            Hup = false
            Err = false
        }

    let isEmpty (readiness : ReadinessLevel) : bool = readiness = none

/// One registration held by an epoll instance: what `epoll_ctl(2)` recorded
/// for one target.
type EpollRegistration =
    {
        /// The event mask the kernel stores for this registration, in Linux's
        /// `<sys/epoll.h>` numbering (`EpollEvents`): the caller's `events`
        /// with `EPOLLERR` and `EPOLLHUP` added, because `epoll_ctl` forces
        /// those two into every stored mask. Once an `EPOLLONESHOT`
        /// registration has reported, only its mode bits (`EPOLLONESHOT`,
        /// `EPOLLET` and `EPOLLWAKEUP`, as the caller gave them) are left,
        /// as Linux leaves them, until an `EPOLL_CTL_MOD` re-arms it.
        ///
        /// What a wait reports for this registration is the target's readiness
        /// masked by this, and a keyed wake queues the registration only when
        /// the wake's key meets it.
        Events : uint32
        /// The caller's `epoll_data`, delivered verbatim when an event fires.
        Data : uint64
        /// When this registration's `EPOLL_CTL_ADD` took effect, as an ordinal
        /// from the kernel's counter. One event on a socket can make several
        /// registrations of that socket pending at once, because they share
        /// the socket's wait queue. They are then delivered newest first,
        /// because that wait queue is last-in, first-out. An `EPOLL_CTL_MOD`
        /// leaves this unchanged, as it leaves the wait-queue entry that the
        /// order comes from.
        RegisteredAt : int64
    }

/// What an `epoll_wait` that reports a registration does to it, besides
/// taking its entry off the ready list. A wait that finds the entry stale
/// reports nothing and does none of these: the entry leaves the list, and the
/// registration stays as it was.
[<RequireQualifiedAccess>]
type internal EpollReportEffect =
    /// An `EPOLLONESHOT` registration: disarmed, keeping only its mode bits,
    /// so that nothing makes it pending again until an `EPOLL_CTL_MOD`.
    | Disarm
    /// A level-triggered registration: back on the ready list, behind every
    /// entry there, so that the next wait polls it again.
    | Requeue
    /// An edge-triggered registration: nothing more, so that only its
    /// target's next wake makes it pending again.
    | Consume

/// How a registration's mode bits govern its entry on the ready list.
[<RequireQualifiedAccess>]
module internal EpollRegistration =
    /// The bits of a stored mask that choose how the registration behaves
    /// rather than what it reports (Linux's `EP_PRIVATE_BITS`). No target's
    /// readiness and no wake's key carries any of them.
    let modeBits : uint32 =
        EpollEvents.WakeUp
        ||| EpollEvents.OneShot
        ||| EpollEvents.EdgeTriggered
        ||| EpollEvents.Exclusive

    /// Whether a wake can make the registration pending: false exactly for a
    /// one-shot registration that has reported and not been re-armed.
    let isArmed (registration : EpollRegistration) : bool =
        // `ep_poll_callback` tests this ahead of the wake's key, so no wake
        // queues a disarmed registration, keyed or not (measured,
        // `docs/probes/epoll-modes` section I: a FIN after the disarm left
        // nothing for the re-arming MOD to find pending).
        registration.Events &&& ~~~modeBits <> 0u

    /// What a wait that reports `registration` does to it.
    let onReport (registration : EpollRegistration) : EpollReportEffect =
        // Measured on Linux 6.18.5 (`docs/probes/epoll-modes`): one-shot
        // registrations, level-triggered or not, report once until a MOD
        // (sections F, G and J); a level-triggered one reports at every wait
        // while its target is ready (A to E). `ep_send_events` tests
        // EPOLLONESHOT first, which is why a one-shot level-triggered
        // registration is not requeued.
        if registration.Events &&& EpollEvents.OneShot <> 0u then
            EpollReportEffect.Disarm
        elif registration.Events &&& EpollEvents.EdgeTriggered = 0u then
            EpollReportEffect.Requeue
        else
            EpollReportEffect.Consume

    /// `registration` as a wait that reports it leaves it when it is
    /// `EpollReportEffect.Disarm`: its mask stripped to its mode bits.
    let disarmed (registration : EpollRegistration) : EpollRegistration =
        { registration with
            Events = registration.Events &&& modeBits
        }

/// Everything one epoll instance holds: its interest table, and the ready list
/// `epoll_wait` drains.
type EpollState =
    {
        /// The interest table, keyed exactly as epoll keys a registration:
        /// the (fd number, open file description) pair of the target.
        Registrations : Map<int * OpenFileDescriptionId, EpollRegistration>
        /// The pending registrations, in delivery order.
        ///
        /// A registration joins this list when an event on its target reaches
        /// it while it is armed and not already listed, or when an
        /// `EPOLL_CTL_ADD` or `EPOLL_CTL_MOD` finds its target ready. An
        /// `epoll_wait` walks a prefix of the list, checks each entry against
        /// its target's current readiness, and removes the entries it walked:
        /// it reports those still ready and drops the rest. Afterwards the list
        /// holds the entries that the batch limit left unwalked, followed by
        /// the level-triggered entries the wait reported, in the order it
        /// reported them.
        ///
        /// Always a subset of `Registrations`, with no duplicates and no
        /// disarmed registration (`UnixSystem.checkInvariants` checks all
        /// three).
        Ready : (int * OpenFileDescriptionId) list
    }

/// A kqueue filter: what a registration watches its identifier for.
[<RequireQualifiedAccess>]
type KqueueFilter =
    /// `EVFILT_READ`: something to read on a descriptor, or a connection to
    /// accept.
    | Read
    /// `EVFILT_WRITE`: room to write on a descriptor.
    | Write
    /// `EVFILT_TIMER`: a timer, identified by an arbitrary `ident` that names
    /// no descriptor.
    ///
    /// Reserved: nothing in this version registers one, because `kevent`
    /// refuses `EVFILT_TIMER` as a filter it does not model, and a Darwin
    /// `poll` registers only `Read` and `Write`.
    | Timer

/// One registration held by a kqueue: what `kevent(2)`'s `EV_ADD` recorded for
/// one (descriptor, filter) pair.
type internal KqueueRegistration =
    {
        /// Whether the registration was first added with `EV_CLEAR`. One that
        /// was is reported once each time something activates it; one that was
        /// not is reported by every wait while its filter stays ready. A later
        /// `EV_ADD` of the same pair cannot change this.
        Clear : bool
        /// Whether the registration was first added with `EV_RECEIPT`, which
        /// every event it reports carries in its flags. A later `EV_ADD` of the
        /// same pair cannot change this.
        Receipt : bool
        /// The caller's `udata` from the latest `EV_ADD` of this pair, which
        /// every event the registration reports carries back verbatim.
        UserData : uint64
        /// When this registration's first `EV_ADD` committed, as an ordinal
        /// from a counter the machine keeps.
        /// One event can activate several registrations of the same socket
        /// and filter at once, made through different descriptors onto it, and
        /// they are queued newest-registered first.
        RegisteredAt : int64
        /// The socket the descriptor named when this registration was first
        /// added: what the filter is attached to, as XNU attaches a knote to
        /// the socket's own list at registration. An event on the socket
        /// reaches the registration through this, whichever process's call
        /// caused it, without reading any descriptor table. The descriptor
        /// names this socket for as long as the registration lasts, since
        /// closing the descriptor removes the registration.
        Socket : SocketId
    }

/// Everything one Darwin kqueue holds: its registrations, and those activated
/// and still to be reported.
///
/// Its representation is internal, so a later version may change what a
/// registration holds, what it is attached to and how it is keyed without
/// breaking a client; a client compares one, and builds none.
type KqueueState =
    internal
        {
            /// The process that created the kqueue, whose descriptor table its
            /// registrations' descriptor numbers are read in.
            ///
            /// A kqueue belongs to that process alone: Darwin closes a kqueue's
            /// descriptor in the child of a `fork(2)` (it carries `FD_CLOFORK`), and
            /// this library models no other way for a descriptor to reach another
            /// process, so no other process's descriptor names it.
            Owner : ProcessId
            /// Whether a `close(2)` has ended a `kevent` wait on this kqueue, which
            /// Darwin calls draining it.
            ///
            /// Closing a descriptor while a thread is asleep in `kevent` through that
            /// same descriptor ends that thread's wait, and every other thread's wait on
            /// the kqueue, with `EBADF`; and from then on every wait on the kqueue
            /// through a descriptor that survived the close is `EBADF` at once.
            /// Closing a descriptor no waiter entered through changes nothing.
            Drained : bool
            /// The registrations, keyed as Darwin keys them: the descriptor number
            /// the registration was made through, in `Owner`'s descriptor table,
            /// and the filter. Closing that descriptor removes the registration,
            /// in every kqueue `Owner` owns, even while something else keeps what
            /// it named alive (another descriptor, or a call in flight that holds
            /// it); so every registration names an open descriptor, and destroying
            /// a description touches none.
            Registrations : Map<int * KqueueFilter, KqueueRegistration>
            /// The registrations activated and still to be reported, in the order
            /// a wait reports them; and, for a registration added without
            /// `EV_CLEAR`, one reported and still active. A wait walks this list in
            /// order, reporting each entry whose filter is still ready and dropping
            /// each that is not. Always a subset of `Registrations`, with no
            /// duplicates (`checkInvariants` states both).
            Active : (int * KqueueFilter) list
        }

/// The failure for meeting `KqueueFilter.Timer`, which nothing in this version
/// registers.
[<RequireQualifiedAccess>]
module internal ReservedTimerFilter =
    /// `call` met a registration of `KqueueFilter.Timer`.
    let fail (call : string) : 'a =
        failwith
            $"%s{call}: met a registration of KqueueFilter.Timer, and what a timer's filter reports is not modelled. Nothing in this version registers one: KqueueFilter.Timer is reserved until EVFILT_TIMER is modelled, and kevent refuses that filter (this is a bug in this library, or in a caller that assembled the state by hand)."

/// What an open FIFO's description holds besides the FIFO's inode: how it
/// reaches the channel that carries the FIFO's bytes, and whatever state of the
/// description's own its reads, writes and polls consult.
///
/// Its representation is private, so a later version may change what it holds
/// without breaking a client; a client compares one, and builds none. Nothing in
/// this version makes one: see `OpenFileTarget.Fifo`.
[<RequireQualifiedAccess>]
type FifoAttachment =
    internal
    // No channel exists to attach to until FIFOs are modelled.
    | Unattached

/// What an open character device's description holds besides the device and
/// its node: state of the description's own that its reads, writes and
/// `lseek(2)` consult.
///
/// Its representation is private, so a later version may change what it holds
/// without breaking a client; a client compares one, and builds none. Every
/// description in this version holds the same, nothing: Linux keeps no
/// position for a device (see `OpenFileTarget.CharacterDevice`). Darwin keeps
/// one per description, which `read(2)` and `write(2)` advance and `lseek(2)`
/// may set to any offset, negative included; Darwin's devices are refused, so
/// no description holds one yet.
[<RequireQualifiedAccess>]
type CharacterDeviceState = internal | Positionless

/// What an open file description refers to, together with the state that only
/// that kind of object carries.
///
/// Distinct from `OpenFileObject`, the *identity*: the two differ by exactly
/// the file offset. Do not fold the offset into `OpenFileObject` — the `flock`
/// conflict test compares objects for equality, and two descriptions at
/// different offsets on one file must still contend.
/// `OpenFileDescription.object` is the projection back to identity.
[<RequireQualifiedAccess>]
type OpenFileTarget =
    /// A regular file, and where in it this description is positioned.
    /// `read(2)` consumes from here and advances it; `lseek(2)` sets it;
    /// `pread(2)` leaves it alone.
    ///
    /// A real kernel permits an offset arbitrarily far past the end of the
    /// file (`lseek` beyond EOF is how sparse files are made), so this is not
    /// bounded by the file's length — only by being non-negative.
    | File of inode : InodeNumber * offset : int64
    /// A directory, and how far through it this description has read.
    ///
    /// Not a `File` with an offset, because a directory's position is not a
    /// byte offset on either kernel: it is a resumption point in the
    /// directory's entries, which is what `DirectoryPosition` states. `lseek(2)`
    /// moves it, and it is shared by every descriptor `dup(2)` makes.
    ///
    /// Always opened for reading only: a directory cannot be opened for writing
    /// on either kernel.
    | Directory of inode : InodeNumber * position : DirectoryPosition
    /// A Linux epoll instance, handed out by `UnixPoll.epollCreate1` and
    /// destroyed when its last reference goes, as any open file is, which is
    /// why the instance is a descriptor at all rather than a separate kernel
    /// table.
    ///
    /// No offset, because Linux maintains none for it: measured, its `lseek`
    /// on an epoll descriptor is `noop_llseek`, returning 0 for any whence in
    /// 0..4 and any offset (`-1` and `INT64_MAX` alike). So there is no
    /// position for a caller to move or read.
    ///
    /// Carries the instance's interest table and ready list. The registration
    /// key is the **(fd number, open file description) pair** of the target;
    /// both halves are measured — an ADD through a `dup` of a registered
    /// target succeeds and creates a second registration, while an ADD
    /// through a `dup` of the *instance* answers EEXIST for an
    /// already-registered target, because the `dup` pair shares this
    /// description and so this table.
    | Epoll of state : EpollState
    /// A Darwin kqueue, handed out by `UnixKqueue.kqueue` and destroyed when
    /// its last reference goes, as any open file is.
    ///
    /// No offset: measured, Darwin's `lseek` on a kqueue is `ESPIPE`.
    | Kqueue of state : KqueueState
    /// A socket, handed out by `UnixSocket.socket`.
    ///
    /// No offset, because neither kernel maintains one: measured, `lseek` on a
    /// socket is ESPIPE on both for every whence in 0..4 and every offset.
    ///
    /// The socket this names lives in the machine's socket table, not here: a
    /// socket outlives, and can precede, any particular description of it.
    /// `UnixConnection.accept` is where one precedes its description: it turns a
    /// completed connection waiting in a listening socket's backlog into a
    /// socket and a descriptor.
    ///
    /// So the description names a socket rather than containing one, and the
    /// kernel is where a socket's lifetime is decided. `UnixSystem.socket`
    /// resolves the name.
    | Socket of socket : SocketId
    /// One end of a pipe, handed out by `UnixPipe.pipe2`, or by the launch
    /// table a process is launched with (`ProcessLaunch.create`).
    ///
    /// No offset: measured, `lseek` on either end of a pipe is ESPIPE on both
    /// flavours.
    ///
    /// The pipe this names lives in the machine's pipe table
    /// (`UnixSystem.pipes`), as a socket
    /// lives in the socket table, and for the same reason: a pipe is shared by
    /// the descriptions of both its ends, and outlives either. Whether an end
    /// is still open is whether any description names it.
    | Pipe of pipe : PipeId * pipeEnd : PipeEnd
    /// The node of a character device, opened: Linux's `/dev/null` or
    /// `/dev/urandom`.
    ///
    /// No offset, because the device has none to keep: measured on Linux,
    /// `lseek` answers 0 for every whence in 0..4 and every offset, and a read
    /// or write moves nothing a later call could see. `pread` and `pwrite`
    /// still check the position they are given.
    ///
    /// `device` is the device the inode stands for, which never changes, kept
    /// here so that an operation on the descriptor answers without consulting
    /// the filesystem; `UnixSystem.checkInvariants` holds the two in step.
    /// `state` is the rest, which a client does not see into.
    | CharacterDevice of inode : InodeNumber * device : CharacterDevice * state : CharacterDeviceState
    /// A FIFO (a named pipe), opened through its inode.
    ///
    /// Reserved: nothing in this version makes one, since nothing makes a FIFO
    /// inode to open (`mknodat` of `S_IFIFO` is refused).
    /// `UnixSystem.checkInvariants` reports a description naming
    /// one as a defect. The case exists so
    /// that a client's matches already handle it when FIFOs arrive.
    ///
    /// `inode` is the FIFO's identity: what `fstat` reports through any end,
    /// and what `fchmod` changes. Which ends the
    /// description holds is its `AccessMode`; a FIFO, unlike a pipe, may be
    /// opened for both. `attachment` is the rest, which a client does not see
    /// into.
    ///
    /// No offset: `lseek` on a FIFO is ESPIPE on both flavours.
    ///
    /// Not a `Pipe`: a FIFO's description differs from an anonymous pipe's on
    /// both flavours (its `fstat`, its access mode, and, on Darwin, the
    /// capacity of its channel).
    | Fifo of inode : InodeNumber * attachment : FifoAttachment
    /// A Linux inotify instance, handed out by `UnixInotify.inotifyInit1` and
    /// destroyed when its last reference goes, as any open file is. Its
    /// watches and queued records are the instance's own, so they go with it.
    ///
    /// The instance is the description: a `dup` of the descriptor shares it,
    /// and a read through either takes from the one queue (measured,
    /// `inotify-probe.c` section A).
    ///
    /// No offset: measured, `lseek` on one is `noop_llseek`, answering 0 for
    /// every whence and offset, as an epoll instance's does. Opened for
    /// reading only, so `write(2)` through one is `EBADF`.
    | Inotify of state : InotifyState

/// The loud failure of a call that meets `OpenFileTarget.Fifo`, which is
/// reserved, where what the call does through a FIFO is behaviour this library
/// does not model.
[<RequireQualifiedAccess>]
module internal ReservedFifo =
    /// `call` met a description of the FIFO at `inode`.
    let fail (call : string) (inode : InodeNumber) : 'a =
        failwith
            $"%s{call}: a description names the FIFO at inode %O{inode}, and what this call does through a FIFO is not modelled. Nothing in this version makes one: OpenFileTarget.Fifo is reserved until FIFOs are modelled (under Darwin, until AF_UNIX stream sockets are), and UnixSystem.checkInvariants reports a description naming one as ReservedTarget (this is a bug in this library, or in a caller that assembled the state by hand)."

/// Which transfers `open(2)`'s access mode permits: `O_RDONLY`, `O_WRONLY` or
/// `O_RDWR`.
///
/// A three-case DU rather than a readable/writable pair of booleans, because
/// this kernel opens no fourth: Darwin answers EINVAL for access mode 3, and
/// Linux's descriptor that permits neither is refused before one exists.
///
/// Fixed when the description is created and never changed afterwards — POSIX
/// offers no way to alter one, and Linux's nearest equivalent (reopening through
/// `/proc/self/fd`) is a fresh `open`. So it belongs to the open file
/// description rather than to the descriptor, and `dup(2)` shares it.
[<RequireQualifiedAccess>]
type FileAccessMode =
    /// `O_RDONLY`.
    | ReadOnly
    /// `O_WRONLY`.
    | WriteOnly
    /// `O_RDWR`.
    | ReadWrite

[<RequireQualifiedAccess>]
module FileAccessMode =
    /// Whether `read(2)` and `pread(2)` may transfer through a description
    /// opened this way. A descriptor that fails this is EBADF, which is
    /// `vfs_read`'s answer for a file whose `FMODE_READ` is clear — measured
    /// identically on Linux and Darwin, for a regular file and for a pipe's
    /// write end alike.
    let permitsRead (mode : FileAccessMode) : bool =
        match mode with
        | FileAccessMode.ReadOnly
        | FileAccessMode.ReadWrite -> true
        | FileAccessMode.WriteOnly -> false

    /// Whether `write(2)` and `pwrite(2)` may transfer through a description
    /// opened this way; EBADF otherwise, and again measured the same on both
    /// platforms.
    let permitsWrite (mode : FileAccessMode) : bool =
        match mode with
        | FileAccessMode.WriteOnly
        | FileAccessMode.ReadWrite -> true
        | FileAccessMode.ReadOnly -> false

/// The kernel object a file descriptor points at: POSIX's "open file
/// description". Everything shared between file descriptors that `dup(2)`
/// produced belongs here.
type OpenFileDescription =
    {
        /// What this description refers to, and where in it.
        Target : OpenFileTarget
        /// Which transfers this description permits, from the access mode
        /// `open(2)` was given.
        AccessMode : FileAccessMode
        /// Whether `O_NONBLOCK` is set. On the description, not the
        /// descriptor — that is where POSIX keeps the status flags, and why a
        /// `dup(2)` pair shares them. Set through `fcntl(F_SETFL)`
        /// (`UnixDescriptor.fcntl`).
        ///
        /// Every modelled operation on every target honours a stored `true`,
        /// or refuses where it cannot, so a caller that consults this may trust
        /// it rather than re-checking the target kind.
        NonBlocking : bool
        /// The rest of its status flags.
        Status : OpenFileStatus
        /// The `flock(2)` lock this description holds, if any.
        ///
        /// On the description, not on the inode: that is where POSIX puts it,
        /// and is why two `open(2)` calls on one path contend while a `dup(2)`
        /// pair does not.
        ///
        /// This is `flock(2)` specifically. `fcntl(2)` record locks belong to a
        /// *(process, file)* pair instead, and so must not be stored here when
        /// they land; see the note on `FileDescriptorRegistry`.
        Flock : FlockMode option
    }

[<RequireQualifiedAccess>]
module OpenFileDescription =
    /// The `flock(2)` contention key of the description `id`, whose contents
    /// are `description`: what it refers to, without the per-description
    /// position.
    ///
    /// Two descriptions' locks can contend only when their objects are equal,
    /// whatever their offsets. Equal objects do not always mean the same kernel object:
    /// every Linux epoll and inotify instance is
    /// `OpenFileObject.AnonymousInode` (see `OpenFileObject`).
    ///
    let object (id : OpenFileDescriptionId) (description : OpenFileDescription) : OpenFileObject =
        match description.Target with
        | OpenFileTarget.File (inode, _)
        | OpenFileTarget.Directory (inode, _)
        // A device's node too: measured, two descriptions of `/dev/null`
        // contend under `flock`, as two of one regular file do.
        | OpenFileTarget.CharacterDevice (inode, _, _)
        // A FIFO's identity is its inode: measured on both flavours, `fstat`
        // through either end reports the path's inode.
        | OpenFileTarget.Fifo (inode, _) -> OpenFileObject.File inode
        // Every epoll instance collapses to one object, because on Linux every
        // anon-inode file shares one inode and so they all contend under
        // `flock`. See `OpenFileObject.AnonymousInode`. An inotify instance
        // is on that inode too: measured (`inotify-probe.c` section I), it
        // reports an epoll instance's `st_dev` and `st_ino`, and contends with
        // one under `flock`.
        | OpenFileTarget.Epoll _
        | OpenFileTarget.Inotify _ -> OpenFileObject.AnonymousInode
        // A kqueue is reached only through the description `kqueue()` made
        // for it. See `OpenFileObject.Kqueue`.
        | OpenFileTarget.Kqueue _ -> OpenFileObject.Kqueue id
        // Each socket is its own object, unlike the epoll instances above: measured, two
        // sockets do not contend under `flock`. See `OpenFileObject.Socket`.
        | OpenFileTarget.Socket socketId -> OpenFileObject.Socket socketId
        // Both ends of a pipe are one object: measured, they contend under
        // `flock`. See `OpenFileObject.Pipe`.
        | OpenFileTarget.Pipe (pipeId, _) -> OpenFileObject.Pipe pipeId

/// The flags `fcntl(F_GETFD)` reports, which belong to one descriptor rather
/// than to the open file description it names: `dup(2)` gives the new
/// descriptor none of them. Each flavour has its own, and a descriptor's flags
/// are its machine's flavour's.
///
/// Neither changes what any modelled syscall does, since this kernel models
/// neither `exec` nor `fork`; they are kept so that `F_GETFD` answers what
/// `F_SETFD`, `O_CLOEXEC` and their kin set.
[<RequireQualifiedAccess>]
type DescriptorFlags =
    /// Linux's: `FD_CLOEXEC`.
    | Linux of closeOnExec : bool
    /// Darwin's: `FD_CLOEXEC`, and `FD_CLOFORK`, which only Darwin has.
    | Darwin of closeOnExec : bool * closeOnFork : bool

[<RequireQualifiedAccess>]
module DescriptorFlags =
    /// `FD_CLOEXEC` if `closeOnExec`, and no other flag, under `flavour`: what
    /// `O_CLOEXEC`, `F_DUPFD_CLOEXEC` and their kin give a new descriptor.
    let closingOnExec (flavour : SimulatedUnixFlavour) (closeOnExec : bool) : DescriptorFlags =
        match flavour with
        | SimulatedUnixFlavour.Linux -> DescriptorFlags.Linux (closeOnExec = closeOnExec)
        | SimulatedUnixFlavour.Darwin -> DescriptorFlags.Darwin (closeOnExec = closeOnExec, closeOnFork = false)

    /// Neither flag under `flavour`, which is what `dup(2)`, `dup2(2)` and
    /// every call not asked for a flag give a new descriptor.
    let none (flavour : SimulatedUnixFlavour) : DescriptorFlags = closingOnExec flavour false

    /// The flavour whose kernel keeps `flags`.
    let flavour (flags : DescriptorFlags) : SimulatedUnixFlavour =
        match flags with
        | DescriptorFlags.Linux _ -> SimulatedUnixFlavour.Linux
        | DescriptorFlags.Darwin _ -> SimulatedUnixFlavour.Darwin

    /// Whether `flags` hold `FD_CLOEXEC`.
    let closeOnExec (flags : DescriptorFlags) : bool =
        match flags with
        | DescriptorFlags.Linux (closeOnExec = closeOnExec)
        | DescriptorFlags.Darwin (closeOnExec = closeOnExec) -> closeOnExec

/// One entry of the descriptor table: the open file description the
/// descriptor names, and the descriptor's own flags.
type private DescriptorEntry =
    {
        Description : OpenFileDescriptionId
        Flags : DescriptorFlags
    }

/// One process's descriptor table: which open file description each of its
/// descriptors names, and each descriptor's own flags (`DescriptorFlags`).
///
/// Holds no description, only the identity of one: the descriptions are the
/// machine's (`OpenFileTable`), as a real kernel's `struct file` is shared by
/// every descriptor table that names it. `FileDescriptorRegistry` reads the two
/// together.
type internal DescriptorTable =
    private
        {
            Fds : Map<int, DescriptorEntry>
        }

/// One entry of the machine's open file table: the description, how many
/// descriptors name it, and how many holds calls in flight have on it.
type private OpenFileEntry =
    {
        Description : OpenFileDescription
        /// How many descriptors name this description, in every descriptor table
        /// on the machine. Stored rather than derived because a descriptor table
        /// that holds one of them cannot see the others; `OpenFileTable.checkInvariants`
        /// holds it to the tables it is given.
        Descriptors : int
        /// How many holds syscalls in flight have on this description, in every
        /// process on the machine: one for each time a park names it
        /// (`ParkedSyscall.descriptions`). Stored rather than derived, as
        /// `Descriptors` is: a registry holds one process's descriptor table
        /// and no thread's parks. `UnixSystem.checkInvariants` holds it to the
        /// parks.
        Holds : int
        /// The name the description was opened through, for one onto an inode
        /// (`OpenFileTable.namesInode`), which only a path's walk makes; `None`
        /// for any other. The file's half of the `struct file` Linux keeps:
        /// not the description's to show a client, which is why it is here
        /// rather than in the `OpenFileDescription`.
        OpenedThrough : ReachedThrough option
        /// Which name that is, as Linux's dentry: descriptions opened through
        /// one name while it stayed linked hold one name, and say so by
        /// carrying the identity of the first of them; a name linked again
        /// after an unlink is another (`OpenFileTable.nameHeldElsewhere`). A
        /// directory has one name, which every description of it opened
        /// through a name holds, before its removal or after.
        NameIdentity : OpenFileDescriptionId
    }

/// An index of registrations: under each key, each member with a
/// registration filed there, an identity's value, and what tells its
/// registrations under that key apart. The shape of the open file table's
/// indexes of epoll and kqueue registrations, of inotify watches, and of the
/// names descriptions were opened through, and of the sleeping Darwin polls'
/// kqueues'.
///
/// A key with no member has no entry, and a member with nothing filed under a
/// key no entry under it, so an index is a function of what it files, and two
/// indexes of the same registrations are equal.
[<RequireQualifiedAccess>]
module internal RegistrationIndex =

    /// The key a registration made through the descriptor `fd` of the process
    /// `owner` is filed under. Packed into one `int64`, since a `Map` boxes a
    /// struct key at every comparison.
    let throughDescriptor (owner : ProcessId) (fd : int) : int64 =
        (int64 (ProcessId.toInt32 owner) <<< 32) ||| int64 (uint32 fd)

    /// Each member with a registration filed under `key`, and what tells its
    /// registrations there apart.
    let membersUnder<'Key, 'Distinct when 'Key : comparison and 'Distinct : comparison>
        (key : 'Key)
        (index : Map<'Key, Map<int64, Set<'Distinct>>>)
        : Map<int64, Set<'Distinct>>
        =
        Map.tryFind key index |> Option.defaultValue Map.empty

    /// `index` with the registration of `memberValue` that `distinct` tells
    /// apart filed under `key`, in time logarithmic in the index.
    let file<'Key, 'Distinct when 'Key : comparison and 'Distinct : comparison>
        (key : 'Key)
        (memberValue : int64)
        (distinct : 'Distinct)
        (index : Map<'Key, Map<int64, Set<'Distinct>>>)
        : Map<'Key, Map<int64, Set<'Distinct>>>
        =
        let members = membersUnder key index
        let filed = Map.tryFind memberValue members |> Option.defaultValue Set.empty
        Map.add key (Map.add memberValue (Set.add distinct filed) members) index

    /// `index` without the registration of `memberValue` that `distinct` tells
    /// apart under `key`, in time logarithmic in the index. Loudly partial on
    /// a registration the index does not hold.
    let unfile<'Key, 'Distinct when 'Key : comparison and 'Distinct : comparison>
        (key : 'Key)
        (memberValue : int64)
        (distinct : 'Distinct)
        (index : Map<'Key, Map<int64, Set<'Distinct>>>)
        : Map<'Key, Map<int64, Set<'Distinct>>>
        =
        let members = membersUnder key index
        let filed = Map.tryFind memberValue members |> Option.defaultValue Set.empty

        if not (Set.contains distinct filed) then
            failwith
                $"RegistrationIndex.unfile: member %d{memberValue} has no registration %A{distinct} filed under key %A{key} to remove (this is a bug in this library: something changed a registration without telling its index)."

        let filed = Set.remove distinct filed

        let members =
            if Set.isEmpty filed then
                Map.remove memberValue members
            else
                Map.add memberValue filed members

        if Map.isEmpty members then
            Map.remove key index
        else
            Map.add key members index

/// The entries of the machine's open file table, and indexes of them. Two
/// are what a sleeping call's wake condition reads: how many live
/// descriptions name each end of each pipe, and which descriptions hold a
/// `flock` on each object. A real kernel keeps both beside the object: a
/// pipe's count of readers and writers, an inode's list of locks. Two are
/// what a close reads: which epoll instances register each description, as
/// Linux keeps on each file the list of epoll items watching it (`f_ep`); and
/// which kqueues registered through each descriptor of each process, as
/// Darwin keeps a list per descriptor of the knotes made through it
/// (`fd_knlist`). The rest are what a change of the filesystem reads: the
/// inotify watches on each inode, as Linux hangs an inode's marks off the
/// inode (`i_fsnotify_marks`); the descriptions opened through each name, as
/// Linux's descriptions share the name's dentry; the inodes the descriptions
/// hold; and how many inotify instances and watches each user holds, as
/// Linux counts them per user (`ucounts`). And two are what a wake of a
/// socket or a pipe reads: the descriptions of each socket and each pipe end,
/// as Linux reaches a socket's or a pipe's file from the object; and the
/// kqueues registering each socket, as XNU hangs a socket's knotes off the
/// socket (`so_rcv.sb_sel`, `so_snd.sb_sel`).
///
/// The representation is private to this module, so every change to an
/// entry goes through `add` or `remove`, or through one of the
/// functions that change one registration of an epoll instance or a kqueue
/// (`registerInEpoll` and its kin) or one watch of an inotify instance
/// (`setInotifyWatch`, `removeInotifyWatch`), which keep the indexes, or
/// through `signalEpolls`, which changes only ready lists, and nothing else
/// can change one.
[<RequireQualifiedAccess>]
module private OpenFileEntries =

    /// An object a wake is for, under which the descriptions of it are
    /// filed.
    [<RequireQualifiedAccess>]
    type Named =
        | Socket of socket : int64
        | PipeEnd of pipe : int64 * pipeEnd : PipeEnd

    /// The object `target` is, if a wake can be for it.
    let private namedBy (target : OpenFileTarget) : Named option =
        match target with
        | OpenFileTarget.Socket (SocketId socket) -> Some (Named.Socket socket)
        | OpenFileTarget.Pipe (PipeId pipe, pipeEnd) -> Some (Named.PipeEnd (pipe, pipeEnd))
        | OpenFileTarget.File _
        | OpenFileTarget.Directory _
        | OpenFileTarget.CharacterDevice _
        | OpenFileTarget.Fifo _
        | OpenFileTarget.Kqueue _
        | OpenFileTarget.Inotify _
        | OpenFileTarget.Epoll _ -> None

    /// How many live descriptions name each end of one pipe.
    [<Struct>]
    type PipeEndCounts =
        {
            Readers : int
            Writers : int
        }

    type Entries =
        private
            {
                /// Every entry, keyed by its description's identity's value,
                /// since a `Map` boxes a struct key at every comparison.
                All : Map<int64, OpenFileEntry>
                /// Keyed by the `PipeId`'s value, since a `Map` boxes a struct
                /// key at every comparison. A pipe no live description names
                /// has no key.
                PipeEnds : Map<int64, PipeEndCounts>
                /// The lock each live description holding one holds, by the
                /// object it holds it on (`OpenFileDescription.object`), keyed
                /// by the description's identity's value. An object no
                /// description holds a lock on has no key.
                Flocks : Map<OpenFileObject, Map<int64, FlockMode>>
                /// The epoll instances with a registration of each
                /// description, keyed by the description's identity's value,
                /// by the value of each instance's identity, and the
                /// descriptor numbers it registers the description through. A
                /// description no instance registers has no key, and an
                /// instance that does not register it no entry.
                EpollsRegistering : Map<int64, Map<int64, Set<int>>>
                /// The kqueues with a registration through each descriptor of
                /// each process, keyed as
                /// `RegistrationIndex.throughDescriptor` keys the kqueue's
                /// owner and the descriptor, by the value of each kqueue's
                /// identity, and the filters it registers through the
                /// descriptor.
                KqueuesThrough : Map<int64, Map<int64, Set<KqueueFilter>>>
                /// The kqueues with a registration attached to each socket
                /// (`KqueueRegistration.Socket`), keyed by the socket's value,
                /// by the value of each kqueue's identity, and the keys it
                /// registers the socket under.
                KqueuesOnSocket : Map<int64, Map<int64, Set<int * KqueueFilter>>>
                /// The values of the identities of the live descriptions of
                /// each socket and each pipe end. An object no live
                /// description is of has no key.
                Naming : Map<Named, Set<int64>>
                /// The inotify instances with a watch on each inode, keyed by
                /// the inode's value, by the value of each instance's
                /// identity, and the values of the descriptors of its watches
                /// on the inode.
                WatchesOn : Map<int64, Map<int64, Set<int>>>
                /// How many live inotify instances each user owns, keyed by
                /// the user's `uid_t`. A user who owns none has no key.
                InotifyInstancesOf : Map<uint32, int>
                /// How many watches the inotify instances each user owns
                /// have, keyed as `InotifyInstancesOf`. A user whose instances
                /// have none has no key.
                InotifyWatchesOf : Map<uint32, int>
                /// The descriptions onto an inode, by the name each was opened
                /// through (`OpenFileEntry.OpenedThrough`), by the value of
                /// the identity of that name (`OpenFileEntry.NameIdentity`),
                /// and the values of their own identities.
                NamesOpenedThrough : Map<ReachedThrough, Map<int64, Set<int64>>>
                /// How many references the descriptions hold to each inode,
                /// keyed by the inode's value: one for each description onto
                /// it, and one for each description opened through a name in
                /// it. An inode none holds has no key.
                HeldInodes : Map<int64, int>
                /// Of those, how many are to a directory: one for each
                /// description onto a directory, and one for each opened
                /// through a name in it.
                HeldDirectories : Map<int64, int>
            }

    let empty : Entries =
        {
            All = Map.empty
            PipeEnds = Map.empty
            Flocks = Map.empty
            EpollsRegistering = Map.empty
            KqueuesThrough = Map.empty
            KqueuesOnSocket = Map.empty
            Naming = Map.empty
            WatchesOn = Map.empty
            InotifyInstancesOf = Map.empty
            InotifyWatchesOf = Map.empty
            NamesOpenedThrough = Map.empty
            HeldInodes = Map.empty
            HeldDirectories = Map.empty
        }

    /// Every entry and its description's identity, in identity order.
    let toSeq (entries : Entries) : (OpenFileDescriptionId * OpenFileEntry) seq =
        entries.All
        |> Map.toSeq
        |> Seq.map (fun (raw, entry) -> OpenFileDescriptionId raw, entry)

    let tryFind (OpenFileDescriptionId raw) (entries : Entries) : OpenFileEntry option = Map.tryFind raw entries.All

    /// `entries`'s indexes with `entry`, of the description `id`, counted in
    /// them (`step` 1) or no longer counted (`step` -1).
    let private count (step : int) (id : OpenFileDescriptionId) (entry : OpenFileEntry) (entries : Entries) : Entries =
        let pipeEnds =
            match entry.Description.Target with
            | OpenFileTarget.Pipe (PipeId pipe, pipeEnd) ->
                let before =
                    Map.tryFind pipe entries.PipeEnds
                    |> Option.defaultValue
                        {
                            Readers = 0
                            Writers = 0
                        }

                let after =
                    match pipeEnd with
                    | PipeEnd.Read ->
                        { before with
                            Readers = before.Readers + step
                        }
                    | PipeEnd.Write ->
                        { before with
                            Writers = before.Writers + step
                        }

                if after.Readers < 0 || after.Writers < 0 then
                    failwith
                        $"OpenFileEntries: pipe %d{pipe} would be named by %d{after.Readers} read ends and %d{after.Writers} write ends, after a description of it that was never counted left the table (this is a bug in this library)."

                if after.Readers = 0 && after.Writers = 0 then
                    Map.remove pipe entries.PipeEnds
                else
                    Map.add pipe after entries.PipeEnds
            | OpenFileTarget.File _
            | OpenFileTarget.Directory _
            | OpenFileTarget.CharacterDevice _
            | OpenFileTarget.Fifo _
            | OpenFileTarget.Socket _
            | OpenFileTarget.Kqueue _
            | OpenFileTarget.Inotify _
            | OpenFileTarget.Epoll _ -> entries.PipeEnds

        let flocks =
            match entry.Description.Flock with
            | None -> entries.Flocks
            | Some mode ->
                let object = OpenFileDescription.object id entry.Description
                let (OpenFileDescriptionId raw) = id
                let held = Map.tryFind object entries.Flocks |> Option.defaultValue Map.empty

                let held =
                    if step > 0 then
                        Map.add raw mode held
                    else
                        Map.remove raw held

                if Map.isEmpty held then
                    Map.remove object entries.Flocks
                else
                    Map.add object held entries.Flocks

        let naming =
            match namedBy entry.Description.Target with
            | None -> entries.Naming
            | Some named ->
                let (OpenFileDescriptionId raw) = id
                let filed = Map.tryFind named entries.Naming |> Option.defaultValue Set.empty

                let filed =
                    if step > 0 then
                        Set.add raw filed
                    else
                        if not (Set.contains raw filed) then
                            failwith
                                $"OpenFileEntries: description %d{raw} of %A{named} left the table without having been filed under it (this is a bug in this library)."

                        Set.remove raw filed

                if Set.isEmpty filed then
                    Map.remove named entries.Naming
                else
                    Map.add named filed entries.Naming

        { entries with
            PipeEnds = pipeEnds
            Flocks = flocks
            Naming = naming
        }

    /// `counts` with `step` added to the count under `key`, and no key for a
    /// count of zero. Loudly partial on a count that would fall below zero.
    let private bump<'Key when 'Key : comparison> (step : int) (key : 'Key) (counts : Map<'Key, int>) : Map<'Key, int> =
        let after = (Map.tryFind key counts |> Option.defaultValue 0) + step

        if after < 0 then
            failwith
                $"OpenFileEntries: the count under %A{key} would fall to %d{after}, after something that was never counted left it (this is a bug in this library)."

        if after = 0 then
            Map.remove key counts
        else
            Map.add key after counts

    /// `entries`'s indexes of epoll and kqueue registrations and of inotify
    /// watches with each registration and watch of `entry`, the description
    /// `id`'s, filed in them (`step` 1) or no longer filed (`step` -1), if it
    /// is an epoll instance, a kqueue or an inotify instance.
    let private fileRegistrations
        (step : int)
        (id : OpenFileDescriptionId)
        (entry : OpenFileEntry)
        (entries : Entries)
        : Entries
        =
        let (OpenFileDescriptionId raw) = id

        let file
            (key : 'Key)
            (distinct : 'Distinct)
            (index : Map<'Key, Map<int64, Set<'Distinct>>>)
            : Map<'Key, Map<int64, Set<'Distinct>>>
            =
            if step > 0 then
                RegistrationIndex.file key raw distinct index
            else
                RegistrationIndex.unfile key raw distinct index

        match entry.Description.Target with
        | OpenFileTarget.Epoll state ->
            let epolls =
                (entries.EpollsRegistering, state.Registrations)
                ||> Map.fold (fun epolls (fd, OpenFileDescriptionId target) _ -> file target fd epolls)

            { entries with
                EpollsRegistering = epolls
            }
        | OpenFileTarget.Kqueue state ->
            let kqueues, onSocket =
                ((entries.KqueuesThrough, entries.KqueuesOnSocket), state.Registrations)
                ||> Map.fold (fun (kqueues, onSocket) (fd, filter as key) registration ->
                    let (SocketId socket) = registration.Socket

                    file (RegistrationIndex.throughDescriptor state.Owner fd) filter kqueues, file socket key onSocket
                )

            { entries with
                KqueuesThrough = kqueues
                KqueuesOnSocket = onSocket
            }
        | OpenFileTarget.Inotify state ->
            let owner = UserId.toUInt32 state.Owner

            let watchesOn, count =
                ((entries.WatchesOn, 0), state.Watches)
                ||> Map.fold (fun (watchesOn, count) (WatchDescriptor wd) watch ->
                    let (InodeNumber inode) = watch.Inode
                    file inode wd watchesOn, count + 1
                )

            { entries with
                WatchesOn = watchesOn
                InotifyInstancesOf = bump step owner entries.InotifyInstancesOf
                InotifyWatchesOf =
                    if count = 0 then
                        entries.InotifyWatchesOf
                    else
                        bump (step * count) owner entries.InotifyWatchesOf
            }
        | OpenFileTarget.File _
        | OpenFileTarget.Directory _
        | OpenFileTarget.Socket _
        | OpenFileTarget.CharacterDevice _
        | OpenFileTarget.Fifo _
        | OpenFileTarget.Pipe _ -> entries

    /// Whether `before` and `after`, entries of one description, are certainly
    /// filed alike in the registration and watch indexes: none is an epoll
    /// instance, a kqueue or an inotify instance, or both are of one kind and
    /// share their registrations or watches, and two kqueues or two inotify
    /// instances their owner too. Constant time, and false for some entries
    /// filed alike.
    let private registersAlike (before : OpenFileEntry) (after : OpenFileEntry) : bool =
        match before.Description.Target, after.Description.Target with
        | OpenFileTarget.Epoll first, OpenFileTarget.Epoll second ->
            LanguagePrimitives.PhysicalEquality first.Registrations second.Registrations
        | OpenFileTarget.Kqueue first, OpenFileTarget.Kqueue second ->
            first.Owner = second.Owner
            && LanguagePrimitives.PhysicalEquality first.Registrations second.Registrations
        | OpenFileTarget.Inotify first, OpenFileTarget.Inotify second ->
            first.Owner = second.Owner
            && LanguagePrimitives.PhysicalEquality first.Watches second.Watches
        | OpenFileTarget.Epoll _, _
        | _, OpenFileTarget.Epoll _
        | OpenFileTarget.Kqueue _, _
        | _, OpenFileTarget.Kqueue _
        | OpenFileTarget.Inotify _, _
        | _, OpenFileTarget.Inotify _ -> false
        | _, _ -> true

    /// `entries`'s registration and watch indexes with the description `id`
    /// filed as `after` says rather than as `before` does, where an absent
    /// entry is filed under nothing: in time logarithmic in the indexes for
    /// each registration or watch of either, unless they are certainly filed
    /// alike (`registersAlike`).
    let private refileRegistrations
        (id : OpenFileDescriptionId)
        (before : OpenFileEntry option)
        (after : OpenFileEntry option)
        (entries : Entries)
        : Entries
        =
        let alike =
            match before, after with
            | Some before, Some after -> registersAlike before after
            | None, None -> true
            | Some _, None
            | None, Some _ -> false

        if alike then
            entries
        else
            let entries =
                match before with
                | Some before -> fileRegistrations -1 id before entries
                | None -> entries

            match after with
            | Some after -> fileRegistrations 1 id after entries
            | None -> entries

    /// What a description of `target` holds of the inode it is onto: 2 and
    /// the inode's value for a directory, 1 and it for any other inode, and 0
    /// for a description onto no inode.
    let private holdOf (target : OpenFileTarget) : struct (int * int64) =
        match target with
        | OpenFileTarget.Directory (InodeNumber inode, _) -> struct (2, inode)
        | OpenFileTarget.File (InodeNumber inode, _)
        | OpenFileTarget.CharacterDevice (InodeNumber inode, _, _)
        | OpenFileTarget.Fifo (InodeNumber inode, _) -> struct (1, inode)
        | OpenFileTarget.Epoll _
        | OpenFileTarget.Kqueue _
        | OpenFileTarget.Socket _
        | OpenFileTarget.Pipe _
        | OpenFileTarget.Inotify _ -> struct (0, 0L)

    /// `entries`'s indexes of names and of held inodes with `entry`, the
    /// description `id`'s, filed in them (`step` 1) or no longer filed
    /// (`step` -1).
    let private fileNames
        (step : int)
        (id : OpenFileDescriptionId)
        (entry : OpenFileEntry)
        (entries : Entries)
        : Entries
        =
        let (OpenFileDescriptionId raw) = id
        let (OpenFileDescriptionId identity) = entry.NameIdentity

        let names =
            match entry.OpenedThrough with
            | None -> entries.NamesOpenedThrough
            | Some through ->
                if step > 0 then
                    RegistrationIndex.file through identity raw entries.NamesOpenedThrough
                else
                    RegistrationIndex.unfile through identity raw entries.NamesOpenedThrough

        let held, heldDirectories =
            match holdOf entry.Description.Target with
            | struct (0, _) -> entries.HeldInodes, entries.HeldDirectories
            | struct (2, inode) -> bump step inode entries.HeldInodes, bump step inode entries.HeldDirectories
            | struct (_, inode) -> bump step inode entries.HeldInodes, entries.HeldDirectories

        let held, heldDirectories =
            match entry.OpenedThrough with
            | Some (ReachedThrough.Name (dentry, _)) ->
                let (InodeNumber parent) = dentry.Parent
                bump step parent held, bump step parent heldDirectories
            | Some ReachedThrough.Unnamed
            | None -> held, heldDirectories

        { entries with
            NamesOpenedThrough = names
            HeldInodes = held
            HeldDirectories = heldDirectories
        }

    /// Whether `before` and `after`, entries of one description, are certainly
    /// filed alike in the indexes of names and of held inodes: opened through
    /// one name with one identity, and onto one inode of one kind, or none.
    let private namedAlike (before : OpenFileEntry) (after : OpenFileEntry) : bool =
        let struct (beforeKind, beforeInode) = holdOf before.Description.Target
        let struct (afterKind, afterInode) = holdOf after.Description.Target

        beforeKind = afterKind
        && beforeInode = afterInode
        && before.NameIdentity = after.NameIdentity
        && (LanguagePrimitives.PhysicalEquality before.OpenedThrough after.OpenedThrough
            || before.OpenedThrough = after.OpenedThrough)

    /// `entries`'s indexes of names and of held inodes with the description
    /// `id` filed as `after` says rather than as `before` does, where an
    /// absent entry is filed under nothing: in time logarithmic in the
    /// indexes, and constant unless they are filed differently
    /// (`namedAlike`).
    let private refileNames
        (id : OpenFileDescriptionId)
        (before : OpenFileEntry option)
        (after : OpenFileEntry option)
        (entries : Entries)
        : Entries
        =
        let alike =
            match before, after with
            | Some before, Some after -> namedAlike before after
            | None, None -> true
            | Some _, None
            | None, Some _ -> false

        if alike then
            entries
        else
            let entries =
                match before with
                | Some before -> fileNames -1 id before entries
                | None -> entries

            match after with
            | Some after -> fileNames 1 id after entries
            | None -> entries

    /// `entries` with `entry` as the description `id`'s, in place of any it had.
    let add (id : OpenFileDescriptionId) (entry : OpenFileEntry) (entries : Entries) : Entries =
        let (OpenFileDescriptionId raw) = id
        let before = Map.tryFind raw entries.All

        let uncounted =
            match before with
            | Some before -> count -1 id before entries
            | None -> entries

        let counted =
            count 1 id entry uncounted
            |> refileRegistrations id before (Some entry)
            |> refileNames id before (Some entry)

        { counted with
            All = Map.add raw entry entries.All
        }

    /// `entries` without the description `id`'s, if it has one.
    let remove (id : OpenFileDescriptionId) (entries : Entries) : Entries =
        let (OpenFileDescriptionId raw) = id

        match Map.tryFind raw entries.All with
        | None -> entries
        | Some before ->
            let uncounted =
                count -1 id before entries
                |> refileRegistrations id (Some before) None
                |> refileNames id (Some before) None

            { uncounted with
                All = Map.remove raw entries.All
            }

    /// Entries of exactly the descriptions in `all`.
    let ofSeq (all : (OpenFileDescriptionId * OpenFileEntry) seq) : Entries =
        (empty, all) ||> Seq.fold (fun entries (id, entry) -> add id entry entries)

    /// Whether a live description names the `pipeEnd` end of `pipe`.
    let describesPipeEnd (PipeId pipe) (pipeEnd : PipeEnd) (entries : Entries) : bool =
        match Map.tryFind pipe entries.PipeEnds with
        | None -> false
        | Some counts ->
            match pipeEnd with
            | PipeEnd.Read -> counts.Readers > 0
            | PipeEnd.Write -> counts.Writers > 0

    /// The `flock` each live description holding one on `object` holds, by
    /// the value of the description's identity.
    let flocksOn (object : OpenFileObject) (entries : Entries) : Map<int64, FlockMode> =
        Map.tryFind object entries.Flocks |> Option.defaultValue Map.empty

    /// The epoll instances with a registration of the description `target`,
    /// by the values of their identities, and the descriptors each registers
    /// it through.
    let epollsRegistering (OpenFileDescriptionId target) (entries : Entries) : Map<int64, Set<int>> =
        RegistrationIndex.membersUnder target entries.EpollsRegistering

    /// The kqueues `owner` owns with a registration through its descriptor
    /// `fd`, by the values of their identities, and the filters each
    /// registers through it.
    let kqueuesThrough (owner : ProcessId) (fd : int) (entries : Entries) : Map<int64, Set<KqueueFilter>> =
        RegistrationIndex.membersUnder (RegistrationIndex.throughDescriptor owner fd) entries.KqueuesThrough

    /// `entry` describing `target` instead.
    let private retargeted (target : OpenFileTarget) (entry : OpenFileEntry) : OpenFileEntry =
        { entry with
            Description =
                { entry.Description with
                    Target = target
                }
        }

    /// The entry of the live epoll instance `epoll`, and its state. Loudly
    /// partial: `operation`, named in the message, resolved it as one.
    let private epollEntry
        (operation : string)
        (epoll : OpenFileDescriptionId)
        (entries : Entries)
        : OpenFileEntry * EpollState
        =
        match tryFind epoll entries with
        | Some ({
                    Description = {
                                      Target = OpenFileTarget.Epoll state
                                  }
                } as entry) -> entry, state
        | other ->
            failwith
                $"OpenFileEntries.%s{operation}: %O{epoll} is %A{other} rather than a live epoll instance, which the caller resolved it as (this is a bug in this library)."

    /// The entry of the live kqueue `kqueue`, and its state. Loudly partial:
    /// `operation`, named in the message, resolved it as one.
    let private kqueueEntry
        (operation : string)
        (kqueue : OpenFileDescriptionId)
        (entries : Entries)
        : OpenFileEntry * KqueueState
        =
        match tryFind kqueue entries with
        | Some ({
                    Description = {
                                      Target = OpenFileTarget.Kqueue state
                                  }
                } as entry) -> entry, state
        | other ->
            failwith
                $"OpenFileEntries.%s{operation}: %O{kqueue} is %A{other} rather than a live kqueue, which the caller resolved it as (this is a bug in this library)."

    /// `entries` with the live epoll instance `epoll` registering
    /// `registration` under `key`, in place of any registration it had there:
    /// in time logarithmic in the table and in the instance's registrations,
    /// where `add` would take time linear in them.
    let registerInEpoll
        (epoll : OpenFileDescriptionId)
        (fd : int, OpenFileDescriptionId target as key : int * OpenFileDescriptionId)
        (registration : EpollRegistration)
        (entries : Entries)
        : Entries
        =
        let entry, state = epollEntry "registerInEpoll" epoll entries
        let (OpenFileDescriptionId raw) = epoll

        let state =
            { state with
                Registrations = Map.add key registration state.Registrations
            }

        { entries with
            All = Map.add raw (retargeted (OpenFileTarget.Epoll state) entry) entries.All
            EpollsRegistering = RegistrationIndex.file target raw fd entries.EpollsRegistering
        }

    /// `entries` with the live epoll instance `epoll` registering nothing
    /// under any of `keys`, and holding no ready entry for one: in time
    /// logarithmic in the table and in the instance's registrations for each
    /// key, and linear in its ready list once. Loudly partial on a key it does
    /// not register.
    let unregisterFromEpoll
        (epoll : OpenFileDescriptionId)
        (keys : Set<int * OpenFileDescriptionId>)
        (entries : Entries)
        : Entries
        =
        let entry, state = epollEntry "unregisterFromEpoll" epoll entries
        let (OpenFileDescriptionId raw) = epoll

        let registrations, filed =
            ((state.Registrations, entries.EpollsRegistering), keys)
            ||> Set.fold (fun (registrations, filed) (fd, OpenFileDescriptionId target as key) ->
                if not (Map.containsKey key registrations) then
                    failwith
                        $"OpenFileEntries.unregisterFromEpoll: epoll instance %O{epoll} registers nothing under %A{key} (this is a bug in this library)."

                Map.remove key registrations, RegistrationIndex.unfile target raw fd filed
            )

        let state =
            {
                Registrations = registrations
                Ready = state.Ready |> List.filter (fun ready -> not (Set.contains ready keys))
            }

        { entries with
            All = Map.add raw (retargeted (OpenFileTarget.Epoll state) entry) entries.All
            EpollsRegistering = filed
        }

    /// `entries` with the live kqueue `kqueue` registering `registration`
    /// under `key`, in place of any registration it had there: in time
    /// logarithmic in the table and in the kqueue's registrations, where `add`
    /// would take time linear in them.
    let registerInKqueue
        (kqueue : OpenFileDescriptionId)
        (fd : int, filter : KqueueFilter as key : int * KqueueFilter)
        (registration : KqueueRegistration)
        (entries : Entries)
        : Entries
        =
        let entry, state = kqueueEntry "registerInKqueue" kqueue entries
        let (OpenFileDescriptionId raw) = kqueue

        let filed =
            entries.KqueuesThrough
            |> RegistrationIndex.file (RegistrationIndex.throughDescriptor state.Owner fd) raw filter

        let onSocket =
            match Map.tryFind key state.Registrations with
            | Some replaced ->
                let (SocketId socket) = replaced.Socket
                RegistrationIndex.unfile socket raw key entries.KqueuesOnSocket
            | None -> entries.KqueuesOnSocket

        let onSocket =
            let (SocketId socket) = registration.Socket
            RegistrationIndex.file socket raw key onSocket

        let state =
            { state with
                Registrations = Map.add key registration state.Registrations
            }

        { entries with
            All = Map.add raw (retargeted (OpenFileTarget.Kqueue state) entry) entries.All
            KqueuesThrough = filed
            KqueuesOnSocket = onSocket
        }

    /// `entries` with the live kqueue `kqueue` registering nothing under any
    /// of `keys`, and holding no active entry for one: in time logarithmic in
    /// the table and in the kqueue's registrations for each key, and linear in
    /// its active list once. Loudly partial on a key it does not register.
    let unregisterFromKqueue
        (kqueue : OpenFileDescriptionId)
        (keys : Set<int * KqueueFilter>)
        (entries : Entries)
        : Entries
        =
        let entry, state = kqueueEntry "unregisterFromKqueue" kqueue entries
        let (OpenFileDescriptionId raw) = kqueue

        let registrations, filed, onSocket =
            ((state.Registrations, entries.KqueuesThrough, entries.KqueuesOnSocket), keys)
            ||> Set.fold (fun (registrations, filed, onSocket) (fd, filter as key) ->
                match Map.tryFind key registrations with
                | None ->
                    failwith
                        $"OpenFileEntries.unregisterFromKqueue: kqueue %O{kqueue} registers nothing under %A{key} (this is a bug in this library)."
                | Some removed ->
                    let (SocketId socket) = removed.Socket

                    Map.remove key registrations,
                    RegistrationIndex.unfile (RegistrationIndex.throughDescriptor state.Owner fd) raw filter filed,
                    RegistrationIndex.unfile socket raw key onSocket
            )

        let state =
            { state with
                Registrations = registrations
                Active = state.Active |> List.filter (fun active -> not (Set.contains active keys))
            }

        { entries with
            All = Map.add raw (retargeted (OpenFileTarget.Kqueue state) entry) entries.All
            KqueuesThrough = filed
            KqueuesOnSocket = onSocket
        }

    /// The values of the identities of the live descriptions of `named`.
    let naming (named : Named) (entries : Entries) : Set<int64> =
        Map.tryFind named entries.Naming |> Option.defaultValue Set.empty

    /// The kqueues with a registration attached to the socket `socket`, by the
    /// values of their identities, and the keys each registers it under.
    let kqueuesOnSocket (SocketId socket) (entries : Entries) : Map<int64, Set<int * KqueueFilter>> =
        RegistrationIndex.membersUnder socket entries.KqueuesOnSocket

    /// `entries` with every registration of a description in `naming` that a
    /// wake with `wakeKey` makes pending appended to its epoll instance's
    /// ready list (see `OpenFileTable.signalEpollInstances`): visiting only
    /// the instances that register one of `naming` (`epollsRegistering`), and
    /// in each only the registrations of those.
    let signalEpolls (naming : Set<OpenFileDescriptionId>) (wakeKey : uint32 option) (entries : Entries) : Entries =
        let keysByEpoll =
            (Map.empty, naming)
            ||> Set.fold (fun keysByEpoll (OpenFileDescriptionId raw as target) ->
                (keysByEpoll, RegistrationIndex.membersUnder raw entries.EpollsRegistering)
                ||> Map.fold (fun keysByEpoll epoll fds ->
                    let keys = Map.tryFind epoll keysByEpoll |> Option.defaultValue Set.empty
                    Map.add epoll (fds |> Set.fold (fun keys fd -> Set.add (fd, target) keys) keys) keysByEpoll
                )
            )

        (entries, keysByEpoll)
        ||> Map.fold (fun entries raw keys ->
            let epoll = OpenFileDescriptionId raw
            let entry, state = epollEntry "signalEpolls" epoll entries

            // In key order, as the registrations are held, before the sort,
            // which is stable.
            let entering =
                keys
                |> Set.toList
                |> List.map (fun key ->
                    match Map.tryFind key state.Registrations with
                    | Some registration -> key, registration
                    | None ->
                        failwith
                            $"OpenFileEntries.signalEpolls: the index says epoll instance %O{epoll} registers %A{key}, which it does not (this is a bug in this library)."
                )
                |> List.filter (fun (key, registration) ->
                    EpollRegistration.isArmed registration
                    && not (List.contains key state.Ready)
                    && (
                        match wakeKey with
                        | None -> true
                        | Some key -> key &&& registration.Events <> 0u
                    )
                )
                |> List.sortByDescending (fun (_, registration) -> registration.RegisteredAt)
                |> List.map fst

            match entering with
            | [] -> entries
            | entering ->
                let state =
                    { state with
                        Ready = state.Ready @ entering
                    }

                { entries with
                    All = Map.add raw (retargeted (OpenFileTarget.Epoll state) entry) entries.All
                }
        )

    /// The inotify instances with a watch on `inode`, by the values of their
    /// identities, and the values of the descriptors of their watches on it.
    let watchesOn (InodeNumber inode) (entries : Entries) : Map<int64, Set<int>> =
        RegistrationIndex.membersUnder inode entries.WatchesOn

    /// How many live inotify instances `owner` owns.
    let inotifyInstancesOf (owner : UserId) (entries : Entries) : int =
        Map.tryFind (UserId.toUInt32 owner) entries.InotifyInstancesOf
        |> Option.defaultValue 0

    /// How many watches the live inotify instances `owner` owns have.
    let inotifyWatchesOf (owner : UserId) (entries : Entries) : int =
        Map.tryFind (UserId.toUInt32 owner) entries.InotifyWatchesOf
        |> Option.defaultValue 0

    /// The descriptions opened through `through`, by the value of the
    /// identity of the name each holds, and the values of their own
    /// identities.
    let openedThrough (through : ReachedThrough) (entries : Entries) : Map<int64, Set<int64>> =
        RegistrationIndex.membersUnder through entries.NamesOpenedThrough

    /// Whether a live description is onto `inode`, or was opened through a
    /// name in it.
    let holds (InodeNumber inode) (entries : Entries) : bool =
        Map.containsKey inode entries.HeldInodes

    /// Every inode a live description is onto or was opened through a name
    /// in, by its value, in order.
    let heldInodes (entries : Entries) : int64 seq =
        Map.keys entries.HeldInodes :> int64 seq

    /// Every directory a live description is onto or was opened through a
    /// name in, by its value, in order.
    let heldDirectories (entries : Entries) : int64 seq =
        Map.keys entries.HeldDirectories :> int64 seq

    /// The entry of the live inotify instance `instance`, and its state.
    /// Loudly partial: `operation`, named in the message, resolved it as one.
    let private inotifyEntry
        (operation : string)
        (instance : OpenFileDescriptionId)
        (entries : Entries)
        : OpenFileEntry * InotifyState
        =
        match tryFind instance entries with
        | Some ({
                    Description = {
                                      Target = OpenFileTarget.Inotify state
                                  }
                } as entry) -> entry, state
        | other ->
            failwith
                $"OpenFileEntries.%s{operation}: %O{instance} is %A{other} rather than a live inotify instance, which the caller resolved it as (this is a bug in this library)."

    /// `entries` with the live inotify instance `instance` holding `watch`
    /// under `wd`, in place of any watch it had there: in time logarithmic in
    /// the table and in the instance's watches, where `add` would take time
    /// linear in them.
    let setInotifyWatch
        (instance : OpenFileDescriptionId)
        (wd : WatchDescriptor)
        (watch : InotifyWatch)
        (entries : Entries)
        : Entries
        =
        let entry, state = inotifyEntry "setInotifyWatch" instance entries
        let (OpenFileDescriptionId raw) = instance
        let (WatchDescriptor value) = wd
        let (InodeNumber inode) = watch.Inode

        let watchesOn, added =
            match Map.tryFind wd state.Watches with
            | Some held ->
                let (InodeNumber heldInode) = held.Inode
                RegistrationIndex.unfile heldInode raw value entries.WatchesOn, 0
            | None -> entries.WatchesOn, 1

        let state =
            { state with
                Watches = Map.add wd watch state.Watches
            }

        { entries with
            All = Map.add raw (retargeted (OpenFileTarget.Inotify state) entry) entries.All
            WatchesOn = RegistrationIndex.file inode raw value watchesOn
            InotifyWatchesOf = bump added (UserId.toUInt32 state.Owner) entries.InotifyWatchesOf
        }

    /// `entries` with the live inotify instance `instance` holding no watch
    /// under `wd`: in time logarithmic in the table and in the instance's
    /// watches. Loudly partial on a watch it does not hold.
    let removeInotifyWatch (instance : OpenFileDescriptionId) (wd : WatchDescriptor) (entries : Entries) : Entries =
        let entry, state = inotifyEntry "removeInotifyWatch" instance entries
        let (OpenFileDescriptionId raw) = instance
        let (WatchDescriptor value) = wd

        match Map.tryFind wd state.Watches with
        | None ->
            failwith
                $"OpenFileEntries.removeInotifyWatch: inotify instance %O{instance} holds no watch %O{wd} (this is a bug in this library)."
        | Some held ->

        let (InodeNumber inode) = held.Inode

        let state =
            { state with
                Watches = Map.remove wd state.Watches
            }

        { entries with
            All = Map.add raw (retargeted (OpenFileTarget.Inotify state) entry) entries.All
            WatchesOn = RegistrationIndex.unfile inode raw value entries.WatchesOn
            InotifyWatchesOf = bump -1 (UserId.toUInt32 state.Owner) entries.InotifyWatchesOf
        }

    /// Whether the indexes are those of the entries, as `ofSeq` would build
    /// them afresh.
    let indexesFresh (entries : Entries) : bool =
        let fresh = ofSeq (toSeq entries)

        fresh.PipeEnds = entries.PipeEnds
        && fresh.Flocks = entries.Flocks
        && fresh.EpollsRegistering = entries.EpollsRegistering
        && fresh.KqueuesThrough = entries.KqueuesThrough
        && fresh.KqueuesOnSocket = entries.KqueuesOnSocket
        && fresh.Naming = entries.Naming
        && fresh.WatchesOn = entries.WatchesOn
        && fresh.InotifyInstancesOf = entries.InotifyInstancesOf
        && fresh.InotifyWatchesOf = entries.InotifyWatchesOf
        && fresh.NamesOpenedThrough = entries.NamesOpenedThrough
        && fresh.HeldInodes = entries.HeldInodes
        && fresh.HeldDirectories = entries.HeldDirectories

/// The machine's open file descriptions, POSIX's "open file description" and
/// Linux's `struct file`: what every descriptor in every process names, by
/// identity, and which identity the next one gets.
///
/// A description is live exactly while some descriptor names it or something
/// outside the descriptor tables holds it, as a real kernel keeps a file while
/// anything holds a reference to it. Each description counts both: the
/// descriptors naming it (`OpenFileTable.descriptorCount`), and the holds of
/// syscalls in flight (`OpenFileTable.holdCount`, one for each time a park
/// names it, `ParkedSyscall.descriptions`). It is destroyed when both are
/// zero. `SCM_RIGHTS` messages and `mmap` would hold descriptions too, and are
/// not modelled.
///
/// An epoll instance's interest table and ready list, and a kqueue's
/// registrations, are the state of the description they are reached through
/// (`OpenFileTarget.Epoll`, `OpenFileTarget.Kqueue`), so they live here too.
type OpenFileTable =
    private
        {
            Entries : OpenFileEntries.Entries
            /// The identity the next description will be given. Stored and
            /// monotonic rather than derived as one past the highest live id,
            /// which would reuse the identity of a closed description. Nothing
            /// a process sees could tell the difference — the id is never
            /// reported by any syscall — but a replay trace could.
            /// `VirtualFileSystem.NextInode` is stored for the stronger version
            /// of this reason, inode reuse being visible to a process.
            NextId : OpenFileDescriptionId
            /// The record locks (`fcntl(F_SETLK)`) each process holds on each
            /// object, with no entry for a process that holds none on an object
            /// nor for an object no process holds any on.
            ///
            /// Unlike a `flock`, a record lock is no description's: a process
            /// loses all it holds on an object when it closes any descriptor
            /// onto it, which is why `FileDescriptorRegistry.dropDescriptor` is
            /// what releases them. So a process holding one has a descriptor
            /// onto the object.
            RecordLocks : Map<OpenFileObject, Map<ProcessId, RecordLocks>>
        }

/// An open file description nothing references any more, which
/// `OpenFileTable.destroyIfUnreferenced` has removed from the table, for
/// `ObjectLifetime.releaseDestroyed` to release what it was the last
/// reference to.
type internal DestroyedDescription =
    {
        Description : OpenFileDescription
        /// The name it was opened through, whose directory it held.
        OpenedThrough : ReachedThrough option
        /// Which name that is (`OpenFileTable.nameHeldElsewhere`).
        NameIdentity : OpenFileDescriptionId
    }

/// One process's descriptor table together with the machine's open file
/// descriptions those descriptors point at: the two halves of a Unix file
/// descriptor as one process sees them. `UnixSystem.fileDescriptors` reads it.
///
/// The indirection is POSIX's, not an implementation detail: a file descriptor
/// is a per-process integer *naming* an open file description, and `dup(2)`
/// allocates a fresh descriptor pointing at the same description. State that
/// belongs to the description (offset, status flags) is therefore shared by
/// every descriptor that names it, while the per-descriptor flags — `FD_CLOEXEC`,
/// to which POSIX-2024 adds `FD_CLOFORK` — are not (`DescriptorFlags`).
///
/// Beware that the descriptor/description split does not exhaust kernel state.
/// `fcntl(2)` record locks are associated with a *(process, file)* pair:
/// closing *any* descriptor for that file drops them, even one whose
/// description another live descriptor still shares. (Measured on macOS: with
/// `b = dup a`, a lock taken via `a` was released by `close b`.) So they live
/// in the open file table under both. `flock(2)` locks, by contrast, do belong
/// to the description, and live in `OpenFileDescription.Flock`.
type FileDescriptorRegistry =
    private
        {
            /// The process's descriptor table.
            Descriptors : DescriptorTable
            /// The machine's open file descriptions, every one the descriptors
            /// name and any others the machine holds.
            OpenFiles : OpenFileTable
        }


/// A call that would put a descriptor at `Descriptor`, at or above `Bound`.
///
/// This kernel models no `RLIMIT_NOFILE`. It assumes the process's soft limit
/// is at least `Bound` (`SimulatedUnixPlatform.descriptorBound`), so it can
/// answer every call whose descriptors all lie below it; one that would reach
/// `Bound` is answered `EMFILE`, `EINVAL` or `EBADF` by a process whose limit is
/// `Bound` and succeeds for one whose limit is higher, so this kernel refuses
/// it.
type internal DescriptorLimitRefusal =
    {
        /// The lowest number the call could have given its descriptor.
        Descriptor : int
        /// The bound it reaches.
        Bound : int
    }

[<RequireQualifiedAccess>]
module internal DescriptorLimitRefusal =
    /// What this kernel knows about why it cannot answer.
    let describe (refusal : DescriptorLimitRefusal) : string =
        $"the call would put a descriptor at %d{refusal.Descriptor}, at or above %d{refusal.Bound}. This kernel assumes the process's RLIMIT_NOFILE soft limit is at least %d{refusal.Bound}, the default a process starts with, and models no higher one: a process whose limit is %d{refusal.Bound} gets EMFILE, EINVAL or EBADF here, and one whose limit is higher gets the descriptor."

    /// Which exception a public entry point raises this refusal as.
    let kind (_ : DescriptorLimitRefusal) : RefusalKind = RefusalKind.Unmodelled

[<RequireQualifiedAccess>]
type internal FileDescriptorDupError =
    /// The supplied fd is not a live entry in the table. `dup(2)` reports
    /// this as `EBADF`.
    | BadFd

[<RequireQualifiedAccess>]
type internal FileDescriptorCloseError =
    /// The supplied fd is not a live entry in the table. `close(2)` reports
    /// this as `EBADF`.
    | BadFd

/// What `flock(2)` was asked to do, once the operation bits have been decoded.
///
/// `LOCK_NB` is not part of this: the registry reports that the lock is
/// unavailable, and `UnixDescriptor.flock` decides between failing and waiting.
[<RequireQualifiedAccess>]
type internal FlockRequest =
    /// `LOCK_SH` or `LOCK_EX`. Replaces whatever lock this description already
    /// held, which is how `flock(2)` spells conversion — there is no separate
    /// upgrade operation.
    | Acquire of mode : FlockMode
    /// `LOCK_UN`. Succeeds whether or not a lock was held, as `flock(2)` does.
    | Release

[<RequireQualifiedAccess>]
type internal FlockError =
    /// The supplied fd is not a live entry in the table; `EBADF`.
    | BadFd
    /// Another open file description holds a conflicting lock on the same file.
    /// A caller that passed `LOCK_NB` reports this as `EWOULDBLOCK`; one that
    /// did not would have to wait for the holder to release.
    | WouldBlock

/// A way in which a `FileDescriptorRegistry` fails to be a descriptor table any
/// kernel could produce, or an `OpenFileTable` the open file descriptions of one.
/// `FileDescriptorRegistry.checkInvariants` returns these, and
/// `UnixSystem.checkInvariants` reports them, inside a `UnixSystemDefect`, for
/// every process.
[<RequireQualifiedAccess>]
type internal FileDescriptorRegistryDefect =
    /// A live descriptor names a description that is not present. Every lookup
    /// through this descriptor would fail, which no kernel permits.
    | DanglingFd of fd : int * description : OpenFileDescriptionId
    /// A description records `recorded` descriptors naming it, where the
    /// descriptor tables hold `naming`. The count is what decides when the last
    /// descriptor's `close` destroys the description, so one too high keeps a
    /// description no descriptor can reach, and one too low destroys a
    /// description that a descriptor still names.
    | DescriptorCountMismatch of description : OpenFileDescriptionId * recorded : int * naming : int
    /// A live description's identity is at or above the next one to allocate,
    /// so some future `open` would collide with it — silently retargeting
    /// every descriptor that named it. "At or above" rather than "equal to":
    /// a cursor *below* a live id is just as unsound, it merely takes a few
    /// more opens to do the damage. `VirtualFileSystem`'s `NextInodeNotFresh`
    /// is the same check for the same reason.
    | NextIdNotFresh of nextId : OpenFileDescriptionId * existing : OpenFileDescriptionId
    /// A description is positioned at a negative file offset. No kernel permits
    /// one: `lseek(2)` rejects a computation landing below zero with `EINVAL`
    /// rather than clamping, and `read(2)` never moves the offset backwards.
    ///
    /// There is no matching "too large" defect: seeking arbitrarily far past
    /// EOF is legal, and is how sparse files are made.
    | NegativeOffset of description : OpenFileDescriptionId * offset : int64
    /// A directory description is at `DirectoryPosition.Unenumerable` with an
    /// offset that is not positive. A negative one is `lseek`'s EINVAL on both
    /// kernels, and zero is the start of the directory, which is
    /// `DirectoryPosition.Cursor DirectoryCursor.Start`: holding it as an
    /// offset would refuse a read both kernels answer.
    | UnenumerableDirectoryPositionNotPositive of description : OpenFileDescriptionId * offset : int64
    /// A directory description is open for writing, which no kernel permits:
    /// `open(2)` on a directory for writing is EISDIR on both.
    | WritableDirectory of description : OpenFileDescriptionId
    /// Two distinct descriptions name the same file and hold locks that
    /// `flock(2)` would never have granted together — at least one of them
    /// exclusive. This is the mutual-exclusion property itself rather than a
    /// bookkeeping check.
    | ConflictingFlocks of first : OpenFileDescriptionId * second : OpenFileDescriptionId
    /// Two processes hold record locks on `object` that `fcntl(2)` would never
    /// have granted together: some byte is in both, and one of them is a write
    /// lock.
    | ConflictingRecordLocks of first : ProcessId * second : ProcessId * object : OpenFileObject
    /// The record locks recorded for `owner` on `object` are not in the one form
    /// this library keeps them in, or are none.
    | RecordLocksNotCanonical of owner : ProcessId * object : OpenFileObject
    /// The process holds a record lock on `object` and has no descriptor onto
    /// it: its last `close` of one should have released the lock.
    | RecordLockWithoutDescriptor of object : OpenFileObject
    /// Two distinct open file descriptions name the same socket. This library
    /// models no way to produce that — `dup(2)` shares a description rather
    /// than copying it — and it would be visible to a process through `flock`, which
    /// contends between descriptions naming one object but not within one.
    | DuplicateSocketId of first : OpenFileDescriptionId * second : OpenFileDescriptionId * socket : SocketId
    /// An epoll instance's interest table registers an open file description
    /// that no longer exists. Linux removes these at file-release time, which
    /// is `close`'s sweep here, so a survivor is a leak — invisible to every
    /// syscall (no fd can name the dead description again) but exactly what
    /// the readiness wake must never deliver from.
    | EpollRegistrationTargetDead of epoll : OpenFileDescriptionId * target : OpenFileDescriptionId
    /// An epoll instance's ready list holds an entry its interest table does
    /// not register. Every path that removes a registration (DEL, and close's
    /// sweep) removes its pending entry in the same step, so a survivor would
    /// deliver an event from a corpse.
    | EpollReadyEntryUnregistered of epoll : OpenFileDescriptionId * key : int * target : OpenFileDescriptionId
    /// An epoll instance's ready list holds the same entry twice. A pending
    /// registration keeps its place rather than being re-queued (measured:
    /// a re-signal does not move it), so a duplicate would deliver one edge
    /// twice.
    | EpollReadyEntryDuplicated of epoll : OpenFileDescriptionId * key : int * target : OpenFileDescriptionId
    /// An epoll instance's ready list holds a one-shot registration that has
    /// reported and not been re-armed. No wake queues one, the wait that
    /// disarms it takes it off the list, and the MOD that re-arms it is what
    /// may queue it again, so a survivor would hold a place that MOD should
    /// have given it.
    | EpollReadyEntryDisarmed of epoll : OpenFileDescriptionId * key : int * target : OpenFileDescriptionId
    /// A kqueue holds a registration made through a descriptor that is not
    /// open. Closing a descriptor removes every registration made through it,
    /// so the registration has outlived its descriptor.
    | KqueueRegistrationThroughClosedDescriptor of kqueue : OpenFileDescriptionId * fd : int * filter : KqueueFilter
    /// A kqueue holds a registration made through a descriptor that names
    /// something other than a socket, which `kevent` never registers.
    | KqueueRegistrationNotOnSocket of
        kqueue : OpenFileDescriptionId *
        fd : int *
        filter : KqueueFilter *
        target : OpenFileTarget
    /// A kqueue holds a registration attached to the socket `registered`,
    /// made through a descriptor that now names the socket `named` instead.
    /// Closing the descriptor removes the registration, so the number cannot
    /// have come to name another socket while it lasts.
    | KqueueRegistrationOnAnotherSocket of
        kqueue : OpenFileDescriptionId *
        fd : int *
        filter : KqueueFilter *
        registered : SocketId *
        named : SocketId
    /// A kqueue's queue of activated registrations holds an entry it does not
    /// register. Every path that removes a registration removes its queue entry
    /// in the same step.
    | KqueueActiveEntryUnregistered of kqueue : OpenFileDescriptionId * fd : int * filter : KqueueFilter
    /// A kqueue's queue of activated registrations holds the same entry twice.
    /// An activated registration keeps its place when activated again, so a
    /// duplicate would report one event twice.
    | KqueueActiveEntryDuplicated of kqueue : OpenFileDescriptionId * fd : int * filter : KqueueFilter
    /// A description names a kind of object that nothing in this version
    /// opens, such as `OpenFileTarget.Fifo`: a case reserved for behaviour not
    /// yet modelled.
    | ReservedTarget of description : OpenFileDescriptionId
    /// An inotify instance's next watch descriptor is not positive, or a watch
    /// or a record of the instance names a watch descriptor that is not below
    /// it, so the instance could hand out a number it has handed out already.
    /// Watch descriptors start at 1 and are never reused.
    | InotifyWatchDescriptorNotFresh of instance : OpenFileDescriptionId * next : int * watch : int
    /// An inotify instance's watch asks for an event this kernel does not
    /// raise (see `InotifyEvent.modelled`), which `inotify_add_watch` refuses
    /// rather than stores.
    | InotifyUnmodelledEvent of instance : OpenFileDescriptionId * watch : WatchDescriptor * event : InotifyEvent
    /// An inotify instance queues more than one `IN_Q_OVERFLOW` record: one is
    /// added only when none is queued.
    | InotifyOverflowRecordDuplicated of instance : OpenFileDescriptionId * count : int
    /// An inotify instance queues an `IN_IGNORED` record for a watch it still
    /// holds: the record is queued as the watch goes.
    | InotifyIgnoredLiveWatch of instance : OpenFileDescriptionId * watch : WatchDescriptor
    /// An inotify instance queues an event record that names no event.
    | InotifyEventRecordEmpty of instance : OpenFileDescriptionId * watch : WatchDescriptor
    /// An inotify instance's description permits writing: `inotify_init1`
    /// opens it for reading only, and nothing changes an access mode.
    | InotifyNotReadOnly of instance : OpenFileDescriptionId
    /// An inotify instance holds two watches of one inode: adding a watch of
    /// an inode the instance already watches changes that watch.
    | InotifyInodeWatchedTwice of instance : OpenFileDescriptionId * inode : InodeNumber
    /// A description onto an inode records no name it was opened through, or
    /// one onto anything else records one: only a path's walk makes a
    /// description onto an inode, and it always does.
    | OpenedThroughMismatch of description : OpenFileDescriptionId * target : OpenFileTarget
    /// The descriptions `description` and `other` are onto one inode, and
    /// either hold one name (one name identity) and record it differently,
    /// or record one name, still linked or of a directory, and hold two:
    /// descriptions opened through a name hold one name until it is
    /// unlinked, and a directory has one name only, and a rename moves every
    /// record of it.
    | OpenedThroughNameNotShared of description : OpenFileDescriptionId * other : OpenFileDescriptionId
    /// The table's count of the descriptions naming each end of each pipe,
    /// its record of the `flock`s held on each object, its record of the
    /// epoll instances registering each description or of the kqueues
    /// registering through each descriptor, its record of the inotify
    /// watches on each inode or of the instances and watches each user owns,
    /// or its record of the names descriptions were opened through or of the
    /// inodes they hold, is not what its descriptions say.
    | StaleIndex

[<RequireQualifiedAccess>]
module internal FileDescriptorRegistryDefect =
    /// The defect, for a bug report: the rule that does not hold, by the name
    /// this library's source gives it, and the values that break it.
    let describe (defect : FileDescriptorRegistryDefect) : string =
        $"the descriptor table or the open file descriptions are in a state no kernel could produce, which is a bug in this library: %A{defect}"

[<RequireQualifiedAccess>]
module OpenFileTable =
    /// A machine with no open file description, whose first gets identity 0.
    let internal empty : OpenFileTable =
        {
            Entries = OpenFileEntries.empty
            NextId = OpenFileDescriptionId 0L
            RecordLocks = Map.empty
        }

    /// Every live open file description on the machine.
    ///
    /// Builds the map afresh, in time n log n and space linear in the number n
    /// of live descriptions; a caller that wants one description wants
    /// `tryFind`.
    let descriptions (table : OpenFileTable) : Map<OpenFileDescriptionId, OpenFileDescription> =
        OpenFileEntries.toSeq table.Entries
        |> Seq.map (fun (id, entry) -> id, entry.Description)
        |> Map.ofSeq

    /// The description `id` names, if it is live.
    let tryFind (id : OpenFileDescriptionId) (table : OpenFileTable) : OpenFileDescription option =
        OpenFileEntries.tryFind id table.Entries
        |> Option.map (fun entry -> entry.Description)

    /// The description `id` names and the name it was opened through
    /// (`openedThrough`), if it is live: one lookup, so the two agree.
    let internal tryFindOpenedThrough
        (id : OpenFileDescriptionId)
        (table : OpenFileTable)
        : (OpenFileDescription * ReachedThrough option) option
        =
        OpenFileEntries.tryFind id table.Entries
        |> Option.map (fun entry -> entry.Description, entry.OpenedThrough)

    /// Every live description and its identity, in identity order, for a walk
    /// that would otherwise build `descriptions` only to read it once.
    let internal toSeq (table : OpenFileTable) : (OpenFileDescriptionId * OpenFileDescription) seq =
        OpenFileEntries.toSeq table.Entries
        |> Seq.map (fun (id, entry) -> id, entry.Description)

    /// The live kqueues and their identities, grouped by the process that owns
    /// each, each group in identity order; an owner of none is absent. Read
    /// from the descriptions in one walk, rather than from the index of
    /// registrations by owner, for a check that reads each process's kqueues.
    let internal kqueuesByOwner (table : OpenFileTable) : Map<ProcessId, (OpenFileDescriptionId * KqueueState) list> =
        toSeq table
        |> Seq.choose (fun (id, description) ->
            match description.Target with
            | OpenFileTarget.Kqueue state -> Some (id, state)
            | OpenFileTarget.Epoll _
            | OpenFileTarget.File _
            | OpenFileTarget.Directory _
            | OpenFileTarget.Socket _
            | OpenFileTarget.CharacterDevice _
            | OpenFileTarget.Fifo _
            | OpenFileTarget.Inotify _
            | OpenFileTarget.Pipe _ -> None
        )
        |> Seq.toList
        |> List.groupBy (fun (_, state) -> state.Owner)
        |> Map.ofList

    /// The live description `id` names. Loudly partial: `operation`, named in
    /// the message, holds an identity it resolved moments ago.
    let internal get (operation : string) (id : OpenFileDescriptionId) (table : OpenFileTable) : OpenFileDescription =
        match tryFind id table with
        | Some description -> description
        | None ->
            failwith
                $"%s{operation}: open file description %O{id} is not present in the table (this is a bug in the caller, which resolved it moments ago)."

    /// How many descriptors name the description `id`, in every descriptor
    /// table on the machine, if it is live. Zero for a description only a call
    /// in flight holds.
    let descriptorCount (id : OpenFileDescriptionId) (table : OpenFileTable) : int option =
        OpenFileEntries.tryFind id table.Entries
        |> Option.map (fun entry -> entry.Descriptors)

    /// How many holds syscalls in flight have on the description `id`, in every
    /// process on the machine, if it is live: one for each time a park names it
    /// (`ParkedSyscall.descriptions`).
    let holdCount (id : OpenFileDescriptionId) (table : OpenFileTable) : int option =
        OpenFileEntries.tryFind id table.Entries
        |> Option.map (fun entry -> entry.Holds)

    /// Whether a live description names the `pipeEnd` end of the pipe
    /// `pipeId`, in time logarithmic in the number of pipes.
    let internal describesPipeEnd (pipeId : PipeId) (pipeEnd : PipeEnd) (table : OpenFileTable) : bool =
        OpenFileEntries.describesPipeEnd pipeId pipeEnd table.Entries

    /// The live epoll instances with a registration of the description
    /// `target`, in identity order, in time logarithmic in the number of
    /// descriptions and linear in the number of instances answered.
    let internal epollsRegistering
        (target : OpenFileDescriptionId)
        (table : OpenFileTable)
        : OpenFileDescriptionId list
        =
        OpenFileEntries.epollsRegistering target table.Entries
        |> Seq.map (fun (KeyValue (epoll, _)) -> OpenFileDescriptionId epoll)
        |> List.ofSeq

    /// The live kqueues `owner` owns with a registration through its
    /// descriptor `fd`, in identity order, in time logarithmic in the number
    /// of registrations on the machine and linear in the number of kqueues
    /// answered.
    let internal kqueuesRegisteringThrough
        (owner : ProcessId)
        (fd : int)
        (table : OpenFileTable)
        : OpenFileDescriptionId list
        =
        OpenFileEntries.kqueuesThrough owner fd table.Entries
        |> Seq.map (fun (KeyValue (kqueue, _)) -> OpenFileDescriptionId kqueue)
        |> List.ofSeq

    /// The live descriptions of the socket `socketId`.
    let internal descriptionsNamingSocket (socketId : SocketId) (table : OpenFileTable) : Set<OpenFileDescriptionId> =
        let (SocketId socket) = socketId

        OpenFileEntries.naming (OpenFileEntries.Named.Socket socket) table.Entries
        |> Set.map OpenFileDescriptionId

    /// The live descriptions of the `pipeEnd` end of `pipeId`.
    let internal descriptionsNamingPipeEnd
        (pipeId : PipeId)
        (pipeEnd : PipeEnd)
        (table : OpenFileTable)
        : Set<OpenFileDescriptionId>
        =
        let (PipeId pipe) = pipeId

        OpenFileEntries.naming (OpenFileEntries.Named.PipeEnd (pipe, pipeEnd)) table.Entries
        |> Set.map OpenFileDescriptionId

    /// The kqueues with a registration attached to the socket `socketId`
    /// (`KqueueRegistration.Socket`), in identity order, each with the keys
    /// it registers the socket under.
    let internal kqueuesOnSocket
        (socketId : SocketId)
        (table : OpenFileTable)
        : (OpenFileDescriptionId * Set<int * KqueueFilter>) list
        =
        OpenFileEntries.kqueuesOnSocket socketId table.Entries
        |> Seq.map (fun (KeyValue (kqueue, keys)) -> OpenFileDescriptionId kqueue, keys)
        |> List.ofSeq

    /// The inode a description of `target` is onto, if it is onto one: a
    /// file, a directory, a device's node or a FIFO.
    let internal inodeOf (target : OpenFileTarget) : InodeNumber option =
        match target with
        | OpenFileTarget.File (inode, _)
        | OpenFileTarget.Directory (inode, _)
        | OpenFileTarget.CharacterDevice (inode, _, _)
        | OpenFileTarget.Fifo (inode, _) -> Some inode
        | OpenFileTarget.Epoll _
        | OpenFileTarget.Kqueue _
        | OpenFileTarget.Socket _
        | OpenFileTarget.Pipe _
        | OpenFileTarget.Inotify _ -> None

    /// Whether a description of `target` is onto an inode, and so was made by
    /// a path's walk, and records the name it was opened through: a file, a
    /// directory, a device's node or a FIFO.
    let internal namesInode (target : OpenFileTarget) : bool = (inodeOf target).IsSome

    /// The name the live description `id` was opened through, which `rename`
    /// and the unlinks since have moved or marked (`followChanges`): `Some`
    /// exactly for a description onto an inode (`namesInode`). Loudly partial
    /// on a description that is not live.
    let internal openedThrough (id : OpenFileDescriptionId) (table : OpenFileTable) : ReachedThrough option =
        match OpenFileEntries.tryFind id table.Entries with
        | Some entry -> entry.OpenedThrough
        | None ->
            failwith
                $"OpenFileTable.openedThrough: open file description %O{id} is not present in the table (this is a bug in the caller, which resolved it moments ago)."

    /// Which name the live description `id` holds of the one it was opened
    /// through (`openedThrough`): the identity of the first description
    /// opened through it while it was linked, as Linux's dentry. Loudly
    /// partial on a description that is not live.
    let internal nameIdentity (id : OpenFileDescriptionId) (table : OpenFileTable) : OpenFileDescriptionId =
        match OpenFileEntries.tryFind id table.Entries with
        | Some entry -> entry.NameIdentity
        | None ->
            failwith
                $"OpenFileTable.nameIdentity: open file description %O{id} is not present in the table (this is a bug in the caller, which resolved it moments ago)."

    /// Whether a live description holds the name `through` whose identity
    /// is `identity` (a destroyed description's `NameIdentity`): one opened
    /// through it while it was linked, the same name as Linux's dentry. A
    /// name linked again after an unlink is another, though it has the same
    /// directory and the same text (measured, `inotify-self-probe.c` row N
    /// relinked). In time logarithmic in the number of descriptions.
    let internal nameHeldElsewhere
        (through : ReachedThrough)
        (identity : OpenFileDescriptionId)
        (table : OpenFileTable)
        : bool
        =
        let (OpenFileDescriptionId identity) = identity
        OpenFileEntries.openedThrough through table.Entries |> Map.containsKey identity

    /// The live description `raw` names. Loudly partial: an index of the
    /// table named it.
    let private indexed (raw : int64) (table : OpenFileTable) : OpenFileEntry =
        match OpenFileEntries.tryFind (OpenFileDescriptionId raw) table.Entries with
        | Some entry -> entry
        | None ->
            failwith
                $"OpenFileTable: an index names open file description %d{raw}, which is not in the table (this is a bug in this library)."

    /// The identity of the name held by the first live description, in
    /// identity order, onto `inode` whose record of the name it was opened
    /// through is `through`: in time logarithmic in the number of
    /// descriptions, and linear in the number of identities that name has
    /// and in the descriptions opened through it onto other inodes, which
    /// `FileDescriptorRegistryDefect.OpenedThroughNameNotShared` and
    /// `FileDescriptorRegistryDefect.OpenedThroughMismatch` rule out.
    let private holdingName
        (through : ReachedThrough)
        (inode : InodeNumber)
        (table : OpenFileTable)
        : OpenFileDescriptionId option
        =
        OpenFileEntries.openedThrough through table.Entries
        |> Seq.choose (fun (KeyValue (identity, ids)) ->
            ids
            |> Seq.tryFind (fun raw -> inodeOf (indexed raw table).Description.Target = Some inode)
            |> Option.map (fun raw -> raw, identity)
        )
        |> List.ofSeq
        |> List.sortBy fst
        |> List.tryHead
        |> Option.map (fun (_, identity) -> OpenFileDescriptionId identity)

    /// Whether a live description onto `inode` was opened through the name
    /// `name` in `directory`, still linked: Linux's dentry, which that
    /// description holds. In time logarithmic in the number of descriptions,
    /// and linear in the number opened through that name.
    let internal holdsLinkedName
        (directory : InodeNumber)
        (name : DirectoryEntryName)
        (inode : InodeNumber)
        (table : OpenFileTable)
        : bool
        =
        (holdingName (ReachedThrough.ofEntry directory name) inode table).IsSome

    /// Whether a live description is onto `inode`, or was opened through a
    /// name in it, in time logarithmic in the number of inodes they hold.
    let internal holdsInode (inode : InodeNumber) (table : OpenFileTable) : bool =
        OpenFileEntries.holds inode table.Entries

    /// Every inode a live description is onto or was opened through a name
    /// in, in order, in time linear in the number of such inodes.
    let internal heldInodes (table : OpenFileTable) : InodeNumber seq =
        OpenFileEntries.heldInodes table.Entries |> Seq.map InodeNumber

    /// Every directory a live description is onto or was opened through a
    /// name in, in order, in time linear in the number of such directories.
    let internal heldDirectories (table : OpenFileTable) : InodeNumber seq =
        OpenFileEntries.heldDirectories table.Entries |> Seq.map InodeNumber

    /// Every live description onto an inode, with its identity and the name it
    /// was opened through, in identity order.
    let internal toSeqOpenedThrough
        (table : OpenFileTable)
        : (OpenFileDescriptionId * OpenFileDescription * ReachedThrough) seq
        =
        OpenFileEntries.toSeq table.Entries
        |> Seq.choose (fun (id, entry) ->
            entry.OpenedThrough
            |> Option.map (fun through -> id, entry.Description, through)
        )

    /// A fresh description, named by the one descriptor its creator is about to
    /// install, and its identity. `openedThrough` is the name a path's walk
    /// opened it through, which a description onto an inode has and no other
    /// does (`namesInode`); loudly partial otherwise.
    let internal create
        (description : OpenFileDescription)
        (openedThrough : ReachedThrough option)
        (table : OpenFileTable)
        : OpenFileDescriptionId * OpenFileTable
        =
        if namesInode description.Target <> openedThrough.IsSome then
            failwith
                $"OpenFileTable.create: a description of %A{description.Target} opened through %A{openedThrough}, where a description onto an inode, and only one, records the name it was opened through (this is a bug in the caller)."

        let id = table.NextId
        let (OpenFileDescriptionId raw) = id

        // A name still linked that a live description was opened through is
        // the name this one is opened through: Linux's dentry, which that
        // description holds, so the walk found it again. So is a removed
        // directory's unlinked name, which a walk reaches by ".": a directory
        // has one name, which it keeps once that name has gone.
        let nameIdentity =
            match openedThrough, description.Target with
            | Some (ReachedThrough.Name (_, false) as through), target ->
                match inodeOf target with
                | Some inode -> holdingName through inode table |> Option.defaultValue id
                | None -> id
            | Some (ReachedThrough.Name (_, true) as through), OpenFileTarget.Directory (inode, _) ->
                holdingName through inode table |> Option.defaultValue id
            | _ -> id

        id,
        { table with
            Entries =
                OpenFileEntries.add
                    id
                    {
                        Description = description
                        Descriptors = 1
                        Holds = 0
                        OpenedThrough = openedThrough
                        NameIdentity = nameIdentity
                    }
                    table.Entries
            NextId = OpenFileDescriptionId (raw + 1L)
        }

    /// `table` after a filesystem change of names: each description's record
    /// of the name it was opened through moved by a rename of that name, or
    /// marked unlinked by the name's going (`ReachedThrough.followChange`), in
    /// the order of `changes`. Visits only the descriptions opened through a
    /// name a change removed or moved, in time logarithmic in the number of
    /// descriptions for each.
    let internal followChanges (changes : FsChange list) (table : OpenFileTable) : OpenFileTable =
        let entries =
            (table.Entries, changes)
            ||> List.fold (fun entries change ->
                // `followChange` changes a record only of a name still linked
                // that `change` removed or moved, at either end.
                let names =
                    match change with
                    | FsChange.EntryRemoved (directory, name, _) -> [ directory, name ]
                    | FsChange.EntryMoved (source, sourceName, destination, destinationName, _, _) ->
                        if source = destination && sourceName = destinationName then
                            [ source, sourceName ]
                        else
                            [ source, sourceName ; destination, destinationName ]
                    | FsChange.EntryAdded _
                    | FsChange.ContentChanged _
                    | FsChange.StorageReleased _
                    | FsChange.AttributesChanged _
                    | FsChange.InodeForgotten _ -> []

                // Gathered before any is followed, so that a record the change
                // moves onto its other name does not follow it twice.
                let following =
                    names
                    |> List.collect (fun (directory, name) ->
                        OpenFileEntries.openedThrough (ReachedThrough.ofEntry directory name) entries
                        |> Seq.collect (fun (KeyValue (_, ids)) -> ids)
                        |> List.ofSeq
                    )

                (entries, following)
                ||> List.fold (fun entries raw ->
                    let id = OpenFileDescriptionId raw

                    let entry =
                        match OpenFileEntries.tryFind id entries with
                        | Some entry -> entry
                        | None ->
                            failwith
                                $"OpenFileTable.followChanges: the index of names names open file description %d{raw}, which is not in the table (this is a bug in this library)."

                    match entry.OpenedThrough, inodeOf entry.Description.Target with
                    | Some through, Some inode ->
                        let followed = ReachedThrough.followChange inode change through

                        if LanguagePrimitives.PhysicalEquality followed through then
                            entries
                        else
                            OpenFileEntries.add
                                id
                                { entry with
                                    OpenedThrough = Some followed
                                }
                                entries
                    | Some _, None
                    | None, _ -> entries
                )
            )

        { table with
            Entries = entries
        }

    /// Rewrite the entry of the live description `id`. `operation` names the
    /// caller for the message if it is not live.
    let private mapEntry
        (operation : string)
        (id : OpenFileDescriptionId)
        (f : OpenFileEntry -> OpenFileEntry)
        (table : OpenFileTable)
        : OpenFileTable
        =
        match OpenFileEntries.tryFind id table.Entries with
        | None ->
            failwith
                $"OpenFileTable.%s{operation}: open file description %O{id} is not present in the table (this is a bug in the caller, which resolved it moments ago)."
        | Some entry ->
            { table with
                Entries = OpenFileEntries.add id (f entry) table.Entries
            }

    /// Rewrite the live description `id`. `operation` names the caller for the
    /// message if it is not live.
    let internal mapDescription
        (operation : string)
        (id : OpenFileDescriptionId)
        (f : OpenFileDescription -> OpenFileDescription)
        (table : OpenFileTable)
        : OpenFileTable
        =
        table
        |> mapEntry
            operation
            id
            (fun entry ->
                { entry with
                    Description = f entry.Description
                }
            )

    /// One more descriptor names the live description `id`.
    let internal retain (id : OpenFileDescriptionId) (table : OpenFileTable) : OpenFileTable =
        table
        |> mapEntry
            "retain"
            id
            (fun entry ->
                { entry with
                    Descriptors = entry.Descriptors + 1
                }
            )

    /// One fewer descriptor names the live description `id`. Loudly partial on
    /// a description no descriptor names.
    let internal release (id : OpenFileDescriptionId) (table : OpenFileTable) : OpenFileTable =
        table
        |> mapEntry
            "release"
            id
            (fun entry ->
                if entry.Descriptors <= 0 then
                    failwith
                        $"OpenFileTable.release: open file description %O{id} records %d{entry.Descriptors} descriptors naming it, so none can close (this is a bug in this library)."

                { entry with
                    Descriptors = entry.Descriptors - 1
                }
            )

    /// A syscall going to sleep takes one more hold on the live description
    /// `id`.
    let internal hold (id : OpenFileDescriptionId) (table : OpenFileTable) : OpenFileTable =
        table
        |> mapEntry
            "hold"
            id
            (fun entry ->
                { entry with
                    Holds = entry.Holds + 1
                }
            )

    /// A syscall in flight lets go of one hold on the live description `id`.
    /// Loudly partial on a description no call holds. Destroys nothing:
    /// `destroyIfUnreferenced` is what frees a description nothing references.
    let internal releaseHold (id : OpenFileDescriptionId) (table : OpenFileTable) : OpenFileTable =
        table
        |> mapEntry
            "releaseHold"
            id
            (fun entry ->
                if entry.Holds <= 0 then
                    failwith
                        $"OpenFileTable.releaseHold: open file description %O{id} records %d{entry.Holds} holds by calls in flight, so none can be let go of (this is a bug in this library)."

                { entry with
                    Holds = entry.Holds - 1
                }
            )

    /// Rewrite the status of the description `id`. Partial: `id` must be
    /// live, which every caller has just established.
    let internal mapStatus
        (id : OpenFileDescriptionId)
        (f : OpenFileStatus -> OpenFileStatus)
        (table : OpenFileTable)
        : OpenFileTable
        =
        table
        |> mapDescription
            "mapStatus"
            id
            (fun description ->
                { description with
                    Status = f description.Status
                }
            )

    /// Remove `id` from the table, and from every epoll instance's interest
    /// table. `id` must be live and no descriptor may name it.
    let private destroy (id : OpenFileDescriptionId) (table : OpenFileTable) : OpenFileTable =
        // A destroyed description also vanishes from every epoll instance's
        // interest table, which is what Linux does at file-release time
        // (`eventpoll_release`). No syscall can tell the difference — the dead
        // pair's key can never be probed again, since no fd names the
        // description — but the readiness wake must not deliver from a corpse,
        // so the tables stay truthful now and `checkInvariants` states it.
        //
        // A kqueue's registrations need no purge here: Darwin keys each by the
        // descriptor it was made through and drops it when that descriptor
        // closes (`FileDescriptorRegistry.dropDescriptor`), not when the file
        // is released, so every registration names an open descriptor, which
        // names a live description, never this one
        // (`KqueueRegistrationThroughClosedDescriptor`).
        //
        // Only the instances that register it are visited, as Linux walks the
        // file's own list of the epoll items watching it.
        let removed = OpenFileEntries.remove id table.Entries

        let entries =
            (removed, OpenFileEntries.epollsRegistering id removed)
            ||> Map.fold (fun entries epoll fds ->
                let keys = fds |> Set.map (fun fd -> fd, id)
                OpenFileEntries.unregisterFromEpoll (OpenFileDescriptionId epoll) keys entries
            )

        { table with
            Entries = entries
        }

    /// Destroy the description `id` if nothing references it any more: no
    /// descriptor in any process names it, and no syscall in flight holds it
    /// (`holdCount`). Reports the description it destroyed, if it did; a
    /// description already gone, or still referenced, is left as it is and
    /// answers `None`.
    ///
    /// For a holder that has just let go of `id`. Like
    /// `FileDescriptorRegistry.dropDescriptor`, it releases nothing the
    /// description referenced.
    let internal destroyIfUnreferenced
        (id : OpenFileDescriptionId)
        (table : OpenFileTable)
        : OpenFileTable * DestroyedDescription option
        =
        match OpenFileEntries.tryFind id table.Entries with
        | None -> table, None
        | Some entry ->
            if entry.Descriptors > 0 || entry.Holds > 0 then
                table, None
            else
                destroy id table,
                Some
                    {
                        Description = entry.Description
                        OpenedThrough = entry.OpenedThrough
                        NameIdentity = entry.NameIdentity
                    }

    /// May two *different* open file descriptions on one file hold these two
    /// locks at the same time? Symmetric, so `checkInvariants` can apply it to
    /// an unordered pair.
    let private locksConflict (a : FlockMode) (b : FlockMode) : bool =
        match a, b with
        | FlockMode.Shared, FlockMode.Shared -> false
        | _, _ -> true

    /// The record locks the process `owner` holds on `object`.
    let internal recordLocks (object : OpenFileObject) (owner : ProcessId) (table : OpenFileTable) : RecordLocks =
        Map.tryFind object table.RecordLocks
        |> Option.bind (Map.tryFind owner)
        |> Option.defaultValue RecordLocks.empty

    /// The objects each process holds a record lock on, for every process that
    /// holds any.
    let internal recordLocksByOwner (table : OpenFileTable) : Map<ProcessId, OpenFileObject list> =
        (Map.empty, table.RecordLocks)
        ||> Map.fold (fun owners object holders ->
            (owners, holders)
            ||> Map.fold (fun owners owner _ ->
                let objects = Map.tryFind owner owners |> Option.defaultValue []
                Map.add owner (object :: objects) owners
            )
        )

    /// `table` with `locks` as the record locks `owner` holds on `object`.
    let private withRecordLocks
        (object : OpenFileObject)
        (owner : ProcessId)
        (locks : RecordLocks)
        (table : OpenFileTable)
        : OpenFileTable
        =
        let holders = Map.tryFind object table.RecordLocks |> Option.defaultValue Map.empty

        let holders =
            if locks = RecordLocks.empty then
                Map.remove owner holders
            else
                Map.add owner locks holders

        { table with
            RecordLocks =
                if holders.IsEmpty then
                    Map.remove object table.RecordLocks
                else
                    Map.add object holders table.RecordLocks
        }

    /// `table` with nothing of `object` from byte `first` to `last`, both
    /// included, held by `owner`.
    let internal releaseRecordLock
        (object : OpenFileObject)
        (owner : ProcessId)
        (first : int64)
        (last : int64)
        (table : OpenFileTable)
        : OpenFileTable
        =
        withRecordLocks object owner (recordLocks object owner table |> RecordLocks.unlock first last) table

    /// `table` with `lock` held by `owner` on `object`, in place of whatever it
    /// held of those bytes; or `None` if another process's lock is in the way.
    let internal tryAcquireRecordLock
        (object : OpenFileObject)
        (owner : ProcessId)
        (lock : RecordLock)
        (table : OpenFileTable)
        : OpenFileTable option
        =
        let obstructed =
            Map.tryFind object table.RecordLocks
            |> Option.defaultValue Map.empty
            |> Map.exists (fun other held -> other <> owner && RecordLocks.conflict lock held)

        if obstructed then
            None
        else
            Some (withRecordLocks object owner (recordLocks object owner table |> RecordLocks.acquire lock) table)

    /// Would an `flock` acquisition of `mode`, by the open file description
    /// `requester` onto `object`, have to wait? True exactly when some *other*
    /// description on the machine naming `object` holds a lock that could not be
    /// held alongside it.
    ///
    /// `requester`'s own lock is never an obstacle: `Acquire` replaces it, which
    /// is how `flock(2)` spells conversion. `requester` need not still be a live
    /// description — a caller polling this on behalf of a parked waiter is
    /// asking whether the lock *would* be granted, and the answer does not
    /// depend on the requester holding anything.
    ///
    /// The acquire path is the primary caller, and a client's wake predicate is
    /// the other: parking on a lock means waiting for exactly the condition the
    /// acquire tested, so the two must be one function rather than two that
    /// agree.
    let internal flockConflicts
        (object : OpenFileObject)
        (requester : OpenFileDescriptionId)
        (mode : FlockMode)
        (table : OpenFileTable)
        : bool
        =
        // By identity, not the whole description: two descriptions on one
        // file contend however far apart their offsets are.
        let (OpenFileDescriptionId requester) = requester

        OpenFileEntries.flocksOn object table.Entries
        |> Map.exists (fun other held -> other <> requester && locksConflict mode held)

    /// `flock(2)` on the open file description directly, for a caller that holds
    /// one rather than a descriptor.
    ///
    /// The primitive: `FileDescriptorRegistry.flock` is this with a descriptor
    /// resolved first, and everything that docstring says about conversion,
    /// contention and the dropped old lock is decided here.
    ///
    /// A caller finishing a *parked* acquisition wants this rather than the
    /// by-fd version, and not as a convenience: descriptor numbers are reused as
    /// soon as they are free, so the number a waiter parked on can name an
    /// entirely different object by the time the lock becomes available.
    ///
    /// Loudly partial in `id`, which no process can reach: a
    /// description a client still holds an identity for is one it must not have
    /// let `close` destroy.
    let internal flockOn
        (id : OpenFileDescriptionId)
        (request : FlockRequest)
        (table : OpenFileTable)
        : OpenFileTable * FlockError option
        =
        let description =
            match tryFind id table with
            | Some description -> description
            | None ->
                failwith
                    $"open file description %O{id} is not present in the table (this is a bug in the caller of OpenFileTable.flockOn, which holds the identity of a description it let close destroy)"

        let withFlock (flock : FlockMode option) : OpenFileTable =
            table
            |> mapDescription
                "flockOn"
                id
                (fun description ->
                    { description with
                        Flock = flock
                    }
                )

        match request with
        | FlockRequest.Release -> withFlock None, None
        | FlockRequest.Acquire mode ->

        let blocked =
            flockConflicts (OpenFileDescription.object id description) id mode table

        if blocked then
            // The old lock is gone either way — see the note on
            // `FileDescriptorRegistry.flock`.
            withFlock None, Some FlockError.WouldBlock
        else
            withFlock (Some mode), None

    /// Mark the kqueue the open file description `kqueue` names as drained
    /// (see `KqueueState.Drained`). Loudly partial on a dead or non-kqueue
    /// description: the caller has just resolved it as a kqueue.
    let internal drainKqueue (kqueue : OpenFileDescriptionId) (table : OpenFileTable) : OpenFileTable =
        match tryFind kqueue table with
        | Some {
                   Target = OpenFileTarget.Kqueue state
               } ->
            table
            |> mapDescription
                "drainKqueue"
                kqueue
                (fun description ->
                    { description with
                        Target =
                            OpenFileTarget.Kqueue
                                { state with
                                    Drained = true
                                }
                    }
                )
        | other ->
            failwith
                $"drainKqueue: %O{kqueue} names %A{other} rather than a live kqueue; the caller resolved it as one moments ago (this is a bug in the caller of OpenFileTable.drainKqueue)."

    /// Replace the state of the kqueue the open file description `kqueue`
    /// names with `state`. Loudly partial on a dead or non-kqueue description:
    /// the caller has just resolved it as a kqueue.
    ///
    /// Checks nothing about `state`; `FileDescriptorRegistry.checkInvariants`
    /// states what a kqueue's state must satisfy.
    let internal setKqueueState
        (kqueue : OpenFileDescriptionId)
        (state : KqueueState)
        (table : OpenFileTable)
        : OpenFileTable
        =
        match tryFind kqueue table with
        | Some {
                   Target = OpenFileTarget.Kqueue _
               } ->
            table
            |> mapDescription
                "setKqueueState"
                kqueue
                (fun description ->
                    { description with
                        Target = OpenFileTarget.Kqueue state
                    }
                )
        | other ->
            failwith
                $"setKqueueState: %O{kqueue} names %A{other} rather than a live kqueue; the caller resolved it as one moments ago (this is a bug in the caller of OpenFileTable.setKqueueState)."

    /// Remove every registration made through the descriptor `fd` from every
    /// kqueue the process `owner` owns, queued or not: what closing `fd`
    /// does to them. Visits only the kqueues with such a registration
    /// (`kqueuesRegisteringThrough`).
    let internal dropKqueueRegistrationsThrough (owner : ProcessId) (fd : int) (table : OpenFileTable) : OpenFileTable =
        let entries =
            (table.Entries, OpenFileEntries.kqueuesThrough owner fd table.Entries)
            ||> Map.fold (fun entries kqueue filters ->
                let keys = filters |> Set.map (fun filter -> fd, filter)
                OpenFileEntries.unregisterFromKqueue (OpenFileDescriptionId kqueue) keys entries
            )

        { table with
            Entries = entries
        }

    /// Record `registration` under `key` in the kqueue the open file
    /// description `kqueue` names, in place of any registration there: the
    /// table half of a committed `EV_ADD`. Loudly partial on a dead or
    /// non-kqueue description: the caller has just resolved it as a kqueue.
    let internal registerInKqueue
        (kqueue : OpenFileDescriptionId)
        (key : int * KqueueFilter)
        (registration : KqueueRegistration)
        (table : OpenFileTable)
        : OpenFileTable
        =
        { table with
            Entries = OpenFileEntries.registerInKqueue kqueue key registration table.Entries
        }

    /// Remove the registration under `key`, and its active entry if it has
    /// one, from the kqueue the open file description `kqueue` names: the
    /// table half of a committed `EV_DELETE`. Loudly partial on a dead or
    /// non-kqueue description, and on a key it does not register, which
    /// `kevent` answers `ENOENT` for before it reaches the table.
    let internal unregisterFromKqueue
        (kqueue : OpenFileDescriptionId)
        (key : int * KqueueFilter)
        (table : OpenFileTable)
        : OpenFileTable
        =
        { table with
            Entries = OpenFileEntries.unregisterFromKqueue kqueue (Set.singleton key) table.Entries
        }

    /// The state of the epoll instance `epollId` names. Loudly partial on a
    /// dead or non-epoll description: every caller resolved it as an epoll
    /// instance moments ago, so either means it wrote against a different
    /// table than the one it read. `operation` names the caller for that
    /// message.
    let private epollStateOf
        (operation : string)
        (epollId : OpenFileDescriptionId)
        (table : OpenFileTable)
        : EpollState
        =
        match tryFind epollId table with
        | None ->
            failwith
                $"%s{operation}: %O{epollId} names no live open file description; the caller resolved it moments ago, so this is a bug in the caller of OpenFileTable.%s{operation}."
        | Some description ->

        match description.Target with
        | OpenFileTarget.Kqueue _
        | OpenFileTarget.File _
        | OpenFileTarget.Directory _
        | OpenFileTarget.Socket _
        | OpenFileTarget.CharacterDevice _
        | OpenFileTarget.Fifo _
        | OpenFileTarget.Inotify _
        | OpenFileTarget.Pipe _ ->
            failwith
                $"%s{operation}: %O{epollId} is not an epoll instance; the caller resolved it as one moments ago, so this is a bug in the caller of OpenFileTable.%s{operation}."
        | OpenFileTarget.Epoll epollState -> epollState

    /// Rewrite the state of the epoll instance `epollId` names. Loudly partial
    /// as `epollStateOf` is; `operation` names the caller for that message.
    let private mapEpollState
        (operation : string)
        (epollId : OpenFileDescriptionId)
        (f : EpollState -> EpollState)
        (table : OpenFileTable)
        : OpenFileTable
        =
        let epollState = epollStateOf operation epollId table

        table
        |> mapDescription
            operation
            epollId
            (fun description ->
                { description with
                    Target = OpenFileTarget.Epoll (f epollState)
                }
            )

    /// Record `registration` under `key` in the interest table of the epoll instance
    /// `epollId` names: the table half of a committed `EPOLL_CTL_ADD`.
    ///
    /// The key is epoll's own, the target's (fd number, open file description)
    /// pair. Loudly partial on a key already registered, which `epoll_ctl`
    /// answers `EEXIST` for before it reaches the table; that answer is the
    /// caller's (`UnixPoll.epollCtl`).
    let internal addEpollRegistration
        (epollId : OpenFileDescriptionId)
        (key : int * OpenFileDescriptionId)
        (registration : EpollRegistration)
        (table : OpenFileTable)
        : OpenFileTable
        =
        let epollState = epollStateOf "addEpollRegistration" epollId table

        if Map.containsKey key epollState.Registrations then
            failwith
                $"addEpollRegistration: %A{key} is already registered with epoll instance %O{epollId}, which epoll_ctl answers EEXIST for (this is a bug in the caller of OpenFileTable.addEpollRegistration)."

        { table with
            Entries = OpenFileEntries.registerInEpoll epollId key registration table.Entries
        }

    /// Replace the stored event mask and data of the registration under `key`:
    /// the table half of a committed `EPOLL_CTL_MOD`. The registration keeps
    /// its `RegisteredAt`, and a pending entry keeps its place in the ready
    /// list (measured, `order3.c` row L).
    ///
    /// Loudly partial on a key not registered, which `epoll_ctl` answers
    /// `ENOENT` for before it reaches the table.
    let internal modifyEpollRegistration
        (epollId : OpenFileDescriptionId)
        (key : int * OpenFileDescriptionId)
        (events : uint32)
        (data : uint64)
        (table : OpenFileTable)
        : OpenFileTable
        =
        let epollState = epollStateOf "modifyEpollRegistration" epollId table

        match Map.tryFind key epollState.Registrations with
        | None ->
            failwith
                $"modifyEpollRegistration: %A{key} is not registered with epoll instance %O{epollId}, which epoll_ctl answers ENOENT for (this is a bug in the caller of OpenFileTable.modifyEpollRegistration)."
        | Some existing ->
            let modified =
                { existing with
                    Events = events
                    Data = data
                }

            { table with
                Entries = OpenFileEntries.registerInEpoll epollId key modified table.Entries
            }

    /// Remove the registration under `key`, and its pending entry if it has
    /// one: the table half of a committed `EPOLL_CTL_DEL`.
    ///
    /// Loudly partial on a key not registered, which `epoll_ctl` answers
    /// `ENOENT` for before it reaches the table.
    let internal removeEpollRegistration
        (epollId : OpenFileDescriptionId)
        (key : int * OpenFileDescriptionId)
        (table : OpenFileTable)
        : OpenFileTable
        =
        let epollState = epollStateOf "removeEpollRegistration" epollId table

        if not (Map.containsKey key epollState.Registrations) then
            failwith
                $"removeEpollRegistration: %A{key} is not registered with epoll instance %O{epollId}, which epoll_ctl answers ENOENT for (this is a bug in the caller of OpenFileTable.removeEpollRegistration)."

        { table with
            Entries = OpenFileEntries.unregisterFromEpoll epollId (Set.singleton key) table.Entries
        }

    /// Append `key` to the ready list of the epoll instance `epollId` names. The caller
    /// has decided the entry belongs there (an ADD/MOD found the target ready,
    /// or the driver signalled it); this only performs the append, and it is
    /// loudly partial on a key that is not registered or is already pending —
    /// both would mean the caller's decision was made against a different
    /// table than the one being written.
    let internal appendEpollReady
        (epollId : OpenFileDescriptionId)
        (key : int * OpenFileDescriptionId)
        (table : OpenFileTable)
        : OpenFileTable
        =
        table
        |> mapEpollState
            "appendEpollReady"
            epollId
            (fun epollState ->
                if not (Map.containsKey key epollState.Registrations) then
                    failwith
                        $"appendEpollReady: %A{key} is not registered with epoll instance %O{epollId}, so it cannot become pending on it (this is a bug in the caller of OpenFileTable.appendEpollReady)."

                if List.contains key epollState.Ready then
                    failwith
                        $"appendEpollReady: %A{key} is already pending on epoll instance %O{epollId}; a pending entry keeps its place rather than being re-queued, so the caller should not have asked (this is a bug in the caller of OpenFileTable.appendEpollReady)."

                { epollState with
                    Ready = epollState.Ready @ [ key ]
                }
            )

    /// Replace the ready list of the epoll instance `epollId` names, and
    /// disarm each registration under `disarming` — delivery's write-back once
    /// a walk has consumed a prefix. Loudly partial on a dead or non-epoll
    /// description, on an entry of either list the interest table does not
    /// register, on a duplicate in `ready`, and on an entry of `disarming`
    /// that is in `ready`: the caller derived both from the epoll instance's
    /// own state moments ago, so any of those means it wrote against a
    /// different table than the one it read.
    let internal settleEpollWalk
        (epollId : OpenFileDescriptionId)
        (ready : (int * OpenFileDescriptionId) list)
        (disarming : (int * OpenFileDescriptionId) list)
        (table : OpenFileTable)
        : OpenFileTable
        =
        let epollState = epollStateOf "settleEpollWalk" epollId table

        for key in ready @ disarming do
            if not (Map.containsKey key epollState.Registrations) then
                failwith
                    $"settleEpollWalk: %A{key} is not registered with epoll instance %O{epollId} (this is a bug in the caller of OpenFileTable.settleEpollWalk, which derived the lists from a different table)."

        if List.length (List.distinct ready) <> List.length ready then
            failwith
                $"settleEpollWalk: the ready list for epoll instance %O{epollId} repeats an entry (this is a bug in the caller of OpenFileTable.settleEpollWalk, which derived the list from a different table)."

        for key in disarming do
            if List.contains key ready then
                failwith
                    $"settleEpollWalk: %A{key} is both disarmed and left pending on epoll instance %O{epollId} (this is a bug in the caller of OpenFileTable.settleEpollWalk)."

        let entries =
            (table.Entries, disarming)
            ||> List.fold (fun entries key ->
                let registration = Map.find key epollState.Registrations
                OpenFileEntries.registerInEpoll epollId key (EpollRegistration.disarmed registration) entries
            )

        { table with
            Entries = entries
        }
        |> mapEpollState
            "settleEpollWalk"
            epollId
            (fun epollState ->
                { epollState with
                    Ready = ready
                }
            )

    /// The driver signalled every description in `naming` (all of one
    /// socket's descriptions): on every epoll instance on the machine, each
    /// armed registration targeting one of them becomes pending unless it
    /// already is (a disarmed one-shot registration never does; see
    /// `EpollRegistration.isArmed`). `wakeKey` is what the waker carried, in Linux's `<sys/epoll.h>`
    /// numbering, and the two kinds are both measured:
    ///
    ///   * a *keyed* wake queues only the registrations whose stored mask
    ///     meets its key (`order6.c`: an IN edge at a WRITE-only registration
    ///     leaves no trace, and a later MOD to READ enqueues fresh at MOD
    ///     time). The key is the waker's, not the target's level: a data-ready
    ///     wake queues a registration for `EPOLLPRI` alone, which a listener
    ///     never reports (`epoll-ctl.c`'s WAKE section);
    ///   * an *unkeyed* wake (a connect completing, a peer's FIN) queues every
    ///     registration regardless of its mask — the entry keeps the wake's
    ///     position through a later interest change, and delivery's re-poll is
    ///     what filters (`order8.c`, `order9.c`).
    ///
    /// When one signal makes several registrations pending at once they enter
    /// newest-registered first — the socket's wait queue is LIFO (measured,
    /// `order4.c`) — and a registration already pending keeps its place
    /// (`order2.c` row H).
    let internal signalEpollInstances
        (naming : Set<OpenFileDescriptionId>)
        (wakeKey : uint32 option)
        (table : OpenFileTable)
        : OpenFileTable
        =
        // Only the instances that register one of `naming` are visited, so a
        // wake costs time in what watches its object, not in the table.
        { table with
            Entries = OpenFileEntries.signalEpolls naming wakeKey table.Entries
        }

    /// The state of the inotify instance `instance` names. Loudly partial on a
    /// dead or non-inotify description: every caller resolved it as an inotify
    /// instance. `operation` names the caller for that message.
    let internal inotifyState
        (operation : string)
        (instance : OpenFileDescriptionId)
        (table : OpenFileTable)
        : InotifyState
        =
        match tryFind instance table with
        | None ->
            failwith
                $"%s{operation}: %O{instance} names no live open file description, but the caller holds it as an inotify instance (this is a bug in this library, or in a caller that assembled the state by hand)."
        | Some description ->

        match description.Target with
        | OpenFileTarget.Inotify state -> state
        | OpenFileTarget.Epoll _
        | OpenFileTarget.Kqueue _
        | OpenFileTarget.File _
        | OpenFileTarget.Directory _
        | OpenFileTarget.Socket _
        | OpenFileTarget.CharacterDevice _
        | OpenFileTarget.Fifo _
        | OpenFileTarget.Pipe _ ->
            failwith
                $"%s{operation}: %O{instance} names %A{description.Target} rather than an inotify instance (this is a bug in this library, or in a caller that assembled the state by hand)."

    /// The live inotify instances with a watch on `inode`, in identity order,
    /// and the descriptors of each one's watches on it, in order: in time
    /// logarithmic in the number of watches on the machine and linear in the
    /// number answered.
    let internal inotifyWatchesOn
        (inode : InodeNumber)
        (table : OpenFileTable)
        : (OpenFileDescriptionId * WatchDescriptor list) list
        =
        OpenFileEntries.watchesOn inode table.Entries
        |> Seq.map (fun (KeyValue (instance, watches)) ->
            OpenFileDescriptionId instance, watches |> Seq.map WatchDescriptor |> List.ofSeq
        )
        |> List.ofSeq

    /// The descriptors of the watches the live inotify instance `instance`
    /// holds on `inode`, in order: in time logarithmic in the number of
    /// watches on the machine and linear in the number answered.
    let internal inotifyWatchesOfInstanceOn
        (instance : OpenFileDescriptionId)
        (inode : InodeNumber)
        (table : OpenFileTable)
        : WatchDescriptor list
        =
        let (OpenFileDescriptionId raw) = instance

        match Map.tryFind raw (OpenFileEntries.watchesOn inode table.Entries) with
        | Some watches -> watches |> Seq.map WatchDescriptor |> List.ofSeq
        | None -> []

    /// How many live inotify instances `owner` owns, in every process, in
    /// time logarithmic in the number of users owning one.
    let internal inotifyInstancesOwnedBy (owner : UserId) (table : OpenFileTable) : int =
        OpenFileEntries.inotifyInstancesOf owner table.Entries

    /// How many watches the live inotify instances `owner` owns have, in
    /// every process, in time logarithmic in the number of users owning one.
    let internal inotifyWatchesOwnedBy (owner : UserId) (table : OpenFileTable) : int =
        OpenFileEntries.inotifyWatchesOf owner table.Entries

    /// Record `watch` under `wd` in the inotify instance `instance` names, in
    /// place of any watch there, in time logarithmic in the table and in the
    /// instance's watches. Loudly partial on a dead or non-inotify
    /// description: the caller has just resolved it as an inotify instance.
    let internal setInotifyWatch
        (instance : OpenFileDescriptionId)
        (wd : WatchDescriptor)
        (watch : InotifyWatch)
        (table : OpenFileTable)
        : OpenFileTable
        =
        { table with
            Entries = OpenFileEntries.setInotifyWatch instance wd watch table.Entries
        }

    /// Remove the watch `wd` from the inotify instance `instance` names, in
    /// time logarithmic in the table and in the instance's watches. Loudly
    /// partial on a dead or non-inotify description, and on a watch it does
    /// not hold.
    let internal removeInotifyWatch
        (instance : OpenFileDescriptionId)
        (wd : WatchDescriptor)
        (table : OpenFileTable)
        : OpenFileTable
        =
        { table with
            Entries = OpenFileEntries.removeInotifyWatch instance wd table.Entries
        }

    /// Replace the state of the inotify instance `instance` names with
    /// `state`. Loudly partial, as `inotifyState` is.
    let internal setInotifyState
        (operation : string)
        (instance : OpenFileDescriptionId)
        (state : InotifyState)
        (table : OpenFileTable)
        : OpenFileTable
        =
        inotifyState operation instance table |> ignore<InotifyState>

        table
        |> mapDescription
            operation
            instance
            (fun description ->
                { description with
                    Target = OpenFileTarget.Inotify state
                }
            )

    /// Queue `record` on the inotify instance `instance` names, whose limit is
    /// `maxQueuedEvents` records, by the rules of `InotifyQueue.enqueue`.
    ///
    /// A record the queue takes (an `IN_Q_OVERFLOW` record in its place
    /// included) wakes every epoll registration of the instance, whatever it
    /// waits for, as Linux's unkeyed `wake_up` of the instance's wait queue
    /// does. One the queue drops wakes nothing. Measured
    /// (`inotify-instance-probe.c` row T edge): an edge-triggered registration
    /// is reported again for a second record queued behind one already
    /// reported, and not for a record that repeats the newest.
    let internal enqueueInotify
        (maxQueuedEvents : int)
        (instance : OpenFileDescriptionId)
        (record : InotifyRecord)
        (table : OpenFileTable)
        : OpenFileTable
        =
        let state = inotifyState "enqueueInotify" instance table
        let queue, added = InotifyQueue.enqueue maxQueuedEvents record state.Queue

        if not added then
            table
        else
            table
            |> setInotifyState
                "enqueueInotify"
                instance
                { state with
                    Queue = queue
                }
            |> signalEpollInstances (Set.singleton instance) None

    /// What is wrong with the inotify instance `instance`, whose description
    /// has `accessMode` and holds `state`.
    let private inotifyDefects
        (instance : OpenFileDescriptionId)
        (accessMode : FileAccessMode)
        (state : InotifyState)
        : FileDescriptorRegistryDefect list
        =
        let readOnly =
            match accessMode with
            | FileAccessMode.ReadOnly -> []
            | FileAccessMode.WriteOnly
            | FileAccessMode.ReadWrite -> [ FileDescriptorRegistryDefect.InotifyNotReadOnly instance ]

        let records = InotifyQueue.toList state.Queue

        let namedWatches =
            (state.Watches |> Map.keys |> List.ofSeq)
            @ (records
               |> List.choose (fun record ->
                   match record with
                   | InotifyRecord.Event (watch, _, _, _, _)
                   | InotifyRecord.Ignored watch -> Some watch
                   | InotifyRecord.QueueOverflow -> None
               ))

        let freshness =
            if state.NextWatchDescriptor < 1 then
                [
                    FileDescriptorRegistryDefect.InotifyWatchDescriptorNotFresh (
                        instance,
                        state.NextWatchDescriptor,
                        state.NextWatchDescriptor
                    )
                ]
            else
                namedWatches
                |> List.map WatchDescriptor.toInt
                |> List.distinct
                |> List.filter (fun watch -> watch < 1 || watch >= state.NextWatchDescriptor)
                |> List.map (fun watch ->
                    FileDescriptorRegistryDefect.InotifyWatchDescriptorNotFresh (
                        instance,
                        state.NextWatchDescriptor,
                        watch
                    )
                )

        let unmodelled =
            state.Watches
            |> Map.toList
            |> List.collect (fun (watch, held) ->
                held.Mask.Events
                |> Set.toList
                |> List.filter (InotifyEvent.modelled >> not)
                |> List.map (fun event -> FileDescriptorRegistryDefect.InotifyUnmodelledEvent (instance, watch, event))
            )

        let overflows =
            let count =
                records
                |> List.filter (fun record ->
                    match record with
                    | InotifyRecord.QueueOverflow -> true
                    | InotifyRecord.Event _
                    | InotifyRecord.Ignored _ -> false
                )
                |> List.length

            if count > 1 then
                [
                    FileDescriptorRegistryDefect.InotifyOverflowRecordDuplicated (instance, count)
                ]
            else
                []

        let recordDefects =
            records
            |> List.choose (fun record ->
                match record with
                | InotifyRecord.Ignored watch when Map.containsKey watch state.Watches ->
                    Some (FileDescriptorRegistryDefect.InotifyIgnoredLiveWatch (instance, watch))
                | InotifyRecord.Event (watch, events, _, _, _) when Set.isEmpty events ->
                    Some (FileDescriptorRegistryDefect.InotifyEventRecordEmpty (instance, watch))
                | InotifyRecord.Ignored _
                | InotifyRecord.Event _
                | InotifyRecord.QueueOverflow -> None
            )
            |> List.distinct

        let watchedTwice =
            state.Watches
            |> Map.toList
            |> List.countBy (fun (_, watch) -> watch.Inode)
            |> List.filter (fun (_, count) -> count > 1)
            |> List.map (fun (inode, _) -> FileDescriptorRegistryDefect.InotifyInodeWatchedTwice (instance, inode))

        readOnly @ freshness @ unmodelled @ overflows @ recordDefects @ watchedTwice

    /// Every way in which `table` fails to be the open file descriptions of a
    /// machine whose descriptor tables are `descriptorTables`, all of them:
    /// its own rules, and each description's count of the descriptors naming
    /// it against those tables.
    ///
    /// The rules that relate a descriptor *number* to a description are one
    /// process's, so they are `FileDescriptorRegistry.checkInvariants`'s.
    let internal checkInvariants
        (descriptorTables : DescriptorTable list)
        (table : OpenFileTable)
        : FileDescriptorRegistryDefect list
        =
        let descriptions = descriptions table

        let naming =
            descriptorTables
            |> List.collect (fun descriptors ->
                descriptors.Fds |> Map.toList |> List.map (fun (_, entry) -> entry.Description)
            )
            |> List.countBy id
            |> Map.ofList

        let counts =
            OpenFileEntries.toSeq table.Entries
            |> Seq.toList
            |> List.choose (fun (id, entry) ->
                let actual = Map.tryFind id naming |> Option.defaultValue 0

                if actual = entry.Descriptors then
                    None
                else
                    Some (FileDescriptorRegistryDefect.DescriptorCountMismatch (id, entry.Descriptors, actual))
            )

        let freshness =
            descriptions
            |> Map.toList
            |> List.map fst
            |> List.filter (fun id -> id >= table.NextId)
            |> List.map (fun id -> FileDescriptorRegistryDefect.NextIdNotFresh (table.NextId, id))

        let negativeOffsets =
            descriptions
            |> Map.toList
            |> List.choose (fun (id, description) ->
                match description.Target with
                | OpenFileTarget.Kqueue _
                | OpenFileTarget.Epoll _
                | OpenFileTarget.Socket _
                | OpenFileTarget.CharacterDevice _
                | OpenFileTarget.Fifo _
                | OpenFileTarget.Inotify _
                | OpenFileTarget.Pipe _ -> None
                | OpenFileTarget.File (_, offset) ->
                    if offset < 0L then
                        Some (FileDescriptorRegistryDefect.NegativeOffset (id, offset))
                    else
                        None
                | OpenFileTarget.Directory (_, DirectoryPosition.Cursor _) -> None
                | OpenFileTarget.Directory (_, DirectoryPosition.Unenumerable offset) ->
                    if offset <= 0L then
                        Some (FileDescriptorRegistryDefect.UnenumerableDirectoryPositionNotPositive (id, offset))
                    else
                        None
            )

        let writableDirectories =
            descriptions
            |> Map.toList
            |> List.choose (fun (id, description) ->
                match description.Target with
                | OpenFileTarget.Directory _ when FileAccessMode.permitsWrite description.AccessMode ->
                    Some (FileDescriptorRegistryDefect.WritableDirectory id)
                | OpenFileTarget.Directory _
                | OpenFileTarget.Kqueue _
                | OpenFileTarget.Epoll _
                | OpenFileTarget.Socket _
                | OpenFileTarget.CharacterDevice _
                | OpenFileTarget.Fifo _
                | OpenFileTarget.Inotify _
                | OpenFileTarget.Pipe _
                | OpenFileTarget.File _ -> None
            )

        let locked =
            descriptions
            |> Map.toList
            |> List.choose (fun (id, description) ->
                description.Flock
                |> Option.map (fun mode -> id, OpenFileDescription.object id description, mode)
            )

        // Every unordered pair of distinct locked descriptions naming one file.
        // Quadratic in the number of live descriptions, which is a handful; the
        // clarity is worth more here than the asymptotics, since this is the one
        // check that states the actual `flock` guarantee.
        let conflicting =
            locked
            |> List.collect (fun (firstId, firstObject, firstMode) ->
                locked
                |> List.filter (fun (secondId, secondObject, secondMode) ->
                    firstId < secondId
                    && firstObject = secondObject
                    && locksConflict firstMode secondMode
                )
                |> List.map (fun (secondId, _, _) ->
                    FileDescriptorRegistryDefect.ConflictingFlocks (firstId, secondId)
                )
            )

        let recordLocks =
            [
                for KeyValue (object, holders) in table.RecordLocks do
                    for KeyValue (owner, locks) in holders do
                        if locks = RecordLocks.empty || not (RecordLocks.isCanonical locks) then
                            FileDescriptorRegistryDefect.RecordLocksNotCanonical (owner, object)

                        for KeyValue (other, others) in holders do
                            if
                                owner < other
                                && RecordLocks.toList locks
                                   |> List.exists (fun lock -> RecordLocks.conflict lock others)
                            then
                                FileDescriptorRegistryDefect.ConflictingRecordLocks (owner, other, object)
            ]

        let sockets =
            descriptions
            |> Map.toList
            |> List.choose (fun (id, description) ->
                match description.Target with
                | OpenFileTarget.Kqueue _
                | OpenFileTarget.Epoll _
                | OpenFileTarget.File _
                | OpenFileTarget.Directory _
                | OpenFileTarget.CharacterDevice _
                | OpenFileTarget.Fifo _
                | OpenFileTarget.Inotify _
                | OpenFileTarget.Pipe _ -> None
                | OpenFileTarget.Socket socketId -> Some (id, socketId)
            )

        // Every unordered pair of distinct descriptions, as `conflicting` above
        // does it and for the same reason: a handful of live descriptions, and
        // the clarity is worth more than the asymptotics.
        let duplicateSockets =
            sockets
            |> List.collect (fun (firstId, firstSocket) ->
                sockets
                |> List.choose (fun (secondId, secondSocket) ->
                    if firstId < secondId && firstSocket = secondSocket then
                        Some (FileDescriptorRegistryDefect.DuplicateSocketId (firstId, secondId, firstSocket))
                    else
                        None
                )
            )

        let deadRegistrations =
            descriptions
            |> Map.toList
            |> List.collect (fun (epollId, description) ->
                match description.Target with
                | OpenFileTarget.Kqueue _
                | OpenFileTarget.File _
                | OpenFileTarget.Directory _
                | OpenFileTarget.Socket _
                | OpenFileTarget.CharacterDevice _
                | OpenFileTarget.Fifo _
                | OpenFileTarget.Inotify _
                | OpenFileTarget.Pipe _ -> []
                | OpenFileTarget.Epoll epollState ->
                    epollState.Registrations
                    |> Map.toList
                    |> List.choose (fun ((_, targetId), _) ->
                        if Map.containsKey targetId descriptions then
                            None
                        else
                            Some (FileDescriptorRegistryDefect.EpollRegistrationTargetDead (epollId, targetId))
                    )
            )

        let readyEntries =
            descriptions
            |> Map.toList
            |> List.collect (fun (epollId, description) ->
                match description.Target with
                | OpenFileTarget.Kqueue _
                | OpenFileTarget.File _
                | OpenFileTarget.Directory _
                | OpenFileTarget.Socket _
                | OpenFileTarget.CharacterDevice _
                | OpenFileTarget.Fifo _
                | OpenFileTarget.Inotify _
                | OpenFileTarget.Pipe _ -> []
                | OpenFileTarget.Epoll epollState ->
                    let unregistered =
                        epollState.Ready
                        |> List.choose (fun (fd, targetId as key) ->
                            if Map.containsKey key epollState.Registrations then
                                None
                            else
                                Some (
                                    FileDescriptorRegistryDefect.EpollReadyEntryUnregistered (epollId, fd, targetId)
                                )
                        )

                    let duplicated =
                        epollState.Ready
                        |> List.countBy id
                        |> List.choose (fun ((fd, targetId), count) ->
                            if count > 1 then
                                Some (FileDescriptorRegistryDefect.EpollReadyEntryDuplicated (epollId, fd, targetId))
                            else
                                None
                        )

                    let disarmed =
                        epollState.Ready
                        |> List.distinct
                        |> List.choose (fun (fd, targetId as key) ->
                            match Map.tryFind key epollState.Registrations with
                            | Some registration when not (EpollRegistration.isArmed registration) ->
                                Some (FileDescriptorRegistryDefect.EpollReadyEntryDisarmed (epollId, fd, targetId))
                            | Some _
                            | None -> None
                        )

                    unregistered @ duplicated @ disarmed
            )

        let kqueueEntries =
            descriptions
            |> Map.toList
            |> List.collect (fun (kqueue, description) ->
                match description.Target with
                | OpenFileTarget.Epoll _
                | OpenFileTarget.File _
                | OpenFileTarget.Directory _
                | OpenFileTarget.Socket _
                | OpenFileTarget.CharacterDevice _
                | OpenFileTarget.Fifo _
                | OpenFileTarget.Inotify _
                | OpenFileTarget.Pipe _ -> []
                | OpenFileTarget.Kqueue state ->
                    let unregistered =
                        state.Active
                        |> List.choose (fun (fd, filter as key) ->
                            if Map.containsKey key state.Registrations then
                                None
                            else
                                Some (FileDescriptorRegistryDefect.KqueueActiveEntryUnregistered (kqueue, fd, filter))
                        )

                    let duplicated =
                        state.Active
                        |> List.countBy id
                        |> List.choose (fun ((fd, filter), count) ->
                            if count > 1 then
                                Some (FileDescriptorRegistryDefect.KqueueActiveEntryDuplicated (kqueue, fd, filter))
                            else
                                None
                        )

                    unregistered @ duplicated
            )

        let reservedTargets =
            descriptions
            |> Map.toList
            |> List.choose (fun (id, description) ->
                match description.Target with
                | OpenFileTarget.Fifo _ -> Some (FileDescriptorRegistryDefect.ReservedTarget id)
                | OpenFileTarget.File _
                | OpenFileTarget.Directory _
                | OpenFileTarget.Epoll _
                | OpenFileTarget.Kqueue _
                | OpenFileTarget.Socket _
                | OpenFileTarget.Pipe _
                | OpenFileTarget.Inotify _
                | OpenFileTarget.CharacterDevice _ -> None
            )

        let openedThrough =
            OpenFileEntries.toSeq table.Entries
            |> Seq.toList
            |> List.choose (fun (id, entry) ->
                if namesInode entry.Description.Target = entry.OpenedThrough.IsSome then
                    None
                else
                    Some (FileDescriptorRegistryDefect.OpenedThroughMismatch (id, entry.Description.Target))
            )

        let namesShared =
            let named =
                OpenFileEntries.toSeq table.Entries
                |> Seq.toList
                |> List.choose (fun (id, entry) ->
                    match entry.OpenedThrough, inodeOf entry.Description.Target with
                    | Some (ReachedThrough.Name (_, unlinked) as through), Some inode ->
                        let isDirectory =
                            match entry.Description.Target with
                            | OpenFileTarget.Directory _ -> true
                            | OpenFileTarget.File _
                            | OpenFileTarget.CharacterDevice _
                            | OpenFileTarget.Epoll _
                            | OpenFileTarget.Kqueue _
                            | OpenFileTarget.Inotify _
                            | OpenFileTarget.Socket _
                            | OpenFileTarget.Fifo _
                            | OpenFileTarget.Pipe _ -> false

                        Some (id, inode, through, unlinked, isDirectory, entry.NameIdentity)
                    | _ -> None
                )

            [
                for id, inode, through, unlinked, isDirectory, identity in named do
                    for other, otherInode, otherThrough, _, _, otherIdentity in named do
                        if id < other && inode = otherInode then
                            let sameName = identity = otherIdentity

                            // A directory has one name, which every
                            // description of it opened through a name holds.
                            if
                                sameName && through <> otherThrough
                                || not sameName && (not unlinked || isDirectory) && through = otherThrough
                            then
                                FileDescriptorRegistryDefect.OpenedThroughNameNotShared (id, other)
            ]

        let inotifyInstances =
            descriptions
            |> Map.toList
            |> List.collect (fun (instance, description) ->
                match description.Target with
                | OpenFileTarget.Epoll _
                | OpenFileTarget.Kqueue _
                | OpenFileTarget.File _
                | OpenFileTarget.Directory _
                | OpenFileTarget.Socket _
                | OpenFileTarget.CharacterDevice _
                | OpenFileTarget.Fifo _
                | OpenFileTarget.Pipe _ -> []
                | OpenFileTarget.Inotify state -> inotifyDefects instance description.AccessMode state
            )

        let staleIndex =
            if OpenFileEntries.indexesFresh table.Entries then
                []
            else
                [ FileDescriptorRegistryDefect.StaleIndex ]

        counts
        @ staleIndex
        @ freshness
        @ negativeOffsets
        @ writableDirectories
        @ conflicting
        @ recordLocks
        @ duplicateSockets
        @ deadRegistrations
        @ readyEntries
        @ kqueueEntries
        @ reservedTargets
        @ openedThrough
        @ namesShared
        @ inotifyInstances

/// What a live descriptor names, as one lookup finds it: its open file
/// description, the description's identity, and the name it was opened
/// through.
type internal ReachedDescription =
    {
        /// The description's identity.
        Id : OpenFileDescriptionId
        /// The description.
        Description : OpenFileDescription
        /// The name the description was opened through: `Some` exactly for
        /// one onto an inode (`OpenFileTable.namesInode`).
        OpenedThrough : ReachedThrough option
    }

[<RequireQualifiedAccess>]
module internal ReachedDescription =
    /// The name `reached` was opened through, which `operation`, named in the
    /// failure, has found onto an inode. Loudly partial: a description onto an
    /// inode always records one.
    let through (operation : string) (reached : ReachedDescription) : ReachedThrough =
        match reached.OpenedThrough with
        | Some through -> through
        | None ->
            failwith
                $"%s{operation}: open file description %O{reached.Id} records no name it was opened through, though it is onto an inode (this is a bug in this library)."

[<RequireQualifiedAccess>]
module FileDescriptorRegistry =
    /// A table entry naming `id`, with `flags`.
    let private entry (flags : DescriptorFlags) (id : OpenFileDescriptionId) : DescriptorEntry =
        {
            Description = id
            Flags = flags
        }

    /// Which description `fd` names in `fds`, if `fd` is live.
    let private named (fd : int) (fds : Map<int, DescriptorEntry>) : OpenFileDescriptionId option =
        Map.tryFind fd fds |> Option.map (fun entry -> entry.Description)

    /// The process's descriptor table `descriptors`, read against the machine's
    /// open file descriptions `openFiles`.
    let internal ofTables (descriptors : DescriptorTable) (openFiles : OpenFileTable) : FileDescriptorRegistry =
        {
            Descriptors = descriptors
            OpenFiles = openFiles
        }

    /// The process's descriptor table.
    let internal descriptorTable (registry : FileDescriptorRegistry) : DescriptorTable = registry.Descriptors

    /// The machine's open file descriptions, which `OpenFileTable`'s queries
    /// read: every one the process's descriptors name, and any others the
    /// machine holds.
    let openFiles (registry : FileDescriptorRegistry) : OpenFileTable = registry.OpenFiles

    /// Rewrite the machine's open file descriptions, leaving the descriptor
    /// table as it is.
    let internal mapOpenFiles
        (f : OpenFileTable -> OpenFileTable)
        (registry : FileDescriptorRegistry)
        : FileDescriptorRegistry
        =
        { registry with
            OpenFiles = f registry.OpenFiles
        }

    let private withFds (fds : Map<int, DescriptorEntry>) (registry : FileDescriptorRegistry) : FileDescriptorRegistry =
        { registry with
            Descriptors =
                {
                    Fds = fds
                }
        }

    /// Which description `fd` names, if `fd` is live. Callers that need to know
    /// whether two descriptors share a description — rather than merely name
    /// equal ones — must compare these rather than the payloads.
    let tryFindId (fd : int) (registry : FileDescriptorRegistry) : OpenFileDescriptionId option =
        named fd registry.Descriptors.Fds

    /// The description `fd` names *and* its identity, if `fd` is live.
    ///
    /// For callers that need both, which is otherwise two lookups whose results
    /// could not be shown to agree: `UnixPoll.epollWait` keys the waiter it
    /// parks on the identity, while which answer it gives at all depends on the
    /// target.
    let tryFindWithId
        (fd : int)
        (registry : FileDescriptorRegistry)
        : (OpenFileDescriptionId * OpenFileDescription) option
        =
        named fd registry.Descriptors.Fds
        |> Option.map (fun id ->
            match OpenFileTable.tryFind id registry.OpenFiles with
            | Some description -> id, description
            | None ->
                // `checkInvariants` calls this a `DanglingFd`; reaching it
                // through a lookup means the table was mutated by something
                // other than this module's operations.
                failwith
                    $"file descriptor %d{fd} names open file description %O{id}, which is not present in the table (this is a bug in this library: every descriptor names a description in the table)"
        )

    /// The description `fd` names, if `fd` is live.
    let tryFind (fd : int) (registry : FileDescriptorRegistry) : OpenFileDescription option =
        tryFindWithId fd registry |> Option.map snd

    /// The `flock(2)` contention key of the description that `fd` names, if
    /// `fd` is live (see `OpenFileDescription.object`). It discards the
    /// offset, and every Linux epoll and inotify instance gives the same key;
    /// `tryFindTarget` and `tryFindId` say more.
    let tryFindObject (fd : int) (registry : FileDescriptorRegistry) : OpenFileObject option =
        tryFindWithId fd registry
        |> Option.map (fun (id, description) -> OpenFileDescription.object id description)

    /// What `fd` names, if `fd` is live: its description, the description's
    /// identity, and the name it was opened through, from one lookup, for a
    /// caller that needs more than one of them.
    let internal tryFindReached (fd : int) (registry : FileDescriptorRegistry) : ReachedDescription option =
        named fd registry.Descriptors.Fds
        |> Option.map (fun id ->
            match OpenFileTable.tryFindOpenedThrough id registry.OpenFiles with
            | Some (description, through) ->
                ({
                    Id = id
                    Description = description
                    OpenedThrough = through
                }
                : ReachedDescription)
            | None ->
                failwith
                    $"file descriptor %d{fd} names open file description %O{id}, which is not present in the table (this is a bug in this library: every descriptor names a description in the table)"
        )

    /// What `fd` refers to and where in it, if `fd` is live. For the callers
    /// that move or consume the file offset.
    let tryFindTarget (fd : int) (registry : FileDescriptorRegistry) : OpenFileTarget option =
        tryFind fd registry |> Option.map (fun description -> description.Target)

    /// Every live file descriptor, and the description each names.
    let fds (registry : FileDescriptorRegistry) : Map<int, OpenFileDescriptionId> =
        registry.Descriptors.Fds |> Map.map (fun _ entry -> entry.Description)

    /// The highest live descriptor, or `None` when none is live.
    let internal highest (registry : FileDescriptorRegistry) : int option =
        if registry.Descriptors.Fds.IsEmpty then
            None
        else
            Some (fst (Map.maxKeyValue registry.Descriptors.Fds))

    /// The flags of the descriptor `fd`, if `fd` is live: what
    /// `fcntl(F_GETFD)` reports.
    let tryFindFlags (fd : int) (registry : FileDescriptorRegistry) : DescriptorFlags option =
        Map.tryFind fd registry.Descriptors.Fds |> Option.map (fun entry -> entry.Flags)

    /// Lowest integer at or above `minimum`, which must be non-negative, not
    /// currently used as a file descriptor; `None` if every one up to
    /// `Int32.MaxValue` is. O(n) in the number of live fds; process fd tables
    /// are small.
    let private lowestFreeAtOrAbove (minimum : int) (fds : Map<int, DescriptorEntry>) : int option =
        if minimum < 0 then
            failwith
                $"FileDescriptorRegistry.lowestFreeAtOrAbove: minimum %d{minimum} is negative, and no descriptor is (this is a bug in this library)."

        let rec scan (candidate : int) =
            if not (Map.containsKey candidate fds) then Some candidate
            elif candidate = System.Int32.MaxValue then None
            else scan (candidate + 1)

        scan minimum

    /// Whether `count` descriptors, the lowest free at or above `minimum`, all
    /// lie below `bound`: the room a call that makes them needs. The refusal
    /// names the first that does not. Every syscall that makes a descriptor
    /// asks this, with `SimulatedUnixPlatform.descriptorBound`, before it
    /// allocates.
    let internal room
        (bound : int)
        (minimum : int)
        (count : int)
        (registry : FileDescriptorRegistry)
        : Result<unit, DescriptorLimitRefusal>
        =
        let rec find (candidate : int) (left : int) : Result<unit, DescriptorLimitRefusal> =
            if candidate >= bound then
                Error
                    {
                        Descriptor = candidate
                        Bound = bound
                    }
            elif Map.containsKey candidate registry.Descriptors.Fds then
                find (candidate + 1) left
            elif left = 1 then
                Ok ()
            else
                find (candidate + 1) (left - 1)

        if count < 1 || minimum < 0 then
            failwith
                $"FileDescriptorRegistry.room: asked for %d{count} descriptors from %d{minimum} (this is a bug in this library)."

        find minimum count

    /// Lowest non-negative integer not currently used as a file descriptor.
    let private lowestFree (fds : Map<int, DescriptorEntry>) : int =
        match lowestFreeAtOrAbove 0 fds with
        | Some fd -> fd
        | None ->
            failwith
                "FileDescriptorRegistry.lowestFree: every non-negative int is a live descriptor, which no table this library builds can reach."

    /// Make the free descriptor `newFd` name the live description `id`, with
    /// `flags`, counting it as one more descriptor naming `id`.
    let private install
        (newFd : int)
        (id : OpenFileDescriptionId)
        (flags : DescriptorFlags)
        (registry : FileDescriptorRegistry)
        : FileDescriptorRegistry
        =
        { registry with
            Descriptors =
                {
                    Fds =
                        Map.add
                            newFd
                            {
                                Description = id
                                Flags = flags
                            }
                            registry.Descriptors.Fds
                }
            OpenFiles = OpenFileTable.retain id registry.OpenFiles
        }

    /// A fresh open file description, `description`, opened through
    /// `openedThrough` (`OpenFileTable.create`), and the lowest non-negative
    /// descriptor not in use to point at it, with `flags`.
    let private createDescription
        (flags : DescriptorFlags)
        (description : OpenFileDescription)
        (openedThrough : ReachedThrough option)
        (registry : FileDescriptorRegistry)
        : int * FileDescriptorRegistry
        =
        let id, openFiles =
            OpenFileTable.create description openedThrough registry.OpenFiles

        let fd = lowestFree registry.Descriptors.Fds

        fd,
        { registry with
            Descriptors =
                {
                    Fds = Map.add fd (entry flags id) registry.Descriptors.Fds
                }
            OpenFiles = openFiles
        }

    /// A descriptor table holding exactly the descriptors in `ends`, each naming
    /// an open file description of its own, fresh in `openFiles`, onto the given
    /// end of the given pipe: the read end opened `O_RDONLY` and the write end
    /// `O_WRONLY`, as `pipe(2)` opens them, and neither `O_NONBLOCK`.
    ///
    /// This is the table a process inherits from a launcher that gave it each
    /// of those descriptors onto a pipe of its own; `ProcessLaunch` is the
    /// caller, and mints the pipes. It is the only way to build a table with
    /// descriptors at chosen numbers, which no syscall can do. `flavour` is the
    /// machine's.
    let internal ofLaunchedPipes
        (flavour : SimulatedUnixFlavour)
        (ends : Map<int, PipeId * PipeEnd>)
        (openFiles : OpenFileTable)
        : FileDescriptorRegistry
        =
        let empty =
            {
                Descriptors =
                    {
                        Fds = Map.empty
                    }
                OpenFiles = openFiles
            }

        ends
        |> Map.fold
            (fun (registry : FileDescriptorRegistry) (fd : int) (pipeId : PipeId, pipeEnd : PipeEnd) ->
                if fd < 0 then
                    failwith
                        $"FileDescriptorRegistry.ofLaunchedPipes: descriptor %d{fd} is negative, which no descriptor is (this is a bug in the caller, which should have refused it)."

                let accessMode =
                    match pipeEnd with
                    | PipeEnd.Read -> FileAccessMode.ReadOnly
                    | PipeEnd.Write -> FileAccessMode.WriteOnly

                let id, openFiles =
                    OpenFileTable.create
                        {
                            Target = OpenFileTarget.Pipe (pipeId, pipeEnd)
                            AccessMode = accessMode
                            NonBlocking = false
                            Flock = None
                            Status = OpenFileStatus.none flavour
                        }
                        None
                        registry.OpenFiles

                { registry with
                    Descriptors =
                        {
                            Fds = Map.add fd (entry (DescriptorFlags.none flavour) id) registry.Descriptors.Fds
                        }
                    OpenFiles = openFiles
                }
            )
            empty

    /// Mirrors `dup(2)`: allocate the lowest non-negative fd not in use, naming
    /// the *same* open file description as `oldFd`. No new description is
    /// created, so the description's state is shared with `oldFd` rather than
    /// copied. When `oldFd` is not a live entry, returns `Error BadFd`,
    /// matching the `EBADF` behaviour of `dup(2)`. The new descriptor has
    /// neither of `flavour`'s descriptor flags.
    let internal dup
        (flavour : SimulatedUnixFlavour)
        (oldFd : int)
        (registry : FileDescriptorRegistry)
        : Result<int * FileDescriptorRegistry, FileDescriptorDupError>
        =
        match named oldFd registry.Descriptors.Fds with
        | None -> Error FileDescriptorDupError.BadFd
        | Some id ->
            let newFd = lowestFree registry.Descriptors.Fds
            Ok (newFd, install newFd id (DescriptorFlags.none flavour) registry)

    /// The `fcntl(F_DUPFD)` half of the table: a new descriptor naming the
    /// description `oldFd` names, the lowest not in use at or above `minimum`,
    /// with `flags`. `None` when every descriptor from `minimum` to
    /// `Int32.MaxValue` is in use.
    ///
    /// Partial: `oldFd` must be live and `minimum` non-negative, which the
    /// caller has already answered EBADF and EINVAL for.
    let internal dupAtOrAbove
        (oldFd : int)
        (minimum : int)
        (flags : DescriptorFlags)
        (registry : FileDescriptorRegistry)
        : (int * FileDescriptorRegistry) option
        =
        match named oldFd registry.Descriptors.Fds with
        | None ->
            failwith
                $"FileDescriptorRegistry.dupAtOrAbove: fd %d{oldFd} is not live (this is a bug in the caller, which should have answered EBADF)."
        | Some id ->
            lowestFreeAtOrAbove minimum registry.Descriptors.Fds
            |> Option.map (fun newFd -> newFd, install newFd id flags registry)

    /// The installing half of `dup2(2)`: make `newFd`, which must be free and
    /// non-negative, name the description `oldFd` names, with `flags`.
    ///
    /// Partial: the caller has answered EBADF for a dead `oldFd` or a negative
    /// `newFd`, and closed `newFd` if it was open.
    let internal installAt
        (oldFd : int)
        (newFd : int)
        (flags : DescriptorFlags)
        (registry : FileDescriptorRegistry)
        : FileDescriptorRegistry
        =
        if newFd < 0 then
            failwith
                $"FileDescriptorRegistry.installAt: target %d{newFd} is negative (this is a bug in the caller, which should have answered EBADF)."

        if Map.containsKey newFd registry.Descriptors.Fds then
            failwith
                $"FileDescriptorRegistry.installAt: target %d{newFd} is live (this is a bug in the caller, which should have closed it first)."

        match named oldFd registry.Descriptors.Fds with
        | None ->
            failwith
                $"FileDescriptorRegistry.installAt: fd %d{oldFd} is not live (this is a bug in the caller, which should have answered EBADF)."
        | Some id -> install newFd id flags registry

    /// Replace the flags of the descriptor `fd`: the table half of
    /// `fcntl(F_SETFD)`. Partial: the caller has answered EBADF for a dead `fd`.
    let internal setFlags
        (fd : int)
        (flags : DescriptorFlags)
        (registry : FileDescriptorRegistry)
        : FileDescriptorRegistry
        =
        match Map.tryFind fd registry.Descriptors.Fds with
        | None ->
            failwith
                $"FileDescriptorRegistry.setFlags: fd %d{fd} is not live (this is a bug in the caller, which should have answered EBADF)."
        | Some entry ->
            withFds
                (Map.add
                    fd
                    { entry with
                        Flags = flags
                    }
                    registry.Descriptors.Fds)
                registry

    /// Remove a descriptor from the table of the process `owner`, destroying the
    /// description it named if nothing references that description any more:
    /// no other descriptor, in this process or any other, names it, and no
    /// syscall in flight holds it (`OpenFileTable.holdCount`). Mirrors
    /// `close(2)`: returns `Error BadFd` (= `EBADF`) when `fd` is not currently
    /// live.
    ///
    /// Closing one descriptor of a `dup` pair leaves the other's description
    /// intact — true of everything this library models, though not of POSIX in
    /// general (see the record-lock note on `FileDescriptorRegistry`).
    ///
    /// The descriptor-table half of `close(2)`, and only that half: it drops
    /// the descriptor, every registration made through it in a kqueue `owner`
    /// holds (`KqueueState.Owner`), and, if it
    /// was the last reference, the description, and it releases nothing that
    /// description referenced. `UnixDescriptor.close` is the syscall, and the
    /// one caller; a client that wants `close(2)` wants
    /// that. The in-house property tests drive close+dup cycles directly
    /// against this function to exercise the `lowestFree` invariant against
    /// the gap structure that closing produces.
    ///
    /// Reports the description it destroyed, if it destroyed one: closing a
    /// `dup(2)` of a live descriptor destroys nothing and answers `None`, and
    /// so does closing the last descriptor onto a description a call in flight
    /// still holds. The caller needs this because a description can
    /// be the last reference to a *kernel object* whose lifetime is decided
    /// elsewhere — `UnixMachineState.Sockets` is the one that exists today —
    /// and this registry cannot reach that state to clean it up itself.
    let internal dropDescriptor
        (owner : ProcessId)
        (fd : int)
        (registry : FileDescriptorRegistry)
        : Result<FileDescriptorRegistry * DestroyedDescription option, FileDescriptorCloseError>
        =
        match named fd registry.Descriptors.Fds with
        | None -> Error FileDescriptorCloseError.BadFd
        | Some id ->
            // Every kqueue registration made through this descriptor goes with
            // it, queued or not, whether or not something else keeps the
            // description alive: Darwin keys a registration by the descriptor
            // number (measured, `kevent-register.c` section G). The number is
            // one in the kqueue's owner's table, so another process's kqueue
            // registers nothing through this descriptor, whatever numbers it
            // holds.
            let openFiles =
                OpenFileTable.dropKqueueRegistrationsThrough owner fd registry.OpenFiles

            // Present by `DanglingFd`: a live descriptor names a live
            // description.
            let description =
                match OpenFileTable.tryFind id openFiles with
                | Some description -> description
                | None ->
                    failwith
                        $"FileDescriptorRegistry.dropDescriptor: file descriptor %d{fd} names open file description %O{id}, which is not present in the table (this is a bug in this library: every descriptor names a description in the table)"

            // Measured (`docs/probes/record-lock`, section T): every record lock
            // the process holds on the file goes with any descriptor onto it,
            // whichever it was taken through.
            let openFiles =
                OpenFileTable.releaseRecordLock
                    (OpenFileDescription.object id description)
                    owner
                    0L
                    System.Int64.MaxValue
                    openFiles

            let openFiles, destroyed =
                OpenFileTable.release id openFiles |> OpenFileTable.destroyIfUnreferenced id

            Ok (
                { registry with
                    Descriptors =
                        {
                            Fds = Map.remove fd registry.Descriptors.Fds
                        }
                    OpenFiles = openFiles
                },
                destroyed
            )

    /// Mirrors the descriptor half of `open(2)`: allocate a *fresh* open file
    /// description naming `inode`, and the lowest non-negative descriptor not
    /// in use to point at it.
    ///
    /// Fresh, unlike `dup`: two `open` calls on one path give two descriptions,
    /// which is why they can hold separate offsets and separate `flock` locks.
    ///
    /// The offset starts at 0 for *every* flag, not merely the ones
    /// `UnixNamespace.openPath` models. `O_APPEND` is no exception: measured on both platforms, a
    /// descriptor opened `O_WRONLY | O_APPEND` on a five-byte file reports 0
    /// from `lseek(0, SEEK_CUR)` immediately afterwards, and only reaches 6
    /// after a one-byte write. The flag repositions to the end before each
    /// individual *write*, not at open time, so when the write path lands it
    /// belongs there.
    ///
    /// Total — there is no failure mode at this level. Whether the path
    /// resolves, whether the flags are ones this library honours, and whether the
    /// process may open the file at all are decided before this is reached, and
    /// so is whether a descriptor below the bound is free
    /// (`SimulatedUnixPlatform.descriptorBound`), which `UnixSystem.checkInvariants`
    /// holds every descriptor to. So are the descriptor's `flags`, and the
    /// description's `status` and whether it is non-blocking (`nonBlocking`),
    /// which the flag word decides.
    let internal openFile
        (flags : DescriptorFlags)
        (status : OpenFileStatus)
        (nonBlocking : bool)
        (openedThrough : ReachedThrough)
        (inode : InodeNumber)
        (accessMode : FileAccessMode)
        (registry : FileDescriptorRegistry)
        : int * FileDescriptorRegistry
        =
        createDescription
            flags
            {
                Target = OpenFileTarget.File (inode, 0L)
                AccessMode = accessMode
                NonBlocking = nonBlocking
                // `open(2)` never takes a lock.
                Flock = None
                Status = status
            }
            (Some openedThrough)
            registry

    /// Mirrors the descriptor half of `open(2)` on a character device's node:
    /// allocate a fresh open file description of `device`, the device the node
    /// at `inode` stands for, with `accessMode`, and the lowest non-negative
    /// descriptor not in use to point at it.
    ///
    /// Total, for the reasons `openFile` is; whether the process may open the
    /// node is decided before this is reached, and so are `flags`, `status`
    /// and `nonBlocking`.
    let internal openCharacterDevice
        (flags : DescriptorFlags)
        (status : OpenFileStatus)
        (nonBlocking : bool)
        (openedThrough : ReachedThrough)
        (inode : InodeNumber)
        (device : CharacterDevice)
        (accessMode : FileAccessMode)
        (registry : FileDescriptorRegistry)
        : int * FileDescriptorRegistry
        =
        createDescription
            flags
            {
                Target = OpenFileTarget.CharacterDevice (inode, device, CharacterDeviceState.Positionless)
                AccessMode = accessMode
                NonBlocking = nonBlocking
                Flock = None
                Status = status
            }
            (Some openedThrough)
            registry

    /// Mirrors the descriptor half of `open(2)` on a directory: allocate a
    /// fresh open file description positioned at the start of `inode`'s
    /// entries, open for reading, and the lowest non-negative descriptor not in
    /// use to point at it.
    ///
    /// Total, for the reasons `openFile` is; whether `inode` is a directory the
    /// process may read is decided before this is reached, and so are
    /// `flags`, `status` and `nonBlocking`.
    let internal openDirectory
        (flags : DescriptorFlags)
        (status : OpenFileStatus)
        (nonBlocking : bool)
        (openedThrough : ReachedThrough)
        (inode : InodeNumber)
        (registry : FileDescriptorRegistry)
        : int * FileDescriptorRegistry
        =
        createDescription
            flags
            {
                Target = OpenFileTarget.Directory (inode, DirectoryPosition.Cursor DirectoryCursor.Start)
                AccessMode = FileAccessMode.ReadOnly
                NonBlocking = nonBlocking
                Flock = None
                Status = status
            }
            (Some openedThrough)
            registry

    /// A fresh, blocking, read-write open file description naming `target`,
    /// with `flavour`'s status of nothing, and the lowest non-negative
    /// descriptor not in use to point at it, with neither descriptor flag.
    let private createAnonymous
        (flavour : SimulatedUnixFlavour)
        (target : OpenFileTarget)
        (registry : FileDescriptorRegistry)
        : int * FileDescriptorRegistry
        =
        createDescription
            (DescriptorFlags.none flavour)
            {
                Target = target
                AccessMode = FileAccessMode.ReadWrite
                NonBlocking = false
                Flock = None
                Status = OpenFileStatus.none flavour
            }
            None
            registry

    /// Mirrors `epoll_create1(2)`: allocate a fresh open file description
    /// naming a new epoll instance with nothing registered, and the lowest
    /// non-negative descriptor not in use to point at it.
    ///
    /// Fresh, like `openFile` and unlike `dup`: two `epoll_create1` calls give
    /// two instances, which is what makes them separately identifiable.
    ///
    /// The access mode is `ReadWrite`, and that is load-bearing rather than
    /// cosmetic: `UnixReadWrite.read` checks `FileAccessMode.permitsRead` before
    /// it looks at the target kind and answers `EBADF` if it fails, whereas a
    /// real instance answers `EINVAL` — measured. Linux opens the underlying
    /// anonymous file `O_RDWR`.
    ///
    /// Total, like `openFile` and for the same reason. `flavour` is the
    /// machine's.
    let internal createEpoll
        (flavour : SimulatedUnixFlavour)
        (registry : FileDescriptorRegistry)
        : int * FileDescriptorRegistry
        =
        createAnonymous
            flavour
            (OpenFileTarget.Epoll
                {
                    Registrations = Map.empty
                    Ready = []
                })
            registry

    /// Mirrors `inotify_init1(2)`: allocate a fresh open file description
    /// naming a new inotify instance of `owner`'s with no watches, open for
    /// reading only and non-blocking if `nonBlocking`, and the lowest
    /// non-negative descriptor not in use to point at it.
    ///
    /// Read-only because Linux opens the instance's file `O_RDONLY`: measured,
    /// `F_GETFL` reports access mode 0, and `write(2)` of a byte is `EBADF`
    /// (`inotify-probe.c` section I).
    ///
    /// Total, like `createEpoll`. `flavour` is the machine's.
    let internal createInotify
        (flavour : SimulatedUnixFlavour)
        (owner : UserId)
        (nonBlocking : bool)
        (registry : FileDescriptorRegistry)
        : int * FileDescriptorRegistry
        =
        createDescription
            (DescriptorFlags.none flavour)
            {
                Target =
                    OpenFileTarget.Inotify
                        {
                            Owner = owner
                            Watches = Map.empty
                            NextWatchDescriptor = 1
                            Queue = InotifyQueue.empty
                        }
                AccessMode = FileAccessMode.ReadOnly
                NonBlocking = nonBlocking
                Flock = None
                Status = OpenFileStatus.none flavour
            }
            None
            registry

    /// Mirrors `kqueue(2)`: allocate a fresh open file description naming a
    /// new kqueue, and the lowest non-negative descriptor not in use to point
    /// at it.
    ///
    /// The access mode is `ReadWrite`, for the reason `createEpoll`'s is: a
    /// real kqueue answers `ENXIO` to `read(2)` and `write(2)`, never `EBADF`
    /// (measured). Measured, Darwin's kqueue is `O_RDWR`, not `O_NONBLOCK`. Its
    /// descriptor flags are `UnixKqueue.kqueue`'s to set.
    ///
    /// Total, like `createEpoll`. `flavour` is the machine's.
    let internal createKqueue
        (flavour : SimulatedUnixFlavour)
        (owner : ProcessId)
        (registry : FileDescriptorRegistry)
        : int * FileDescriptorRegistry
        =
        createAnonymous
            flavour
            (OpenFileTarget.Kqueue
                {
                    Owner = owner
                    Drained = false
                    Registrations = Map.empty
                    Active = []
                })
            registry

    /// Allocate a fresh open file description naming the socket `socketId`,
    /// and the lowest non-negative descriptor not in use to point at it. The
    /// description is blocking.
    ///
    /// Says nothing about whether such a socket *can* exist: that is
    /// `UnixSocket.socket`'s question.
    ///
    /// `socketId` is minted by the caller, because the socket it names lives in
    /// the emulated kernel's socket table rather than here; `UnixSocket.socket`
    /// and `UnixConnection.accept` allocate both, and are the only things that
    /// should call this.
    ///
    /// The access mode is `ReadWrite`, and that is load-bearing rather than
    /// cosmetic, for the reason `createEpoll`'s is:
    /// `UnixReadWrite.read` and `UnixReadWrite.write` test the access mode before
    /// they look at the target, so anything narrower would answer EBADF where a
    /// real socket gives its own answer instead (measured on one with no peer:
    /// ENOTCONN, EINVAL, EPIPE, EDESTADDRREQ, EAGAIN or a block, never EBADF).
    ///
    /// Total, like `openFile` and `createEpoll`: there is no resource a socket
    /// could exhaust, and the bound is the caller's to check. `flavour` is the
    /// machine's.
    let internal createSocket
        (flavour : SimulatedUnixFlavour)
        (socketId : SocketId)
        (registry : FileDescriptorRegistry)
        : int * FileDescriptorRegistry
        =
        createDescription
            (DescriptorFlags.none flavour)
            {
                Target = OpenFileTarget.Socket socketId
                AccessMode = FileAccessMode.ReadWrite
                // A `socket(2)` asked for `SOCK_NONBLOCK` sets it
                // afterwards, through `setNonBlocking`, and one asked
                // for `SOCK_CLOEXEC` sets its flag through `setFlags`.
                NonBlocking = false
                // `socket(2)` takes no lock, exactly as `open(2)` does not.
                Flock = None
                Status = OpenFileStatus.none flavour
            }
            None
            registry

    /// Allocate the two open file descriptions of a new pipe, the read end
    /// `O_RDONLY` and the write end `O_WRONLY`, and a descriptor onto each: the
    /// lowest one not in use for the read end, then the lowest not in use after
    /// that for the write end. Both descriptions carry `O_NONBLOCK` exactly when
    /// `nonBlocking` is set.
    ///
    /// Measured on both flavours: with 0, 1 and 2 open, `pipe(2)` returns 3 and
    /// 4; with 3 then closed, a second `pipe(2)` returns 3 and 5.
    ///
    /// `pipeId` is minted by the caller, because the pipe it names lives in the
    /// pipe table rather than here; `UnixPipe.pipe2` is the one caller.
    ///
    /// Total, like `openFile`; the caller checks that both descriptors lie
    /// below the bound. `flavour` is the machine's.
    let internal createPipe
        (flavour : SimulatedUnixFlavour)
        (pipeId : PipeId)
        (nonBlocking : bool)
        (registry : FileDescriptorRegistry)
        : (int * int) * FileDescriptorRegistry
        =
        let add (pipeEnd : PipeEnd) (accessMode : FileAccessMode) (registry : FileDescriptorRegistry) =
            createDescription
                (DescriptorFlags.none flavour)
                {
                    Target = OpenFileTarget.Pipe (pipeId, pipeEnd)
                    AccessMode = accessMode
                    NonBlocking = nonBlocking
                    // `pipe(2)` takes no lock.
                    Flock = None
                    Status = OpenFileStatus.none flavour
                }
                None
                registry

        let readFd, registry = add PipeEnd.Read FileAccessMode.ReadOnly registry
        let writeFd, registry = add PipeEnd.Write FileAccessMode.WriteOnly registry
        (readFd, writeFd), registry

    /// Mirrors `flock(2)`.
    ///
    /// The lock belongs to the open file description `fd` names, so two
    /// descriptors from one `dup(2)` share a single lock (releasing through
    /// either releases it), while two separate `open(2)` calls on one path hold
    /// two and therefore contend. That contention is the mechanism behind
    /// `FileShare` on Unix, and it works *within* one process, so a
    /// single-threaded process can observe it.
    ///
    /// Contention is between descriptions naming the same `OpenFileObject`. For
    /// a pipe launched by `ofLaunchedPipes` that set is the one description,
    /// whose pipe nothing else names, and `dup` shares rather than copies, so
    /// `flock` on one succeeds and conflicts with nothing. That is what Linux
    /// does (measured: `flock` on a pipe returns 0).
    ///
    /// This is Linux's mechanism. Darwin diverges in three measured ways — it
    /// answers `ENOTSUP` for a pipe, it validates the operation differently,
    /// and it *keeps* a lock that a failed conversion would drop here. None of
    /// those live in this module: `UnixDescriptor.flock` decides what a
    /// Darwin-flavoured kernel does, and refuses (`FLockRefusal`) wherever
    /// Darwin would answer differently.
    ///
    /// `Acquire` replaces any lock this description already held, so a
    /// conversion cannot conflict with itself: `SH` to `EX` succeeds when this
    /// description is the only holder, and reports `WouldBlock` when another
    /// still holds `SH`.
    ///
    /// **A failed conversion still drops the old lock**, which is why this
    /// returns a table even on failure. `flock(2)` converts by removing the
    /// existing lock and then establishing the new one, non-atomically — when
    /// the second step fails, the caller is left holding nothing. Documented
    /// BSD-derived behaviour, and measured: with `a` and `b` both holding `SH`,
    /// a failed `a: SH -> EX` leaves `a` unlocked on Linux (a third description
    /// can then take `EX` once `b` releases) but still holding `SH` on Darwin.
    /// This module models Linux. The *error* is the same on both platforms, so
    /// only a third description can tell them apart, which is what the test for
    /// this uses.
    ///
    /// `Release` succeeds whether or not a lock was held.
    let internal flock
        (fd : int)
        (request : FlockRequest)
        (registry : FileDescriptorRegistry)
        : FileDescriptorRegistry * FlockError option
        =
        match named fd registry.Descriptors.Fds with
        | None -> registry, Some FlockError.BadFd
        | Some id ->
            let openFiles, error = OpenFileTable.flockOn id request registry.OpenFiles

            { registry with
                OpenFiles = openFiles
            },
            error

    /// The description `fd` names and its identity, for an operation named
    /// `operation` whose caller has already answered EBADF for a dead `fd`.
    let private liveDescription
        (operation : string)
        (fd : int)
        (registry : FileDescriptorRegistry)
        : OpenFileDescriptionId * OpenFileDescription
        =
        match tryFindWithId fd registry with
        | Some found -> found
        | None ->
            failwith
                $"%s{operation}: fd %d{fd} is not a live file descriptor (this is a bug in the caller of FileDescriptorRegistry.%s{operation}, which should have answered EBADF)."

    /// Move the file offset of the description `fd` names.
    ///
    /// Total in the offset — every non-negative `int64` is a position a real
    /// kernel would accept, including far past the end of the file — and
    /// *partial* in the descriptor: reaching this with an fd that is not live,
    /// or one naming an unseekable object, is a bug in the caller. This
    /// library's callers (`UnixDescriptor.lseek` and `UnixReadWrite.read`)
    /// have already resolved the description and rejected `EBADF`/`ESPIPE`
    /// before they get here.
    ///
    /// Deciding *which* offset is not this module's business: `lseek`'s
    /// arithmetic needs the file's size, which lives in the filesystem, and its
    /// error vocabulary differs by platform. `VirtualFileSystem.seekTarget`
    /// computes the target and this stores it.
    let internal setOffset (fd : int) (offset : int64) (registry : FileDescriptorRegistry) : FileDescriptorRegistry =
        if offset < 0L then
            failwith
                $"setOffset: fd %d{fd} was asked to move to offset %d{offset}, which is negative. No kernel permits a negative file offset; the caller must reject this as EINVAL before storing it (this is a bug in the caller of FileDescriptorRegistry.setOffset)."

        let id, description = liveDescription "setOffset" fd registry

        match description.Target with
        | OpenFileTarget.Epoll _ ->
            failwith
                $"setOffset: fd %d{fd} names an epoll instance, which holds no file offset — Linux's lseek on one is noop_llseek (this is a bug in the caller of FileDescriptorRegistry.setOffset, which should have answered without moving a position)."
        | OpenFileTarget.Inotify _ ->
            failwith
                $"setOffset: fd %d{fd} names an inotify instance, which holds no file offset — Linux's lseek on one is noop_llseek (this is a bug in the caller of FileDescriptorRegistry.setOffset, which should have answered without moving a position)."
        | OpenFileTarget.Kqueue _ ->
            failwith
                $"setOffset: fd %d{fd} names a kqueue, which holds no file offset — Darwin's lseek on one is ESPIPE (this is a bug in the caller of FileDescriptorRegistry.setOffset, which should have answered ESPIPE)."
        | OpenFileTarget.Socket socketId ->
            failwith
                $"setOffset: fd %d{fd} names socket %O{socketId}, which holds no file offset on either platform — `lseek` on a socket is ESPIPE on both (this is a bug in the caller of FileDescriptorRegistry.setOffset, which should have answered ESPIPE)."
        | OpenFileTarget.Pipe (pipeId, pipeEnd) ->
            failwith
                $"setOffset: fd %d{fd} names the %O{pipeEnd} end of pipe %O{pipeId}, which holds no file offset — `lseek` on a pipe is ESPIPE on both flavours (this is a bug in the caller of FileDescriptorRegistry.setOffset, which should have answered ESPIPE)."
        | OpenFileTarget.Directory (inode, _) ->
            failwith
                $"setOffset: fd %d{fd} names directory %O{inode}, whose position is not a byte offset (this is a bug in the caller of FileDescriptorRegistry.setOffset, which should have called setDirectoryPosition)."
        | OpenFileTarget.CharacterDevice (inode, device, _) ->
            failwith
                $"setOffset: fd %d{fd} names %O{device} at inode %O{inode}, which keeps no offset: its `lseek` answers 0 and moves nothing (this is a bug in the caller of FileDescriptorRegistry.setOffset)."
        | OpenFileTarget.Fifo (inode, _) ->
            failwith
                $"setOffset: fd %d{fd} names the FIFO at inode %O{inode}, which holds no file offset: `lseek` on a FIFO is ESPIPE on both flavours (this is a bug in the caller of FileDescriptorRegistry.setOffset, which should have answered ESPIPE)."
        | OpenFileTarget.File (inode, _) ->

        registry
        |> mapOpenFiles (
            OpenFileTable.mapDescription
                "setOffset"
                id
                (fun description ->
                    { description with
                        Target = OpenFileTarget.File (inode, offset)
                    }
                )
        )

    /// Move the position of the directory description `fd` names, which every
    /// descriptor `dup(2)` made for it shares.
    ///
    /// Partial in the descriptor, like `setOffset`: the caller has already
    /// answered EBADF for a dead fd, and has established that `fd` names a
    /// directory.
    let internal setDirectoryPosition
        (fd : int)
        (position : DirectoryPosition)
        (registry : FileDescriptorRegistry)
        : FileDescriptorRegistry
        =
        let id, description = liveDescription "setDirectoryPosition" fd registry

        match description.Target with
        | OpenFileTarget.Directory (inode, _) ->
            registry
            |> mapOpenFiles (
                OpenFileTable.mapDescription
                    "setDirectoryPosition"
                    id
                    (fun description ->
                        { description with
                            Target = OpenFileTarget.Directory (inode, position)
                        }
                    )
            )
        | OpenFileTarget.File _
        | OpenFileTarget.Kqueue _
        | OpenFileTarget.Epoll _
        | OpenFileTarget.Socket _
        | OpenFileTarget.CharacterDevice _
        | OpenFileTarget.Fifo _
        | OpenFileTarget.Inotify _
        | OpenFileTarget.Pipe _ ->
            failwith
                $"setDirectoryPosition: fd %d{fd} names %O{description.Target}, which is not a directory (this is a bug in the caller of FileDescriptorRegistry.setDirectoryPosition)."

    /// Mirrors the `O_NONBLOCK` half of `fcntl(F_SETFL)`: record whether this
    /// description's transfers should refuse to block. On the description, so
    /// shared with every descriptor `dup(2)` has produced for it.
    ///
    /// Like `setOffset`, *partial* in the descriptor: the caller
    /// (`UnixDescriptor.fcntl`) has already answered `EBADF` for
    /// a dead fd. Every target stores the flag, an epoll instance and a kqueue
    /// included:
    /// measured on both flavours, `F_SETFL` genuinely toggles the bit there
    /// (even on Darwin, where the call also reports ENOTTY — the caller's
    /// business, not this store's), and no modelled wait consults it, because
    /// `epoll_wait` and `kevent` block per their own timeout argument rather
    /// than per the descriptor's flags.
    let internal setNonBlocking (fd : int) (value : bool) (registry : FileDescriptorRegistry) : FileDescriptorRegistry =
        let id, _ = liveDescription "setNonBlocking" fd registry

        registry
        |> mapOpenFiles (
            OpenFileTable.mapDescription
                "setNonBlocking"
                id
                (fun description ->
                    { description with
                        NonBlocking = value
                    }
                )
        )

    // The rules relating `registry`'s descriptor numbers to the descriptions:
    // no descriptor names a missing description (the first list), and every
    // registration of each of `kqueues` (identities and states, in identity
    // order) is made through an open descriptor onto a socket (the second).
    let private tableDefects
        (kqueues : (OpenFileDescriptionId * KqueueState) list)
        (registry : FileDescriptorRegistry)
        : FileDescriptorRegistryDefect list * FileDescriptorRegistryDefect list
        =
        let dangling =
            fds registry
            |> Map.toList
            |> List.filter (fun (_, id) -> (OpenFileTable.tryFind id registry.OpenFiles).IsNone)
            |> List.map FileDescriptorRegistryDefect.DanglingFd

        let kqueueRegistrations =
            kqueues
            |> List.collect (fun (kqueue, state) ->
                state.Registrations
                |> Map.toList
                |> List.choose (fun ((fd, filter), registration) ->
                    match named fd registry.Descriptors.Fds with
                    | None ->
                        Some (
                            FileDescriptorRegistryDefect.KqueueRegistrationThroughClosedDescriptor (
                                kqueue,
                                fd,
                                filter
                            )
                        )
                    | Some id ->
                        match OpenFileTable.tryFind id registry.OpenFiles with
                        | Some {
                                   Target = OpenFileTarget.Socket socket
                               } when socket = registration.Socket -> None
                        | Some {
                                   Target = OpenFileTarget.Socket socket
                               } ->
                            Some (
                                FileDescriptorRegistryDefect.KqueueRegistrationOnAnotherSocket (
                                    kqueue,
                                    fd,
                                    filter,
                                    registration.Socket,
                                    socket
                                )
                            )
                        // A dangling descriptor is `DanglingFd`'s to report.
                        | None -> None
                        | Some other ->
                            Some (
                                FileDescriptorRegistryDefect.KqueueRegistrationNotOnSocket (
                                    kqueue,
                                    fd,
                                    filter,
                                    other.Target
                                )
                            )
                )
            )

        dangling, kqueueRegistrations

    /// Every way in which `registry`, taken as the only descriptor table on its
    /// machine, fails to be one a kernel could produce, with the open file
    /// descriptions it names. Empty for any registry built out of
    /// `ofLaunchedPipes`, `dup` and `close`; the property tests assert exactly
    /// that.
    ///
    /// Includes the open file table's own rules, read against this table
    /// alone: each description's count of the descriptors naming it must be
    /// exactly what this table names, and every kqueue's registrations are
    /// read in this table. A process on a machine holding others is not
    /// alone, since their tables name descriptions and own kqueues too, so its
    /// table is checked by `UnixSystem.checkInvariants`, which reads every
    /// table.
    ///
    /// Whether a description is still referenced, and whether its holds are
    /// those the parks name, are not among them: the parks are the threads',
    /// which a registry does not hold, so those are `UnixSystem.checkInvariants`'s
    /// `UnreferencedDescription` and `HoldCountMismatch`.
    let internal checkInvariants (registry : FileDescriptorRegistry) : FileDescriptorRegistryDefect list =
        let kqueues =
            OpenFileTable.kqueuesByOwner registry.OpenFiles
            |> Map.toList
            |> List.collect snd
            |> List.sortBy fst

        let dangling, kqueueRegistrations = tableDefects kqueues registry

        dangling
        @ OpenFileTable.checkInvariants [ registry.Descriptors ] registry.OpenFiles
        @ kqueueRegistrations

    /// Every way in which `registry`'s descriptor table, the table of the
    /// process `owner`, fails to be one a kernel could produce over the
    /// machine's open file descriptions: a descriptor naming no description,
    /// a registration of a kqueue `owner` owns made through a descriptor of its
    /// table that is closed or names no socket, and a record lock `owner` holds on
    /// what none of its descriptors names. `kqueuesByOwner` and
    /// `recordLocksByOwner` are `OpenFileTable`'s of those names, of the
    /// machine's open file descriptions, built once for every process's check.
    ///
    /// For a caller that checks the open file table's own rules once against
    /// every process's table, as `UnixSystem.checkInvariants` does.
    let internal checkDescriptorTableInvariants
        (owner : ProcessId)
        (kqueuesByOwner : Map<ProcessId, (OpenFileDescriptionId * KqueueState) list>)
        (recordLocksByOwner : Map<ProcessId, OpenFileObject list>)
        (registry : FileDescriptorRegistry)
        : FileDescriptorRegistryDefect list
        =
        let owned = Map.tryFind owner kqueuesByOwner |> Option.defaultValue []
        let dangling, kqueueRegistrations = tableDefects owned registry

        let locked = Map.tryFind owner recordLocksByOwner |> Option.defaultValue []

        let recordLocks =
            if locked.IsEmpty then
                []
            else

            let named =
                registry.Descriptors.Fds
                |> Map.toList
                |> List.choose (fun (_, entry) ->
                    OpenFileTable.tryFind entry.Description registry.OpenFiles
                    |> Option.map (OpenFileDescription.object entry.Description)
                )
                |> Set.ofList

            locked
            |> List.filter (fun object -> not (Set.contains object named))
            |> List.map FileDescriptorRegistryDefect.RecordLockWithoutDescriptor

        dangling @ kqueueRegistrations @ recordLocks

    /// Fail loudly if `registry` is not sound, naming `context`.
    let internal assertInvariants (context : string) (registry : FileDescriptorRegistry) : FileDescriptorRegistry =
        match checkInvariants registry with
        | [] -> registry
        | defects ->
            let rendered = defects |> List.map (sprintf "%A") |> String.concat "; "

            failwith $"%s{context}: the file descriptor table is not one any kernel could produce: %s{rendered}"

    /// Construction that bypasses every invariant this module maintains.
    ///
    /// Exists so that `checkInvariants` can be tested. One greppable token;
    /// nothing outside tests should use it.
    [<RequireQualifiedAccess>]
    module internal Unchecked =
        /// A registry whose descriptor table is `fds`, each descriptor with
        /// neither of `flavour`'s descriptor flags, and whose open file
        /// descriptions are `descriptions`, each counting the descriptors in
        /// `fds` that name it and no holds, each onto an inode recorded as
        /// opened through no name (`ReachedThrough.Unnamed`), with `nextId`
        /// the identity the next one gets.
        let ofParts
            (flavour : SimulatedUnixFlavour)
            (fds : Map<int, OpenFileDescriptionId>)
            (descriptions : Map<OpenFileDescriptionId, OpenFileDescription>)
            (nextId : OpenFileDescriptionId)
            : FileDescriptorRegistry
            =
            let naming = fds |> Map.toList |> List.countBy snd |> Map.ofList

            {
                Descriptors =
                    {
                        Fds = fds |> Map.map (fun _ id -> entry (DescriptorFlags.none flavour) id)
                    }
                OpenFiles =
                    {
                        Entries =
                            descriptions
                            |> Map.map (fun id description ->
                                {
                                    Description = description
                                    Descriptors = Map.tryFind id naming |> Option.defaultValue 0
                                    Holds = 0
                                    OpenedThrough =
                                        if OpenFileTable.namesInode description.Target then
                                            Some ReachedThrough.Unnamed
                                        else
                                            None
                                    NameIdentity = id
                                }
                            )
                            |> Map.toSeq
                            |> OpenFileEntries.ofSeq
                        NextId = nextId
                        RecordLocks = Map.empty
                    }
            }

        let private liveEntry (id : OpenFileDescriptionId) (registry : FileDescriptorRegistry) : OpenFileEntry =
            match OpenFileEntries.tryFind id registry.OpenFiles.Entries with
            | Some entry -> entry
            | None ->
                failwith
                    $"FileDescriptorRegistry.Unchecked: %O{id} is not a live description, which the caller must name."

        /// Rewrite one description in place, however unsoundly. Partial: the
        /// id must be live.
        let mapDescription
            (id : OpenFileDescriptionId)
            (f : OpenFileDescription -> OpenFileDescription)
            (registry : FileDescriptorRegistry)
            : FileDescriptorRegistry
            =
            registry
            |> mapOpenFiles (OpenFileTable.mapDescription "Unchecked.mapDescription" id f)

        /// Record `through` as the name the description `id` was opened
        /// through, whatever it names. Partial: the id must be live.
        let setOpenedThrough
            (id : OpenFileDescriptionId)
            (through : ReachedThrough option)
            (registry : FileDescriptorRegistry)
            : FileDescriptorRegistry
            =
            { registry with
                OpenFiles =
                    { registry.OpenFiles with
                        Entries =
                            OpenFileEntries.add
                                id
                                { liveEntry id registry with
                                    OpenedThrough = through
                                }
                                registry.OpenFiles.Entries
                    }
            }

        /// Record `count` as the number of descriptors naming the description
        /// `id`, however many do. Partial: the id must be live.
        let setDescriptorCount
            (id : OpenFileDescriptionId)
            (count : int)
            (registry : FileDescriptorRegistry)
            : FileDescriptorRegistry
            =
            { registry with
                OpenFiles =
                    { registry.OpenFiles with
                        Entries =
                            OpenFileEntries.add
                                id
                                { liveEntry id registry with
                                    Descriptors = count
                                }
                                registry.OpenFiles.Entries
                    }
            }
