namespace WoofWare.PosixKernel

open System.Collections.Immutable

/// What `read(2)` moved, for a request this kernel could answer.
[<RequireQualifiedAccess ; NoComparison>]
type ReadAnswer =
    /// The client stores `bytes` at the start of the process's buffer, and the
    /// process's call returns `CopyOutBytes.count bytes`. The bytes of a read
    /// of a regular file or of `/dev/urandom` are built only when the client
    /// fetches them, so the client can learn the count first.
    ///
    /// Empty means that the call moved nothing and **did not touch the buffer
    /// at all**. That is measured rather than incidental: `read(f, NULL, 5)` at
    /// end-of-file is 0 on both platforms, not EFAULT. A client that
    /// dereferenced the buffer before checking for empty would turn that
    /// answer into a fault.
    ///
    /// A read of `/dev/urandom` takes its bytes from the kernel's entropy
    /// pool, and is empty only for a count of 0. The system that comes back
    /// with this answer has already moved its pool past them.
    | Completed of bytes : CopyOutBytes
    /// The process's call returns -1, and the client sets the calling thread's errno
    /// to `error`. The file offset does not move.
    | Failed of error : UnixError

/// Why this kernel will not answer a `read`.
[<RequireQualifiedAccess>]
type internal ReadRefusal =
    /// The buffer has no answer at the step the read reached.
    | Buffer of BufferRefusal
    /// A socket in `phase`, which has a datagram peer or a refused
    /// connection's error: what a read does there is not modelled.
    | UnmodelledSocketPhase of socket : SocketId * domain : SocketDomain * kind : SocketKind * phase : SocketPhase
    /// A read asleep on a connected socket, which finds nothing to answer
    /// when it is finished (something woke it, and another read took what
    /// there was), through a description that has become non-blocking while
    /// it slept. Whether it then answers `EAGAIN` or sleeps on is unmeasured:
    /// by their source, Linux decides whether a socket call may sleep once,
    /// as it is made, and Darwin looks at the socket's flag again.
    | ConnectionBecameNonBlocking of socket : SocketId
    /// A read that would copy bytes from a connected socket into a buffer that
    /// is not mapped. What the kernel does with the bytes it could not copy
    /// is not measured.
    | ConnectionFault of socket : SocketId
    /// A blocking read of a Unix-domain datagram socket, which holds nothing,
    /// since this kernel delivers no datagram to one; a real one sleeps
    /// until a datagram arrives.
    | UnixDomainDatagramSleep of socket : SocketId
    /// A receive asleep on a UDP socket, which finds nothing to answer when
    /// it is finished (something woke it, and another receive took what there
    /// was), through a description that has become non-blocking while it
    /// slept. Whether it then answers `EAGAIN` or sleeps on is unmeasured, as
    /// `ConnectionBecameNonBlocking`'s is.
    | DatagramBecameNonBlocking of socket : SocketId
    /// A Darwin read that would copy a datagram from the UDP socket into a
    /// buffer that is not mapped. Darwin answers `EFAULT` and leaves the
    /// datagram's bytes queued without its source address, a state this
    /// kernel does not model.
    | DatagramFault of socket : SocketId
    /// A directory this description has read part of the way through, on a
    /// filesystem whose position there this kernel cannot bound, and a count
    /// for which the answer depends on that position. On Linux that is EINVAL
    /// if position + count passes `INT64_MAX`; on Darwin, 0 if the position is
    /// `INT64_MAX`; EISDIR otherwise.
    | ScannedDirectoryPosition of inode : InodeNumber * fileSystem : EmulatedFileSystemType
    /// The descriptor is a directory on Darwin's devfs, where `read(2)`
    /// returns bytes rather than EISDIR (measured), which this kernel does not
    /// model.
    | DevfsDirectory of inode : InodeNumber
    /// A read asleep on a pipe or a socket has an answer, and the library
    /// will not say whether that or a signal ends it.
    | Interruption of SyscallInterruptionRefusal
    /// The read would store bytes in an iovec and then reach one that is not
    /// mapped.
    | PartialFault

[<RequireQualifiedAccess>]
module internal ReadRefusal =
    /// What this kernel knows about why it cannot answer. The client supplies
    /// its own half — which entry point, which descriptor, and which of its own
    /// callers could have reached this.
    let describe (refusal : ReadRefusal) : string =
        match refusal with
        | ReadRefusal.Buffer refusal -> BufferRefusal.describe refusal
        | ReadRefusal.UnmodelledSocketPhase (socket, domain, kind, phase) ->
            $"the descriptor is socket %O{socket} (%O{domain}, %O{kind}), in phase %A{phase}. This kernel answers `read(2)` on a socket with no peer and on a connected stream socket, but models no datagram delivery, nor what a read reports of a refused connection's error, so it has no answer for a socket that has a datagram peer or such an error."
        | ReadRefusal.ConnectionBecameNonBlocking socket ->
            $"the read was asleep on socket %O{socket}, a connected stream socket, and was woken to find nothing to read, through a description that has become non-blocking while it slept. Whether the kernel then answers EAGAIN or sleeps again is unmeasured: Linux decides whether a socket call may sleep once, as it is made, and Darwin looks at the socket's flag again, by their source."
        | ReadRefusal.ConnectionFault socket ->
            $"the descriptor is socket %O{socket}, a connected stream socket with bytes to read, and the buffer is not mapped. The copy would fault, and whether the kernel then answers EFAULT, and whether it keeps the bytes it could not copy, has not been measured."
        | ReadRefusal.UnixDomainDatagramSleep socket ->
            $"the descriptor is socket %O{socket}, a Unix-domain datagram socket, which holds no datagram, and the read is a blocking one. Such a read sleeps until a datagram arrives, and this kernel delivers no datagram to a Unix-domain socket."
        | ReadRefusal.DatagramBecameNonBlocking socket ->
            $"the receive was asleep on socket %O{socket}, a UDP socket, and was woken to find nothing to receive, through a description that has become non-blocking while it slept. Whether the kernel then answers EAGAIN or sleeps again is unmeasured."
        | ReadRefusal.DatagramFault socket ->
            $"the descriptor is socket %O{socket}, a UDP socket holding a datagram, and the buffer is not mapped. Measured, Darwin answers EFAULT and leaves the datagram's bytes queued with its source address and control record removed, which this kernel does not model."
        | ReadRefusal.ScannedDirectoryPosition (inode, fileSystem) ->
            $"the descriptor is directory %O{inode} on %O{fileSystem}, which this description has read part of the way through. Ahead of a directory's EISDIR, Linux answers EINVAL when position + count passes INT64_MAX and Darwin answers 0 when the position is INT64_MAX, and the position after a partial scan is %O{fileSystem}'s own cookie (on an NFS mount, whatever the server chose, up to INT64_MAX), which is not a number this kernel's position corresponds to. So whether this read is EISDIR or the position's answer is unknown here."
        | ReadRefusal.DevfsDirectory inode ->
            $"the descriptor is directory %O{inode} on Darwin's devfs, where read(2) returns bytes rather than EISDIR (measured on Darwin 27.0), which this kernel does not model."
        | ReadRefusal.Interruption refusal ->
            $"the read was asleep on a pipe or a socket: %s{SyscallInterruptionRefusal.describe refusal}"
        | ReadRefusal.PartialFault ->
            "the read would store bytes in an iovec and then reach one that is not mapped. A real kernel has stored those bytes by the time it answers, whatever it answers, and this kernel has no way to report them."

    let ofTransfer (refusal : TransferRefusal) : ReadRefusal =
        match refusal with
        | TransferRefusal.Buffer refusal -> ReadRefusal.Buffer refusal
        | TransferRefusal.PartialFault -> ReadRefusal.PartialFault

    /// Which exception a public entry point raises this refusal as.
    let kind (refusal : ReadRefusal) : RefusalKind =
        match refusal with
        | ReadRefusal.Buffer refusal -> BufferRefusal.kind refusal
        | ReadRefusal.UnmodelledSocketPhase _ -> RefusalKind.Unmodelled
        | ReadRefusal.ConnectionBecameNonBlocking _ -> RefusalKind.Unmodelled
        | ReadRefusal.ConnectionFault _ -> RefusalKind.Unmodelled
        | ReadRefusal.UnixDomainDatagramSleep _ -> RefusalKind.Unmodelled
        | ReadRefusal.DatagramBecameNonBlocking _ -> RefusalKind.Unmodelled
        | ReadRefusal.DatagramFault _ -> RefusalKind.Unmodelled
        | ReadRefusal.ScannedDirectoryPosition _ -> RefusalKind.Unmodelled
        | ReadRefusal.DevfsDirectory _ -> RefusalKind.Unmodelled
        | ReadRefusal.Interruption inner -> SyscallInterruptionRefusal.kind inner
        | ReadRefusal.PartialFault -> RefusalKind.Unmodelled

/// Why this kernel will not answer a `pread`.
///
/// `ReadRefusal` without its cases for sockets, pipes and directories partway
/// through a scan, rather than the same type: `pread` answers ESPIPE for the
/// first two and reads a directory at the offset it is given, so a shared type
/// would hand every client arms it could not reach.
[<RequireQualifiedAccess>]
type internal PReadRefusal =
    /// The buffer has no answer at the step the read reached.
    | Buffer of BufferRefusal
    /// The descriptor is a directory on Darwin's devfs, where `read(2)`
    /// returns bytes rather than EISDIR (measured), and `pread(2)` has not
    /// been measured.
    | DevfsDirectory of inode : InodeNumber
    /// The read would fill some of its iovecs, then reach one that is not
    /// mapped.
    | PartialFault

[<RequireQualifiedAccess>]
module internal PReadRefusal =
    /// What this kernel knows about why it cannot answer. The client supplies
    /// its own half.
    let describe (refusal : PReadRefusal) : string =
        match refusal with
        | PReadRefusal.Buffer refusal -> BufferRefusal.describe refusal
        | PReadRefusal.DevfsDirectory inode ->
            $"the descriptor is directory %O{inode} on Darwin's devfs, where read(2) returns bytes rather than EISDIR (measured on Darwin 27.0), and pread(2) has not been measured."
        | PReadRefusal.PartialFault ->
            "the read would fill some of its iovecs and then reach one that is not mapped. Linux answers the bytes it stored before the fault, and Darwin EFAULT having stored them; this kernel models neither."

    let ofTransfer (refusal : TransferRefusal) : PReadRefusal =
        match refusal with
        | TransferRefusal.Buffer refusal -> PReadRefusal.Buffer refusal
        | TransferRefusal.PartialFault -> PReadRefusal.PartialFault

    /// Which exception a public entry point raises this refusal as.
    let kind (refusal : PReadRefusal) : RefusalKind =
        match refusal with
        | PReadRefusal.Buffer refusal -> BufferRefusal.kind refusal
        | PReadRefusal.DevfsDirectory _ -> RefusalKind.Unmodelled
        | PReadRefusal.PartialFault -> RefusalKind.Unmodelled

/// What became of a `read(2)` this kernel could answer, where "answer" may be
/// "the calling thread sleeps".
[<RequireQualifiedAccess>]
type ReadOutcome =
    /// The entry point returned.
    | Answered of ReadAnswer
    /// The call did not return. It is a blocking read of one of these:
    /// a pipe that holds nothing while a write end is open; a connected socket
    /// with nothing to answer; a UDP socket that holds no datagram and no
    /// error; or an inotify instance that holds no record. The calling thread
    /// is asleep in the call. Nothing wakes it by itself: the client calls
    /// `UnixWait.wake`, and once that has woken the thread, the client finishes
    /// the call with `UnixReadWrite.finishRead` or `UnixWait.finish` (see
    /// "What every client does" in the README).
    | WouldBlock of WakeCondition
    /// The call was asleep, and a signal interrupted it. The thread is no longer
    /// parked, and owes a return to user mode (`UnixSignal.onReturnToUser`),
    /// which it makes before any other call: that return says whether the
    /// `read` fails with `EINTR` or restarts.
    ///
    /// Only `finishRead` answers this.
    | Interrupted

/// What a `recvfrom(2)` did, for a request this kernel could answer. This
/// library has written nothing to the process's memory: the client stores what
/// the answer says (see "What every client does" in the README).
[<RequireQualifiedAccess ; NoComparison>]
type RecvFromAnswer =
    /// The process's call returns `returned`. The client stores `bytes` at the
    /// start of the process's buffer, and stores what `source` says in the
    /// source's buffer and its length cell. `returned` is the count of `bytes`,
    /// except under Linux's `MSG_TRUNC`, where it is the datagram's whole
    /// length however little of it the buffer took.
    ///
    /// As for `ReadAnswer.Completed`, no bytes means the call did not touch the
    /// buffer.
    | Received of bytes : ImmutableArray<byte> * returned : int64 * source : PeerAddressCopy
    /// The process's call returns -1, the client sets the calling thread's errno to
    /// `error`, and the client stores nothing.
    | Failed of error : UnixError
    /// The process's call returns -1, and the client sets the calling thread's errno
    /// to `error`. The call had nevertheless received a datagram (and taken
    /// it, unless it peeked), so the client stores `bytes` at the start of the
    /// process's buffer, and stores `lengthOverwritten`, if there is one, in
    /// the source's length cell. Only Linux answers this: it reads and writes
    /// the source's length cell and buffer after it has copied the datagram,
    /// and the call fails if it cannot.
    | FailedAfterReceiving of error : UnixError * bytes : ImmutableArray<byte> * lengthOverwritten : uint32 option

/// What became of a `recvfrom(2)` this kernel could answer, where "answer"
/// may be "the calling thread sleeps".
[<RequireQualifiedAccess ; NoComparison>]
type RecvFromOutcome =
    /// The entry point returned.
    | Answered of RecvFromAnswer
    /// The call did not return: it is a blocking `recvfrom` of a socket that
    /// holds no datagram and no error. The calling thread is asleep in the
    /// call. Nothing wakes it by itself: the client calls `UnixWait.wake`, and
    /// once that has woken the thread, the client finishes the call with
    /// `UnixReadWrite.finishRecvFrom` or `UnixWait.finish` (see "What every
    /// client does" in the README).
    | WouldBlock of WakeCondition
    /// The call was asleep, and a signal interrupted it. The thread is no
    /// longer parked, and owes a return to user mode
    /// (`UnixSignal.onReturnToUser`), which says whether the call fails with
    /// `EINTR` or restarts. Only `finishRecvFrom` answers this.
    | Interrupted

/// What a `recvmsg(2)` that received writes to its `struct msghdr`, and to the
/// name it holds. Where they overlap, the store that the kernel makes last wins.
/// Darwin stores the bytes of the name and the control message, and then the
/// header, every field of it: so the client stores the bytes of `Name`, then
/// `Control`, then `Restored`, then what is left.
/// Linux stores `Control`, then `Name`, in the order that
/// `PeerAddressCopy.Written` gives, and then what is left.
[<NoComparison>]
type MessageHeaderWrite<'Address> =
    {
        /// `PeerAddressCopy.Written` stores its bytes at the `msg_name` that the
        /// call read, and its length in `msg_namelen`.
        /// `PeerAddressCopy.NotRequested` stores neither.
        Name : PeerAddressCopy
        /// The header that a Darwin call read, which it writes back whole, so
        /// that a field changed since is put back: the client stores each of
        /// these fields where it lies. Darwin puts back the structure's padding
        /// as well, which this does not say. `None` on Linux, which writes only
        /// what the other fields say.
        Restored : MessageHeader<'Address> option
        /// What the client stores at the start of the control buffer that the
        /// call read (`msg_control`): the control message of a datagram received
        /// with `IP_PKTINFO` on, cut to the buffer's length, or nothing. Linux
        /// stores it before `Name`, and Darwin before `Restored`.
        Control : ImmutableArray<byte>
        /// What `msg_controllen` is written, which can be more than `Control` holds:
        /// Linux counts padding that it does not store. `None` where it is not
        /// written: Darwin leaves it for a NULL control buffer.
        ControlLength : uint64 option
        /// `msg_flags`, raw in the flavour's numbering.
        Flags : int
    }

/// What a `recvmsg(2)` did, for a request this kernel could answer. This
/// library has written nothing to the process's memory: the client stores what
/// the answer says (see "What every client does" in the README).
///
/// Where a case holds `vectors`, it holds one array for each iovec, in order,
/// which the client stores at the start of that iovec; an iovec the bytes did
/// not reach has an empty one. A client that resumed the call from
/// `PausedRecvMsgNameLength` has stored them already.
[<RequireQualifiedAccess ; NoComparison>]
type RecvMsgAnswer<'Address> =
    /// The process's call returns `returned`: the count of the bytes in
    /// `vectors`, except under Linux's `MSG_TRUNC`, where it is the datagram's
    /// whole length however little of it the iovecs took.
    | Received of
        vectors : ImmutableArray<ImmutableArray<byte>> *
        returned : int64 *
        header : MessageHeaderWrite<'Address>
    /// The process's call returns -1, the client sets the calling thread's errno to
    /// `error`, and the client stores nothing.
    | Failed of error : UnixError
    /// The process's call returns -1, and the client sets the calling thread's errno
    /// to `error`. The call had nevertheless received (and taken what it
    /// received, unless it peeked), so the client stores `vectors`, then
    /// `control` as `MessageHeaderWrite.Control`, and then `lengthOverwritten`, if
    /// there is one, in `msg_namelen`. Only Linux answers this, for a name it
    /// cannot write.
    | FailedAfterReceiving of
        error : UnixError *
        vectors : ImmutableArray<ImmutableArray<byte>> *
        control : ImmutableArray<byte> *
        lengthOverwritten : uint32 option

/// What became of a `recvmsg(2)` this kernel could answer, where "answer" may
/// be "the calling thread sleeps".
[<RequireQualifiedAccess ; NoComparison>]
type RecvMsgOutcome<'Address> =
    /// The entry point returned.
    | Answered of RecvMsgAnswer<'Address>
    /// The call did not return: it is a blocking `recvmsg` of a socket with
    /// nothing to answer. The calling thread is asleep in the call. Nothing
    /// wakes it by itself: the client calls `UnixWait.wake`, and once that has
    /// woken the thread, the client finishes the call with
    /// `UnixReadWrite.finishRecvMsg` or `UnixWait.finish` (see "What every
    /// client does" in the README).
    | WouldBlock of WakeCondition
    /// The call was asleep, and a signal interrupted it. The thread is no
    /// longer parked, and owes a return to user mode
    /// (`UnixSignal.onReturnToUser`), which says whether the call fails with
    /// `EINTR` or restarts. Only `finishRecvMsg` answers this.
    | Interrupted

/// What `write(2)` did, for a request this kernel could answer.
[<RequireQualifiedAccess>]
type WriteAnswer =
    /// How many bytes moved, which the entry point returns: every one asked
    /// for, unless that was more than the platform moves in one call (see
    /// `TransferCountLimit` and `PausedWrite.copyRange`), or the write was a
    /// non-blocking one into a pipe with room for only some of them, or a
    /// blocking one into a pipe that a signal or (on Linux) the reader leaving
    /// ended after some of it had gone in, or one to a connected socket that
    /// took only some: a non-blocking one, or a blocking one that a signal or
    /// (on Linux) a reset or the shutdown of its send side ended. Nothing else
    /// makes a write short here: this kernel's filesystem cannot run out of
    /// space, and a pipe the client drains has room for the whole of a
    /// blocking write.
    | Completed of written : int64
    /// The process's call returns -1, and the client sets the calling thread's errno
    /// to `error`.
    | Failed of error : UnixError

/// Where the bytes a `write` or `send` copies go, as the call decided before
/// it read them: `UnixReadWrite.tryApplyWrite` puts every one of them there,
/// and the call returns their count.
[<RequireQualifiedAccess>]
type internal WriteInto =
    /// The file `inode`, from `offset`, the offset of the description the
    /// descriptor `fd` names, which moves past them; the change is reported
    /// under `through`, the name that description was opened through.
    | File of fd : int * inode : InodeNumber * offset : int64 * through : ReachedThrough
    /// The character device `inode`, which takes every byte and keeps none;
    /// the write is reported under `through`, the name the description was
    /// opened through.
    | Device of inode : InodeNumber * through : ReachedThrough
    /// The pipe `pipe`.
    | Pipe of pipe : PipeId
    /// `connectionEnd` of `connection`.
    | Connection of connection : ConnectionId * connectionEnd : ConnectionEnd
    /// A datagram from the UDP socket `sender` to `destination`, its peer.
    | Datagram of sender : SocketId * destination : Ipv4Endpoint

/// Where a blocking `write` or `send` with room for only the first of its
/// bytes puts those, as the call decided before it read them:
/// `UnixReadWrite.applyWriteThenSleep` puts them there, and the call sleeps
/// for the rest, holding `buffer`, the caller's storage the bytes come from.
[<RequireQualifiedAccess>]
type internal WriteIntoThenSleep<'Address> =
    /// The pipe `pipe`, through its write end's description `writer`, which
    /// the descriptor `fd` names.
    | Pipe of pipe : PipeId * writer : OpenFileDescriptionId * fd : int * buffer : TransferBuffer<'Address>
    /// `connectionEnd` of `connection`, by `call`, through the description
    /// `writer`, which the descriptor `fd` names.
    | Connection of
        connection : ConnectionId *
        connectionEnd : ConnectionEnd *
        call : TcpSendCall *
        writer : OpenFileDescriptionId *
        fd : int *
        buffer : TransferBuffer<'Address>

/// The woken `write` or `send` a thread is asleep in, and what it writes into,
/// as `UnixReadWrite.tryAdmitFinishWrite` found them:
/// `UnixReadWrite.tryApplyResumedWrite` puts the next of its bytes in.
[<RequireQualifiedAccess>]
type internal WriteResumed<'Address> =
    /// `parked`, into the pipe `pipe`, through its write end's description
    /// `writer`, which the descriptor `fd` names.
    | Pipe of pipe : PipeId * writer : OpenFileDescriptionId * fd : int * parked : ParkedPipeWrite<'Address>
    /// `parked`, into `connectionEnd` of `connection`, which the socket
    /// `socket` is, through the description `writer`, which the descriptor
    /// `fd` names.
    | Connection of
        socket : SocketId *
        connection : ConnectionId *
        connectionEnd : ConnectionEnd *
        writer : OpenFileDescriptionId *
        fd : int *
        parked : ParkedConnectionWrite<'Address>

[<RequireQualifiedAccess>]
module internal WriteResumed =
    /// The buffer the woken call slept holding.
    let buffer (resumed : WriteResumed<'Address>) : TransferBuffer<'Address> =
        match resumed with
        | WriteResumed.Pipe (_, _, _, parked) -> parked.Buffer
        | WriteResumed.Connection (_, _, _, _, _, parked) -> parked.Buffer

/// Where the bytes a `pwrite` copies go, as the call decided before it read
/// them: `UnixReadWrite.tryApplyPWrite` puts every one of them there.
[<RequireQualifiedAccess>]
type internal PWriteInto =
    /// The file `inode`, from the call's offset; the change is reported
    /// under `through`, the name its description was opened through.
    | File of inode : InodeNumber * through : ReachedThrough
    /// The character device `inode`, which takes every byte and keeps none;
    /// the write is reported under `through`, the name its description was
    /// opened through.
    | Device of inode : InodeNumber * through : ReachedThrough

/// Whether a `write` reaches the point at which it reads the caller's buffer,
/// as `UnixReadWrite.tryAdmitWrite` answers it: the step before the copy that
/// `UnixReadWrite.write` turns into a `CallProgress`.
[<RequireQualifiedAccess>]
type internal WriteAdmission<'Address> =
    /// Answered without the buffer being read at all — a bad descriptor, an
    /// object with no write operation, a faulting address, the zero-length
    /// no-op, or a non-blocking write into a pipe with no room.
    | Answered of answer : WriteAnswer
    /// The copy is reached: extract exactly `count` bytes and pass them to
    /// `UnixReadWrite.tryApplyWrite` with `into`. That is the count asked for,
    /// or one call's worth of it if it was more (see `TransferCountLimit`), so
    /// it is never more than `Int32.MaxValue`; or, for a non-blocking write
    /// into a pipe or to a connected socket with room for only part of it,
    /// the part it takes, which is all the write then answers.
    | Transfer of count : int * into : WriteInto
    /// A blocking write of `total` bytes into a pipe, or to a connected
    /// socket, with room for part of it: extract the first `count` of them,
    /// which the object takes now, and pass them to
    /// `UnixReadWrite.applyWriteThenSleep` with `into`, which puts them in and
    /// sleeps for the rest. The rest is read from the caller's buffer only as
    /// room appears, as a real kernel copies it.
    | TransferThenSleep of count : int * total : int * into : WriteIntoThenSleep<'Address>

/// Whether a blocking `write` into a pipe or to a connected socket, asleep
/// because it had no room for the rest of it, reaches the point at which it
/// reads more of the caller's buffer, as `UnixReadWrite.tryAdmitFinishWrite`
/// answers it: the step before the copy that `UnixReadWrite.finishWrite` turns
/// into a `CallProgress`.
[<RequireQualifiedAccess>]
type internal WriteResumption<'Address> =
    /// Answered without the buffer being read: what the call returns.
    | Answered of answer : WriteAnswer
    /// There is room: extract the `count` bytes of the caller's buffer that
    /// start `offset` bytes in, and pass them to
    /// `UnixReadWrite.tryApplyResumedWrite` with `into`.
    /// The bytes before `offset` are in the pipe or the connection already.
    | Transfer of offset : int * count : int * into : WriteResumed<'Address>

/// What a write that answers `EPIPE` and raises `SIGPIPE` was writing to, as
/// the message of an exception from this library's write functions names it.
[<RequireQualifiedAccess>]
type internal BrokenWriteTarget =
    /// The write end of a pipe with no reader.
    | Pipe of pipe : PipeId
    /// A Linux stream socket with no peer.
    | Socket of socket : SocketId
    /// A connected stream socket whose connection was reset, or whose peer had
    /// closed when the write that reset it was made.
    | Connection of socket : SocketId

[<RequireQualifiedAccess>]
module internal BrokenWriteTarget =
    /// The descriptor's object, for a message: "the write end of pipe ...".
    let describe (target : BrokenWriteTarget) : string =
        match target with
        | BrokenWriteTarget.Pipe pipe -> $"the write end of pipe %O{pipe}, which has no reader"
        | BrokenWriteTarget.Socket socket -> $"socket %O{socket}, a stream socket with no peer"
        | BrokenWriteTarget.Connection socket -> $"socket %O{socket}, a stream socket whose connection was reset"

/// Why this kernel will not answer a `write`.
[<RequireQualifiedAccess>]
type internal WriteRefusal =
    /// The buffer has no answer at the step the write reached.
    | Buffer of BufferRefusal
    /// A socket in `phase`, which has a datagram peer or a refused
    /// connection's error: what a write does there is not modelled.
    | UnmodelledSocketPhase of socket : SocketId * domain : SocketDomain * kind : SocketKind * phase : SocketPhase
    /// A write asleep on a connected socket, which finds no room when it is
    /// finished, through a description that has become non-blocking while it
    /// slept: woken to find another write took the room, or having filled the
    /// room it was woken into with more of it left. Whether it then answers
    /// (`EAGAIN`, or the count it has written) or sleeps on is unmeasured:
    /// by their source, Linux decides whether a socket call may sleep once,
    /// as it is made, and Darwin looks at the socket's flag again.
    | ConnectionBecameNonBlocking of socket : SocketId
    /// A write that would copy bytes into a connected socket from a buffer
    /// that is not mapped. What the kernel does then is not measured.
    | ConnectionFault of socket : SocketId
    /// A Unix-domain datagram socket with no peer, on Linux, where the answer
    /// depends on the size of the socket's send buffer, which is not modelled:
    /// `EMSGSIZE` for more bytes than the buffer holds less 32, and `ENOTCONN`
    /// otherwise.
    | SendBuffer of socket : SocketId
    /// An IPv6 datagram socket with no peer and no port, on Linux, which a write
    /// binds to an ephemeral port before it fails: this kernel binds only IPv4
    /// sockets, so it cannot record the binding.
    | Inet6Binding of socket : SocketId
    /// The write would leave the file longer than this kernel can represent.
    | ExceedsRepresentableLength of inode : InodeNumber * offset : int64 * count : int
    /// A datagram whose delivery this kernel does not model.
    | Delivery of DeliveryRefusal
    /// A write asleep in a pipe or on a connected socket has an answer, and
    /// the library will not say whether that or a signal ends it.
    | Interruption of SyscallInterruptionRefusal
    /// A write into a pipe with no reader, or a Linux stream socket with no
    /// peer, which answers `EPIPE` and raises `SIGPIPE`, when which thread would
    /// receive the signal is not modelled.
    | SignalReceiver of target : BrokenWriteTarget * refusal : SignalReceiverRefusal
    /// A write into a pipe with no reader, or a Linux stream socket with no
    /// peer, which raises `SIGPIPE`, by process ID 1. An init process ignores,
    /// from inside its own PID namespace, every signal it has not installed a
    /// handler for, and this library does not model that.
    | InitProcess of target : BrokenWriteTarget
    /// A write into a pipe with no reader, or a Linux stream socket with no
    /// peer, which raises `SIGPIPE` at its default, which ends the process,
    /// and the process's end is refused.
    | ProcessEnd of target : BrokenWriteTarget * refusal : ProcessEndRefusal
    /// The write would take bytes from an iovec and then reach one that is not
    /// mapped.
    | PartialFault

[<RequireQualifiedAccess>]
module internal WriteRefusal =
    // Its own function because `write` and `pwrite` reach the same limit from
    // different offsets and must say the same thing about it.
    let internal describeExceedsRepresentableLength (inode : InodeNumber) (offset : int64) (count : int) : string =
        $"writing %d{count} bytes at offset %d{offset} of inode %O{inode} would leave the file longer than the %d{VirtualFileSystem.maxFileLength} bytes this kernel can represent. A real filesystem answers this without difficulty -- measured on ext4 and APFS alike, a one-byte write at offset 2^40 succeeds and leaves a sparse 1 TB file -- so this is a limit of the model, and refusing beats reporting an errno no kernel would have produced."

    /// What this kernel knows about why it cannot complete a write. The client
    /// supplies its own half — which entry point, which descriptor, and what it
    /// would have to build or configure to lift the refusal.
    let describe (refusal : WriteRefusal) : string =
        match refusal with
        | WriteRefusal.Buffer refusal -> BufferRefusal.describe refusal
        | WriteRefusal.UnmodelledSocketPhase (socket, domain, kind, phase) ->
            $"the descriptor is socket %O{socket} (%O{domain}, %O{kind}), in phase %A{phase}. This kernel answers `write(2)` on a socket with no peer and on a connected stream socket, but models no datagram delivery, nor what a write reports of a refused connection's error, so it has no answer for a socket that has a datagram peer or such an error."
        | WriteRefusal.ConnectionBecameNonBlocking socket ->
            $"the write was asleep on socket %O{socket}, a connected stream socket, and finds no room for the rest of it, through a description that has become non-blocking while it slept. Whether the kernel then answers (EAGAIN, or the count it has written) or sleeps again is unmeasured: Linux decides whether a socket call may sleep once, as it is made, and Darwin looks at the socket's flag again, by their source."
        | WriteRefusal.ConnectionFault socket ->
            $"the descriptor is socket %O{socket}, a connected stream socket with room for the write, and the buffer is not mapped. The copy would fault, and what the kernel answers then, and what it keeps of the write, has not been measured."
        | WriteRefusal.Inet6Binding socket ->
            $"the descriptor is socket %O{socket}, an unbound IPv6 datagram socket with no peer. Linux binds it to an ephemeral port before it answers the write, and this kernel binds only IPv4 sockets, so it cannot record that binding."
        | WriteRefusal.SendBuffer socket ->
            $"the descriptor is socket %O{socket}, a Unix-domain datagram socket with no peer. Linux answers EMSGSIZE for a write larger than the socket's send buffer less 32 bytes, ahead of the ENOTCONN it gives otherwise, and the send buffer's size (SO_SNDBUF, and before that the net.core.wmem_default sysctl) is not modelled."
        | WriteRefusal.ExceedsRepresentableLength (inode, offset, count) ->
            describeExceedsRepresentableLength inode offset count
        | WriteRefusal.Delivery refusal -> DeliveryRefusal.describe refusal
        | WriteRefusal.Interruption refusal ->
            $"the write was asleep in a pipe or on a connected socket: %s{SyscallInterruptionRefusal.describe refusal}"
        | WriteRefusal.InitProcess target ->
            $"the descriptor is %s{BrokenWriteTarget.describe target}, so the write raises SIGPIPE; but the process is process ID 1, and what an init process does with a signal it has no handler for is not modelled."
        | WriteRefusal.SignalReceiver (target, refusal) ->
            $"the descriptor is %s{BrokenWriteTarget.describe target}, so the write answers EPIPE and raises SIGPIPE; but which thread would take that signal is not modelled: %s{SignalReceiverRefusal.describe refusal}"
        | WriteRefusal.ProcessEnd (target, refusal) ->
            $"the descriptor is %s{BrokenWriteTarget.describe target}, so the write raises SIGPIPE, whose default ends the process; %s{ProcessEndRefusal.describe refusal}"
        | WriteRefusal.PartialFault ->
            "the write would take bytes from an iovec and then reach one that is not mapped, and what the object keeps of those bytes is not modelled."

    let ofTransfer (refusal : TransferRefusal) : WriteRefusal =
        match refusal with
        | TransferRefusal.Buffer refusal -> WriteRefusal.Buffer refusal
        | TransferRefusal.PartialFault -> WriteRefusal.PartialFault

    /// Which exception a public entry point raises this refusal as.
    let kind (refusal : WriteRefusal) : RefusalKind =
        match refusal with
        | WriteRefusal.Buffer refusal -> BufferRefusal.kind refusal
        | WriteRefusal.UnmodelledSocketPhase _ -> RefusalKind.Unmodelled
        | WriteRefusal.ConnectionBecameNonBlocking _ -> RefusalKind.Unmodelled
        | WriteRefusal.ConnectionFault _ -> RefusalKind.Unmodelled
        | WriteRefusal.SendBuffer _ -> RefusalKind.Unmodelled
        | WriteRefusal.Inet6Binding _ -> RefusalKind.Unmodelled
        | WriteRefusal.ExceedsRepresentableLength _ -> RefusalKind.Unmodelled
        | WriteRefusal.Delivery _ -> RefusalKind.Unmodelled
        | WriteRefusal.Interruption inner -> SyscallInterruptionRefusal.kind inner
        | WriteRefusal.SignalReceiver (_, inner) -> SignalReceiverRefusal.kind inner
        | WriteRefusal.InitProcess _ -> RefusalKind.Unmodelled
        | WriteRefusal.ProcessEnd (_, inner) -> ProcessEndRefusal.kind inner
        | WriteRefusal.PartialFault -> RefusalKind.Unmodelled

/// Why this kernel will not answer a `recv(2)`.
///
/// Its own type rather than `ReadRefusal`: `recv` decodes a flag word and
/// reaches only sockets, so a shared type would hand `read`'s clients arms they
/// could not reach. A `recv` that sleeps is finished by
/// `UnixReadWrite.finishRead`, whose refusals are `ReadRefusal`'s. A
/// `recvfrom(2)`'s refusals are these too.
[<RequireQualifiedAccess>]
type internal ReceiveRefusal =
    /// The buffer has no answer at the step the call reached: the data
    /// buffer, the source's buffer, or its length cell.
    | Buffer of BufferRefusal
    /// The flag word holds `flags`, which this kernel does not model for the
    /// call: it models `MSG_PEEK`, `MSG_DONTWAIT` and `MSG_NOSIGNAL`, on
    /// `recvfrom(2)` and `recvmsg(2)` `MSG_TRUNC`, and on a Linux `recvmsg(2)`
    /// `MSG_ERRQUEUE`.
    | UnmodelledFlags of flags : MessageFlag list
    /// A count above `INT_MAX`, which no measurement has passed to `recv(2)`.
    | UnmeasuredCount of count : uint64
    /// A socket that is not an end of a connection: what `recv(2)` answers
    /// there is not measured.
    | UnmodelledSocketPhase of socket : SocketId * domain : SocketDomain * kind : SocketKind * phase : SocketPhase
    /// As `ReadRefusal.ConnectionFault`.
    | ConnectionFault of socket : SocketId
    /// As `ReadRefusal.DatagramFault`.
    | DatagramFault of socket : SocketId
    /// A Darwin `recvmsg` of a datagram received with `IP_PKTINFO` on has a
    /// control buffer that faults. Real Darwin fails, having taken the datagram
    /// unless the call peeked.
    | ControlFault
    /// As `ReadRefusal.DatagramBecameNonBlocking`, for a `recvfrom(2)`.
    | DatagramBecameNonBlocking of socket : SocketId
    /// As `ReadRefusal.Interruption`, for a `recvfrom(2)`.
    | Interruption of SyscallInterruptionRefusal
    /// A `recvfrom(2)` of a socket that is not an IPv4 UDP one, whose
    /// answers are not measured.
    | UnmodelledReceiveFrom of socket : SocketId * domain : SocketDomain * kind : SocketKind
    /// A Darwin `recvfrom(2)` whose copy of the source faulted, which writes
    /// back the length the cell held, `length`: more than the `int` a
    /// `PeerAddressCopy` reports a length in.
    | UnrepresentableLength of length : uint32
    /// The `struct msghdr` of a `recvmsg(2)` has no answer at its copy.
    | MessageBuffer of BufferRefusal
    /// The iovec array of a `recvmsg(2)` has no answer at its copy.
    | VectorArrayBuffer of BufferRefusal
    /// The name, or the control buffer, of a `recvmsg(2)` has no answer.
    | HeaderBuffer of BufferRefusal
    /// A Darwin `struct msghdr` whose field `field` holds `value`, wider than
    /// the field, which no Darwin header can hold.
    | HeaderFieldWidth of field : string * value : uint64
    /// A `recvmsg(2)` on a socket that is neither an IPv4 UDP one nor an IPv4
    /// stream socket that is an end of a connection, whose answers are not
    /// modelled.
    | UnmodelledReceiveMessage of socket : SocketId * domain : SocketDomain * kind : SocketKind
    /// As `ReadRefusal.PartialFault`, for a `recvmsg(2)`.
    | PartialFault
    /// As `ReadRefusal.ConnectionBecameNonBlocking`, for a `recvmsg(2)`.
    | ConnectionBecameNonBlocking of socket : SocketId

[<RequireQualifiedAccess>]
module internal ReceiveRefusal =
    /// What this kernel knows about why it cannot answer. The client supplies
    /// its own half: which entry point, and which of its own callers could
    /// have reached this.
    let describe (refusal : ReceiveRefusal) : string =
        match refusal with
        | ReceiveRefusal.Buffer refusal -> BufferRefusal.describe refusal
        | ReceiveRefusal.UnmodelledFlags flags ->
            let named = flags |> List.map MessageFlag.describe |> String.concat ", "
            $"the flag word holds %s{named}, which this kernel does not model for the call: it models MSG_PEEK, MSG_DONTWAIT and MSG_NOSIGNAL, on recvfrom(2) MSG_TRUNC, which recvmsg(2) takes too except from a Linux connection, and on a Linux recvmsg(2) MSG_ERRQUEUE, with or without any of those."
        | ReceiveRefusal.MessageBuffer refusal -> $"its struct msghdr: %s{BufferRefusal.describe refusal}"
        | ReceiveRefusal.VectorArrayBuffer refusal -> $"its iovec array: %s{BufferRefusal.describe refusal}"
        | ReceiveRefusal.HeaderBuffer refusal -> $"its name or control buffer: %s{BufferRefusal.describe refusal}"
        | ReceiveRefusal.HeaderFieldWidth (field, value) ->
            $"the header's %s{field} holds %d{value}, which is wider than Darwin's 32-bit field."
        | ReceiveRefusal.UnmodelledReceiveMessage (socket, domain, kind) ->
            $"the descriptor is socket %O{socket} (%O{domain}, %O{kind}). This kernel answers recvmsg(2) on an IPv4 UDP socket, and on an IPv4 stream socket that is an end of a connection."
        | ReceiveRefusal.PartialFault -> ReadRefusal.describe ReadRefusal.PartialFault
        | ReceiveRefusal.ConnectionBecameNonBlocking socket ->
            ReadRefusal.describe (ReadRefusal.ConnectionBecameNonBlocking socket)
        | ReceiveRefusal.UnmeasuredCount count ->
            $"the count is %d{count}, above INT_MAX, and what recv(2) does with such a count has not been measured."
        | ReceiveRefusal.UnmodelledSocketPhase (socket, domain, kind, phase) ->
            $"the descriptor is socket %O{socket} (%O{domain}, %O{kind}), in phase %A{phase}, which is not an end of a connection. This kernel answers recv(2) on a connected stream socket only; what it answers on any other socket has not been measured."
        | ReceiveRefusal.ConnectionFault socket -> ReadRefusal.describe (ReadRefusal.ConnectionFault socket)
        | ReceiveRefusal.DatagramFault socket -> ReadRefusal.describe (ReadRefusal.DatagramFault socket)
        | ReceiveRefusal.ControlFault ->
            "the socket received a datagram with IP_PKTINFO on, and its control message does not go into memory that is mapped. Darwin answers EFAULT, having stored the datagram's bytes and its source address, and having taken it unless the call peeked (measured, docs/probes/packet-info section G). This library has no answer that says so."
        | ReceiveRefusal.DatagramBecameNonBlocking socket ->
            ReadRefusal.describe (ReadRefusal.DatagramBecameNonBlocking socket)
        | ReceiveRefusal.Interruption refusal -> ReadRefusal.describe (ReadRefusal.Interruption refusal)
        | ReceiveRefusal.UnrepresentableLength length ->
            $"the source's copy faulted, which Darwin ignores, writing back the length the cell held, %d{length}: more than the int a PeerAddressCopy reports a length in."
        | ReceiveRefusal.UnmodelledReceiveFrom (socket, domain, kind) ->
            $"the descriptor is socket %O{socket} (%O{domain}, %O{kind}). This kernel answers recvfrom(2) on an IPv4 UDP socket only; what it answers on any other socket has not been measured. A recv(2) answers a connected stream socket."

    /// Which exception a public entry point raises this refusal as.
    let kind (refusal : ReceiveRefusal) : RefusalKind =
        match refusal with
        | ReceiveRefusal.Buffer refusal -> BufferRefusal.kind refusal
        | ReceiveRefusal.UnmodelledFlags _ -> RefusalKind.Unmodelled
        | ReceiveRefusal.UnmeasuredCount _ -> RefusalKind.Unmodelled
        | ReceiveRefusal.UnmodelledSocketPhase _ -> RefusalKind.Unmodelled
        | ReceiveRefusal.ConnectionFault _ -> RefusalKind.Unmodelled
        | ReceiveRefusal.DatagramFault _ -> RefusalKind.Unmodelled
        | ReceiveRefusal.ControlFault -> RefusalKind.Unmodelled
        | ReceiveRefusal.DatagramBecameNonBlocking _ -> RefusalKind.Unmodelled
        | ReceiveRefusal.Interruption inner -> SyscallInterruptionRefusal.kind inner
        | ReceiveRefusal.UnmodelledReceiveFrom _ -> RefusalKind.Unmodelled
        | ReceiveRefusal.UnrepresentableLength _ -> RefusalKind.Unmodelled
        | ReceiveRefusal.MessageBuffer inner
        | ReceiveRefusal.VectorArrayBuffer inner
        | ReceiveRefusal.HeaderBuffer inner -> BufferRefusal.kind inner
        | ReceiveRefusal.HeaderFieldWidth _ -> RefusalKind.OutOfRange "header"
        | ReceiveRefusal.UnmodelledReceiveMessage _ -> RefusalKind.Unmodelled
        | ReceiveRefusal.PartialFault -> RefusalKind.Unmodelled
        | ReceiveRefusal.ConnectionBecameNonBlocking _ -> RefusalKind.Unmodelled

/// Why this kernel will not answer a `send(2)`, a `sendto(2)` or a
/// `sendmsg(2)`.
///
/// Its own type rather than `WriteRefusal`, as `ReceiveRefusal` is. A `send`
/// that sleeps is woken by `UnixReadWrite.finishWrite` and finished by
/// `UnixReadWrite.writeWithBytes`, whose refusals are `WriteRefusal`'s; a
/// `sendmsg` that sleeps is woken by `UnixReadWrite.finishSendMsg`, whose
/// refusals, and those of the `sendmsgWithBytes` after it, are `Resumed`.
[<RequireQualifiedAccess>]
type internal SendRefusal =
    /// The buffer has no answer at the step the call reached.
    | Buffer of BufferRefusal
    /// The flag word holds `flags`, which this kernel does not model for
    /// `send(2)`: it models `MSG_DONTWAIT` and `MSG_NOSIGNAL`.
    | UnmodelledFlags of flags : MessageFlag list
    /// A count above `INT_MAX`, which no measurement has passed to `send(2)`.
    | UnmeasuredCount of count : uint64
    /// A socket that is not an end of a connection: what `send(2)` answers
    /// there is not measured.
    | UnmodelledSocketPhase of socket : SocketId * domain : SocketDomain * kind : SocketKind * phase : SocketPhase
    /// As `WriteRefusal.ConnectionFault`.
    | ConnectionFault of socket : SocketId
    /// As `WriteRefusal.SignalReceiver`, for a `send` without `MSG_NOSIGNAL`.
    | SignalReceiver of target : BrokenWriteTarget * refusal : SignalReceiverRefusal
    /// As `WriteRefusal.InitProcess`, for a `send` without `MSG_NOSIGNAL`.
    | InitProcess of target : BrokenWriteTarget
    /// As `WriteRefusal.ProcessEnd`, for a `send` without `MSG_NOSIGNAL`.
    | ProcessEnd of target : BrokenWriteTarget * refusal : ProcessEndRefusal
    /// As `WriteRefusal.Delivery`.
    | Delivery of DeliveryRefusal
    /// As `WriteRefusal.Inet6Binding`.
    | Inet6Binding of socket : SocketId
    /// A `sendto(2)` with a destination on a socket that is not an IPv4 UDP
    /// one, whose answers are not measured.
    | UnmodelledSendTo of socket : SocketId * domain : SocketDomain * kind : SocketKind
    /// The destination buffer has no answer at the copy.
    | DestinationBuffer of BufferRefusal
    /// A Darwin `sendto(2)` from a socket bound to a concrete address, with a
    /// destination `length` bytes long, from 2 to 7. Darwin checks nothing
    /// of such a socket's destination but what its copy reads, and reads the
    /// port and the address past the bytes this one copied, which is not
    /// measured.
    | ShortDestination of length : uint32
    /// A `sendto(2)` to the broadcast or multicast address `destination`: any
    /// such but 255.255.255.255, and that one too from a Darwin socket whose
    /// address is the wildcard. This kernel models no group membership and no
    /// interface to broadcast on, and what Darwin answers follows from the
    /// machine's routes.
    | GroupDestination of destination : Ipv4Endpoint
    /// A Darwin `sendto(2)` whose implicit bind found every port in the
    /// ephemeral range taken: what Darwin answers is not measured.
    | EphemeralPortsExhausted of range : uint16 * uint16
    /// A `sendmsg(2)` on a socket that is neither an IPv4 UDP one nor an IPv4
    /// stream socket that is an end of a connection, whose answers are not
    /// measured.
    | UnmodelledSendMsg of socket : SocketId * domain : SocketDomain * kind : SocketKind
    /// The `struct msghdr` has no answer at its copy.
    | MessageBuffer of BufferRefusal
    /// The iovec array has no answer at its copy.
    | VectorArrayBuffer of BufferRefusal
    /// A `sendmsg(2)` with `msg_controllen` of `length`, not 0. This kernel
    /// sends no control message.
    | ControlData of length : uint64
    /// A Linux `sendmsg(2)` with a NULL name and a `msg_namelen` negative as
    /// an `int`, whose answer is not measured.
    | UnmeasuredNameLength of length : uint32
    /// A Darwin `struct msghdr` whose field `field` holds `value`, wider than
    /// the field, which no Darwin header can hold.
    | HeaderFieldWidth of field : string * value : uint64
    /// A woken `sendmsg(2)` (`UnixReadWrite.finishSendMsg`) was refused as a
    /// woken `write(2)` is.
    | Resumed of WriteRefusal

[<RequireQualifiedAccess>]
module internal SendRefusal =
    /// What this kernel knows about why it cannot answer. The client supplies
    /// its own half: which entry point, and which of its own callers could
    /// have reached this.
    let describe (refusal : SendRefusal) : string =
        match refusal with
        | SendRefusal.Buffer refusal -> BufferRefusal.describe refusal
        | SendRefusal.UnmodelledFlags flags ->
            let named = flags |> List.map MessageFlag.describe |> String.concat ", "
            $"the flag word holds %s{named}, which this kernel does not model for send(2): it models MSG_DONTWAIT and MSG_NOSIGNAL."
        | SendRefusal.UnmeasuredCount count ->
            $"the count is %d{count}, above INT_MAX, and what send(2) does with such a count has not been measured."
        | SendRefusal.UnmodelledSocketPhase (socket, domain, kind, phase) ->
            $"the descriptor is socket %O{socket} (%O{domain}, %O{kind}), in phase %A{phase}, which is not an end of a connection. This kernel answers send(2) on a connected stream socket only; what it answers on any other socket has not been measured."
        | SendRefusal.ConnectionFault socket -> WriteRefusal.describe (WriteRefusal.ConnectionFault socket)
        | SendRefusal.SignalReceiver (target, refusal) ->
            WriteRefusal.describe (WriteRefusal.SignalReceiver (target, refusal))
        | SendRefusal.InitProcess target -> WriteRefusal.describe (WriteRefusal.InitProcess target)
        | SendRefusal.ProcessEnd (target, refusal) -> WriteRefusal.describe (WriteRefusal.ProcessEnd (target, refusal))
        | SendRefusal.Delivery refusal -> DeliveryRefusal.describe refusal
        | SendRefusal.Inet6Binding socket -> WriteRefusal.describe (WriteRefusal.Inet6Binding socket)
        | SendRefusal.UnmodelledSendTo (socket, domain, kind) ->
            $"the descriptor is socket %O{socket} (%O{domain}, %O{kind}), and the call names a destination. This kernel answers sendto(2) with a destination on an IPv4 UDP socket only; what it answers on any other socket has not been measured. A sendto(2) with a NULL destination is send(2), which answers a connected stream socket."
        | SendRefusal.DestinationBuffer refusal -> $"the destination: %s{BufferRefusal.describe refusal}"
        | SendRefusal.ShortDestination length ->
            $"the destination is %d{length} bytes long, and the socket is bound to a concrete address. Darwin checks nothing of such a socket's destination but its copy's, and reads the destination's port and address from bytes past the %d{length} it copied, which is not measured. Pass a struct sockaddr_in of 16 bytes."
        | SendRefusal.GroupDestination destination ->
            $"the destination is %s{Ipv4Endpoint.toString destination}, a broadcast or multicast address. This kernel models no group membership and no interface to broadcast on. Of these addresses it answers only 255.255.255.255, with the EACCES of a socket without SO_BROADCAST: under Linux, and under Darwin from a socket bound to a concrete address. From any other, Darwin fails with EACCES, ENETUNREACH or EHOSTUNREACH as the machine's routes have it, and this kernel models no routes."
        | SendRefusal.EphemeralPortsExhausted (low, high) ->
            $"the sendto(2) binds the socket first, and every port in the ephemeral range %d{low}-%d{high} is taken. What Darwin answers then is not measured. Widen the machine's EphemeralPortRange."
        | SendRefusal.UnmodelledSendMsg (socket, domain, kind) ->
            $"the descriptor is socket %O{socket} (%O{domain}, %O{kind}). This kernel answers sendmsg(2) on an IPv4 UDP socket and on an IPv4 stream socket that is an end of a connection only; what it answers on any other socket has not been measured."
        | SendRefusal.MessageBuffer refusal -> $"the struct msghdr: %s{BufferRefusal.describe refusal}"
        | SendRefusal.VectorArrayBuffer refusal -> $"the iovec array: %s{BufferRefusal.describe refusal}"
        | SendRefusal.ControlData length ->
            $"msg_controllen is %d{length}. This kernel sends no control message, and models no option whose control data a sendmsg(2) could carry: pass a msg_controllen of 0."
        | SendRefusal.UnmeasuredNameLength length ->
            $"msg_name is NULL and msg_namelen is %d{length}, negative as an int. What Linux answers for such a header has not been measured."
        | SendRefusal.HeaderFieldWidth (field, value) ->
            $"the header's %s{field} is %d{value}, which a Darwin struct msghdr's 32-bit field cannot hold. Pass the field's 32 bits, as an unsigned number."
        | SendRefusal.Resumed refusal -> WriteRefusal.describe refusal

    /// Which exception a public entry point raises this refusal as.
    let kind (refusal : SendRefusal) : RefusalKind =
        match refusal with
        | SendRefusal.Buffer refusal -> BufferRefusal.kind refusal
        | SendRefusal.UnmodelledFlags _ -> RefusalKind.Unmodelled
        | SendRefusal.UnmeasuredCount _ -> RefusalKind.Unmodelled
        | SendRefusal.UnmodelledSocketPhase _ -> RefusalKind.Unmodelled
        | SendRefusal.ConnectionFault _ -> RefusalKind.Unmodelled
        | SendRefusal.SignalReceiver (_, inner) -> SignalReceiverRefusal.kind inner
        | SendRefusal.InitProcess _ -> RefusalKind.Unmodelled
        | SendRefusal.ProcessEnd (_, inner) -> ProcessEndRefusal.kind inner
        | SendRefusal.Delivery _ -> RefusalKind.Unmodelled
        | SendRefusal.Inet6Binding _ -> RefusalKind.Unmodelled
        | SendRefusal.UnmodelledSendTo _ -> RefusalKind.Unmodelled
        | SendRefusal.DestinationBuffer refusal -> BufferRefusal.kind refusal
        | SendRefusal.ShortDestination _ -> RefusalKind.Unmodelled
        | SendRefusal.GroupDestination _ -> RefusalKind.Unmodelled
        | SendRefusal.EphemeralPortsExhausted _ -> RefusalKind.Unmodelled
        | SendRefusal.UnmodelledSendMsg _ -> RefusalKind.Unmodelled
        | SendRefusal.MessageBuffer refusal -> BufferRefusal.kind refusal
        | SendRefusal.VectorArrayBuffer refusal -> BufferRefusal.kind refusal
        | SendRefusal.ControlData _ -> RefusalKind.Unmodelled
        | SendRefusal.UnmeasuredNameLength _ -> RefusalKind.Unmodelled
        | SendRefusal.HeaderFieldWidth _ -> RefusalKind.OutOfRange "header"
        | SendRefusal.Resumed refusal -> WriteRefusal.kind refusal

/// What a `write(2)` or `send(2)` did, if it did not end the process (see
/// `ProcessFate`).
[<RequireQualifiedAccess>]
type WriteOutcome<'Thread> =
    /// The call answers `answer`, having raised no signal.
    | Returns of answer : WriteAnswer
    /// The call answers `answer`, having generated `signal`, which is pending
    /// in the system that comes with this, or was discarded as it was
    /// generated (see `UnixSignal.kill` for what generating a signal does).
    ///
    /// The one signal a write raises is `SIGPIPE`, for a write into a pipe
    /// with no reader, into a Linux stream socket with no peer, or to a
    /// connection that was reset, which answers `EPIPE`; a `send` with
    /// `MSG_NOSIGNAL` raises none. If the signal's default action ends the
    /// process, the call answers `ProcessFate.ProcessEnded` instead, and never
    /// returns.
    | ReturnsRaising of answer : WriteAnswer * signal : PendingSignal<'Thread>
    /// The call did not return: it is a blocking write into a pipe, or to a
    /// connected socket, which has no room for the rest of it. The calling
    /// thread is asleep in the call in the system that comes with this.
    /// Nothing wakes it by itself: the client calls `UnixWait.wake`, and once
    /// that has woken the thread, the client finishes the call with
    /// `UnixReadWrite.finishWrite` or `UnixWait.finish` (see "What every
    /// client does" in the README).
    | WouldBlock of condition : WakeCondition
    /// The call was asleep with nothing written, and a signal interrupted it.
    /// The thread is no longer parked, and owes a return to user mode
    /// (`UnixSignal.onReturnToUser`), which it makes before any other call:
    /// that return says whether the `write` or `send` fails with `EINTR` or
    /// restarts.
    ///
    /// Only `UnixReadWrite.finishWrite` answers this.
    | Interrupted

/// A step of a `write(2)` or `send(2)`, and what it did to the process: the
/// shape `WriteOutcome` has within a `ProcessFate`, with `'Answer` the step's
/// own answer, a `WriteAdmission`, a `WriteResumption` or a `WriteAnswer`, and
/// `'System` what the process carries on as: the `ProcessView` a step works
/// on.
[<RequireQualifiedAccess>]
type internal WriteStep<'Answer, 'System, 'Thread> =
    | Returns of answer : 'Answer * system : 'System
    | ReturnsRaising of answer : 'Answer * signal : PendingSignal<'Thread> * system : 'System
    /// The process has ended, and `system` is what is left of it: as
    /// `ViewFate.ProcessEnded`.
    | ProcessEnded of ended : EndedProcess * system : 'System
    | WouldBlock of condition : WakeCondition * system : 'System
    | Interrupted of system : 'System

[<RequireQualifiedAccess>]
module internal WriteStep =
    /// `step` with a kernel made of its system by `unfocus`: `unfocus.Back` of
    /// what the process carries on as, if it carries on, and `unfocus.Without`
    /// of what is left of it, if it ended.
    let map<'Answer, 'View, 'Kernel, 'Thread>
        (unfocus : Unfocus<'View, 'Kernel>)
        (step : WriteStep<'Answer, 'View, 'Thread>)
        : WriteStep<'Answer, 'Kernel, 'Thread>
        =
        match step with
        | WriteStep.Returns (answer, view) -> WriteStep.Returns (answer, unfocus.Back view)
        | WriteStep.ReturnsRaising (answer, signal, view) ->
            WriteStep.ReturnsRaising (answer, signal, unfocus.Back view)
        | WriteStep.ProcessEnded (ended, view) -> WriteStep.ProcessEnded (ended, unfocus.Without view)
        | WriteStep.WouldBlock (condition, view) -> WriteStep.WouldBlock (condition, unfocus.Back view)
        | WriteStep.Interrupted view -> WriteStep.Interrupted (unfocus.Back view)

/// Whether a `pwrite` reaches the point at which it reads the caller's buffer,
/// as `UnixReadWrite.tryAdmitPWrite` answers it, as `WriteAdmission` is for
/// `write`.
///
/// `WriteAdmission` without its sleeping write, rather than the same type: a
/// `pwrite` needs a seekable object, so it never reaches a pipe, the one object
/// whose write sleeps here.
[<RequireQualifiedAccess>]
type internal PWriteAdmission =
    /// Answered without the buffer being read at all.
    | Answered of answer : WriteAnswer
    /// Answered by the driver of the character device `inode` without the
    /// buffer being read: the call answers `answer`, the write reported under
    /// `through` if it moved bytes (`UnixReadWrite.applyPWriteDeviceAnswer`).
    | DeviceAnswered of answer : WriteAnswer * inode : InodeNumber * through : ReachedThrough
    /// The copy is reached: extract exactly `count` bytes and pass them to
    /// `UnixReadWrite.tryApplyPWrite` with `into`.
    | Transfer of count : int * into : PWriteInto
    /// The copy of `count` bytes into the file `inode`, from the call's
    /// offset, is reached and faults at the first byte: the call answers
    /// EFAULT, having done what a write does to the file before its copy
    /// (`UnixReadWrite.tryApplyPWriteFault`), reported under `through`.
    | Faults of count : int * inode : InodeNumber * through : ReachedThrough

/// Which call a `PausedWrite` is, and what it does with the bytes, as the
/// call decided before it read them.
[<RequireQualifiedAccess>]
type internal PausedWriteCall<'Address> =
    /// A `write` through `fd`, which puts every byte into `into` and
    /// returns.
    | Write of fd : int * into : WriteInto
    /// A blocking `write` of `total` bytes, which puts these bytes, the first
    /// of them, into `into` and sleeps for the rest, or returns their count
    /// where they reset a Linux connection.
    | WriteThenSleep of total : int * into : WriteIntoThenSleep<'Address>
    /// A `write` or `send` that slept, woken with room, which puts these bytes
    /// in and returns, or sleeps again for the rest.
    | Finish of into : WriteResumed<'Address>

/// A `write(2)`, or a woken `write(2)` or `send(2)`, stopped where the kernel
/// copies from the caller's buffer: `UnixReadWrite.write` and
/// `UnixReadWrite.finishWrite` answer it, `PausedWrite.copyRange` says which
/// bytes to copy, and `UnixReadWrite.writeWithBytes` takes them and finishes
/// the call.
[<NoEquality ; NoComparison>]
type PausedWrite<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
    =
    private
        {
            Thread : 'Thread
            Call : PausedWriteCall<'Address>
            Buffer : TransferBuffer<'Address>
            Range : CopyRange
            /// The system as the call stood when it reached the copy.
            System : ProcessView<'Thread, 'Handler, 'Address>
        }

[<RequireQualifiedAccess>]
module PausedWrite =
    /// The bytes of the buffer the call was made with that the kernel copies
    /// next: what `UnixReadWrite.writeWithBytes` takes. Never more than one
    /// call's worth (see `TransferCountLimit`).
    let copyRange<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (paused : PausedWrite<'Thread, 'Handler, 'Address>)
        : CopyRange
        =
        paused.Range

    /// The buffer the call was made with, exactly as it was given, whose bytes
    /// `copyRange` names: for a woken call, the buffer it slept holding
    /// (`ParkedPipeWrite.Buffer`, `ParkedConnectionWrite.Buffer`).
    let buffer<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (paused : PausedWrite<'Thread, 'Handler, 'Address>)
        : UserBuffer<'Address>
        =
        // A call with iovecs stops at a paused type of its own, which holds
        // this one.
        TransferBuffer.single "PausedWrite.buffer" paused.Buffer

/// Which call a `PausedSend` is, and what it does with the bytes, as the call
/// decided before it read them.
[<RequireQualifiedAccess>]
type internal PausedSendCall<'Address> =
    /// A `send`, which puts every byte into `into` and returns.
    | Send of into : WriteInto
    /// A blocking `send` of `total` bytes, which puts these bytes, the first
    /// of them, into `into` and sleeps for the rest, or returns their count
    /// where they reset a Linux connection.
    | SendThenSleep of total : int * into : WriteIntoThenSleep<'Address>

/// A `send(2)` stopped where the kernel copies from the caller's buffer:
/// `UnixReadWrite.send` answers it, `PausedSend.copyRange` says which bytes to
/// copy, and `UnixReadWrite.sendWithBytes` takes them and finishes the call.
/// A `send` that sleeps is woken as a `write` is, through
/// `UnixReadWrite.finishWrite`.
[<NoEquality ; NoComparison>]
type PausedSend<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality> =
    private
        {
            Thread : 'Thread
            Call : PausedSendCall<'Address>
            Range : CopyRange
            /// The system as the call stood when it reached the copy.
            System : ProcessView<'Thread, 'Handler, 'Address>
        }

[<RequireQualifiedAccess>]
module PausedSend =
    /// The bytes of the buffer the call was made with that the kernel copies:
    /// what `UnixReadWrite.sendWithBytes` takes. Always from the start of the
    /// buffer, and never more than one call's worth.
    let copyRange<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (paused : PausedSend<'Thread, 'Handler, 'Address>)
        : CopyRange
        =
        paused.Range

/// A `sendto(2)` with a destination, stopped where the kernel copies the
/// caller's `struct sockaddr` in: `UnixReadWrite.sendto` answers it,
/// `PausedSendToAddress.copyRange` says which bytes of the destination to
/// copy, and `UnixReadWrite.sendtoWithAddress` takes them and goes on to the
/// copy from the caller's buffer, which is `send(2)`'s.
[<NoEquality ; NoComparison>]
type PausedSendToAddress<'Thread, 'Handler, 'Address
    when 'Thread : comparison and 'Handler : equality and 'Address : equality> =
    private
        {
            Thread : 'Thread
            Fd : int
            Buffer : UserBuffer<'Address>
            /// The count, as at most one call's worth.
            Count : int
            Flags : SendFlags
            DeclaredLength : uint32
            Range : CopyRange
            /// The system the call was made in: everything a `sendto` does
            /// before the copy is a question.
            System : ProcessView<'Thread, 'Handler, 'Address>
        }

[<RequireQualifiedAccess>]
module PausedSendToAddress =
    /// The bytes of the destination buffer the kernel copies: what
    /// `UnixReadWrite.sendtoWithAddress` takes. Always from the start of the
    /// buffer, and the whole of the length the caller declared.
    let copyRange<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (paused : PausedSendToAddress<'Thread, 'Handler, 'Address>)
        : CopyRange
        =
        paused.Range

/// What a `sendmsg(2)` has made of its name by a point where it stops.
[<RequireQualifiedAccess ; NoEquality ; NoComparison>]
type internal SendMsgName =
    /// The call has not reached its name yet.
    | Unread
    /// The call sends without a name: the name is NULL, or (Linux) 0 bytes
    /// long.
    | Absent
    /// The call copied these bytes of the name, which it treats as
    /// `declaredLength` bytes long.
    | Copied of bytes : ImmutableArray<byte> * declaredLength : uint32

/// What a `sendmsg(2)` has read and decided by a point where it stops for a
/// copy after its header.
[<NoEquality ; NoComparison>]
type internal SendMsgSoFar<'Thread, 'Handler, 'Address
    when 'Thread : comparison and 'Handler : equality and 'Address : equality> =
    {
        Thread : 'Thread
        Fd : int
        Flags : SendFlags
        Header : MessageHeader<'Address>
        Name : SendMsgName
        /// The iovec array, once the call has read it.
        Vectors : ImmutableArray<IoVector<'Address>> option
        /// The system the call was made in: everything a `sendmsg` does
        /// before its last copy is a question.
        System : ProcessView<'Thread, 'Handler, 'Address>
    }

/// A `sendmsg(2)` stopped where the kernel copies the caller's
/// `struct msghdr`: `UnixReadWrite.sendmsg` answers it, and
/// `UnixReadWrite.sendmsgWithHeader` takes the header the client read there.
[<NoEquality ; NoComparison>]
type PausedSendMsgHeader<'Thread, 'Handler, 'Address
    when 'Thread : comparison and 'Handler : equality and 'Address : equality> =
    private
        {
            Thread : 'Thread
            Fd : int
            Flags : SendFlags
            System : ProcessView<'Thread, 'Handler, 'Address>
        }

/// A `sendmsg(2)` stopped where the kernel copies the name its header
/// names: `PausedSendMsgName.copyRange` says which bytes of it, and
/// `UnixReadWrite.sendmsgWithName` takes them.
[<NoEquality ; NoComparison>]
type PausedSendMsgName<'Thread, 'Handler, 'Address
    when 'Thread : comparison and 'Handler : equality and 'Address : equality> =
    private
        {
            SoFar : SendMsgSoFar<'Thread, 'Handler, 'Address>
            Range : CopyRange
        }

[<RequireQualifiedAccess>]
module PausedSendMsgName =
    /// The bytes of the name the kernel copies: what
    /// `UnixReadWrite.sendmsgWithName` takes. Always from the start of the
    /// name.
    let copyRange<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (paused : PausedSendMsgName<'Thread, 'Handler, 'Address>)
        : CopyRange
        =
        paused.Range

/// A `sendmsg(2)` stopped where the kernel copies the iovec array its header
/// names: `PausedSendMsgVectors.count` says how many iovecs, and
/// `UnixReadWrite.sendmsgWithVectors` takes them.
[<NoEquality ; NoComparison>]
type PausedSendMsgVectors<'Thread, 'Handler, 'Address
    when 'Thread : comparison and 'Handler : equality and 'Address : equality> =
    private
        {
            SoFar : SendMsgSoFar<'Thread, 'Handler, 'Address>
            Count : int
        }

[<RequireQualifiedAccess>]
module PausedSendMsgVectors =
    /// How many iovecs the kernel copies, from the start of the array: what
    /// `UnixReadWrite.sendmsgWithVectors` takes.
    let count<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (paused : PausedSendMsgVectors<'Thread, 'Handler, 'Address>)
        : int
        =
        paused.Count

/// Which `sendmsg(2)` a `PausedSendMsgBytes` is: the call as first made, or
/// woken, and what it does with the bytes, as the call decided before it read
/// them.
[<RequireQualifiedAccess ; NoEquality ; NoComparison>]
type internal PausedSendMsgBytesCall<'Thread, 'Handler, 'Address
    when 'Thread : comparison and 'Handler : equality and 'Address : equality> =
    /// The call as first made: the `send` of its iovecs' bytes, gathered.
    | First of PausedSend<'Thread, 'Handler, 'Address>
    /// The call woken (`UnixReadWrite.finishSendMsg`): the woken write of the
    /// next of its iovecs' bytes, gathered.
    | Woken of PausedWrite<'Thread, 'Handler, 'Address>

/// A `sendmsg(2)` stopped where the kernel copies the bytes it sends from the
/// iovecs: `PausedSendMsgBytes.copyRanges` says which bytes of each, and
/// `UnixReadWrite.sendmsgWithBytes` takes them. `UnixReadWrite.sendmsgWithVectors`
/// and `UnixReadWrite.sendmsgWithName` answer the call as first made, and
/// `UnixReadWrite.finishSendMsg` the call woken from a sleep.
[<NoEquality ; NoComparison>]
type PausedSendMsgBytes<'Thread, 'Handler, 'Address
    when 'Thread : comparison and 'Handler : equality and 'Address : equality> =
    private
        {
            Call : PausedSendMsgBytesCall<'Thread, 'Handler, 'Address>
            Ranges : ImmutableArray<UserBuffer<'Address> * CopyRange>
        }

[<RequireQualifiedAccess>]
module PausedSendMsgBytes =
    /// The bytes of each iovec the kernel copies, one range for each iovec of
    /// the array in order, an iovec of no bytes included, each beside the
    /// iovec's base exactly as the call was given it: what
    /// `UnixReadWrite.sendmsgWithBytes` takes.
    ///
    /// The iovecs' bytes, gathered in order, are what the call sends, and the
    /// kernel copies a run of them: from the first, as the call is first
    /// made, and past those a woken call has sent already. Each range is the
    /// part of that run its iovec holds, as a range of the iovec's own bytes;
    /// an iovec wholly before the run has the empty range at its end, and one
    /// wholly after it the empty range at its start. On a UDP socket, and on a
    /// connection with room for all of it, the run is every byte of every
    /// iovec.
    let copyRanges<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (paused : PausedSendMsgBytes<'Thread, 'Handler, 'Address>)
        : ImmutableArray<UserBuffer<'Address> * CopyRange>
        =
        paused.Ranges

/// Where a `sendmsg(2)` that has read its header stops next to copy from the
/// caller's memory. Which comes next is each flavour's: Linux copies the name
/// before the iovec array, and Darwin the iovec array before the name.
[<RequireQualifiedAccess ; NoEquality ; NoComparison>]
type SendMsgCopy<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
    =
    /// The name: `UnixReadWrite.sendmsgWithName` takes it.
    | Name of paused : PausedSendMsgName<'Thread, 'Handler, 'Address>
    /// The iovec array: `UnixReadWrite.sendmsgWithVectors` takes it.
    | Vectors of paused : PausedSendMsgVectors<'Thread, 'Handler, 'Address>
    /// The datagram's bytes: `UnixReadWrite.sendmsgWithBytes` takes them.
    | Bytes of paused : PausedSendMsgBytes<'Thread, 'Handler, 'Address>

/// Which `recvfrom(2)` a `PausedRecvFrom` is, so that its resumption
/// knows what to ask again.
[<RequireQualifiedAccess>]
type internal PausedRecvFromCall<'Address> =
    /// The call as first made, with its arguments, which is made again from
    /// the start with the cell's value.
    | Call of
        fd : int *
        buffer : UserBuffer<'Address> *
        count : uint64 *
        flags : int *
        source : UserBuffer<'Address> *
        sourceLength : UserBuffer<'Address>
    /// A call that slept and was woken, whose finishing call is made again
    /// with the cell's value: its park holds what it needs.
    | Finish

/// A `recvfrom(2)`, or a woken one, stopped where the kernel reads the
/// process's length cell. `UnixReadWrite.recvfrom`,
/// `UnixReadWrite.finishRecvFrom` and `UnixWait.finish` answer it.
/// `PausedRecvFrom.received` gives the bytes that the call has put in the
/// process's buffer by then, which the client stores first, at the start of
/// `PausedRecvFrom.buffer`. The client then reads the cell
/// `PausedRecvFrom.lengthCell` names, and hands its `socklen_t` to
/// `UnixReadWrite.recvfromWithLength`, which finishes the call.
[<NoEquality ; NoComparison>]
type PausedRecvFrom<'Thread, 'Handler, 'Address
    when 'Thread : comparison and 'Handler : equality and 'Address : equality> =
    private
        {
            Thread : 'Thread
            Call : PausedRecvFromCall<'Address>
            Received : ImmutableArray<byte>
            Buffer : UserBuffer<'Address>
            LengthCell : UserBuffer<'Address>
            /// The system the call, or its finishing call, was made in:
            /// everything either does before it reads the cell is a question,
            /// which it asks again with the cell's value.
            System : ProcessView<'Thread, 'Handler, 'Address>
        }

[<RequireQualifiedAccess>]
module PausedRecvFrom =
    /// The bytes that the call puts at the start of the process's buffer before
    /// it reads the length cell. On Linux, these are the datagram's bytes,
    /// which the call copies first; on Darwin, which reads the cell before it
    /// receives, there are none. The client stores them at the start of
    /// `buffer` before it reads the cell, so that a cell lying inside the
    /// buffer holds what a real kernel would find there. The bytes of the
    /// answer of `UnixReadWrite.recvfromWithLength` begin with these, and the
    /// client stores only the bytes past them, so that it stores each byte
    /// once, in the order the call does.
    let received<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (paused : PausedRecvFrom<'Thread, 'Handler, 'Address>)
        : ImmutableArray<byte>
        =
        paused.Received

    /// The receive buffer the call was made with, exactly as it was given,
    /// at whose start the client stores `received`: for a woken call, the
    /// buffer it slept holding.
    let buffer<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (paused : PausedRecvFrom<'Thread, 'Handler, 'Address>)
        : UserBuffer<'Address>
        =
        paused.Buffer

    /// The length cell the call was made with, exactly as it was given, whose
    /// `socklen_t` `UnixReadWrite.recvfromWithLength` takes: for a woken call,
    /// the cell it slept holding. The call stops for it only where it is real
    /// storage, `UserBuffer.Mapped`.
    let lengthCell<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (paused : PausedRecvFrom<'Thread, 'Handler, 'Address>)
        : UserBuffer<'Address>
        =
        paused.LengthCell

/// A `recvmsg(2)` stopped where the kernel copies its `struct msghdr`:
/// `UnixReadWrite.recvmsgWithHeader` takes it.
[<NoEquality ; NoComparison>]
type PausedRecvMsgHeader<'Thread, 'Handler, 'Address
    when 'Thread : comparison and 'Handler : equality and 'Address : equality> =
    private
        {
            Thread : 'Thread
            Fd : int
            Message : UserBuffer<'Address>
            Flags : int
            /// The system the call was made in: everything it does before this
            /// copy is a question.
            System : ProcessView<'Thread, 'Handler, 'Address>
        }

/// A `recvmsg(2)` stopped where the kernel copies the iovec array its header
/// names: `PausedRecvMsgVectors.count` says how many iovecs, and
/// `UnixReadWrite.recvmsgWithVectors` takes them.
[<NoEquality ; NoComparison>]
type PausedRecvMsgVectors<'Thread, 'Handler, 'Address
    when 'Thread : comparison and 'Handler : equality and 'Address : equality> =
    private
        {
            Paused : PausedRecvMsgHeader<'Thread, 'Handler, 'Address>
            Header : MessageHeader<'Address>
            Count : int
        }

[<RequireQualifiedAccess>]
module PausedRecvMsgVectors =
    /// How many iovecs the kernel copies, from the start of the array: what
    /// `UnixReadWrite.recvmsgWithVectors` takes.
    let count<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (paused : PausedRecvMsgVectors<'Thread, 'Handler, 'Address>)
        : int
        =
        paused.Count

/// Which `recvmsg(2)` a `PausedRecvMsgNameLength` is, so that its resumption
/// knows what to ask again.
[<RequireQualifiedAccess ; NoEquality ; NoComparison>]
type internal PausedRecvMsgCall<'Address> =
    /// The call as first made, with what it has copied, which receives again
    /// from the system it was made in.
    | Call of
        fd : int *
        message : UserBuffer<'Address> *
        flags : int *
        header : MessageHeader<'Address> *
        vectors : ImmutableArray<IoVector<'Address>>
    /// A call that slept and was woken, whose finishing call is made again:
    /// its park holds what it needs.
    | Finish

/// A Linux `recvmsg(2)`, or a woken one, stopped where the kernel reads
/// `msg_namelen` a second time, once it has received something for a name that
/// is not NULL. The client first stores what `PausedRecvMsgNameLength.received`
/// says, and only then reads the `msg_namelen` of the header at
/// `PausedRecvMsgNameLength.message`, which `UnixReadWrite.recvmsgWithNameLength`
/// takes.
[<NoEquality ; NoComparison>]
type PausedRecvMsgNameLength<'Thread, 'Handler, 'Address
    when 'Thread : comparison and 'Handler : equality and 'Address : equality> =
    private
        {
            Thread : 'Thread
            Call : PausedRecvMsgCall<'Address>
            Message : UserBuffer<'Address>
            Received : ImmutableArray<UserBuffer<'Address> * ImmutableArray<byte>>
            /// The system the call, or its finishing call, was made in:
            /// everything either does before it reads the length is a question,
            /// which it asks again with the length.
            System : ProcessView<'Thread, 'Handler, 'Address>
        }

[<RequireQualifiedAccess>]
module PausedRecvMsgNameLength =
    /// The base of each iovec the call was made with, in order, and the bytes
    /// the call has put there, and then, if the call has put a control message
    /// there, the control buffer and its bytes. The client stores them, in this
    /// order, before it reads the length: the header may lie inside one.
    let received<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (paused : PausedRecvMsgNameLength<'Thread, 'Handler, 'Address>)
        : ImmutableArray<UserBuffer<'Address> * ImmutableArray<byte>>
        =
        paused.Received

    /// The `struct msghdr` the call was given, exactly as it was given.
    let message<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (paused : PausedRecvMsgNameLength<'Thread, 'Handler, 'Address>)
        : UserBuffer<'Address>
        =
        paused.Message

/// Where a `recvmsg(2)` that has read its header stops next to copy from the
/// caller's memory.
[<RequireQualifiedAccess ; NoEquality ; NoComparison>]
type RecvMsgCopy<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
    =
    /// The iovec array: `UnixReadWrite.recvmsgWithVectors` takes it.
    | Vectors of paused : PausedRecvMsgVectors<'Thread, 'Handler, 'Address>
    /// The name's length, a second time: `UnixReadWrite.recvmsgWithNameLength`
    /// takes it. A Linux call with no iovecs comes here without stopping for
    /// the array.
    | NameLength of paused : PausedRecvMsgNameLength<'Thread, 'Handler, 'Address>

/// A `pwrite(2)` stopped where the kernel copies from the caller's buffer:
/// `UnixReadWrite.pwrite` answers it, `PausedPWrite.copyRange` says which bytes
/// to copy, and `UnixReadWrite.pwriteWithBytes` takes them and finishes the
/// call.
[<NoEquality ; NoComparison>]
type PausedPWrite<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
    =
    private
        {
            Thread : 'Thread
            Fd : int
            /// Where in the file the bytes go.
            FileOffset : int64
            /// What they go into.
            Into : PWriteInto
            Range : CopyRange
            /// The system as the call stood when it reached the copy, which is
            /// the one it was made in: everything a `pwrite` does before the
            /// copy is a question.
            System : ProcessView<'Thread, 'Handler, 'Address>
        }

[<RequireQualifiedAccess>]
module PausedPWrite =
    /// The bytes of the buffer the call was made with that the kernel copies:
    /// what `UnixReadWrite.pwriteWithBytes` takes. Always from the start of
    /// the buffer, and never more than one call's worth.
    let copyRange<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (paused : PausedPWrite<'Thread, 'Handler, 'Address>)
        : CopyRange
        =
        paused.Range

/// A `preadv(2)` stopped where the kernel copies in its iovec array:
/// `PausedPReadV.count` says how many iovecs, and
/// `UnixReadWrite.preadvWithVectors` takes them and finishes the call.
[<NoEquality ; NoComparison>]
type PausedPReadV<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
    =
    private
        {
            Fd : int
            FileOffset : int64
            Count : int
            /// The system the call was made in: everything it does before this
            /// copy is a question.
            System : ProcessView<'Thread, 'Handler, 'Address>
        }

[<RequireQualifiedAccess>]
module PausedPReadV =
    /// How many iovecs the kernel copies, from the start of the array: what
    /// `UnixReadWrite.preadvWithVectors` takes.
    let count<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (paused : PausedPReadV<'Thread, 'Handler, 'Address>)
        : int
        =
        paused.Count

/// A `pwritev(2)` stopped where the kernel copies in its iovec array:
/// `PausedPWriteV.count` says how many iovecs, and
/// `UnixReadWrite.pwritevWithVectors` takes them.
[<NoEquality ; NoComparison>]
type PausedPWriteV<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
    =
    private
        {
            Thread : 'Thread
            Fd : int
            FileOffset : int64
            Count : int
            /// The system the call was made in: everything it does before this
            /// copy is a question.
            System : ProcessView<'Thread, 'Handler, 'Address>
        }

[<RequireQualifiedAccess>]
module PausedPWriteV =
    /// How many iovecs the kernel copies, from the start of the array: what
    /// `UnixReadWrite.pwritevWithVectors` takes.
    let count<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (paused : PausedPWriteV<'Thread, 'Handler, 'Address>)
        : int
        =
        paused.Count

/// A `pwritev(2)` stopped where the kernel copies the bytes it writes from the
/// iovecs: `PausedPWriteVBytes.copyRanges` says which bytes of each, and
/// `UnixReadWrite.pwritevWithBytes` takes them and finishes the call.
[<NoEquality ; NoComparison>]
type PausedPWriteVBytes<'Thread, 'Handler, 'Address
    when 'Thread : comparison and 'Handler : equality and 'Address : equality> =
    private
        {
            /// The `pwrite` the call is, of the iovecs' bytes gathered.
            Gathered : PausedPWrite<'Thread, 'Handler, 'Address>
            Ranges : ImmutableArray<UserBuffer<'Address> * CopyRange>
        }

[<RequireQualifiedAccess>]
module PausedPWriteVBytes =
    /// The bytes of each iovec the kernel copies, one range for each iovec of
    /// the array in order, an iovec of no bytes included, each beside the
    /// iovec's base exactly as the call was given it: what
    /// `UnixReadWrite.pwritevWithBytes` takes.
    ///
    /// Each range is the whole of its iovec, unless the iovecs hold more
    /// between them than one call writes; then the ranges past that many bytes
    /// are cut short or empty.
    let copyRanges<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (paused : PausedPWriteVBytes<'Thread, 'Handler, 'Address>)
        : ImmutableArray<UserBuffer<'Address> * CopyRange>
        =
        paused.Ranges

/// A `readv(2)` stopped where the kernel copies in its iovec array:
/// `PausedReadV.count` says how many iovecs, and
/// `UnixReadWrite.readvWithVectors` takes them.
[<NoEquality ; NoComparison>]
type PausedReadV<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
    =
    private
        {
            Thread : 'Thread
            Fd : int
            Count : int
            /// The system the call was made in: everything it does before this
            /// copy is a question.
            System : ProcessView<'Thread, 'Handler, 'Address>
        }

[<RequireQualifiedAccess>]
module PausedReadV =
    /// How many iovecs the kernel copies, from the start of the array: what
    /// `UnixReadWrite.readvWithVectors` takes.
    let count<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (paused : PausedReadV<'Thread, 'Handler, 'Address>)
        : int
        =
        paused.Count

/// A `writev(2)` stopped where the kernel copies in its iovec array:
/// `PausedWriteV.count` says how many iovecs, and
/// `UnixReadWrite.writevWithVectors` takes them.
[<NoEquality ; NoComparison>]
type PausedWriteV<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
    =
    private
        {
            Thread : 'Thread
            Fd : int
            Count : int
            /// The system the call was made in: everything it does before this
            /// copy is a question.
            System : ProcessView<'Thread, 'Handler, 'Address>
        }

[<RequireQualifiedAccess>]
module PausedWriteV =
    /// How many iovecs the kernel copies, from the start of the array: what
    /// `UnixReadWrite.writevWithVectors` takes.
    let count<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (paused : PausedWriteV<'Thread, 'Handler, 'Address>)
        : int
        =
        paused.Count

/// A `writev(2)` stopped where the kernel copies the bytes it writes from the
/// iovecs: `PausedWriteVBytes.copyRanges` says which bytes of each, and
/// `UnixReadWrite.writevWithBytes` takes them. `UnixReadWrite.writevWithVectors`
/// answers the call as first made, and `UnixReadWrite.finishWriteV` the call
/// woken from a sleep.
[<NoEquality ; NoComparison>]
type PausedWriteVBytes<'Thread, 'Handler, 'Address
    when 'Thread : comparison and 'Handler : equality and 'Address : equality> =
    private
        {
            /// The `write` the call is, of the iovecs' bytes gathered.
            Gathered : PausedWrite<'Thread, 'Handler, 'Address>
            Ranges : ImmutableArray<UserBuffer<'Address> * CopyRange>
        }

[<RequireQualifiedAccess>]
module PausedWriteVBytes =
    /// The bytes of each iovec the kernel copies next, one range for each iovec
    /// of the array in order, an iovec of no bytes included, each beside the
    /// iovec's base exactly as the call was given it: what
    /// `UnixReadWrite.writevWithBytes` takes.
    ///
    /// The iovecs' bytes, gathered in order, are what the call writes, and the
    /// kernel copies a run of them: as many as there is room for, from the
    /// first, as the call is first made, and past those a woken call has written
    /// already. Each range is the part of that run its iovec holds, as a range
    /// of the iovec's own bytes; an iovec wholly before the run has the empty
    /// range at its end, and one wholly after it the empty range at its start.
    let copyRanges<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (paused : PausedWriteVBytes<'Thread, 'Handler, 'Address>)
        : ImmutableArray<UserBuffer<'Address> * CopyRange>
        =
        paused.Ranges

/// Why this kernel will not answer a `pwrite`.
///
/// `WriteRefusal` without its socket and pipe cases, rather than the same type:
/// a socket or a pipe is unseekable, so `pwrite` answers ESPIPE and never
/// reaches its own write operation, and a shared type would hand every client
/// arms it could not reach and would have to invent messages for.
[<RequireQualifiedAccess>]
type internal PWriteRefusal =
    /// The buffer has no answer at the step this `pwrite` reached: its screen, or
    /// the copy it never got to make.
    | Buffer of BufferRefusal
    /// The write would place its last byte past the longest file this kernel can
    /// represent. Easier to reach than `write`'s: the offset is an argument
    /// rather than a position the description was walked to.
    | ExceedsRepresentableLength of inode : InodeNumber * offset : int64 * count : int
    /// The write would take the bytes of some of its iovecs, then reach one
    /// that is not mapped.
    | PartialFault

[<RequireQualifiedAccess>]
module internal PWriteRefusal =
    /// What this kernel knows about why it cannot complete a `pwrite`. The client
    /// supplies its own half -- which entry point, which descriptor, and what it
    /// would have to build or configure to lift the refusal.
    let describe (refusal : PWriteRefusal) : string =
        match refusal with
        | PWriteRefusal.Buffer refusal -> BufferRefusal.describe refusal
        | PWriteRefusal.ExceedsRepresentableLength (inode, offset, count) ->
            // The same fact `write` reports, reached from an argument rather than
            // from the description's offset, so it says the same sentence.
            WriteRefusal.describeExceedsRepresentableLength inode offset count
        | PWriteRefusal.PartialFault ->
            "the write would take the bytes of some of its iovecs and then reach one that is not mapped. Linux writes the bytes before the fault and answers their count, and Darwin writes them and answers EFAULT; this kernel models neither."

    let ofTransfer (refusal : TransferRefusal) : PWriteRefusal =
        match refusal with
        | TransferRefusal.Buffer refusal -> PWriteRefusal.Buffer refusal
        | TransferRefusal.PartialFault -> PWriteRefusal.PartialFault

    /// Which exception a public entry point raises this refusal as.
    let kind (refusal : PWriteRefusal) : RefusalKind =
        match refusal with
        | PWriteRefusal.Buffer refusal -> BufferRefusal.kind refusal
        | PWriteRefusal.ExceedsRepresentableLength _ -> RefusalKind.Unmodelled
        | PWriteRefusal.PartialFault -> RefusalKind.Unmodelled

/// Why this kernel will not answer a `preadv`.
[<RequireQualifiedAccess>]
type internal PReadVRefusal =
    /// The iovec array has no answer at its copy.
    | VectorArray of BufferRefusal
    /// The refusal of the `pread` the call is, over its iovecs.
    | PRead of PReadRefusal

[<RequireQualifiedAccess>]
module internal PReadVRefusal =
    /// What this kernel knows about why it cannot answer. The client supplies
    /// its own half.
    let describe (refusal : PReadVRefusal) : string =
        match refusal with
        | PReadVRefusal.VectorArray refusal -> $"the iovec array: %s{BufferRefusal.describe refusal}"
        | PReadVRefusal.PRead refusal -> PReadRefusal.describe refusal

    /// Which exception a public entry point raises this refusal as.
    let kind (refusal : PReadVRefusal) : RefusalKind =
        match refusal with
        | PReadVRefusal.VectorArray refusal -> BufferRefusal.kind refusal
        | PReadVRefusal.PRead refusal -> PReadRefusal.kind refusal

/// Why this kernel will not answer a `pwritev`.
[<RequireQualifiedAccess>]
type internal PWriteVRefusal =
    /// The iovec array has no answer at its copy.
    | VectorArray of BufferRefusal
    /// The refusal of the `pwrite` the call is, over its iovecs.
    | PWrite of PWriteRefusal

[<RequireQualifiedAccess>]
module internal PWriteVRefusal =
    /// What this kernel knows about why it cannot answer. The client supplies
    /// its own half.
    let describe (refusal : PWriteVRefusal) : string =
        match refusal with
        | PWriteVRefusal.VectorArray refusal -> $"the iovec array: %s{BufferRefusal.describe refusal}"
        | PWriteVRefusal.PWrite refusal -> PWriteRefusal.describe refusal

    /// Which exception a public entry point raises this refusal as.
    let kind (refusal : PWriteVRefusal) : RefusalKind =
        match refusal with
        | PWriteVRefusal.VectorArray refusal -> BufferRefusal.kind refusal
        | PWriteVRefusal.PWrite refusal -> PWriteRefusal.kind refusal

/// Why this kernel will not answer a `readv`.
[<RequireQualifiedAccess>]
type internal ReadVRefusal =
    /// The iovec array has no answer at its copy.
    | VectorArray of BufferRefusal
    /// The `read` it is, of the iovecs' total length, is refused.
    | Read of ReadRefusal
    /// The descriptor names an inotify instance.
    | Inotify

[<RequireQualifiedAccess>]
module internal ReadVRefusal =
    /// What this kernel knows about why it cannot answer. The client supplies
    /// its own half: which entry point, and which descriptor.
    let describe (refusal : ReadVRefusal) : string =
        match refusal with
        | ReadVRefusal.VectorArray refusal -> $"the iovec array: %s{BufferRefusal.describe refusal}"
        | ReadVRefusal.Read refusal -> ReadRefusal.describe refusal
        | ReadVRefusal.Inotify ->
            "the descriptor names an inotify instance, which Linux reads once for each iovec rather than once for them all, so that each after the first may sleep; that has not been measured."

    /// Which exception a public entry point raises this refusal as.
    let kind (refusal : ReadVRefusal) : RefusalKind =
        match refusal with
        | ReadVRefusal.VectorArray refusal -> BufferRefusal.kind refusal
        | ReadVRefusal.Read refusal -> ReadRefusal.kind refusal
        | ReadVRefusal.Inotify -> RefusalKind.Unmodelled

/// Why this kernel will not answer a `writev`.
[<RequireQualifiedAccess>]
type internal WriteVRefusal =
    /// The iovec array has no answer at its copy.
    | VectorArray of BufferRefusal
    /// The `write` it is, of the iovecs' bytes, is refused.
    | Write of WriteRefusal
    /// A pipe the client drains would take `count` bytes at once, more than one
    /// array holds.
    | TooLong of count : int

[<RequireQualifiedAccess>]
module internal WriteVRefusal =
    /// What this kernel knows about why it cannot answer. The client supplies
    /// its own half: which entry point, and which descriptor.
    let describe (refusal : WriteVRefusal) : string =
        match refusal with
        | WriteVRefusal.VectorArray refusal -> $"the iovec array: %s{BufferRefusal.describe refusal}"
        | WriteVRefusal.Write refusal -> WriteRefusal.describe refusal
        | WriteVRefusal.TooLong count ->
            $"the call would copy %d{count} bytes at once, and this kernel holds a call's bytes in one array, of at most %d{System.Array.MaxLength}."

    /// Which exception a public entry point raises this refusal as.
    let kind (refusal : WriteVRefusal) : RefusalKind =
        match refusal with
        | WriteVRefusal.VectorArray refusal -> BufferRefusal.kind refusal
        | WriteVRefusal.Write refusal -> WriteRefusal.kind refusal
        | WriteVRefusal.TooLong _ -> RefusalKind.Unmodelled

/// Why this kernel will not answer a `copy_file_range(2)`.
[<RequireQualifiedAccess>]
type internal CopyFileRangeRefusal =
    /// This kernel is not Linux-flavoured, and only Linux has `copy_file_range`.
    | UnmodelledFlavour of flavour : SimulatedUnixFlavour
    /// Both descriptors name regular files on a mount of this type, whose
    /// answer to a copy is unmeasured.
    | UnmeasuredFileSystem of fileSystem : EmulatedFileSystemType
    /// The copy would leave the destination longer than this kernel can
    /// represent.
    | ExceedsRepresentableLength of inode : InodeNumber * offset : int64 * count : int

[<RequireQualifiedAccess>]
module internal CopyFileRangeRefusal =
    /// What this kernel knows about why it cannot complete a copy. The client
    /// supplies its own half: which entry point, and which descriptors.
    let describe (refusal : CopyFileRangeRefusal) : string =
        match refusal with
        | CopyFileRangeRefusal.UnmodelledFlavour flavour ->
            $"this kernel is %O{flavour}-flavoured, and copy_file_range exists on Linux only."
        | CopyFileRangeRefusal.UnmeasuredFileSystem fileSystem ->
            $"both descriptors name regular files on a %O{fileSystem} mount, where whether a copy is made by the server, by the filesystem or by the generic page-cache path, and so how much one call moves, has not been measured."
        | CopyFileRangeRefusal.ExceedsRepresentableLength (inode, offset, count) ->
            WriteRefusal.describeExceedsRepresentableLength inode offset count

    /// Which exception a public entry point raises this refusal as.
    let kind (refusal : CopyFileRangeRefusal) : RefusalKind =
        match refusal with
        | CopyFileRangeRefusal.UnmodelledFlavour _ -> RefusalKind.NotOnPlatform
        | CopyFileRangeRefusal.UnmeasuredFileSystem _ -> RefusalKind.Unmodelled
        | CopyFileRangeRefusal.ExceedsRepresentableLength _ -> RefusalKind.Unmodelled

/// What a `sendfile(2)` returns. Darwin's call stores a count in the caller's
/// cell whatever it returns, and that is `sent`; Linux's returns its count, and
/// has none beside an error, so `sent` is 0 there.
[<RequireQualifiedAccess>]
type SendFileAnswer =
    /// The call succeeds, having sent `sent` bytes.
    | Completed of sent : int64
    /// The call returns -1, and the client sets the calling thread's errno to
    /// `error`. Under Darwin it had sent `sent` bytes first, which a
    /// non-blocking call that sent part answers with `EAGAIN`.
    | Failed of error : UnixError * sent : int64

/// What a `sendfile(2)` did, in a process that carries on.
[<RequireQualifiedAccess>]
type SendFileOutcome<'Thread> =
    /// The call answers `answer`, having raised no signal.
    | Returns of answer : SendFileAnswer
    /// The call answers `answer`, having generated `signal`, a `SIGPIPE`, which
    /// is pending in the system that comes with this, or was discarded as it
    /// was generated. Only a Linux call does: one that fails with `EPIPE`, or
    /// one that had sent some of its bytes before the connection could take no
    /// more, which answers their count.
    | ReturnsRaising of answer : SendFileAnswer * signal : PendingSignal<'Thread>
    /// The call did not return: it is blocking, and the socket has no room for
    /// the rest of its bytes. The calling thread is asleep in the call in the
    /// system that comes with this. The client calls `UnixWait.wake`, and once
    /// that has woken the thread, finishes the call with
    /// `UnixReadWrite.finishSendFile` or `UnixWait.finish`.
    | WouldBlock of condition : WakeCondition
    /// The call was asleep, and a signal interrupted it. The thread is no
    /// longer parked, and owes a return to user mode
    /// (`UnixSignal.onReturnToUser`), which says whether the call fails with
    /// `EINTR` or restarts.
    ///
    /// Under Darwin the client first stores `sent`, the bytes the call had
    /// sent, in the caller's count cell, whichever it does. A call that
    /// restarts reads its count from that cell again, and its offset is the one
    /// it was first given: so it sends the first `sent` bytes a second time, or,
    /// if `sent` is 0, every byte to the file's end. Under Linux `sent` is 0.
    ///
    /// Only `UnixReadWrite.finishSendFile` answers this.
    | Interrupted of sent : int64

/// Why this kernel will not answer a `sendfile(2)`.
[<RequireQualifiedAccess>]
type internal SendFileRefusal =
    /// A Linux call to something other than a TCP socket or an epoll instance
    /// that is open for writing.
    | UnmodelledOutput of fd : int
    /// A Linux call for bytes of a character device that has some, which a real
    /// one sends.
    | UnmodelledInput of fd : int * device : CharacterDevice
    /// A call to a socket in a phase, or of a kind, whose answer is unmeasured.
    | UnmodelledSocket of socket : SocketId * domain : SocketDomain * kind : SocketKind * phase : SocketPhase
    /// A Darwin call for more bytes, `count`, than this kernel moves in one
    /// call.
    | TooLong of count : int64
    /// The file changed length while the call slept, so that it would now send
    /// `now` bytes in all rather than `was`.
    | SourceResized of inode : InodeNumber * was : int64 * now : int64
    /// A Linux call that would sleep on a socket with an `SO_SNDTIMEO`. Linux
    /// sends the file as a series of messages, each with a whole timeout of its
    /// own (measured, `docs/probes/socket-timeout` sections W and T), so when
    /// the call gives up depends on how it cut the file up, which is not
    /// modelled.
    | LinuxSendTimeout of socket : SocketId
    /// What a write to the socket is refused for.
    | Socket of WriteRefusal

[<RequireQualifiedAccess>]
module internal SendFileRefusal =
    /// What this kernel knows about why it cannot answer. The client supplies
    /// its own half: which entry point, and which descriptors.
    let describe (refusal : SendFileRefusal) : string =
        match refusal with
        | SendFileRefusal.UnmodelledOutput fd ->
            $"the output, fd %d{fd}, is neither a TCP socket nor an epoll instance, and this kernel sends a file only to a connected TCP socket. A real Linux sends one to a file, a device, a pipe or a socket of another kind too."
        | SendFileRefusal.UnmodelledInput (fd, device) ->
            $"the input, fd %d{fd}, is the character device %O{device}, whose bytes a real Linux sends, and this kernel sends only a regular file's."
        | SendFileRefusal.UnmodelledSocket (socket, domain, kind, phase) ->
            $"the output is socket %O{socket}, a %O{domain} socket of kind %O{kind} in %A{phase}, and what a sendfile to one answers has not been measured."
        | SendFileRefusal.TooLong count ->
            $"the call would send %d{count} bytes, more than this kernel moves in one call."
        | SendFileRefusal.SourceResized (inode, was, now) ->
            $"inode %O{inode}, the file the call sends, changed length while the call slept, so that it would now send %d{now} bytes rather than %d{was}. A real kernel has read some way ahead of what the socket has taken, how far depending on its buffers, and so may send bytes the file no longer holds."
        | SendFileRefusal.LinuxSendTimeout socket ->
            $"the call would sleep on socket %O{socket}, which has an SO_SNDTIMEO. Linux sends a file as a series of messages, each with a whole timeout of its own, so when the call gives up depends on how it cuts the file up, which this kernel does not model."
        | SendFileRefusal.Socket refusal -> WriteRefusal.describe refusal

    /// Which exception a public entry point raises this refusal as.
    let kind (refusal : SendFileRefusal) : RefusalKind =
        match refusal with
        | SendFileRefusal.UnmodelledOutput _
        | SendFileRefusal.UnmodelledInput _
        | SendFileRefusal.UnmodelledSocket _
        | SendFileRefusal.TooLong _
        | SendFileRefusal.SourceResized _
        | SendFileRefusal.LinuxSendTimeout _ -> RefusalKind.Unmodelled
        | SendFileRefusal.Socket refusal -> WriteRefusal.kind refusal

/// Where a `sendfile(2)` sends, once every check of its descriptors has passed.
[<RequireQualifiedAccess>]
type private SendFileOutput =
    /// A connected stream socket, the end of `connection` it is, the open file
    /// description it was reached through, and whether that carries
    /// `O_NONBLOCK`.
    | Connection of
        socket : SocketId *
        connection : ConnectionId *
        connectionEnd : ConnectionEnd *
        description : OpenFileDescriptionId *
        nonBlocking : bool
    /// A Linux TCP socket with no peer.
    | Unconnected of socket : SocketId
    /// A Linux epoll instance, which takes no bytes.
    | Epoll

/// A `sendfile(2)`'s two ends, once every check of its descriptors has passed.
type private SendFileEnds =
    {
        /// The description the call reads, and the inode it names, which is a
        /// regular file, but under Linux may be a directory or a device.
        Source : OpenFileDescriptionId
        Inode : InodeNumber
        Output : SendFileOutput
    }

/// What a `read` will operate on, once the descriptor's access mode has been
/// checked and before its buffer is screened.
///
/// Narrower than `OpenFileTarget`: it excludes the descriptors a read refuses
/// outright, so a caller that screens the buffer between those two steps — as
/// `vfs_read` does — has no unreachable arm left to write.
[<RequireQualifiedAccess>]
type private ReadTarget =
    /// The read end of a pipe, the open file description it was reached
    /// through, and whether that description carries `O_NONBLOCK`.
    | Pipe of pipe : PipeId * description : OpenFileDescriptionId * nonBlocking : bool
    /// A file, at the offset its open file description currently holds.
    | File of inode : InodeNumber * offset : int64
    /// A socket that is not an end of a connection, the open file
    /// description it was reached through, and whether that carries
    /// `O_NONBLOCK`.
    | Socket of socket : SocketId * description : OpenFileDescriptionId * nonBlocking : bool
    /// A connected stream socket, the end of `connection` it is, the open file
    /// description it was reached through, and whether that carries
    /// `O_NONBLOCK`.
    | Connection of
        socket : SocketId *
        connection : ConnectionId *
        connectionEnd : ConnectionEnd *
        description : OpenFileDescriptionId *
        nonBlocking : bool
    /// A directory, which has no byte contents to read, at the position its
    /// open file description holds.
    | Directory of inode : InodeNumber * position : DirectoryPosition
    /// A character device, whose driver answers.
    | CharacterDevice of device : CharacterDevice
    /// An inotify instance, the open file description it is, and whether that
    /// carries `O_NONBLOCK`.
    | Inotify of instance : OpenFileDescriptionId * nonBlocking : bool

/// What a `pread` will read from, once every question that precedes the
/// buffer screen has been settled: a seekable object open for reading.
[<RequireQualifiedAccess>]
type private PReadTarget =
    /// A regular file or a directory, whose contents decide the answer.
    | File of inode : InodeNumber
    /// A character device, whose driver answers.
    | CharacterDevice of device : CharacterDevice

/// What a `pwrite` will write into: a seekable object open for writing.
[<RequireQualifiedAccess>]
type private PWriteTarget =
    /// A regular file, reached through `through`.
    | File of inode : InodeNumber * through : ReachedThrough
    /// The character device `inode`, reached through `through`, whose driver
    /// answers.
    | CharacterDevice of inode : InodeNumber * device : CharacterDevice * through : ReachedThrough

/// What a `write` will operate on, once the descriptor's access mode has been
/// checked and before its buffer is screened.
[<RequireQualifiedAccess>]
type private WriteTarget =
    /// A file, reached through `through`. The offset is the description's
    /// own, and the write advances it — which is the whole difference from
    /// `pwrite`.
    | File of inode : InodeNumber * offset : int64 * through : ReachedThrough
    /// A socket that is not an end of a connection, which answers only once
    /// the buffer screen has had its say, which on one flavour answers first.
    | Socket of socket : SocketId
    /// A connected stream socket, the end of `connection` it is, the open file
    /// description it was reached through, and whether that carries
    /// `O_NONBLOCK`.
    | Connection of
        socket : SocketId *
        connection : ConnectionId *
        connectionEnd : ConnectionEnd *
        description : OpenFileDescriptionId *
        nonBlocking : bool
    /// The write end of a pipe, the open file description it was reached
    /// through, and whether that description carries `O_NONBLOCK`.
    | Pipe of pipe : PipeId * description : OpenFileDescriptionId * nonBlocking : bool
    /// The character device `inode`, reached through `through`, whose driver
    /// answers.
    | CharacterDevice of inode : InodeNumber * device : CharacterDevice * through : ReachedThrough

/// How far a write into a pipe gets before it needs the caller's bytes.
[<RequireQualifiedAccess>]
type private PipeWriteStep =
    /// The write is answered without the bytes, and leaves the buffer alone.
    | Answered of WriteAnswer
    /// The write is answered without the bytes, and takes none of them, but
    /// leaves the buffer as `PipeBuffer.withoutTaking` says.
    | TakesNothing of WriteAnswer
    | Refused of WriteRefusal
    /// The pipe has no reader: the write answers `EPIPE` and raises `SIGPIPE`,
    /// takes nothing, and leaves the pipe and its timestamps alone.
    | Broken
    /// The write takes `taken` of the bytes offered, from the start, and
    /// answers that count.
    | Takes of taken : int
    /// A blocking write that takes nothing now, without reading the bytes, and
    /// sleeps; it leaves the buffer as `PipeBuffer.withoutTaking` says.
    | Sleeps
    /// A blocking write that takes `taken` of the bytes offered, from the
    /// start, fewer than all of them, and sleeps for the rest.
    | TakesThenSleeps of taken : int

/// How far a write to a connected socket gets before it needs the caller's
/// bytes, each with the connection's transfer as the step leaves it.
[<RequireQualifiedAccess>]
type private ConnectionWriteStep =
    /// The write is answered without the bytes.
    | Answered of answer : WriteAnswer * transfer : TcpTransfer
    /// The write answers `EPIPE` and raises `SIGPIPE`, taking nothing.
    | Broken of transfer : TcpTransfer
    /// The write takes `taken` of the bytes offered, from the start, and
    /// answers that count.
    | Takes of taken : int * transfer : TcpTransfer
    /// A blocking write that takes nothing now, without reading the bytes, and
    /// sleeps.
    | Sleeps of transfer : TcpTransfer
    /// A blocking write that takes `taken` of the bytes offered, from the
    /// start, fewer than all of them, and sleeps for the rest.
    | TakesThenSleeps of taken : int * transfer : TcpTransfer

[<RequireQualifiedAccess>]
module UnixReadWrite =

    /// Whether this platform refuses `count` outright, as EINVAL, before it
    /// looks at anything else about the call. See `TransferCountLimit.Refused`.
    let private countRefused (platform : SimulatedUnixPlatform) (count : uint64) : bool =
        match SimulatedUnixPlatform.transferCountLimit platform with
        | TransferCountLimit.Refused maxTransfer -> count > uint64 maxTransfer
        | TransferCountLimit.Shortened _ -> false

    /// What a platform answers of a transfer's position alone, ahead of the
    /// object's own operation. Only an object with a position is asked: a pipe
    /// or a socket has none.
    [<RequireQualifiedAccess>]
    type private PositionCheck =
        /// The object's own operation answers.
        | Passes
        /// Linux: position + count passes `INT64_MAX`. EINVAL.
        | Overflows
        /// Darwin: the position is `INT64_MAX` itself. A read there is
        /// end-of-file, a directory's included, and a write is EFBIG.
        | AtMaximum

    /// What this platform answers of a transfer of `count` bytes at file
    /// position `position`, from the position alone. `count` is the whole count
    /// asked for.
    let private positionCheck (platform : SimulatedUnixPlatform) (position : int64) (count : uint64) : PositionCheck =
        System.Diagnostics.Debug.Assert (position >= 0L, "positionCheck: a file position is never negative")

        // Measured by transfer-counts-position.c in
        // docs/plans/2026-08-23-posix-kernel-extraction/, for read and write at
        // the description's position as for pread and pwrite at the argument.
        //
        // Linux checks after the buffer screen and before anything the object
        // does (a directory's EISDIR, end-of-file's 0, the copy), over the count
        // as asked rather than as shortened. A count of zero never passes.
        //
        // Darwin checks no sum: a read past end-of-file is 0 at every position.
        // But at INT64_MAX itself, and nowhere below it, a directory read is 0
        // rather than EISDIR, and a write to a regular file is EFBIG for every
        // count its count check admits, zero included, and whatever the buffer.
        // The same on APFS and on HFS+, so it is the platform's rather than a
        // filesystem's. Darwin screens no buffer, so nothing orders this
        // against a screen.
        match SimulatedUnixPlatform.flavour platform with
        | SimulatedUnixFlavour.Linux ->
            if count > uint64 (System.Int64.MaxValue - position) then
                PositionCheck.Overflows
            else
                PositionCheck.Passes
        | SimulatedUnixFlavour.Darwin ->
            if position = System.Int64.MaxValue then
                PositionCheck.AtMaximum
            else
                PositionCheck.Passes

    /// `positionCheck` for a directory description at `position`. `Error`
    /// where the answer depends on a position this kernel cannot state: the
    /// filesystem's own cookie partway through a scan.
    let private directoryPositionCheck
        (platform : SimulatedUnixPlatform)
        (fileSystem : EmulatedFileSystemType)
        (position : DirectoryPosition)
        (count : uint64)
        : Result<PositionCheck, unit>
        =
        match position with
        | DirectoryPosition.Cursor DirectoryCursor.Start -> Ok (positionCheck platform 0L count)
        | DirectoryPosition.Unenumerable offset -> Ok (positionCheck platform offset count)
        | DirectoryPosition.Cursor (DirectoryCursor.After _)
        | DirectoryPosition.Cursor DirectoryCursor.ReturnedDotDot
        | DirectoryPosition.Cursor DirectoryCursor.ReturnedDot ->
            // The largest position a description partway through a scan can
            // hold, each measured by a probe in
            // docs/plans/2026-08-23-posix-kernel-extraction/.
            // - tmpfs, on Linux 6.18.5 aarch64 (transfer-counts-directory.c):
            //   each entry's own small offset partway through, and INT_MAX once
            //   the scan is done.
            // - APFS, on Darwin 27.0.0 arm64
            //   (transfer-counts-darwin-directory.c): INT_MAX once the scan is
            //   done, and partway through the number of getdirentries calls made
            //   in the high 32 bits and the entries returned so far in the low
            //   ones. INT64_MAX would take 2^31 - 1 calls that returned 2^32 - 1
            //   entries between them, so the bound is one below it.
            // - NFS: the server's cookie, which can be anything up to INT64_MAX
            //   (ext4's 64-bit hash cookies end at it).
            let largest =
                match fileSystem with
                | EmulatedFileSystemType.Tmpfs -> int64 System.Int32.MaxValue
                | EmulatedFileSystemType.Apfs -> System.Int64.MaxValue - 1L
                | EmulatedFileSystemType.Nfs -> System.Int64.MaxValue

            // The position is somewhere in [0, largest]. Each flavour's check is
            // monotone in it (Linux's sum passes INT64_MAX from some position
            // on, and Darwin's position is INT64_MAX at the top end alone), so
            // the two ends decide it whenever they agree.
            let atStart = positionCheck platform 0L count

            if atStart = positionCheck platform largest count then
                Ok atStart
            else
                Error ()

    /// What a read answers from its position alone, or `None` where the object
    /// answers. The end-of-file answer moves nothing, so a description's
    /// position stays where it was.
    let private readAnsweredByPosition (check : PositionCheck) : ReadAnswer option =
        match check with
        | PositionCheck.Passes -> None
        | PositionCheck.Overflows -> Some (ReadAnswer.Failed UnixError.EINVAL)
        | PositionCheck.AtMaximum -> Some (ReadAnswer.Completed CopyOutBytes.empty)

    /// What a write to a regular file answers from its position alone, or
    /// `None` where the file answers.
    let private writeFailedByPosition (check : PositionCheck) : UnixError option =
        match check with
        | PositionCheck.Passes -> None
        | PositionCheck.Overflows -> Some UnixError.EINVAL
        | PositionCheck.AtMaximum -> Some UnixError.EFBIG

    /// The count the object's own operation sees: at most one call's worth.
    /// Where the platform refuses a longer count instead, that refusal has
    /// already been made, so this is the count itself.
    let private oneCallsWorth (platform : SimulatedUnixPlatform) (count : uint64) : int =
        let maxTransfer =
            TransferCountLimit.maxTransfer (SimulatedUnixPlatform.transferCountLimit platform)

        int (min count (uint64 maxTransfer))

    /// Mark the description `id` as written through
    /// (`OpenFileStatus.markWritten`), if it is still in the table.
    let private markWritten<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (id : OpenFileDescriptionId)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : ProcessView<'Thread, 'Handler, 'Address>
        =
        match OpenFileTable.tryFind id system.Machine.OpenFiles with
        | Some _ -> UnixSystemState.mapOpenFiles (OpenFileTable.mapStatus id OpenFileStatus.markWritten) system
        | None -> system

    /// Whether a write that had moved `alreadyMoved` bytes before this step,
    /// and returns `answer`, returns having moved any: its answer counts them,
    /// or it fails having moved some earlier.
    let private returnsHavingMoved (alreadyMoved : int) (answer : WriteAnswer) : bool =
        match answer with
        | WriteAnswer.Completed written -> written > 0L || alreadyMoved > 0
        | WriteAnswer.Failed _ -> alreadyMoved > 0

    /// A step of a write through the description `id`, marking the description
    /// written if the call returns and `moved` says it moved bytes. Measured on
    /// Darwin (`fcntl-dup.c`, WRITTEN rows): a write that returns having moved
    /// bytes marks the description, whatever it answers, and one asleep part
    /// way does not yet.
    let private markedAfterWrite<'Answer, 'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (id : OpenFileDescriptionId)
        (moved : 'Answer -> bool)
        (outcome : WriteStep<'Answer, ProcessView<'Thread, 'Handler, 'Address>, 'Thread>)
        : WriteStep<'Answer, ProcessView<'Thread, 'Handler, 'Address>, 'Thread>
        =
        match outcome with
        | WriteStep.Returns (answer, system) when moved answer -> WriteStep.Returns (answer, markWritten id system)
        | WriteStep.ReturnsRaising (answer, signal, system) when moved answer ->
            WriteStep.ReturnsRaising (answer, signal, markWritten id system)
        | WriteStep.Returns _
        | WriteStep.ReturnsRaising _
        | WriteStep.ProcessEnded _
        | WriteStep.WouldBlock _
        | WriteStep.Interrupted _ -> outcome

    /// `outcome`, a step of a `write` through `fd` made against `system`, with
    /// the description `fd` names marked written if the call returns having
    /// moved bytes (`markedAfterWrite`).
    let internal markedThrough<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (fd : int)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        (outcome : WriteStep<WriteAnswer, ProcessView<'Thread, 'Handler, 'Address>, 'Thread>)
        : WriteStep<WriteAnswer, ProcessView<'Thread, 'Handler, 'Address>, 'Thread>
        =
        match FileDescriptorRegistry.tryFindId fd (UnixSystemState.fileDescriptors system) with
        | Some id -> markedAfterWrite id (returnsHavingMoved 0) outcome
        | None -> outcome

    /// `system` with `pipeId`'s table entry replaced by `pipe`.
    let private withPipe<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (pipeId : PipeId)
        (pipe : PipeState)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : ProcessView<'Thread, 'Handler, 'Address>
        =
        { system with
            Machine =
                { system.Machine with
                    Pipes = Map.add pipeId pipe system.Machine.Pipes
                }
        }

    /// What a read reaching `pipeId`'s read operation does to its timestamps:
    /// on Darwin, moves the read end's `st_atime` to now; on Linux, nothing.
    let private touchedByRead<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (pipeId : PipeId)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : ProcessView<'Thread, 'Handler, 'Address>
        =
        { system with
            Machine = UnixMachineState.touchedByPipeRead pipeId system.Scheduling system.Machine
        }

    /// What a write reaching `pipeId`'s write operation does to its timestamps:
    /// on Darwin, moves `st_mtime` and `st_ctime` of both ends to now; on
    /// Linux, nothing.
    let private touchedByWrite<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (pipeId : PipeId)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : ProcessView<'Thread, 'Handler, 'Address>
        =
        { system with
            Machine = UnixMachineState.touchedByPipeWrite pipeId system.Scheduling system.Machine
        }

    /// `system` with `pipeId`'s buffer as a write of `count` bytes that took none
    /// of them leaves it.
    let private leftUntaken<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (pipeId : PipeId)
        (count : int)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : ProcessView<'Thread, 'Handler, 'Address>
        =
        let pipe = UnixMachineState.pipe pipeId system.Machine

        withPipe
            pipeId
            { pipe with
                Buffer = PipeBuffer.withoutTaking count pipe.Buffer
            }
            system

    /// The buffer once `bytes` have passed through it to a reader that takes
    /// every byte the moment it is written: the write puts in what the buffer
    /// takes, the reader takes all of it, and so on until the last byte has
    /// gone. Empty, as it was; on Darwin, grown as those writes grew it.
    ///
    /// Also whether the reader ever took bytes from a buffer that was full,
    /// with no room for a write: that read is what wakes the write end's
    /// waiters.
    let private drainedThrough (bytes : ImmutableArray<byte>) (buffer : PipeBuffer) : PipeBuffer * bool =
        let rec pass (offset : int) (filled : bool) (buffer : PipeBuffer) : PipeBuffer * bool =
            if offset = bytes.Length then
                buffer, filled
            else

            let remaining = bytes.Length - offset
            let fits = PipeBuffer.wouldTake remaining buffer

            if fits = 0 then
                failwith
                    $"UnixReadWrite.drainedThrough: a pipe whose reader had just emptied it took none of %d{remaining} bytes (this is a bug in this library: an empty pipe takes something of every write)."

            let written, buffer =
                PipeBuffer.write (ImmutableArray.Create (bytes, offset, fits)) buffer

            if written <> fits then
                failwith
                    $"UnixReadWrite.drainedThrough: the pipe was to take %d{fits} bytes and took %d{written}; PipeBuffer.wouldTake and PipeBuffer.write disagree (this is a bug in this library)."

            let full = not (PipeBuffer.writable buffer)
            let _, buffer = PipeBuffer.read (PipeBuffer.held buffer) buffer
            pass (offset + written) (filled || full) buffer

        pass 0 false buffer

    /// Everything a write of `count` bytes into `pipeId` decides before it
    /// needs the bytes themselves, in the order the flavour decides it. `count`
    /// is already one call's worth, and `buffer` is mapped for a caller that
    /// holds the bytes.
    ///
    /// Changes nothing: `touchedByWrite` is the caller's to apply, to every
    /// outcome but a refusal and `Broken`, `leftUntaken` to `TakesNothing` and
    /// `Sleeps`, and `broken` to `Broken`.
    let private pipeWriteStep<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (pipeId : PipeId)
        (nonBlocking : bool)
        (count : int)
        (buffer : TransferBuffer<'Address>)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : PipeWriteStep
        =
        let pipe = UnixMachineState.pipe pipeId system.Machine

        let readerOpen =
            UnixMachineState.pipeEndOpen pipeId pipe PipeEnd.Read system.Machine

        // A write of no bytes, and a write with no reader: measured
        // (pipe-sigpipe.c, pipe-syscalls.c and pipe-epipe-sweep.c), Linux
        // answers 0 to the first whatever else holds -- a closed reader and a
        // full blocking pipe included -- and raises no SIGPIPE, while Darwin
        // answers EPIPE ahead of it, and raises SIGPIPE.
        match SimulatedUnixPlatform.flavour system.Machine.UnixPlatform with
        | SimulatedUnixFlavour.Linux when count = 0 -> PipeWriteStep.Answered (WriteAnswer.Completed 0L)
        | SimulatedUnixFlavour.Linux
        | SimulatedUnixFlavour.Darwin ->

        // EPIPE is ahead of EAGAIN, EFAULT and a short count on both, and
        // moves no timestamp even on Darwin, measured (pipe-epipe-sweep.c).
        if not readerOpen then
            PipeWriteStep.Broken
        elif count = 0 then
            // Darwin's zero-length write to a pipe with a reader: 0, full or
            // not, blocking or not, measured.
            PipeWriteStep.Answered (WriteAnswer.Completed 0L)
        else

        let taken =
            match PipeState.drainedBy pipe with
            // The client reads every byte as it arrives, so a blocking write
            // never waits: the pipe fills, the client empties it, and the write
            // carries on until the whole has gone.
            | Some _ when not nonBlocking -> count
            // A non-blocking write takes what the pipe takes now, the reader
            // having emptied it, and no more however fast that reader is:
            // measured on both flavours (stdio-nonblock.c), 20 writes to each
            // output stream of a process launched onto pipes, of each of
            // sixteen sizes from 1 byte to 1 MiB, each after the pipe had
            // drained, were whole up to 65536 bytes and 65536 beyond.
            | Some _
            | None -> PipeBuffer.wouldTake count pipe.Buffer

        if taken = 0 then
            // Nothing fits, so nothing is copied and the buffer is never looked
            // at: measured on both, a non-blocking write through a bad pointer
            // into a full pipe is EAGAIN, not EFAULT, and a blocking one sleeps
            // (pipe-blocking.c section G2), faulting only once there is room.
            if nonBlocking then
                PipeWriteStep.TakesNothing (WriteAnswer.Failed UnixError.EAGAIN)
            else
                PipeWriteStep.Sleeps
        else

        match TransferBuffer.copy 0 taken buffer with
        | TransferCopy.Faults ->
            // The copy faults before anything is taken: measured on both, EFAULT
            // into an empty pipe, which is left empty -- but on Darwin grown
            // (pipe-fault-aftermath.c).
            PipeWriteStep.TakesNothing (WriteAnswer.Failed UnixError.EFAULT)
        | TransferCopy.FaultsPartWay -> PipeWriteStep.Refused WriteRefusal.PartialFault
        | TransferCopy.Refused refusal -> PipeWriteStep.Refused (WriteRefusal.Buffer refusal)
        | TransferCopy.Whole ->

        if taken < count && not nonBlocking then
            // Measured on both (pipe-blocking.c section D): a blocking write
            // puts in what fits and sleeps for the rest.
            PipeWriteStep.TakesThenSleeps taken
        else
            // A non-blocking write takes what fits and answers that count:
            // `PipeBuffer.write` is the measured rule.
            PipeWriteStep.Takes taken

    /// A write by `thread` into `target`, which has no reader or no peer: it
    /// answers `answer`, `EPIPE`, and raises `SIGPIPE` before it returns, which
    /// the process's disposition for the signal then decides the fate of.
    let private broken<'Answer, 'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (answer : 'Answer)
        (thread : 'Thread)
        (target : BrokenWriteTarget)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<WriteStep<'Answer, ProcessView<'Thread, 'Handler, 'Address>, 'Thread>, WriteRefusal>
        =
        // Measured (pipe-sigpipe.c), a worker thread's write into a pipe:
        // Linux's handler ran on the writing thread, before its write
        // returned; Darwin's ran on the main thread, after the worker's write
        // had returned, as a signal sent to the process is delivered (see
        // `SignalState.generate`). A Linux stream socket with no peer raises it
        // as a pipe does (socket-unconnected-transfer.c: on the writing thread,
        // before the write returned); no Darwin socket with no peer raises it.
        if ProcessSignal.isInit system then
            Error (WriteRefusal.InitProcess target)
        else

        let receiver =
            match SimulatedUnixPlatform.flavour system.Machine.UnixPlatform with
            | SimulatedUnixFlavour.Linux -> ValueSome thread
            | SimulatedUnixFlavour.Darwin -> ValueNone

        let entry =
            {
                Signal = Signal.SIGPIPE
                Target = receiver
            }

        match ProcessSignal.generate SignalSender.Kernel entry system with
        | Error refusal -> Error (WriteRefusal.SignalReceiver (target, refusal))
        | Ok (SignalSent.EndRefused refusal) -> Error (WriteRefusal.ProcessEnd (target, refusal))
        | Ok SignalSent.QueueFull ->
            failwith
                "UnixReadWrite: SIGPIPE found the queue full, which only a real-time signal sent by tgkill can (this is a bug in this library)."
        | Ok (SignalSent.Fate (ViewFate.Continues (KillOutcome.ProcessRuns, system))) ->
            Ok (WriteStep.ReturnsRaising (answer, entry, system))
        | Ok (SignalSent.Fate (ViewFate.ProcessEnded (ended, dead))) -> Ok (WriteStep.ProcessEnded (ended, dead))
        | Ok (SignalSent.Fate (ViewFate.Continues (KillOutcome.ProcessStopped signal, _))) ->
            failwith
                $"UnixReadWrite: generating %O{signal} for a write into %s{BrokenWriteTarget.describe target} stopped the process, but SIGPIPE's default is to terminate on every flavour (this is a bug in this library)."

    /// `broken`, for a write to a connected socket by `call`: a `send` with
    /// `MSG_NOSIGNAL` answers `answer` and raises nothing. Measured on Darwin
    /// (`tcp-recv-send.c` section N): a `send` asleep when its connection is
    /// reset answers `EPIPE` with `SIGPIPE`, or without it under
    /// `MSG_NOSIGNAL`, as 2.3's `send` that does not sleep does.
    let private brokenFor<'Answer, 'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (call : TcpSendCall)
        (answer : 'Answer)
        (thread : 'Thread)
        (target : BrokenWriteTarget)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<WriteStep<'Answer, ProcessView<'Thread, 'Handler, 'Address>, 'Thread>, WriteRefusal>
        =
        match call with
        | TcpSendCall.Send true
        | TcpSendCall.SendMsg true -> Ok (WriteStep.Returns (answer, system))
        | TcpSendCall.Send false
        | TcpSendCall.SendMsg false
        | TcpSendCall.Write -> broken answer thread target system

    /// The system with the UDP socket `socketId`'s pending error taken, and
    /// the error, if one is pending.
    let private takePendingError<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (socketId : SocketId)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : (UnixError * ProcessView<'Thread, 'Handler, 'Address>) option
        =
        match DatagramReceiver.takeError (UnixMachineState.datagramReceiver socketId system.Machine) with
        | Some error, after ->
            Some (
                error,
                { system with
                    Machine = UnixMachineState.withDatagramReceiver socketId after system.Machine
                }
            )
        | None, _ -> None

    /// Why a datagram socket's implicit bind made no binding.
    [<RequireQualifiedAccess>]
    type private DatagramAutobindFailure =
        /// The socket is an IPv6 one, which this kernel makes no binding for.
        | Inet6
        /// Every port in the ephemeral range is taken.
        | Exhausted

    /// The system with the datagram socket `socketId`, which holds no port,
    /// bound as a send's implicit bind binds it: an unbound socket to the
    /// wildcard address and an ephemeral port, with nothing locked, as
    /// `listen(2)`'s implicit bind does; a half-bound one (a Linux dissolve
    /// kept its locked address and dropped its port) at its address, with
    /// its locks, as connect's implicit bind does. Measured on Linux,
    /// socket-unconnected-autobind.c: `127.0.0.1:0` reads back
    /// `127.0.0.1:<ephemeral>` after the failed write.
    let private datagramAutobind<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (socketId : SocketId)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<ProcessView<'Thread, 'Handler, 'Address>, DatagramAutobindFailure>
        =
        let socket = UnixMachineState.socket socketId system.Machine

        match socket.Addressing with
        | SocketAddressing.Inet6DualMode _
        | SocketAddressing.Inet6V6Only _ -> Error DatagramAutobindFailure.Inet6
        | SocketAddressing.Unix _ ->
            failwith
                $"UnixReadWrite: a send on Unix-domain socket %O{socketId} binds it first, which no flavour does (this is a bug in this library)."
        | SocketAddressing.Inet existing ->

        let candidate (port : uint16) : Ipv4Binding =
            match existing with
            | Some halfBound ->
                { halfBound with
                    Endpoint =
                        { halfBound.Endpoint with
                            Port = port
                        }
                }
            | None ->
                {
                    Endpoint = Ipv4Endpoint.ofParts Ipv4Address.any port
                    LockedAddress = None
                    LockedPort = false
                    PortHold = PortHold.Reserved
                }

        match
            UnixMachineState.allocateEphemeralPort
                system.Scheduling.NanosecondsSinceBoot
                EphemeralPortUse.Reserve
                socketId
                socket
                candidate
                system.Machine
        with
        | Error refusal ->
            // Only a TCP end is ever in TIME_WAIT, and a datagram socket's
            // ports are not TCP's.
            failwith
                $"UnixReadWrite: datagram socket %O{socketId}'s search for a port met an end in TIME_WAIT (this is a bug in this library): %s{TimeWaitRefusal.describe refusal}"
        | Ok None -> Error DatagramAutobindFailure.Exhausted
        | Ok (Some (binding, machine)) ->
            Ok
                { system with
                    Machine =
                        { machine with
                            Sockets =
                                SocketTable.set
                                    socketId
                                    { socket with
                                        Addressing = SocketAddressing.Inet (Some binding)
                                    }
                                    machine.Sockets
                        }
                }

    /// A write of `count` bytes from `buffer`, past the buffer screen, as a
    /// datagram from the UDP socket `socketId` to `peer`, its peer: the
    /// answer it gives without the bytes, or how many to copy.
    let private datagramWrite<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (socketId : SocketId)
        (peer : Ipv4Endpoint)
        (buffer : UserBuffer<'Address>)
        (count : uint64)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<WriteStep<WriteAdmission<'Address>, ProcessView<'Thread, 'Handler, 'Address>, 'Thread>, WriteRefusal>
        =
        let answered (answer : WriteAnswer) (system : ProcessView<'Thread, 'Handler, 'Address>) =
            Ok (WriteStep.Returns (WriteAdmission.Answered answer, system))

        // The largest datagram a send takes: 65535 less the IP and UDP
        // headers on Linux, and on Darwin the send buffer
        // (`net.inet.udp.maxdgram`).
        let largest =
            match SimulatedUnixPlatform.flavour system.Machine.UnixPlatform with
            | SimulatedUnixFlavour.Linux -> 65507UL
            | SimulatedUnixFlavour.Darwin -> uint64 system.Machine.UdpSendSpace

        // Measured (`udp-transfer.c` H1 and H3, in
        // docs/plans/2026-10-18-udp-data-path): a datagram larger than that is
        // EMSGSIZE, and sends nothing, ahead of a fault in its buffer.
        if count > largest then
            answered (WriteAnswer.Failed UnixError.EMSGSIZE) system
        else

        // Measured (`udp-error.c` Y2, Y3 and `udp-transfer.c` L14, in
        // docs/plans/2026-10-18-udp-data-path): Linux's pending error answers
        // after EMSGSIZE and ahead of everything else, the empty datagram and
        // EFAULT included, and the send takes it, sending nothing. Darwin's
        // answers ahead of EMSGSIZE too, in `socketWrite`.
        match takePendingError socketId system with
        | Some (error, system) -> answered (WriteAnswer.Failed error) system
        | None ->

        if count = 0UL then
            // Measured (K3, E4, E5): an empty datagram is sent whatever the
            // buffer, which nothing reads.
            match DatagramDelivery.deliver socketId peer ImmutableArray.Empty system with
            | Ok (_, system) -> answered (WriteAnswer.Completed 0L) system
            | Error refusal -> Error (WriteRefusal.Delivery refusal)
        else

        match buffer with
        // Measured (H3, E6): EFAULT, and nothing sent. Linux faults copying
        // into the datagram it has made for the bytes, and freeing that is an
        // EPOLLOUT edge, as a send is (G9); an EMSGSIZE, above, makes none.
        | UserBuffer.Unmapped _ ->
            answered (WriteAnswer.Failed UnixError.EFAULT) (SocketWake.signal socketId SocketWake.DatagramSent system)
        | UserBuffer.Opaque -> Error (WriteRefusal.Buffer BufferRefusal.OpaqueAtTransfer)
        | UserBuffer.Addressless -> Error (WriteRefusal.Buffer BufferRefusal.AddresslessAtTransfer)
        | UserBuffer.Mapped _ ->
            Ok (WriteStep.Returns (WriteAdmission.Transfer (int count, WriteInto.Datagram (socketId, peer)), system))

    /// A write by `thread` of `count` bytes from `buffer` to `socketId`, a
    /// socket that is not an end of a connection, past the buffer screen: the
    /// socket's own answer, which the write gives without reading the buffer,
    /// or, for a connected UDP socket, how many bytes to copy.
    let private socketWrite<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (socketId : SocketId)
        (buffer : UserBuffer<'Address>)
        (count : uint64)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<WriteStep<WriteAdmission<'Address>, ProcessView<'Thread, 'Handler, 'Address>, 'Thread>, WriteRefusal>
        =
        let socket = UnixMachineState.socket socketId system.Machine
        let flavour = SimulatedUnixPlatform.flavour system.Machine.UnixPlatform

        // Measured (`udp-mbufs.c` section 2, in
        // docs/plans/2026-10-18-udp-data-path): every send call that reaches a
        // Darwin UDP socket, whatever it answers, changes what the datagrams
        // the socket receives from then on cost it.
        let system =
            if SocketTable.receivesDatagrams socket then
                { system with
                    Machine =
                        UnixMachineState.withDatagramReceiver
                            socketId
                            (DatagramReceiver.sent (UnixMachineState.datagramReceiver socketId system.Machine))
                            system.Machine
                }
            else
                system

        // Measured (`udp-error.c` Y2, Y3 and Y7, in
        // docs/plans/2026-10-18-udp-data-path): a Darwin UDP socket's pending
        // error answers a send ahead of everything else, EMSGSIZE, EFAULT and
        // an unconnected socket's EDESTADDRREQ included, and the send takes
        // it. Linux's answers later, and only on a connected socket
        // (`datagramWrite`).
        let pendingError =
            match flavour with
            | SimulatedUnixFlavour.Darwin when SocketTable.receivesDatagrams socket -> takePendingError socketId system
            | SimulatedUnixFlavour.Darwin
            | SimulatedUnixFlavour.Linux -> None

        match pendingError with
        | Some (error, system) -> Ok (WriteStep.Returns (WriteAdmission.Answered (WriteAnswer.Failed error), system))
        | None ->

        match socket.Phase with
        | SocketPhase.Connecting _ -> ReservedConnecting.fail "UnixReadWrite.write" socketId
        | SocketPhase.Idle
        | SocketPhase.Listening _ ->
            // The binding a write makes before it answers, if any: a port
            // for a socket that has none (`datagramAutobind`). A bind that
            // finds no port answers the write itself (`Ok (Error errno)`),
            // leaving the socket unbound.
            let bound : Result<Result<ProcessView<'Thread, 'Handler, 'Address>, UnixError>, WriteRefusal> =
                match socket.Ipv4Binding with
                | Some binding when binding.Endpoint.Port <> 0us -> Ok (Ok system)
                | _ when not (UnconnectedSocketRules.writeBindsFirst flavour socket.Domain socket.Kind) ->
                    Ok (Ok system)
                | _ ->

                match datagramAutobind socketId system with
                | Ok system -> Ok (Ok system)
                | Error DatagramAutobindFailure.Inet6 -> Error (WriteRefusal.Inet6Binding socketId)
                | Error DatagramAutobindFailure.Exhausted ->
                    // Measured on Linux, the one flavour whose write binds
                    // first: EAGAIN (`docs/probes/port-sharing`, the write
                    // rows).
                    match
                        SimulatedUnixPlatform.ephemeralPortsExhausted
                            system.Machine.UnixPlatform
                            EphemeralSearchCall.DatagramAutobind
                    with
                    | Some error -> Ok (Error error)
                    | None ->
                        failwith
                            $"UnixReadWrite: a write on datagram socket %O{socketId} binds it first, on a flavour with no answer for a datagram autobind that finds no port (this is a bug in this library)."

            match UnconnectedSocketRules.write flavour socket.Domain socket.Kind count, bound with
            | UnconnectedSocketWrite.DependsOnSendBuffer, _ -> Error (WriteRefusal.SendBuffer socketId)
            | _, Error refusal -> Error refusal
            | _, Ok (Error error) -> Ok (WriteStep.Returns (WriteAdmission.Answered (WriteAnswer.Failed error), system))
            | answer, Ok (Ok system) ->

            match answer with
            | UnconnectedSocketWrite.Fails error ->
                Ok (WriteStep.Returns (WriteAdmission.Answered (WriteAnswer.Failed error), system))
            | UnconnectedSocketWrite.Breaks ->
                broken
                    (WriteAdmission.Answered (WriteAnswer.Failed UnixError.EPIPE))
                    thread
                    (BrokenWriteTarget.Socket socketId)
                    system
            | UnconnectedSocketWrite.DependsOnSendBuffer -> Error (WriteRefusal.SendBuffer socketId)
        | SocketPhase.EstablishedPendingReport _
        | SocketPhase.Established _ ->
            failwith
                $"UnixReadWrite: socket %O{socketId} is in %A{socket.Phase}, an end of a connection, which the write's target names as WriteTarget.Connection (this is a bug in this library)."
        // A Linux connect to port 0 leaves a peer no datagram can go to, and
        // what a send there answers is unmeasured.
        | SocketPhase.DatagramPeer (SocketAddress.Inet peer) when
            SocketTable.receivesDatagrams socket && peer.Port <> 0us
            ->
            datagramWrite socketId peer buffer count system
        | SocketPhase.DatagramPeer _
        | SocketPhase.Refused _ ->
            // A refused socket is here too: measured, its write is EPIPE and
            // SIGPIPE on both, where Darwin's socket with no peer answers
            // ENOTCONN (socket-unconnected-transfer-after.c), and what a
            // pending error does to it is unmeasured.
            Error (WriteRefusal.UnmodelledSocketPhase (socketId, socket.Domain, socket.Kind, socket.Phase))

    /// What a write of `count` bytes, at most one call's worth, to the
    /// connected socket `socketId` decides before it needs the bytes: its
    /// answer without them, or how many it takes, each with the transfer after
    /// (`TcpTransfer.admitWrite`, which takes a pending error and arms Linux's
    /// send-space wake). Every answer is measured on both flavours
    /// (`tcp-transfer.c`, section S).
    let private connectionWriteStep
        (connectionEnd : ConnectionEnd)
        (nonBlocking : bool)
        (count : int)
        (transfer : TcpTransfer)
        : ConnectionWriteStep
        =
        match TcpTransfer.admitWrite connectionEnd count transfer with
        | TcpWriteAdmission.Answered (TcpWriteAnswer.Wrote written), after ->
            ConnectionWriteStep.Answered (WriteAnswer.Completed (int64 written), after)
        | TcpWriteAdmission.Answered TcpWriteAnswer.WouldBlock, after ->
            if nonBlocking then
                ConnectionWriteStep.Answered (WriteAnswer.Failed UnixError.EAGAIN, after)
            else
                ConnectionWriteStep.Sleeps after
        | TcpWriteAdmission.Answered (TcpWriteAnswer.Failed TcpError.BrokenPipe), after ->
            ConnectionWriteStep.Broken after
        | TcpWriteAdmission.Answered (TcpWriteAnswer.Failed TcpError.ConnectionReset), after ->
            ConnectionWriteStep.Answered (WriteAnswer.Failed UnixError.ECONNRESET, after)
        // Measured on both (`tcp-blocking.c`, section W-resume): a blocking
        // write returns only once every byte is taken, taking what fits and
        // sleeping for the rest.
        | TcpWriteAdmission.Take taken, after ->
            if taken < count && not nonBlocking then
                ConnectionWriteStep.TakesThenSleeps (taken, after)
            else
                ConnectionWriteStep.Takes (taken, after)

    /// Why a transfer to or from a connected socket has no answer at its copy.
    [<RequireQualifiedAccess>]
    type private ConnectionCopyRefusal =
        /// The buffer is not mapped: `ReadRefusal.ConnectionFault` and its
        /// kin.
        | Fault of socket : SocketId
        | Buffer of BufferRefusal

    /// When a call that goes to sleep on the socket `socketId` now gives up, if
    /// it ever does: the socket's `timeout`, its `SO_RCVTIMEO` for a receive and
    /// its `SO_SNDTIMEO` for a send, from now.
    let private sleepDeadline<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (timeout : SocketOptions -> SocketTimeout)
        (socketId : SocketId)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : SocketDeadline
        =
        (UnixMachineState.socket socketId system.Machine).Options
        |> timeout
        |> SocketDeadline.ofTimeout system.Scheduling.NanosecondsSinceBoot

    /// When a call woken on the socket `socketId`, and not done, gives up once
    /// it goes back to sleep, where it was to give up at `deadline`.
    ///
    /// Measured (`docs/probes/socket-timeout`, sections T and M): a Linux
    /// timeout bounds the whole call, as it was when the call was made, and a
    /// Darwin one each sleep, as it is when the sleep starts.
    let private nextSleepDeadline<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (timeout : SocketOptions -> SocketTimeout)
        (socketId : SocketId)
        (deadline : SocketDeadline)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : SocketDeadline
        =
        match SimulatedUnixPlatform.flavour system.Machine.UnixPlatform with
        | SimulatedUnixFlavour.Linux -> deadline
        | SimulatedUnixFlavour.Darwin -> sleepDeadline timeout socketId system

    /// Whether a woken call that was to give up at `deadline` does so before it
    /// looks for anything else.
    ///
    /// Measured on Darwin 27.3.0 (`docs/probes/first-wake`, the timed rows): a
    /// receive, write or `sendfile` its deadline woke answers `EAGAIN` whatever
    /// comes before it runs, leaving bytes queued, room untaken or a reset's
    /// error pending, and one that something else woke first does not, however
    /// late it runs. Where one wake found both, which came first is not known,
    /// and this refuses. A Linux call decides from the state it finds
    /// (`timedOut`).
    let private wokenByDeadline<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (deadline : SocketDeadline)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<bool, SyscallInterruptionRefusal>
        =
        match SimulatedUnixPlatform.flavour system.Machine.UnixPlatform, deadline with
        | SimulatedUnixFlavour.Darwin, SocketDeadline.At deadline ->
            let fired = SyscallInterruption.wokenBy thread system

            if not (Set.contains (WakePrimitive.DeadlinePassed deadline) fired) then
                Ok false
            elif Set.count fired = 1 then
                Ok true
            else
                Error SyscallInterruptionRefusal.DeadlineBesideWake
        | SimulatedUnixFlavour.Darwin, (SocketDeadline.Never | SocketDeadline.BeyondClock)
        | SimulatedUnixFlavour.Linux, _ -> Ok false

    /// Whether a woken Linux call that was to give up at `deadline` does so now,
    /// ahead of any signal.
    ///
    /// Measured on Linux 6.18.5 (`docs/probes/first-wake`, the timed rows), in
    /// either order: a passed deadline beats a signal, and a receive answers
    /// what there is to answer ahead of it, where a write answers it ahead of
    /// the room, but not of a reset. Under Darwin only `wokenByDeadline` ends
    /// one.
    let private timedOut<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (deadline : SocketDeadline)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : bool
        =
        match SimulatedUnixPlatform.flavour system.Machine.UnixPlatform with
        | SimulatedUnixFlavour.Linux -> WakeCondition.deadlinePassed (SocketDeadline.instant deadline) system.Scheduling
        | SimulatedUnixFlavour.Darwin -> false

    /// `call`, made by `thread` through the descriptor `fd` and the description
    /// `descriptionId`, reading up to `count` bytes (one call's worth) from
    /// `connectionEnd` of `connectionId`, which `socketId` is: the bytes, end of
    /// file, a reset's error, or, with nothing to answer, `EAGAIN` if
    /// `nonBlocking` and a park otherwise. `TcpTransfer.read` states the rules;
    /// every answer is measured on both flavours (`tcp-transfer.c` section S,
    /// and `tcp-blocking.c` section R for the sleep).
    let private readConnection<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (fd : int)
        (descriptionId : OpenFileDescriptionId)
        (buffer : TransferBuffer<'Address>)
        (count : int)
        (call : TcpReceiveCall)
        (message : ParkedReceiveMessage<'Address> option)
        (nonBlocking : bool)
        (socketId : SocketId)
        (connectionId : ConnectionId)
        (connectionEnd : ConnectionEnd)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<ReadOutcome * ProcessView<'Thread, 'Handler, 'Address>, ConnectionCopyRefusal>
        =
        let transfer = (UnixMachineState.connection connectionId system.Machine).Transfer

        let answer, wakes, after = TcpTransfer.read connectionEnd call count transfer

        let committed () : ProcessView<'Thread, 'Handler, 'Address> =
            { system with
                Machine =
                    UnixMachineState.withTransfer
                        system.Scheduling.NanosecondsSinceBoot
                        connectionId
                        after
                        system.Machine
            }
            |> SocketWake.signalTransfer connectionId wakes

        let answered (answer : ReadAnswer) =
            Ok (ReadOutcome.Answered answer, committed ())

        match answer with
        | TcpReadAnswer.WouldBlock ->
            if nonBlocking then
                answered (ReadAnswer.Failed UnixError.EAGAIN)
            elif (UnixMachineState.socket socketId system.Machine).Drained then
                // Measured on Darwin 27.0.0 (`tcp-close-drain.c`, T7, T10 and
                // T12): a read that would sleep on a drained socket answers
                // EBADF at once.
                answered (ReadAnswer.Failed UnixError.EBADF)
            else
                // Measured on both (`tcp-blocking.c`, section R, and
                // `tcp-recv-send.c` sections P and Z for `recv`): the call
                // sleeps until bytes, a FIN or a reset arrive, and returns what
                // it would then.
                let parked =
                    ParkedSyscall.ConnectionRead
                        {
                            Socket = SleepTarget.Waiting (descriptionId, fd)
                            Buffer = buffer
                            Count = count
                            Call = call
                            Message = message
                            Deadline = sleepDeadline _.ReceiveTimeout socketId system
                        }

                Ok (
                    ReadOutcome.WouldBlock (WakeCondition.ofPark parked),
                    Parking.parkWaiting thread parked (committed ())
                )
        | TcpReadAnswer.EndOfFile -> answered (ReadAnswer.Completed CopyOutBytes.empty)
        | TcpReadAnswer.Failed error -> answered (ReadAnswer.Failed (TcpError.toUnixError error))
        | TcpReadAnswer.Bytes bytes when bytes.IsEmpty ->
            answered (ReadAnswer.Completed (CopyOutBytes.ofImmutableArray bytes))
        | TcpReadAnswer.Bytes bytes ->
            match TransferBuffer.copy 0 bytes.Length buffer with
            | TransferCopy.Whole -> answered (ReadAnswer.Completed (CopyOutBytes.ofImmutableArray bytes))
            | TransferCopy.Faults
            | TransferCopy.FaultsPartWay -> Error (ConnectionCopyRefusal.Fault socketId)
            | TransferCopy.Refused refusal -> Error (ConnectionCopyRefusal.Buffer refusal)

    /// Why a receive from a UDP socket has no answer.
    [<RequireQualifiedAccess>]
    type private DatagramReceiveRefusal =
        /// A Darwin receive that would copy into an unmapped buffer.
        | Fault
        /// A receive that would fill an iovec and then reach one that is not
        /// mapped.
        | PartialFault
        | Buffer of BufferRefusal

    /// What a receive from a UDP socket gave the caller, before any source
    /// address is written.
    [<RequireQualifiedAccess ; NoEquality ; NoComparison>]
    type private DatagramTaken =
        /// The call returns `returned`, having put `bytes` in the caller's
        /// buffer, of a datagram from `source`.
        | Datagram of bytes : ImmutableArray<byte> * returned : int * source : Ipv4Endpoint
        /// The call returns 0 with no datagram (`DatagramReceiveAnswer.Zero`).
        | Zero
        | Failed of error : UnixError
        /// The call is a blocking one, and the socket holds nothing to answer:
        /// it sleeps, and the system is as it was.
        | Sleeps

    /// `call` of up to `count` bytes (one call's worth) from the UDP socket
    /// `socketId` into `buffer`, through a description that is non-blocking
    /// or not: a datagram's bytes, the pending error, or, with nothing to
    /// answer, `EAGAIN` if `nonBlocking`, `EBADF` from a socket a Darwin close
    /// has drained, and otherwise a sleep. `DatagramReceiver.receive` states
    /// the rules.
    let private takeDatagram<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (call : DatagramReceiveCall)
        (count : int)
        (nonBlocking : bool)
        (buffer : TransferBuffer<'Address>)
        (socketId : SocketId)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<DatagramTaken * ProcessView<'Thread, 'Handler, 'Address>, DatagramReceiveRefusal>
        =
        let receiver = UnixMachineState.datagramReceiver socketId system.Machine

        let committed (after : DatagramReceiver) : ProcessView<'Thread, 'Handler, 'Address> =
            { system with
                Machine = UnixMachineState.withDatagramReceiver socketId after system.Machine
            }

        let peeking =
            match call with
            | DatagramReceiveCall.Receive (peek, _) -> peek
            | DatagramReceiveCall.Read -> false

        match DatagramReceiver.receive call count receiver with
        | DatagramReceiveAnswer.Datagram (bytes, returned, source), after ->
            let taken = DatagramTaken.Datagram (bytes, returned, source)

            if bytes.IsEmpty then
                Ok (taken, committed after)
            else

            match TransferBuffer.copy 0 bytes.Length buffer with
            | TransferCopy.Whole -> Ok (taken, committed after)
            | TransferCopy.Faults ->
                // Measured (`udp-transfer.c` C8 and C10, in
                // docs/plans/2026-10-18-udp-data-path): a Linux receive takes
                // the datagram and answers EFAULT; a peek answers EFAULT on
                // both and leaves the datagram whole; a Darwin receive leaves
                // the datagram stripped of its source, which is refused.
                match SimulatedUnixPlatform.flavour system.Machine.UnixPlatform, peeking with
                | SimulatedUnixFlavour.Linux, _ -> Ok (DatagramTaken.Failed UnixError.EFAULT, committed after)
                | SimulatedUnixFlavour.Darwin, true -> Ok (DatagramTaken.Failed UnixError.EFAULT, system)
                | SimulatedUnixFlavour.Darwin, false -> Error DatagramReceiveRefusal.Fault
            | TransferCopy.FaultsPartWay -> Error DatagramReceiveRefusal.PartialFault
            | TransferCopy.Refused refusal -> Error (DatagramReceiveRefusal.Buffer refusal)
        | DatagramReceiveAnswer.Zero, after -> Ok (DatagramTaken.Zero, committed after)
        | DatagramReceiveAnswer.Empty, _ ->
            if nonBlocking then
                Ok (DatagramTaken.Failed UnixError.EAGAIN, system)
            // Measured on Darwin 27.0.0 (`udp-sleepers.c` V27 to V29, in
            // docs/plans/2026-10-18-udp-data-path): once a close has drained
            // the socket, a receive that would sleep answers EBADF at once.
            elif (UnixMachineState.socket socketId system.Machine).Drained then
                Ok (DatagramTaken.Failed UnixError.EBADF, system)
            else
                Ok (DatagramTaken.Sleeps, system)
        | DatagramReceiveAnswer.Failed error, after -> Ok (DatagramTaken.Failed error, committed after)

    /// `system` with `thread` parked in a blocking receive of up to `count`
    /// bytes into `buffer` from the UDP socket the open file description
    /// `descriptionId` names, `socketId`, made through the descriptor `fd`: what
    /// a receive that finds nothing to answer does. Measured on both
    /// (`docs/probes/datagram-park` row R1, and `udp-sleepers.c` in
    /// docs/plans/2026-10-18-udp-data-path): `read`, `recv` and `recvfrom`
    /// each sleep until a datagram or the ICMP error arrives, or until the
    /// socket's `SO_RCVTIMEO` has passed (`docs/probes/socket-timeout`).
    let private parkDatagramReceive<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (fd : int)
        (descriptionId : OpenFileDescriptionId)
        (socketId : SocketId)
        (buffer : TransferBuffer<'Address>)
        (count : int)
        (call : ParkedDatagramReceiveCall<'Address>)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : WakeCondition * ProcessView<'Thread, 'Handler, 'Address>
        =
        let parked =
            ParkedSyscall.DatagramReceive
                {
                    Socket = SleepTarget.Waiting (descriptionId, fd)
                    Buffer = buffer
                    Count = count
                    Call = call
                    Deadline = sleepDeadline _.ReceiveTimeout socketId system
                }

        WakeCondition.ofPark parked, Parking.parkWaiting thread parked system

    /// `takeDatagram`, for a `read` or a `recv` by `thread` through the
    /// descriptor `fd`, which names the open file description
    /// `descriptionId`: neither writes a source nor admits `MSG_TRUNC`, and a
    /// blocking one with nothing to answer parks.
    let private receiveDatagram<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (fd : int)
        (descriptionId : OpenFileDescriptionId)
        (call : DatagramReceiveCall)
        (count : int)
        (nonBlocking : bool)
        (buffer : TransferBuffer<'Address>)
        (socketId : SocketId)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<ReadOutcome * ProcessView<'Thread, 'Handler, 'Address>, DatagramReceiveRefusal>
        =
        takeDatagram call count nonBlocking buffer socketId system
        |> Result.map (fun (taken, system) ->
            let answered (answer : ReadAnswer) = ReadOutcome.Answered answer, system

            match taken with
            | DatagramTaken.Datagram (bytes, returned, _) ->
                if returned <> bytes.Length then
                    failwith
                        $"UnixReadWrite: a read or recv from socket %O{socketId} returns %d{returned} for %d{bytes.Length} bytes, which only MSG_TRUNC does, and neither admits MSG_TRUNC (this is a bug in this library)."

                answered (ReadAnswer.Completed (CopyOutBytes.ofImmutableArray bytes))
            | DatagramTaken.Zero -> answered (ReadAnswer.Completed CopyOutBytes.empty)
            | DatagramTaken.Failed error -> answered (ReadAnswer.Failed error)
            | DatagramTaken.Sleeps ->
                let parkedCall =
                    match call with
                    | DatagramReceiveCall.Read -> ParkedDatagramReceiveCall.Read
                    | DatagramReceiveCall.Receive (peek, _) -> ParkedDatagramReceiveCall.Receive peek

                let condition, parked =
                    parkDatagramReceive thread fd descriptionId socketId buffer count parkedCall system

                ReadOutcome.WouldBlock condition, parked
        )

    /// A read of up to `count` bytes taking them from `pipeId`, which holds
    /// some: the bytes, and the system after the read and whatever it set off.
    let private takeFromPipe<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (pipeId : PipeId)
        (count : int)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : ImmutableArray<byte> * ProcessView<'Thread, 'Handler, 'Address>
        =
        let pipe = UnixMachineState.pipe pipeId system.Machine

        // What the pipe holds, up to the count, without waiting for more:
        // measured on both, three 5-byte writes read back as one 15-byte
        // read, and a read of 3 from 10 held leaves 7.
        let bytes, remaining = PipeBuffer.read count pipe.Buffer

        // A client asleep in its write wakes into the room this read made,
        // and has written before the process's next call: the fastest a
        // real writer can be, and what a real one is measured to do given a
        // moment (supplied-pipe-refill.c: a reader that waits 20 ms after
        // each read finds the pipe exactly as full as this, on both
        // flavours, over 120 runs each). A reader on Linux sees it so even
        // without waiting; on Darwin, one that reads again at once can
        // find less, which a slower reader never does.
        let pipe, progress =
            PipeState.afterRead
                { pipe with
                    Buffer = remaining
                    Reads = if bytes.IsEmpty then pipe.Reads else pipe.Reads + 1L
                }

        // Measured on Linux 6.18.5 (supplied-pipe-epoll.c): the client's
        // write wakes an edge-triggered registration on the read end
        // exactly when it writes into a pipe the read had emptied, with
        // `EPOLLIN | EPOLLRDNORM`; and its close wakes the registration
        // whatever it waits for, reporting `EPOLLHUP` even to an
        // `EPOLLOUT`-only one, so the close's wake is unkeyed.
        let signalReaders (openFiles : OpenFileTable) : OpenFileTable =
            let readers =
                UnixMachineState.descriptionsNamingPipeEnd pipeId PipeEnd.Read system.Machine

            let openFiles =
                if progress.WroteIntoEmpty then
                    OpenFileTable.signalEpollInstances readers (Some (EpollEvents.In ||| EpollEvents.RdNorm)) openFiles
                else
                    openFiles

            if progress.Closed then
                OpenFileTable.signalEpollInstances readers None openFiles
            else
                openFiles

        bytes, UnixSystemState.mapOpenFiles signalReaders (withPipe pipeId pipe system)

    /// The object's own read operation on a regular file, which `read` and
    /// `pread` reach identically: the transfer window, the shortcut that touches
    /// no buffer at all, and the one point at which the buffer must hold bytes.
    /// What the two syscalls do *not* share is where `offset` comes from and
    /// whether the description's own offset then moves.
    ///
    /// The buffer screen has already had its say by here, so this is reached
    /// only with an address the flavour accepted.
    ///
    /// A read of a regular file of at least one byte moves its access time
    /// where its filesystem's rule says (`UnixMachineState.afterRead`), even
    /// one that answers 0 at end-of-file or EFAULT: measured,
    /// `docs/probes/atime`. A read of no bytes moves nothing.
    let private readFileAt<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (syscall : string)
        (fd : int)
        (inode : InodeNumber)
        (offset : int64)
        (buffer : TransferBuffer<'Address>)
        (count : int)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<Result<CopyOutBytes, UnixError> * ProcessView<'Thread, 'Handler, 'Address>, TransferRefusal>
        =
        let entry =
            VirtualFileSystem.get "UnixReadWrite: the inode a read's descriptor names" inode system.Machine.FileSystem

        match entry.Content with
        | InodeContent.Directory _ ->
            // EISDIR on both, and behind the buffer screen rather than ahead of
            // it: measured, `read(dir, NULL, 5)` is EISDIR while
            // `read(dir, (void*)-1, 5)` is EFAULT under a screening flavour.
            // It moves no time (measured, `docs/probes/atime`).
            Ok (Error UnixError.EISDIR, system)
        | InodeContent.CharacterDevice _ ->
            failwith
                $"UnixSystem.%s{syscall}: fd %d{fd} names inode %O{inode}, which is a character device, through a description of a regular file. A description of a device is OpenFileTarget.CharacterDevice, and UnixSystem.checkInvariants reports this one as DescriptionKindMismatch (this is a bug in this library)."
        | InodeContent.Symlink _ ->
            failwith
                $"UnixSystem.%s{syscall}: fd %d{fd} names inode %O{inode}, which is a symbolic link. `open` resolves symlinks, so no descriptor should name one; if this is reachable, decide what reading a link through a descriptor means (this is a bug in this library)."
        | InodeContent.Socket _ ->
            failwith
                $"UnixSystem.%s{syscall}: fd %d{fd} names inode %O{inode}, which is a socket. Nothing in this version makes one: InodeContent.Socket is unreachable until pathname sockets are modelled (this is a bug in this library)."
        | InodeContent.Fifo _ ->
            failwith
                $"UnixSystem.%s{syscall}: fd %d{fd} names inode %O{inode}, which is a FIFO, and this kernel opens none (this is a bug in this library)."
        | InodeContent.RegularFile (contents, _) ->

        let transfer =
            VirtualFileSystem.readTransferCount offset count (FileContents.length contents)

        let accessed () : ProcessView<'Thread, 'Handler, 'Address> =
            if count = 0 then
                system
            else
                { system with
                    Machine =
                        UnixMachineState.afterRead
                            inode
                            (UnixMachineState.realtime system.Scheduling system.Machine)
                            system.Machine
                }

        if transfer = 0 then
            // No byte moves, so the buffer is not consulted: measured,
            // `read(f, NULL, 5)` at end-of-file is 0 on both platforms rather
            // than EFAULT. A null pointer is an ordinary user address, so it
            // reaches here rather than being screened above.
            Ok (Ok CopyOutBytes.empty, accessed ())
        else

        // The one point at which the buffer must actually hold bytes.
        match TransferBuffer.copy 0 transfer buffer with
        | TransferCopy.Faults ->
            // Measured: an EFAULT leaves the file's contents and the caller's
            // offset alone. A kernel faults in `copy_to_user`, after deciding
            // what it would have transferred but before consuming anything.
            Ok (Error UnixError.EFAULT, accessed ())
        | TransferCopy.FaultsPartWay -> Error TransferRefusal.PartialFault
        | TransferCopy.Refused refusal -> Error (TransferRefusal.Buffer refusal)
        | TransferCopy.Whole ->

        // Lazy, so that a client learns the count before any byte is built.
        Ok (Ok (CopyOutBytes.ofFileRange contents offset transfer), accessed ())

    /// `system` after a write to the character device `inode`, through a
    /// description opened `through` a name, answered `answer`: one that moved
    /// bytes is reported to the inotify instances watching the device
    /// (`ChangeNotice.DeviceWritten`), and changes nothing else.
    let private deviceWritten<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (inode : InodeNumber)
        (through : ReachedThrough)
        (answer : WriteAnswer)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : ProcessView<'Thread, 'Handler, 'Address>
        =
        match answer with
        // Linux's `vfs_write` raises `fsnotify_modify` only for a write that
        // returns a positive count: measured, an empty write and an EFAULT
        // raise nothing (`docs/probes/inotify-device-write`, section D).
        | WriteAnswer.Completed moved when moved > 0L ->
            { system with
                Machine =
                    UnixMachineState.commitFileSystem
                        (ChangeNotice.DeviceWritten (inode, through))
                        (VirtualFileSystem.unchanged system.Machine.FileSystem)
                        system.Machine
            }
        | WriteAnswer.Completed _
        | WriteAnswer.Failed _ -> system

    /// What a device's own write of `count` bytes, at most one call's worth,
    /// answers without the bytes, once everything ahead of the driver has
    /// passed; `None` where it copies them, which it then takes all of.
    /// Neither device in `CharacterDevice.all` keeps what it is given, so a
    /// write moves no timestamp, position or pool; the caller reports one that
    /// moved bytes to inotify (`deviceWritten`).
    let private deviceWriteWithoutBytes
        (device : CharacterDevice)
        (buffer : TransferBuffer<'Address>)
        (count : int)
        : Result<WriteAnswer option, TransferRefusal>
        =
        match device with
        | CharacterDevice.Null ->
            // `write_null` answers the count without reading the buffer:
            // measured, through NULL and through unmapped memory alike, and
            // for every count (`devices.c`, WRITE rows).
            Ok (Some (WriteAnswer.Completed (int64 count)))
        | CharacterDevice.Zero
        | CharacterDevice.Random
        | CharacterDevice.Tty ->
            failwith
                $"UnixReadWrite.deviceWriteWithoutBytes: a write to %O{device}, which this kernel has no driver for yet, so no open file description names it (this is a bug in this library)."
        | CharacterDevice.URandom ->

        if count = 0 then
            Ok (Some (WriteAnswer.Completed 0L))
        else

        // `/dev/urandom` copies what it is given into the input pool, at
        // every uid: measured, NULL and unmapped memory are EFAULT
        // (`devices.c`, WRITE rows). The bytes change nothing this kernel's
        // pool hands out, which no process could tell from a real kernel's.
        match TransferBuffer.copy 0 count buffer with
        | TransferCopy.Faults -> Ok (Some (WriteAnswer.Failed UnixError.EFAULT))
        | TransferCopy.FaultsPartWay -> Error TransferRefusal.PartialFault
        | TransferCopy.Refused refusal -> Error (TransferRefusal.Buffer refusal)
        // The whole count, as a read takes it (see `readDevice`).
        | TransferCopy.Whole -> Ok None

    /// A device's own read of `count` bytes, at most one call's worth, once
    /// everything ahead of the driver has passed. Neither device in
    /// `CharacterDevice.all` keeps a position, so neither the description nor
    /// any timestamp moves.
    let private readDevice<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (device : CharacterDevice)
        (buffer : TransferBuffer<'Address>)
        (count : int)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<ReadAnswer * ProcessView<'Thread, 'Handler, 'Address>, TransferRefusal>
        =
        match device with
        | CharacterDevice.Null ->
            // `read_null` is end-of-file without looking at the buffer:
            // measured, 0 for every count, through NULL and through unmapped
            // memory alike (`devices.c`, READ rows).
            Ok (ReadAnswer.Completed CopyOutBytes.empty, system)
        | CharacterDevice.Zero
        | CharacterDevice.Random
        | CharacterDevice.Tty ->
            failwith
                $"UnixReadWrite.readDevice: a read of %O{device}, which this kernel has no driver for yet, so no open file description names it (this is a bug in this library)."
        | CharacterDevice.URandom ->

        if count = 0 then
            // Measured, `read(fd, NULL, 0)` is 0: nothing is copied, so the
            // buffer is not consulted.
            Ok (ReadAnswer.Completed CopyOutBytes.empty, system)
        else

        match TransferBuffer.copy 0 count buffer with
        | TransferCopy.Faults ->
            // Measured, EFAULT (`devices.c`, READ rows). The pool stays put, as
            // `getrandom`'s does on a fault: no process can tell where a real
            // kernel's pool is.
            Ok (ReadAnswer.Failed UnixError.EFAULT, system)
        | TransferCopy.FaultsPartWay -> Error TransferRefusal.PartialFault
        | TransferCopy.Refused refusal -> Error (TransferRefusal.Buffer refusal)
        | TransferCopy.Whole ->

        // The whole count, from the pool `getrandom` draws on: measured, every
        // count up to one call's worth is read in full (`devices.c` READ rows,
        // `bigread.c`). Measured too (`bigread.c`), a read of 4097 bytes that a
        // signal interrupted answered 4096, and no read was ever EINTR: a
        // signal arriving during a real read can stop it short at a page
        // boundary. No signal is deliverable to a thread here as its call
        // begins, which owes its return to user mode first, so reading in full
        // is the outcome in which the signal arrives after the last check, and
        // is taken as the call returns.
        let draw, pool = EntropyPool.take count system.Machine.EntropyPool

        Ok (
            ReadAnswer.Completed (CopyOutBytes.ofEntropyDraw draw),
            { system with
                Machine =
                    { system.Machine with
                        EntropyPool = pool
                    }
            }
        )

    /// What a read of at most `count` bytes into `buffer` takes from the
    /// inotify instance `instance`, which holds a record: as many whole records
    /// as fit, oldest first, `EINVAL` (taking nothing) if the oldest does not
    /// fit, and `EFAULT` if the buffer names no storage, the oldest record lost.
    ///
    /// Measured (`inotify-probe.c` section R): a count of 0, 15, 16 or 31
    /// with one 32-byte record queued is `EINVAL`; 48 with two takes one; a
    /// null buffer is `EFAULT`, and the next read finds nothing. Linux copies
    /// a record out after it has taken it off the queue, and destroys it
    /// whether or not the copy faulted.
    let private takeInotifyRecords<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (instance : OpenFileDescriptionId)
        (buffer : UserBuffer<'Address>)
        (count : int)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<ReadAnswer * ProcessView<'Thread, 'Handler, 'Address>, ReadRefusal>
        =
        let state =
            OpenFileTable.inotifyState "UnixReadWrite.read" instance system.Machine.OpenFiles

        let withQueue (queue : InotifyQueue) (system : ProcessView<'Thread, 'Handler, 'Address>) =
            UnixSystemState.mapOpenFiles
                (OpenFileTable.setInotifyState
                    "UnixReadWrite.read"
                    instance
                    { state with
                        Queue = queue
                    })
                system

        match InotifyQueue.take count state.Queue with
        | InotifyTake.Empty ->
            failwith
                $"UnixReadWrite.read: asked to take records from the inotify instance %O{instance}, which holds none; the caller sleeps or answers EAGAIN for an empty one (this is a bug in this library)."
        | InotifyTake.FirstTooLarge -> Ok (ReadAnswer.Failed UnixError.EINVAL, system)
        | InotifyTake.Taken (records, rest) ->

        match buffer with
        | UserBuffer.Unmapped _ ->
            Ok (ReadAnswer.Failed UnixError.EFAULT, withQueue (InotifyQueue.dropOldest state.Queue) system)
        | UserBuffer.Opaque -> Error (ReadRefusal.Buffer BufferRefusal.OpaqueAtTransfer)
        | UserBuffer.Addressless -> Error (ReadRefusal.Buffer BufferRefusal.AddresslessAtTransfer)
        | UserBuffer.Mapped _ ->

        let bytes =
            let builder = ImmutableArray.CreateBuilder<byte> ()

            for record in records do
                builder.AddRange (InotifyRecord.toBytes record)

            builder.ToImmutable ()

        Ok (ReadAnswer.Completed (CopyOutBytes.ofImmutableArray bytes), withQueue rest system)

    /// What a `read` or `readv` through `fd` reads from, or the errno its
    /// descriptor fails with.
    let private readTarget<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (fd : int)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<ReadTarget, UnixError>
        =
        // The descriptor's access mode, which Linux's `vfs_read` decides before
        // it screens the buffer: measured on both platforms,
        // `read(wronlyFd, (void*)-1, 4)` is EBADF rather than EFAULT, and even
        // `read(wronlyFd, buf, 0)` is EBADF rather than a no-op.
        match FileDescriptorRegistry.tryFindWithId fd (UnixSystemState.fileDescriptors system) with
        | None -> Error UnixError.EBADF
        | Some (descriptionId, description) ->

        if not (FileAccessMode.permitsRead description.AccessMode) then
            // A regular file opened `O_WRONLY` and a pipe's write end alike:
            // EBADF on both platforms. `read` has no seekability
            // requirement, so unlike `pread` there is no tie for the
            // platforms to break differently.
            Error UnixError.EBADF
        else

        match description.Target with
        // An epoll instance and a kqueue have no read operation, so the
        // read is refused for the *kind* of object rather than for the
        // access mode — which is why each is `ReadWrite` and still gets
        // here rather than being EBADF above. The two kernels name that
        // refusal differently: measured, Linux answers EINVAL for an epoll
        // instance (`vfs_read`'s `FMODE_CAN_READ` test) and Darwin answers
        // ENXIO for a kqueue.
        //
        // Placed in this classification rather than after the buffer screen
        // because it precedes it on both: measured, `read(queue, (void*)-1,
        // 8)` is EINVAL on Linux and ENXIO on Darwin, not EFAULT. Length is
        // irrelevant too — `read(queue, buf, 0)` gives the same answer as a
        // non-zero length, unlike a pipe's zero-return shortcut below.
        | OpenFileTarget.Epoll _ -> Error UnixError.EINVAL
        | OpenFileTarget.Kqueue _ -> Error UnixError.ENXIO
        | OpenFileTarget.Fifo (inode, _) -> ReservedFifo.fail "UnixReadWrite.read" inode
        | OpenFileTarget.Inotify _ -> Ok (ReadTarget.Inotify (descriptionId, description.NonBlocking))
        | OpenFileTarget.Socket socketId ->
            match SocketPhase.connectionEnd (UnixMachineState.socket socketId system.Machine).Phase with
            | Some (connectionId, connectionEnd) ->
                Ok (
                    ReadTarget.Connection (
                        socketId,
                        connectionId,
                        connectionEnd,
                        descriptionId,
                        description.NonBlocking
                    )
                )
            | None -> Ok (ReadTarget.Socket (socketId, descriptionId, description.NonBlocking))
        | OpenFileTarget.CharacterDevice (_, device, _) -> Ok (ReadTarget.CharacterDevice device)
        | OpenFileTarget.File (inode, offset) -> Ok (ReadTarget.File (inode, offset))
        | OpenFileTarget.Directory (inode, position) -> Ok (ReadTarget.Directory (inode, position))
        | OpenFileTarget.Pipe (pipeId, PipeEnd.Read) ->
            Ok (ReadTarget.Pipe (pipeId, descriptionId, description.NonBlocking))
        | OpenFileTarget.Pipe (pipeId, PipeEnd.Write) ->
            failwith
                $"UnixReadWrite.read: fd %d{fd} names the write end of pipe %O{pipeId}, whose access mode permits reading. `pipe(2)` opens the write end O_WRONLY and nothing reopens it (this is a bug in this library)."

    /// `target`'s own read operation: what a read by `thread` through `fd` of
    /// `count` bytes into `buffer` comes to, once everything ahead of the object
    /// has let it through.
    let private readFrom<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (fd : int)
        (target : ReadTarget)
        (buffer : TransferBuffer<'Address>)
        (count : uint64)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<ReadOutcome * ProcessView<'Thread, 'Handler, 'Address>, ReadRefusal>
        =
        let platform = system.Machine.UnixPlatform

        let answered (answer : ReadAnswer) (system : ProcessView<'Thread, 'Handler, 'Address>) =
            Ok (ReadOutcome.Answered answer, system)

        match target with
        | ReadTarget.CharacterDevice device ->
            // No position check: a device's position is always 0, which no
            // count that passed the screen can carry past `INT64_MAX`.
            // `O_NONBLOCK` changes nothing either, neither device ever having
            // anything to wait for.
            match readDevice device buffer (oneCallsWorth platform count) system with
            | Error refusal -> Error (ReadRefusal.ofTransfer refusal)
            | Ok (answer, system) -> answered answer system
        | ReadTarget.Socket (socketId, descriptionId, nonBlocking) ->
            // A zero-length read of a socket is where the flavours part, and on
            // one of them it needs no phase at all. Measured across every phase
            // this kernel can produce and every kind it models,
            // `read(sock, buf, 0)`:
            //
            //   socket state                     Linux   Darwin
            //   INET stream, idle                0       ENOTCONN
            //   UNIX stream, idle                0       ENOTCONN
            //   datagram, idle                   0       0
            //   INET stream, bound not listening 0       ENOTCONN
            //   INET stream, listening           0       ENOTCONN
            //   stream, connected, nothing queued 0      0
            //   stream, connected, a byte queued  0      0
            //   datagram, connected, empty        0      0
            //   datagram, connected, one queued   0      0
            //   stream, peer closed               0      0
            //
            // So **Linux answers 0 in every state**, which is why the flavour
            // alone decides it here, ahead of the phase: a connected socket's
            // zero-length read is answered although its longer ones are not.
            // Darwin's is 0 too except for a stream socket that is not
            // connected, which `UnconnectedSocketRules` answers below with the
            // rest of a socket without a peer.
            //
            // The event queue does not share the shortcut and is answered
            // above: measured, `read(queue, buf, 0)` is EINVAL on Linux like
            // every other length.
            let flavour = SimulatedUnixPlatform.flavour system.Machine.UnixPlatform

            match flavour, count with
            | SimulatedUnixFlavour.Linux, 0UL -> answered (ReadAnswer.Completed CopyOutBytes.empty) system
            | SimulatedUnixFlavour.Linux, _
            | SimulatedUnixFlavour.Darwin, _ ->

            let socket = UnixMachineState.socket socketId system.Machine

            if SocketTable.receivesDatagrams socket then
                receiveDatagram
                    thread
                    fd
                    descriptionId
                    DatagramReceiveCall.Read
                    (oneCallsWorth platform count)
                    nonBlocking
                    buffer
                    socketId
                    system
                |> Result.mapError (fun refusal ->
                    match refusal with
                    | DatagramReceiveRefusal.Fault -> ReadRefusal.DatagramFault socketId
                    | DatagramReceiveRefusal.PartialFault -> ReadRefusal.PartialFault
                    | DatagramReceiveRefusal.Buffer refusal -> ReadRefusal.Buffer refusal
                )
            else

            match socket.Phase with
            | SocketPhase.Connecting _ -> ReservedConnecting.fail "UnixReadWrite.read" socketId
            | SocketPhase.Idle
            | SocketPhase.Listening _ ->
                // No peer, so no byte can be on its way: a socket fresh from
                // `socket(2)`, bound, or listening, or one a Linux connect left
                // idle (a refusal it reported, or an `AF_UNSPEC` dissolve), which
                // answers as a fresh one does (socket-unconnected-transfer-after.c).
                match UnconnectedSocketRules.read flavour socket.Domain socket.Kind nonBlocking count with
                | UnconnectedSocketRead.Empty -> answered (ReadAnswer.Completed CopyOutBytes.empty) system
                | UnconnectedSocketRead.Fails error -> answered (ReadAnswer.Failed error) system
                | UnconnectedSocketRead.Sleeps -> Error (ReadRefusal.UnixDomainDatagramSleep socketId)
            | SocketPhase.EstablishedPendingReport _
            | SocketPhase.Established _ ->
                failwith
                    $"UnixReadWrite.read: socket %O{socketId} is in %A{socket.Phase}, an end of a connection, which the read's target names as ReadTarget.Connection (this is a bug in this library)."
            | SocketPhase.DatagramPeer _
            | SocketPhase.Refused _ ->
                // A refused socket is here too: measured, its read is a pending
                // ECONNREFUSED on Darwin and end-of-file once the error is
                // reported, on both (socket-unconnected-transfer-after.c).
                Error (ReadRefusal.UnmodelledSocketPhase (socketId, socket.Domain, socket.Kind, socket.Phase))
        | ReadTarget.Connection (socketId, connectionId, connectionEnd, descriptionId, nonBlocking) ->
            // Linux's zero-length read is 0 here too, whatever the connection
            // holds, as for a socket with no connection above:
            // `TcpTransfer.read` answers it so.
            readConnection
                thread
                fd
                descriptionId
                buffer
                (oneCallsWorth platform count)
                TcpReceiveCall.Read
                None
                nonBlocking
                socketId
                connectionId
                connectionEnd
                system
            |> Result.mapError (fun refusal ->
                match refusal with
                | ConnectionCopyRefusal.Fault socket -> ReadRefusal.ConnectionFault socket
                | ConnectionCopyRefusal.Buffer refusal -> ReadRefusal.Buffer refusal
            )
        | ReadTarget.Directory (inode, position) ->
            match UnixMachineState.fileSystemOf inode system.Machine with
            | InodeFileSystem.Devfs -> Error (ReadRefusal.DevfsDirectory inode)
            | InodeFileSystem.Typed fileSystem ->

            // A directory has a position too, and each flavour's position rule
            // answers ahead of EISDIR, exactly as for a file.
            match directoryPositionCheck platform fileSystem position count with
            | Error () -> Error (ReadRefusal.ScannedDirectoryPosition (inode, fileSystem))
            | Ok check ->

            match readAnsweredByPosition check with
            | Some answer -> answered answer system
            | None ->
                // EISDIR on both, and behind the buffer screen rather than ahead
                // of it: measured, `read(dir, NULL, 5)` is EISDIR while
                // `read(dir, (void*)-1, 5)` is EFAULT under a screening flavour.
                // The same answer `pread` reaches through the directory's
                // content.
                answered (ReadAnswer.Failed UnixError.EISDIR) system
        | ReadTarget.Pipe (pipeId, descriptionId, nonBlocking) ->
            // On Darwin every read that reaches the pipe moves the read end's
            // atime as it returns, whatever it answers: measured
            // (pipe-syscalls.c), a read of 0 bytes, one answering EAGAIN, one
            // answering EFAULT, one at end of file and one that moves bytes all
            // do. A read that sleeps moves it only once it ends
            // (pipe-blocking.c section L). Linux moves none.
            let asleep = system
            let system = touchedByRead pipeId system
            let pipe = UnixMachineState.pipe pipeId system.Machine

            // Measured on both flavours: a read of 0 bytes answers 0 at once,
            // whatever the pipe holds and whether or not it would otherwise
            // wait -- a blocking `read(fd, NULL, 0)` on an empty pipe whose
            // writer stays open returns immediately.
            let count = oneCallsWorth platform count

            if count = 0 then
                answered (ReadAnswer.Completed CopyOutBytes.empty) system
            elif PipeBuffer.held pipe.Buffer = 0 then
                // Nothing held, so the buffer is not consulted: measured on
                // both, `read(fd, NULL, 10)` of an empty pipe is EAGAIN while
                // a writer is open and 0 once none is, never EFAULT.
                // A process launched with this pipe as its standard input is
                // here once it has read every byte the launcher supplied, and
                // the launcher has closed its end: measured on both flavours
                // (stdio-nonblock.c), a read of a stdin supplied nothing is 0,
                // `O_NONBLOCK` or not. A pipe whose launcher is still writing
                // is never empty, so never here.
                if not (UnixMachineState.pipeEndOpen pipeId pipe PipeEnd.Write system.Machine) then
                    answered (ReadAnswer.Completed CopyOutBytes.empty) system
                elif nonBlocking then
                    answered (ReadAnswer.Failed UnixError.EAGAIN) system
                else
                    // Measured on both (pipe-states.c, and pipe-blocking.c
                    // section G1): the read sleeps until bytes arrive or the
                    // last writer closes, and a buffer naming no storage faults
                    // only once there are bytes to copy.
                    let parked =
                        ParkedSyscall.PipeRead
                            {
                                Reader = SleepTarget.Waiting (descriptionId, fd)
                                Buffer = buffer
                                Count = count
                            }

                    Ok (ReadOutcome.WouldBlock (WakeCondition.ofPark parked), Parking.parkWaiting thread parked asleep)
            else

            match TransferBuffer.copy 0 (min (PipeBuffer.held pipe.Buffer) count) buffer with
            | TransferCopy.Faults ->
                // Measured on both: EFAULT, and the bytes stay in the pipe.
                answered (ReadAnswer.Failed UnixError.EFAULT) system
            | TransferCopy.FaultsPartWay -> Error ReadRefusal.PartialFault
            | TransferCopy.Refused refusal -> Error (ReadRefusal.Buffer refusal)
            | TransferCopy.Whole ->

            let bytes, system = takeFromPipe pipeId count system
            answered (ReadAnswer.Completed (CopyOutBytes.ofImmutableArray bytes)) system
        | ReadTarget.Inotify (instance, nonBlocking) ->
            // `readv` refuses an instance.
            let oneBuffer = TransferBuffer.single "UnixReadWrite.read" buffer
            let count = oneCallsWorth platform count

            let state =
                OpenFileTable.inotifyState "UnixReadWrite.read" instance system.Machine.OpenFiles

            if not (InotifyQueue.isEmpty state.Queue) then
                takeInotifyRecords instance oneBuffer count system
                |> Result.map (fun (answer, system) -> ReadOutcome.Answered answer, system)
            // Measured (`inotify-probe.c` row R count-0-empty and row I
            // read-nonblocking-empty): EAGAIN for a count of 0 too.
            elif nonBlocking then
                answered (ReadAnswer.Failed UnixError.EAGAIN) system
            else
                // Measured (`inotify-probe.c` section B): the read sleeps until
                // a record is queued, and a close of the descriptor does not
                // end it. A count too small for the record it wakes to is
                // answered then (`inotify-descriptor-probe.c` row S
                // small-count-woken).
                let parked =
                    ParkedSyscall.InotifyRead
                        {
                            Instance = instance
                            Buffer = oneBuffer
                            Count = count
                        }

                Ok (ReadOutcome.WouldBlock (WakeCondition.ofPark parked), Parking.parkWaiting thread parked system)
        | ReadTarget.File (inode, offset) ->

        match readAnsweredByPosition (positionCheck platform offset count) with
        | Some answer -> answered answer system
        | None ->

        // The window is computed from the description's own offset, which is the
        // whole of what `pread` does differently; everything after it is the
        // same operation, so the two share it.
        match readFileAt "read" fd inode offset buffer (oneCallsWorth platform count) system with
        | Error refusal -> Error (ReadRefusal.ofTransfer refusal)
        | Ok (Error error, system) -> answered (ReadAnswer.Failed error) system
        | Ok (Ok bytes, system) ->

        if bytes.IsEmpty then
            // Nothing moved, so the offset stays exactly where it was rather
            // than being clamped to the file's length or rewritten to itself.
            answered (ReadAnswer.Completed bytes) system
        else

        // Advanced by what actually moved, not by what was asked for: a short
        // read at the end of a file leaves the offset at the end rather than
        // past it, which is what makes a subsequent read return 0 instead of a
        // second short read.
        answered
            (ReadAnswer.Completed bytes)
            (UnixSystemState.withFileDescriptors
                (FileDescriptorRegistry.setOffset
                    fd
                    (offset + int64 bytes.Length)
                    (UnixSystemState.fileDescriptors system))
                system)

    /// `tryRead` once `Entry` has admitted its caller.
    let private tryReadIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (fd : int)
        (buffer : UserBuffer<'Address>)
        (count : uint64)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<ReadOutcome * ProcessView<'Thread, 'Handler, 'Address>, ReadRefusal>
        =
        let platform = system.Machine.UnixPlatform

        let answered (answer : ReadAnswer) (system : ProcessView<'Thread, 'Handler, 'Address>) =
            Ok (ReadOutcome.Answered answer, system)

        if countRefused platform count then
            answered (ReadAnswer.Failed UnixError.EINVAL) system
        else

        match readTarget fd system with
        | Error error -> answered (ReadAnswer.Failed error) system
        | Ok target ->

        // Everything below this point is the object's own read operation, which
        // on Linux the buffer screen precedes: hence EFAULT ahead of EISDIR, of
        // a pipe's end-of-file and of a socket's own answer, and a
        // fault even for a zero-length request. Darwin screens nothing here, so
        // its answers come from the operation itself.
        match
            UserBufferCheck.faultsBeforeOperationFor (UnixMachineState.userBufferCheck system.Machine) buffer count
        with
        | Error refusal -> Error (ReadRefusal.Buffer refusal)
        | Ok true -> answered (ReadAnswer.Failed UnixError.EFAULT) system
        | Ok false ->

        readFrom thread fd target (TransferBuffer.Single buffer) count system

    /// `read`, with a refusal answered as the `Error` rather than raised.
    let internal tryRead<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (buffer : UserBuffer<'Address>)
        (count : uint64)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<ReadOutcome * UnixSystem<'Thread, 'Handler, 'Address>, ReadRefusal>
        =
        Entry.call
            "UnixReadWrite.read"
            CallerRequirement.Running
            caller
            (Shape.result Shape.withSystem)
            (tryReadIn (Caller.thread caller) fd buffer count)
            system

    /// `read(2)`: read up to `count` bytes from `fd`'s current offset, and
    /// advance the offset by as many as were read. The answer carries the
    /// bytes, and the client stores them in the process's buffer (see "What
    /// every client does" in the README).
    ///
    /// `count` is the `size_t` that the process passed. A count larger than one
    /// call moves answers EINVAL, or is shortened, as the platform's
    /// `TransferCountLimit` says.
    ///
    /// `buffer` decides the answer only at these points:
    ///
    /// - **The address screen.** Under a flavour that screens a buffer before
    ///   the operation (`UserBufferCheck.BeforeOperation`, Linux), a range
    ///   outside user space answers EFAULT. The screen comes after the
    ///   descriptor's checks (EBADF, and an epoll instance's or kqueue's
    ///   answer), and before anything the object answers, even for a count of
    ///   0.
    /// - **The copy.** A read that has bytes to move into an `Unmapped` buffer
    ///   answers EFAULT, or is refused, as the cases below say.
    ///
    /// Past the screen, this function does not look at `buffer` except at the
    /// copy: a read that moves no bytes (a count of 0, end of file, EAGAIN,
    /// EISDIR) answers the same whatever `buffer` is, and so does a read that
    /// sleeps.
    ///
    /// A read of at least one byte from a regular file moves the file's
    /// access time as its filesystem's mount says: on Darwin's APFS, to now
    /// when it is before the modification time, even for a read that answers
    /// 0 at end-of-file or EFAULT; on Linux's tmpfs, which is mounted
    /// `noatime`, never.
    ///
    /// A UDP socket, connected or not, answers from the datagrams it holds: it
    /// answers as many of the oldest datagram's bytes as fit, and discards the
    /// rest of that datagram. A zero-length read takes the datagram on Darwin,
    /// and on Linux answers 0 and takes nothing. When the socket holds
    /// nothing, a read through a non-blocking description answers `EAGAIN`,
    /// and a blocking read sleeps (`ReadOutcome.WouldBlock`) until a datagram
    /// or the ICMP error arrives. On a socket that a Darwin close has drained,
    /// it answers `EBADF` at once instead. A Linux read into an unmapped
    /// buffer takes the datagram and answers `EFAULT`; a Darwin one is
    /// refused.
    ///
    /// Any other socket without a peer (fresh from `socket(2)`, bound, or
    /// listening) answers without looking at the buffer, with the errno that
    /// its flavour gives its domain and kind. The exception is a blocking read
    /// of a Unix-domain datagram socket, which would sleep until a datagram
    /// arrives, and is refused. A connected stream socket answers from its
    /// connection: the bytes waiting, end of file, a reset's error, or
    /// `EAGAIN`; a blocking read with nothing to answer sleeps
    /// (`ReadOutcome.WouldBlock`). A read that would copy bytes from a
    /// connected socket into an unmapped buffer is refused. A read of a socket
    /// that holds the error of a connection its peer rejected is refused,
    /// except for Linux's zero-length read, which answers 0 in every phase.
    ///
    /// A read of a pipe that holds nothing while a write end is open, through
    /// a description without `O_NONBLOCK`, sleeps (`ReadOutcome.WouldBlock`)
    /// without looking at the buffer. Setting `O_NONBLOCK` on the description
    /// while it sleeps does not wake it.
    ///
    /// A read of an inotify instance takes as many whole queued records as fit
    /// in `count`, oldest first, and answers `EINVAL` if the oldest does not
    /// fit, a count of 0 included. A buffer naming no storage answers `EFAULT`,
    /// and the oldest record is lost. An instance that holds no record answers
    /// `EAGAIN` through a description with `O_NONBLOCK`, whatever the count;
    /// otherwise the read sleeps (`ReadOutcome.WouldBlock`) without looking at
    /// the buffer.
    ///
    /// The client finishes a read that sleeps with `finishRead`.
    ///
    /// Fails loudly if `caller` is not a thread of one of the system's
    /// processes, or is already asleep in a call.
    let read<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (buffer : UserBuffer<'Address>)
        (count : uint64)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : ReadOutcome * UnixSystem<'Thread, 'Handler, 'Address>
        =
        tryRead caller fd buffer count system
        |> Refusal.orRaise "UnixReadWrite.read" ReadRefusal.kind ReadRefusal.describe

    /// The pipe the open file description `description`, which a thread parked in
    /// `syscall` holds, names `pipeEnd` of.
    let private parkedPipe<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (syscall : string)
        (thread : 'Thread)
        (description : OpenFileDescriptionId)
        (pipeEnd : PipeEnd)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : PipeId
        =
        match OpenFileTable.tryFind description system.Machine.OpenFiles with
        | None ->
            failwith
                $"UnixReadWrite.%s{syscall}: thread %O{thread} sleeps on open file description %O{description}, which is not in the table, but a park holds its description until the call returns (this is a bug in this library, or in a caller that ended a park without its finishing call or assembled the state by hand)."
        | Some found ->
            match found.Target with
            | OpenFileTarget.Pipe (pipeId, named) when named = pipeEnd -> pipeId
            | target ->
                failwith
                    $"UnixReadWrite.%s{syscall}: thread %O{thread} sleeps on open file description %O{description}, which names %A{target} rather than the %A{pipeEnd} end of a pipe (this is a bug in the caller that recorded the park)."

    /// Whether a transfer asleep on the open file description `description`,
    /// woken and finding nothing to take, gives up rather than sleeping again:
    /// on Darwin, if the description carries `O_NONBLOCK` by now.
    ///
    /// Measured (pipe-blocking.c sections N3 and N5): Darwin wakes every
    /// sleeper, and the one that finds nothing left looks at the flag again,
    /// answering EAGAIN for a read and for a write with nothing in, while
    /// Linux re-checks its condition before it leaves its sleep, so a sleeper
    /// that finds nothing sleeps on whatever the flag says. Setting the flag
    /// wakes neither (section I).
    let private givesUpWhenBeaten<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (description : OpenFileDescriptionId)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : bool
        =
        match SimulatedUnixPlatform.flavour system.Machine.UnixPlatform with
        | SimulatedUnixFlavour.Linux -> false
        | SimulatedUnixFlavour.Darwin ->
            (OpenFileTable.get "UnixReadWrite" description system.Machine.OpenFiles).NonBlocking

    /// The socket the open file description `description`, which a thread
    /// parked in `syscall` holds, names, the connection it is an end of, and
    /// which end.
    let private parkedConnection<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (syscall : string)
        (thread : 'Thread)
        (description : OpenFileDescriptionId)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : SocketId * ConnectionId * ConnectionEnd
        =
        match OpenFileTable.tryFind description system.Machine.OpenFiles with
        | None ->
            failwith
                $"UnixReadWrite.%s{syscall}: thread %O{thread} sleeps on open file description %O{description}, which is not in the table, but a park holds its description until the call returns (this is a bug in this library, or in a caller that ended a park without its finishing call or assembled the state by hand)."
        | Some found ->
            match found.Target with
            | OpenFileTarget.Socket socketId ->
                let phase = (UnixMachineState.socket socketId system.Machine).Phase

                match SocketPhase.connectionEnd phase with
                | Some (connectionId, connectionEnd) -> socketId, connectionId, connectionEnd
                | None ->
                    failwith
                        $"UnixReadWrite.%s{syscall}: thread %O{thread} sleeps on socket %O{socketId}, which is in %A{phase} rather than an end of a connection. Nothing takes a socket out of a connection while a call holds it (this is a bug in the caller that recorded the park)."
            | target ->
                failwith
                    $"UnixReadWrite.%s{syscall}: thread %O{thread} sleeps on open file description %O{description}, which names %A{target} rather than a connected socket (this is a bug in the caller that recorded the park)."

    /// Whether the open file description `description` carries `O_NONBLOCK`.
    let private nonBlockingNow<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (description : OpenFileDescriptionId)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : bool
        =
        (OpenFileTable.get "UnixReadWrite" description system.Machine.OpenFiles).NonBlocking

    let private finishConnectionRead<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (parked : ParkedConnectionRead<'Address>)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<ReadOutcome * ProcessView<'Thread, 'Handler, 'Address>, ReadRefusal>
        =
        match parked.Socket with
        | SleepTarget.EndedByClose _ ->
            // Measured on Darwin 27.0.0 (`tcp-blocking.c`, section R-close):
            // closing the descriptor the read was made through ends it with
            // EBADF, unlike a pipe read's end of file.
            Ok (ReadOutcome.Answered (ReadAnswer.Failed UnixError.EBADF), UnixParkState.unpark thread system)
        | SleepTarget.Waiting (reader, _) ->

        let socketId, connectionId, connectionEnd =
            parkedConnection "finishRead" thread reader system

        let transfer = (UnixMachineState.connection connectionId system.Machine).Transfer
        let finished = UnixParkState.unpark thread system

        let givesUp () =
            Ok (ReadOutcome.Answered (ReadAnswer.Failed UnixError.EAGAIN), finished)

        match wokenByDeadline thread parked.Deadline system with
        | Error refusal -> Error (ReadRefusal.Interruption refusal)
        | Ok true -> givesUp ()
        | Ok false ->

        if TcpTransfer.readAnswers connectionEnd transfer then
            // Measured on Linux 6.18.5 (`tcp-blocking.c`, section D-read): a
            // reader woken by bytes and signalled, held off the CPU until both
            // had happened, answered the bytes in 40 trials of 40, whichever
            // came first, as `tcp_recvmsg` looks at the queue before it looks
            // for a signal. On Darwin a pending signal beats bytes, a FIN and a
            // reset alike (`SyscallInterruption.beforeCompleting`).
            match SyscallInterruption.beforeCompleting thread system with
            | Error refusal -> Error (ReadRefusal.Interruption refusal)
            | Ok (SyscallInterruption.Completion.Interrupted interruption) ->
                Ok (ReadOutcome.Interrupted, OwedReturns.interrupt thread interruption finished)
            | Ok SyscallInterruption.Completion.Completes ->

            let answer, wakes, after =
                TcpTransfer.read connectionEnd parked.Call parked.Count transfer

            let committed () : ProcessView<'Thread, 'Handler, 'Address> =
                { finished with
                    Machine =
                        UnixMachineState.withTransfer
                            finished.Scheduling.NanosecondsSinceBoot
                            connectionId
                            after
                            finished.Machine
                }
                |> SocketWake.signalTransfer connectionId wakes

            let answered (answer : ReadAnswer) =
                Ok (ReadOutcome.Answered answer, committed ())

            // Measured on both (`tcp-blocking.c`, sections R-data, R-fin and
            // R-reset): the bytes, end of file, and ECONNRESET, which the read
            // takes, as a read made then answers. A peek answers as a peek
            // made then (`tcp-recv-send.c` section P): the bytes stay queued,
            // and only Linux's takes the error.
            match answer with
            | TcpReadAnswer.WouldBlock ->
                failwith
                    $"UnixReadWrite.finishRead: socket %O{socketId} has an answer for a read by TcpTransfer.readAnswers, and TcpTransfer.read would sleep (this is a bug in this library)."
            | TcpReadAnswer.EndOfFile -> answered (ReadAnswer.Completed CopyOutBytes.empty)
            | TcpReadAnswer.Failed error -> answered (ReadAnswer.Failed (TcpError.toUnixError error))
            | TcpReadAnswer.Bytes bytes when bytes.IsEmpty ->
                answered (ReadAnswer.Completed (CopyOutBytes.ofImmutableArray bytes))
            | TcpReadAnswer.Bytes bytes ->
                match TransferBuffer.copy 0 bytes.Length parked.Buffer with
                | TransferCopy.Whole -> answered (ReadAnswer.Completed (CopyOutBytes.ofImmutableArray bytes))
                | TransferCopy.Faults
                | TransferCopy.FaultsPartWay -> Error (ReadRefusal.ConnectionFault socketId)
                | TransferCopy.Refused refusal -> Error (ReadRefusal.Buffer refusal)
        elif timedOut parked.Deadline system then
            givesUp ()
        else

        // Measured on both (`tcp-blocking.c`, sections R-eintr and
        // R-restart): EINTR without SA_RESTART, and on sleeping with it; and
        // so for a read whose description became non-blocking while it slept
        // (`docs/probes/nonblocking-asleep`, row T-read).
        match SyscallInterruption.ofPark thread system with
        | Error refusal -> Error (ReadRefusal.Interruption refusal)
        | Ok (Some interruption) -> Ok (ReadOutcome.Interrupted, OwedReturns.interrupt thread interruption finished)
        | Ok None when nonBlockingNow reader system -> Error (ReadRefusal.ConnectionBecameNonBlocking socketId)
        | Ok None ->
            let parkedAgain =
                ParkedSyscall.ConnectionRead
                    { parked with
                        Deadline = nextSleepDeadline _.ReceiveTimeout socketId parked.Deadline system
                    }

            Ok (
                ReadOutcome.WouldBlock (WakeCondition.ofPark parkedAgain),
                Parking.parkWaiting thread parkedAgain system
            )

    /// The UDP socket the open file description `description`, which a thread
    /// parked in a datagram receive in `syscall` holds, names.
    let private parkedDatagramSocket<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (syscall : string)
        (thread : 'Thread)
        (description : OpenFileDescriptionId)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : SocketId
        =
        match OpenFileTable.tryFind description system.Machine.OpenFiles with
        | None ->
            failwith
                $"UnixReadWrite.%s{syscall}: thread %O{thread} sleeps on open file description %O{description}, which is not in the table, but a park holds its description until the call returns (this is a bug in this library, or in a caller that ended a park without its finishing call or assembled the state by hand)."
        | Some found ->
            match found.Target with
            | OpenFileTarget.Socket socketId when
                SocketTable.receivesDatagrams (UnixMachineState.socket socketId system.Machine)
                ->
                socketId
            | target ->
                failwith
                    $"UnixReadWrite.%s{syscall}: thread %O{thread} sleeps in a datagram receive on open file description %O{description}, which names %A{target} rather than a UDP socket (this is a bug in the caller that recorded the park)."

    /// What a woken datagram receive finds, before it takes anything.
    [<RequireQualifiedAccess>]
    type private WokenDatagramReceive<'Address> =
        /// It fails with `error`, taking nothing: a Darwin close has ended it
        /// (`EBADF`), or it has timed out (`EAGAIN`).
        | Fails of error : UnixError
        /// The socket `socket`, through the open file description it holds,
        /// has a datagram or the pending error for it, and no signal ends it
        /// first.
        | Completes of description : OpenFileDescriptionId * fd : int * socket : SocketId
        /// A signal ends it before it takes anything.
        | Interrupted of interruption : Interruption
        /// It finds nothing, and parks again, asleep, for a new wake:
        /// `parked` is its park for that sleep, which no arrival has chosen.
        | SleepsAgain of parked : ParkedSyscall<'Address>

    /// What the datagram receive `parked`, which `thread` is asleep in and
    /// which `UnixWait.wake` has woken, finds.
    ///
    /// Measured on Linux 6.18.5 (`udp-sleepers.c` V4, V7 and V12, in
    /// docs/plans/2026-10-18-udp-data-path): a receive still asleep when a
    /// signal came, with a datagram queued, answered the datagram rather
    /// than `EINTR`, as `__skb_wait_for_more_packets` looks at the queue
    /// before it looks for a signal. Darwin's `soreceive` is the one a
    /// connected socket's read runs, where a pending signal beats bytes
    /// (`SyscallInterruption.beforeCompleting`).
    let private wokenDatagramReceive<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (syscall : string)
        (thread : 'Thread)
        (parked : ParkedDatagramReceive<'Address>)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<WokenDatagramReceive<'Address>, SyscallInterruptionRefusal>
        =
        match parked.Socket with
        | SleepTarget.EndedByClose _ ->
            // Measured on Darwin 27.0.0 (`udp-sleepers.c` V11 and V12): a
            // close the drain of the socket ends answers EBADF.
            Ok (WokenDatagramReceive.Fails UnixError.EBADF)
        | SleepTarget.Waiting (reader, fd) ->

        let socketId = parkedDatagramSocket syscall thread reader system
        let receiver = UnixMachineState.datagramReceiver socketId system.Machine

        match wokenByDeadline thread parked.Deadline system with
        | Error refusal -> Error refusal
        | Ok true -> Ok (WokenDatagramReceive.Fails UnixError.EAGAIN)
        | Ok false ->

        if DatagramReceiver.answers receiver then
            match SyscallInterruption.beforeCompleting thread system with
            | Error refusal -> Error refusal
            | Ok (SyscallInterruption.Completion.Interrupted interruption) ->
                Ok (WokenDatagramReceive.Interrupted interruption)
            | Ok SyscallInterruption.Completion.Completes -> Ok (WokenDatagramReceive.Completes (reader, fd, socketId))
        elif timedOut parked.Deadline system then
            Ok (WokenDatagramReceive.Fails UnixError.EAGAIN)
        else

        match SyscallInterruption.ofPark thread system with
        | Error refusal -> Error refusal
        | Ok (Some interruption) -> Ok (WokenDatagramReceive.Interrupted interruption)
        | Ok None ->
            { parked with
                Deadline = nextSleepDeadline _.ReceiveTimeout socketId parked.Deadline system
            }
            |> ParkedSyscall.DatagramReceive
            |> WokenDatagramReceive.SleepsAgain
            |> Ok

    let private finishDatagramRead<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (parked : ParkedDatagramReceive<'Address>)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<ReadOutcome * ProcessView<'Thread, 'Handler, 'Address>, ReadRefusal>
        =
        let call =
            match parked.Call with
            | ParkedDatagramReceiveCall.Read -> DatagramReceiveCall.Read
            | ParkedDatagramReceiveCall.Receive peek -> DatagramReceiveCall.Receive (peek, false)
            | ParkedDatagramReceiveCall.ReceiveFrom _ ->
                failwith
                    $"UnixReadWrite.finishRead: thread %O{thread} is asleep in a recvfrom, which finishRecvFrom finishes (this is a bug in this library)."
            | ParkedDatagramReceiveCall.ReceiveMessage _ ->
                failwith
                    $"UnixReadWrite.finishRead: thread %O{thread} is asleep in a recvmsg, which finishRecvMsg finishes (this is a bug in this library)."

        let finished = UnixParkState.unpark thread system

        match wokenDatagramReceive "finishRead" thread parked system with
        | Error refusal -> Error (ReadRefusal.Interruption refusal)
        | Ok (WokenDatagramReceive.Fails error) -> Ok (ReadOutcome.Answered (ReadAnswer.Failed error), finished)
        | Ok (WokenDatagramReceive.Interrupted interruption) ->
            Ok (ReadOutcome.Interrupted, OwedReturns.interrupt thread interruption finished)
        | Ok (WokenDatagramReceive.SleepsAgain parkedAgain) ->
            match parked.Socket with
            | SleepTarget.Waiting (reader, _) when nonBlockingNow reader system ->
                Error (ReadRefusal.DatagramBecameNonBlocking (parkedDatagramSocket "finishRead" thread reader system))
            | _ ->
                Ok (
                    ReadOutcome.WouldBlock (WakeCondition.ofPark parkedAgain),
                    Parking.parkWaiting thread parkedAgain system
                )
        | Ok (WokenDatagramReceive.Completes (reader, fd, socketId)) ->
            receiveDatagram thread fd reader call parked.Count false parked.Buffer socketId finished
            |> Result.mapError (fun refusal ->
                match refusal with
                | DatagramReceiveRefusal.Fault -> ReadRefusal.DatagramFault socketId
                | DatagramReceiveRefusal.PartialFault -> ReadRefusal.PartialFault
                | DatagramReceiveRefusal.Buffer refusal -> ReadRefusal.Buffer refusal
            )
            |> Result.map (fun (outcome, after) ->
                match outcome with
                | ReadOutcome.WouldBlock _ ->
                    failwith
                        $"UnixReadWrite.finishRead: socket %O{socketId} has a datagram or an error for a receive, and the receive would sleep (this is a bug in this library)."
                | ReadOutcome.Answered _
                | ReadOutcome.Interrupted -> outcome, after
            )

    let private finishPipeRead<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (parked : ParkedPipeRead<'Address>)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<ReadOutcome * ProcessView<'Thread, 'Handler, 'Address>, ReadRefusal>
        =
        match parked.Reader with
        | SleepTarget.EndedByClose _ ->
            // Measured on Darwin 27.0.0 (`close-ends-call.c`, sections P1, P5
            // and P6): end of file. The close moved the read end's atime as it
            // ended the call (section P8), and whatever has happened since
            // happened after the call returned.
            Ok (ReadOutcome.Answered (ReadAnswer.Completed CopyOutBytes.empty), (UnixParkState.unpark thread system))
        | SleepTarget.Waiting (reader, _) ->

        let pipeId = parkedPipe "finishRead" thread reader PipeEnd.Read system
        let pipe = UnixMachineState.pipe pipeId system.Machine

        // Measured on Darwin (pipe-blocking.c section L): the read end's atime
        // moves when the sleeping call ends, however it ends (bytes, end of
        // file, EINTR, or a restart), and not while it sleeps.
        let finished = (UnixParkState.unpark thread system) |> touchedByRead pipeId

        let held = PipeBuffer.held pipe.Buffer

        if
            held > 0
            || not (UnixMachineState.pipeEndOpen pipeId pipe PipeEnd.Write system.Machine)
        then
            // Measured on Linux 6.18.5 (pipe-blocking.c section H1): a reader
            // with a byte to read and a signal pending answered the byte,
            // whichever came first. On Darwin a pending signal beats bytes and
            // end of file alike (`SyscallInterruption.beforeCompleting`).
            match SyscallInterruption.beforeCompleting thread system with
            | Error refusal -> Error (ReadRefusal.Interruption refusal)
            | Ok (SyscallInterruption.Completion.Interrupted interruption) ->
                Ok (ReadOutcome.Interrupted, OwedReturns.interrupt thread interruption finished)
            | Ok SyscallInterruption.Completion.Completes ->

            if held = 0 then
                Ok (ReadOutcome.Answered (ReadAnswer.Completed CopyOutBytes.empty), finished)
            else

            match TransferBuffer.copy 0 (min held parked.Count) parked.Buffer with
            | TransferCopy.Faults ->
                // Measured on both (pipe-blocking.c section G1): the woken read
                // answers EFAULT, and the bytes stay in the pipe.
                Ok (ReadOutcome.Answered (ReadAnswer.Failed UnixError.EFAULT), finished)
            | TransferCopy.FaultsPartWay -> Error ReadRefusal.PartialFault
            | TransferCopy.Refused refusal -> Error (ReadRefusal.Buffer refusal)
            | TransferCopy.Whole ->

            let bytes, finished = takeFromPipe pipeId parked.Count finished
            Ok (ReadOutcome.Answered (ReadAnswer.Completed (CopyOutBytes.ofImmutableArray bytes)), finished)
        else

        // Unlike a write, a read whose description became non-blocking while
        // it slept answers a signal as a blocking one does, on both (measured,
        // `docs/probes/nonblocking-asleep`, row P-read): Linux's `pipe_read`
        // returns as soon as its sleep is interrupted.
        match SyscallInterruption.ofPark thread system with
        | Error refusal -> Error (ReadRefusal.Interruption refusal)
        | Ok (Some interruption) -> Ok (ReadOutcome.Interrupted, OwedReturns.interrupt thread interruption finished)
        | Ok None when givesUpWhenBeaten reader system ->
            Ok (ReadOutcome.Answered (ReadAnswer.Failed UnixError.EAGAIN), finished)
        | Ok None ->
            // Measured on both (pipe-blocking.c section A3): a reader that
            // finds the pipe empty again sleeps at the back of the queue.
            let parkedAgain = ParkedSyscall.PipeRead parked

            Ok (
                ReadOutcome.WouldBlock (WakeCondition.ofPark parkedAgain),
                Parking.parkWaiting thread parkedAgain system
            )

    let private finishInotifyRead<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (parked : ParkedInotifyRead<'Address>)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<ReadOutcome * ProcessView<'Thread, 'Handler, 'Address>, ReadRefusal>
        =
        let finished = UnixParkState.unpark thread system

        let state =
            OpenFileTable.inotifyState "UnixReadWrite.finishRead" parked.Instance system.Machine.OpenFiles

        if not (InotifyQueue.isEmpty state.Queue) then
            // `inotify_read` looks for a record before it looks for a signal,
            // so a record beats a signal pending as it wakes.
            match SyscallInterruption.beforeCompleting thread system with
            | Error refusal -> Error (ReadRefusal.Interruption refusal)
            | Ok (SyscallInterruption.Completion.Interrupted interruption) ->
                Ok (ReadOutcome.Interrupted, OwedReturns.interrupt thread interruption finished)
            | Ok SyscallInterruption.Completion.Completes ->
                takeInotifyRecords parked.Instance parked.Buffer parked.Count finished
                |> Result.map (fun (answer, system) -> ReadOutcome.Answered answer, system)
        // Then at the description's `O_NONBLOCK`, which it reads again each
        // time it wakes: measured (`inotify-descriptor-probe.c` row S
        // two-sleepers-one-record), of two readers asleep on one instance when
        // its description became non-blocking, one took the record and the
        // other answered EAGAIN.
        elif nonBlockingNow parked.Instance system then
            Ok (ReadOutcome.Answered (ReadAnswer.Failed UnixError.EAGAIN), finished)
        else

        match SyscallInterruption.ofPark thread system with
        | Error refusal -> Error (ReadRefusal.Interruption refusal)
        | Ok (Some interruption) -> Ok (ReadOutcome.Interrupted, OwedReturns.interrupt thread interruption finished)
        | Ok None ->
            let parkedAgain = ParkedSyscall.InotifyRead parked

            Ok (
                ReadOutcome.WouldBlock (WakeCondition.ofPark parkedAgain),
                Parking.parkWaiting thread parkedAgain system
            )

    let private finishReadHolding<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<ReadOutcome * ProcessView<'Thread, 'Handler, 'Address>, ReadRefusal>
        =
        UnixThreadTable.expectParked
            "UnixReadWrite.finishRead"
            (fun parked ->
                match parked with
                | ParkedSyscall.PipeRead parked -> Some (finishPipeRead thread parked system)
                | ParkedSyscall.ConnectionRead ({
                                                    Message = None
                                                } as parked) -> Some (finishConnectionRead thread parked system)
                | ParkedSyscall.InotifyRead parked -> Some (finishInotifyRead thread parked system)
                | ParkedSyscall.DatagramReceive ({
                                                     Call = ParkedDatagramReceiveCall.Read
                                                 } as parked)
                | ParkedSyscall.DatagramReceive ({
                                                     Call = ParkedDatagramReceiveCall.Receive _
                                                 } as parked) -> Some (finishDatagramRead thread parked system)
                | _ -> None
            )
            thread
            system.Threads

    /// `tryFinishRead` once `Entry` has admitted its caller.
    let internal tryFinishReadIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<ReadOutcome * ProcessView<'Thread, 'Handler, 'Address>, ReadRefusal>
        =
        // The call's reference to the read end goes as it returns, and with it
        // the read end, if no descriptor names it any more
        // (`open-file-references.c` section B1).
        ObjectLifetime.finishReleasingPark "UnixReadWrite.finishRead" thread (finishReadHolding thread) system

    /// `finishRead`, with a refusal answered as the `Error` rather than raised.
    let internal tryFinishRead<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<ReadOutcome * UnixSystem<'Thread, 'Handler, 'Address>, ReadRefusal>
        =
        Entry.call
            "UnixReadWrite.finishRead"
            CallerRequirement.Woken
            caller
            (Shape.result Shape.withSystem)
            (tryFinishReadIn (Caller.thread caller))
            system

    /// Finish the `read` or `recv` `caller` is asleep in: look at the pipe, the
    /// connection, the UDP socket or the inotify instance again, as a woken
    /// real read does, and answer.
    ///
    /// Bytes in the pipe are read, up to the count the call was made with, into
    /// the buffer it was made with: a buffer naming no storage answers `EFAULT`
    /// and leaves them there. A pipe still empty with no write end open is end
    /// of file. Under Linux either beats a signal pending for the thread, whose
    /// handlers run as the call returns; under Darwin a signal with a handler
    /// pending for the thread beats either, and interrupts the call
    /// (`ReadOutcome.Interrupted`).
    ///
    /// A pipe still empty with a write end open, and a signal the thread would
    /// take as it returned to user mode, interrupts the call
    /// (`ReadOutcome.Interrupted`), and the thread's return
    /// (`UnixSignal.onReturnToUser`) says whether it fails with `EINTR` or
    /// restarts. With no such signal, the thread sleeps again, behind every
    /// other park; except that on Darwin, whose every sleeper wakes, one that
    /// finds nothing through a description that has since become non-blocking
    /// answers `EAGAIN`. An answer, `Interrupted` included, clears the park.
    ///
    /// A read a close has ended (`SleepTarget.EndedByClose`, under Darwin)
    /// answers end of file, whatever the pipe holds by now and whatever signal
    /// is pending: the close moved the timestamps and released the read end.
    ///
    /// A read or `recv` of a connected socket answers, once there is
    /// something to answer, what the same call made then would: the bytes
    /// waiting, up to its count (left queued by `MSG_PEEK`), end of file, or
    /// a reset's error, which it takes unless it is a Darwin peek; a buffer
    /// naming no storage, with bytes to copy, is refused. A signal is as for a
    /// pipe: under Linux
    /// the answer beats it, and under Darwin it beats the answer; with
    /// nothing to answer, it interrupts the read, `Interrupted`. With
    /// neither, the read sleeps again, refused instead if its description has
    /// become non-blocking. One a
    /// close has ended, under Darwin, answers `EBADF`.
    ///
    /// A read or `recv` of a UDP socket is the same, with a datagram or the
    /// pending error what there is to answer, as the same call made then
    /// would answer it; under Darwin a close of a descriptor it, or another
    /// receive on the socket, slept through has ended it with `EBADF`.
    /// `finishRecvFrom` finishes a `recvfrom`.
    ///
    /// A receive on a socket that had an `SO_RCVTIMEO` has a deadline
    /// (`ParkedConnectionRead.Deadline`), and answers `EAGAIN`, taking nothing,
    /// if it finds that the deadline has ended it. Under Linux that is when the
    /// deadline has passed by now and there is nothing to answer, whatever
    /// signal is pending; and one that sleeps again keeps its deadline. Under
    /// Darwin it is when its deadline alone woke it, whatever has come since;
    /// one that something else woke is as one with no timeout, and if it sleeps
    /// again has a new deadline from the option as it then is; and one that a
    /// single wake found both its deadline and something else for is refused,
    /// since Darwin answers whichever came first. If a signal woke a receive with
    /// a timeout and has gone since, and there is nothing to answer, it is
    /// refused: what a real one then does is unmeasured.
    ///
    /// A read of an inotify instance answers, once the instance holds a
    /// record, as the same call made then would, the record beating a signal
    /// pending. With none, it answers `EAGAIN` if its description has become
    /// non-blocking while it slept; otherwise a signal interrupts it,
    /// `Interrupted`, as for a pipe; and otherwise it sleeps
    /// again. No close ends it.
    ///
    /// `caller` must be parked in a `read` or a `recv`, and woken
    /// (`UnixWait.wake`).
    let finishRead<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : ReadOutcome * UnixSystem<'Thread, 'Handler, 'Address>
        =
        tryFinishRead caller system
        |> Refusal.orRaise "UnixReadWrite.finishRead" ReadRefusal.kind ReadRefusal.describe


    /// The socket `fd` names and the open file description it is reached
    /// through, for `recv(2)` and `send(2)`: `EBADF` for a descriptor that is
    /// not open, and `ENOTSOCK` for one that names anything but a socket
    /// (measured on both, `tcp-recv-send.c` section O, for a regular file and
    /// each end of a pipe).
    let private socketOf<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (fd : int)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<OpenFileDescriptionId * OpenFileDescription * SocketId, UnixError>
        =
        match FileDescriptorRegistry.tryFindWithId fd (UnixSystemState.fileDescriptors system) with
        | None -> Error UnixError.EBADF
        | Some (descriptionId, description) ->
            match description.Target with
            | OpenFileTarget.Socket socketId -> Ok (descriptionId, description, socketId)
            | OpenFileTarget.File _
            | OpenFileTarget.Directory _
            | OpenFileTarget.Fifo _
            | OpenFileTarget.Inotify _
            | OpenFileTarget.Pipe _
            | OpenFileTarget.CharacterDevice _
            | OpenFileTarget.Epoll _
            | OpenFileTarget.Kqueue _ -> Error UnixError.ENOTSOCK

    /// The screen `recv(2)` and `send(2)` make of a buffer of `count` bytes,
    /// one call's worth, before they look up the descriptor: `Ok true` for
    /// `EFAULT`. Measured (`tcp-recv-send.c` section O): Linux's
    /// `import_ubuf` comes first, so `(void*)-1` is `EFAULT` ahead of `EBADF`
    /// and `ENOTSOCK`, at length 0 too, and a null buffer passes; Darwin
    /// screens nothing, which the platform's `UserBufferCheck.AtCopyTime`
    /// already says.
    let private screenedFirst<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (buffer : UserBuffer<'Address>)
        (count : int)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<bool, BufferRefusal>
        =
        UserBufferCheck.faultsBeforeOperationFor (UnixMachineState.userBufferCheck system.Machine) buffer (uint64 count)

    /// `tryRecv` once `Entry` has admitted its caller.
    let private tryRecvIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (fd : int)
        (buffer : UserBuffer<'Address>)
        (count : uint64)
        (flags : int)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<ReadOutcome * ProcessView<'Thread, 'Handler, 'Address>, ReceiveRefusal>
        =
        let platform = system.Machine.UnixPlatform

        match ReceiveFlags.decode (SimulatedUnixPlatform.flavour platform) flags with
        | Error unmodelled -> Error (ReceiveRefusal.UnmodelledFlags unmodelled)
        // Linux's MSG_TRUNC makes a receive return more than it copies, which
        // `ReadAnswer` cannot say: `recvfrom` answers it.
        | Ok flags when flags.Truncate -> Error (ReceiveRefusal.UnmodelledFlags [ MessageFlag.Truncate ])
        | Ok flags ->

        if count > uint64 System.Int32.MaxValue then
            Error (ReceiveRefusal.UnmeasuredCount count)
        else

        let count = oneCallsWorth platform count

        let answered (answer : ReadAnswer) =
            Ok (ReadOutcome.Answered answer, system)

        match screenedFirst buffer count system with
        | Error refusal -> Error (ReceiveRefusal.Buffer refusal)
        | Ok true -> answered (ReadAnswer.Failed UnixError.EFAULT)
        | Ok false ->

        match socketOf fd system with
        | Error error -> answered (ReadAnswer.Failed error)
        | Ok (descriptionId, description, socketId) ->

        let socket = UnixMachineState.socket socketId system.Machine

        if SocketTable.receivesDatagrams socket then
            receiveDatagram
                thread
                fd
                descriptionId
                (DatagramReceiveCall.Receive (flags.Peek, false))
                count
                (description.NonBlocking || flags.DontWait)
                (TransferBuffer.Single buffer)
                socketId
                system
            |> Result.mapError (fun refusal ->
                match refusal with
                | DatagramReceiveRefusal.Fault -> ReceiveRefusal.DatagramFault socketId
                | DatagramReceiveRefusal.PartialFault ->
                    failwith
                        "UnixReadWrite.recv: the call's one buffer faults part of the way through it (this is a bug in this library)."
                | DatagramReceiveRefusal.Buffer refusal -> ReceiveRefusal.Buffer refusal
            )
        else

        match SocketPhase.connectionEnd socket.Phase with
        | None -> Error (ReceiveRefusal.UnmodelledSocketPhase (socketId, socket.Domain, socket.Kind, socket.Phase))
        | Some (connectionId, connectionEnd) ->

        let call =
            if flags.Peek then
                TcpReceiveCall.Peek
            else
                TcpReceiveCall.Receive

        readConnection
            thread
            fd
            descriptionId
            (TransferBuffer.Single buffer)
            count
            call
            None
            (description.NonBlocking || flags.DontWait)
            socketId
            connectionId
            connectionEnd
            system
        |> Result.mapError (fun refusal ->
            match refusal with
            | ConnectionCopyRefusal.Fault socket -> ReceiveRefusal.ConnectionFault socket
            | ConnectionCopyRefusal.Buffer refusal -> ReceiveRefusal.Buffer refusal
        )

    /// `recv`, with a refusal answered as the `Error` rather than raised.
    let internal tryRecv<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (buffer : UserBuffer<'Address>)
        (count : uint64)
        (flags : int)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<ReadOutcome * UnixSystem<'Thread, 'Handler, 'Address>, ReceiveRefusal>
        =
        Entry.call
            "UnixReadWrite.recv"
            CallerRequirement.Running
            caller
            (Shape.result Shape.withSystem)
            (tryRecvIn (Caller.thread caller) fd buffer count flags)
            system

    /// `recv(2)`: read up to `count` bytes queued at the socket which `fd`
    /// names, under the flag word `flags`, raw in the flavour's numbering
    /// (`MessageFlag.number`). The answer carries the bytes, and the client
    /// stores them in the process's buffer (see "What every client does" in
    /// the README).
    ///
    /// It answers as `read(2)` does, except where the measurements show a
    /// difference (`tcp-transfer.c` section S, `tcp-recv-send.c`):
    ///
    /// - **The order.** On Linux the buffer is screened before the descriptor
    ///   is looked up, so an out-of-range buffer is `EFAULT` ahead of `EBADF`
    ///   and `ENOTSOCK`. A descriptor that names no socket is `ENOTSOCK`.
    /// - **A count of zero** is `read`'s 0 on Darwin, and on Linux what a
    ///   longer one would answer, but for taking no bytes: `EAGAIN`, or a
    ///   sleep until bytes, a FIN or a reset arrive.
    /// - **`MSG_PEEK`** answers the bytes without taking them, and a pending
    ///   error, which Linux takes and Darwin leaves pending. It sleeps as a
    ///   read does.
    /// - **`MSG_DONTWAIT`** makes the call non-blocking whatever the
    ///   description says.
    /// - **`MSG_NOSIGNAL`** changes nothing.
    ///
    /// On a UDP socket it is `read` but for those flags, and for a count of
    /// zero, which on Linux sleeps until a datagram or the ICMP error comes,
    /// as a longer one does, and takes the datagram.
    ///
    /// Every other flag is refused, `MSG_TRUNC` among them, as is a count
    /// above `INT_MAX` and a socket that is neither a UDP socket nor an end of
    /// a connection.
    /// The client finishes a call that sleeps with `finishRead`, as it does a
    /// `read`.
    ///
    /// Fails loudly if `caller` is not a thread of one of the system's processes, or is
    /// already asleep in a syscall.
    let recv<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (buffer : UserBuffer<'Address>)
        (count : uint64)
        (flags : int)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : ReadOutcome * UnixSystem<'Thread, 'Handler, 'Address>
        =
        tryRecv caller fd buffer count flags system
        |> Refusal.orRaise "UnixReadWrite.recv" ReceiveRefusal.kind ReceiveRefusal.describe

    /// The object a `pread` or `preadv` at `offset` will read from, once every
    /// question that precedes the buffer screen has been settled. Only a file or
    /// a device reaches it: the call needs a seekable object, and a directory is
    /// one, so a directory's EISDIR comes from its own operation (`readAt`)
    /// rather than from here.
    let private preadTarget<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (fd : int)
        (offset : int64)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<PReadTarget, UnixError>
        =
        let flavour = SimulatedUnixPlatform.flavour system.Machine.UnixPlatform

        let offsetInvalid = offset < 0L

        // The order of the checks below is measured, and it differs between the
        // flavours. On a *single-fault* input they agree on every row; they part
        // company only when two things are wrong at once, which is why an
        // ordering has to be pinned at all:
        //
        //   input                          Linux    Darwin
        //   negative offset + bad fd       EINVAL   EBADF
        //   negative offset + pipe         EINVAL   ESPIPE
        //   negative offset + socket       EINVAL   ESPIPE
        //   negative offset + event queue  EINVAL   ESPIPE
        //   negative offset + O_WRONLY     EINVAL   EBADF
        //   negative offset + directory    EINVAL   EINVAL
        //   negative offset + bad address  EINVAL   EINVAL
        //
        // Linux validates the offset before it even looks the descriptor up
        // (`do_pread` checks `pos < 0` ahead of `fdget`); Darwin resolves the
        // descriptor, its seekability and its access mode first, and only then
        // the offset. Both orders are followed rather than one being imposed on
        // the other, because both are fully measured.
        //
        // `EISDIR` and the buffer screen both follow the offset check on
        // *both* — the last two rows — so only the descriptor steps actually
        // move, and one flag suffices rather than two orderings.
        let offsetCheckedBeforeDescriptor =
            match flavour with
            | SimulatedUnixFlavour.Linux -> true
            | SimulatedUnixFlavour.Darwin -> false

        if offsetCheckedBeforeDescriptor && offsetInvalid then
            Error UnixError.EINVAL
        else

        match FileDescriptorRegistry.tryFind fd (UnixSystemState.fileDescriptors system) with
        | None -> Error UnixError.EBADF
        | Some description ->

        // Whether this description was opened for reading at all. Two arms
        // below need it and neither may guess: for a pipe it breaks the
        // ESPIPE/EBADF tie, and for a regular file it is the whole answer.
        let readable = FileAccessMode.permitsRead description.AccessMode

        // What a seekable object answers ahead of the buffer screen.
        let seekable (target : PReadTarget) : Result<PReadTarget, UnixError> =
            if not readable then
                // A descriptor not open for reading: EBADF on both, which is
                // `vfs_read`'s answer for a file whose `FMODE_READ` is
                // clear.
                //
                // Ahead of Darwin's offset check rather than after it, and
                // measured: `pread(wronlyFd, buf, 4, -1)` is EBADF on Darwin
                // but EINVAL on Linux, so on Darwin the access mode is
                // settled before the offset is looked at, exactly as
                // seekability is above. On Linux this ordering cannot be
                // observed, the offset check having already run.
                Error UnixError.EBADF
            elif not offsetCheckedBeforeDescriptor && offsetInvalid then
                // Darwin's turn to validate the offset: it has now resolved
                // the descriptor, its seekability and its access mode, which
                // is exactly the window in which it differs from Linux.
                Error UnixError.EINVAL
            else
                Ok target

        match description.Target with
        | OpenFileTarget.Pipe _ ->
            // `pread` needs a seekable object, and a pipe is not one. A
            // write end therefore fails two different tests at once:
            // neither seekable nor open for reading. Measured, the flavours
            // break that tie differently:
            //
            //   descriptor                        Linux    Darwin
            //   pipe read end (unseekable)        ESPIPE   ESPIPE
            //   pipe write end (also unreadable)  ESPIPE   EBADF
            //   regular file O_WRONLY (seekable)  EBADF    EBADF
            //
            // So Linux lets unseekability win and Darwin lets unreadability
            // win. The third row is the control that shows this is about the
            // tie rather than about readability generally, and it is the
            // `not readable` arm further down.
            match flavour with
            | SimulatedUnixFlavour.Darwin when not readable -> Error UnixError.EBADF
            | SimulatedUnixFlavour.Darwin
            | SimulatedUnixFlavour.Linux -> Error UnixError.ESPIPE
        // Measured on both flavours through an `O_RDWR` description:
        // ESPIPE. A write-only end is a tie between unseekable and
        // unreadable, which is unmeasured for a FIFO.
        | OpenFileTarget.Fifo _ when readable -> Error UnixError.ESPIPE
        | OpenFileTarget.Fifo (inode, _) -> ReservedFifo.fail "UnixReadWrite.pread" inode
        | OpenFileTarget.Kqueue _
        | OpenFileTarget.Epoll _ ->
            // Unseekable on both, with no tie to break: an event queue's description
            // is `ReadWrite`, so the unreadability arm above cannot apply to
            // it. Measured, `pread(queue, buf, 8, 0)` and
            // `pread(queue, buf, 0, 0)` are both ESPIPE on both flavours, and
            // so is `pread(queue, (void*)-1, 8, 0)` — unseekability precedes
            // the buffer screen, which is why this is classified here rather
            // than after it.
            //
            // Note that this is *not* what `read` says of the same
            // descriptor, which is EINVAL on Linux and ENXIO on Darwin: the
            // object has no read operation at all, and `pread` never gets as
            // far as asking, having already failed on seekability.
            Error UnixError.ESPIPE
        // Measured on Linux, with a record queued and without
        // (`inotify-descriptor-probe.c` rows D pread-empty and
        // pread-with-record): ESPIPE, the record left queued.
        | OpenFileTarget.Inotify _ -> Error UnixError.ESPIPE
        | OpenFileTarget.Socket _ ->
            // Unseekable on both, for the same reason the event queue is, and
            // measured on a TCP, a UDP and a Unix-domain socket alike.
            //
            // Unlike `read`, this does not depend on the socket's phase:
            // every socket is unseekable whatever it is connected to, so
            // `pread` never reaches the socket's own read operation.
            Error UnixError.ESPIPE
        | OpenFileTarget.File (inode, _)
        | OpenFileTarget.Directory (inode, _) -> seekable (PReadTarget.File inode)
        // Seekable as far as `pread` asks: measured on Linux, 16@0 and
        // 16@2^40 answer as `read` does (`devices.c`, PREAD rows).
        | OpenFileTarget.CharacterDevice (_, device, _) -> seekable (PReadTarget.CharacterDevice device)

    /// What `target`'s own read operation answers of a read of `count` bytes at
    /// `offset` into `buffer`, once the buffer screen has let it through.
    let private readAt<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (fd : int)
        (target : PReadTarget)
        (buffer : TransferBuffer<'Address>)
        (count : uint64)
        (offset : int64)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<ReadAnswer * ProcessView<'Thread, 'Handler, 'Address>, PReadRefusal>
        =
        let platform = system.Machine.UnixPlatform

        // Linux's sum check holds for a device too, whose `pread` takes the
        // offset it is given: measured, 16@INT64_MAX is EINVAL there.
        match readAnsweredByPosition (positionCheck platform offset count) with
        | Some answer -> Ok (answer, system)
        | None ->

        match target with
        | PReadTarget.CharacterDevice device ->
            match readDevice device buffer (oneCallsWorth platform count) system with
            | Error refusal -> Error (PReadRefusal.ofTransfer refusal)
            | Ok answer -> Ok answer
        | PReadTarget.File inode ->

        match readFileAt "pread" fd inode offset buffer (oneCallsWorth platform count) system with
        | Error refusal -> Error (PReadRefusal.ofTransfer refusal)
        | Ok (Error error, system) -> Ok (ReadAnswer.Failed error, system)
        | Ok (Ok bytes, system) -> Ok (ReadAnswer.Completed bytes, system)

    /// `tryPread` once `Entry` has admitted its caller.
    let private tryPreadIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (fd : int)
        (buffer : UserBuffer<'Address>)
        (count : uint64)
        (offset : int64)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<ReadAnswer * ProcessView<'Thread, 'Handler, 'Address>, PReadRefusal>
        =
        let platform = system.Machine.UnixPlatform

        if countRefused platform count then
            Ok (ReadAnswer.Failed UnixError.EINVAL, system)
        else

        match preadTarget fd offset system with
        | Error error -> Ok (ReadAnswer.Failed error, system)
        // devfs holds no regular file, so this is one of its directories.
        | Ok (PReadTarget.File inode) when VirtualFileSystem.isOnDevfs inode system.Machine.FileSystem ->
            Error (PReadRefusal.DevfsDirectory inode)
        | Ok target ->

        // Everything below is the object's own read operation, which under a
        // screening flavour the buffer screen precedes: hence EFAULT ahead of
        // EISDIR and of the transfer window, and a fault even for a zero-length
        // request. The unscreened flavour discovers a bad address at the copy
        // instead.
        match
            UserBufferCheck.faultsBeforeOperationFor (UnixMachineState.userBufferCheck system.Machine) buffer count
        with
        | Error refusal -> Error (PReadRefusal.Buffer refusal)
        | Ok true -> Ok (ReadAnswer.Failed UnixError.EFAULT, system)
        | Ok false ->

        readAt fd target (TransferBuffer.Single buffer) count offset system

    /// `pread`, with a refusal answered as the `Error` rather than raised.
    let internal tryPread<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (buffer : UserBuffer<'Address>)
        (count : uint64)
        (offset : int64)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<ReadAnswer * UnixSystem<'Thread, 'Handler, 'Address>, PReadRefusal>
        =
        Entry.call
            "UnixReadWrite.pread"
            CallerRequirement.Running
            caller
            (Shape.result Shape.withSystem)
            (tryPreadIn fd buffer count offset)
            system

    /// `pread(2)`: read up to `count` bytes from `offset` in the file which
    /// `fd` names. It neither reads nor moves the description's own file
    /// offset. The answer carries the bytes, and the client stores them in the
    /// process's buffer (see "What every client does" in the README).
    ///
    /// `count` is the `size_t` that the process passed, treated as `read`
    /// treats it.
    ///
    /// A negative `offset` answers EINVAL. The flavours answer it at different
    /// points among the call's other checks.
    ///
    /// It moves a regular file's access time as `read` does. So the system
    /// that comes back is the one that was passed in, unless the read moved
    /// that time or drew from the entropy pool (a read of `/dev/urandom`).
    ///
    /// `caller` is the thread making the call. It must be a thread of one of
    /// the system's processes, and must not be asleep in another call.
    let pread<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (buffer : UserBuffer<'Address>)
        (count : uint64)
        (offset : int64)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : ReadAnswer * UnixSystem<'Thread, 'Handler, 'Address>
        =
        tryPread caller fd buffer count offset system
        |> Refusal.orRaise "UnixReadWrite.pread" PReadRefusal.kind PReadRefusal.describe

    /// What a `write` will operate on, once the descriptor's access mode has
    /// been checked: a file at its description's own offset, a socket, or a
    /// pipe's write end.
    let private writeTarget<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (fd : int)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<WriteTarget, UnixError>
        =
        match FileDescriptorRegistry.tryFindReached fd (UnixSystemState.fileDescriptors system) with
        | None -> Error UnixError.EBADF
        | Some reached ->

        let descriptionId, description = reached.Id, reached.Description

        if not (FileAccessMode.permitsWrite description.AccessMode) then
            // `write(2)` on a descriptor not open for writing is EBADF on both
            // platforms, and this precedes both the buffer screen and the
            // zero-size no-op: measured, `write(rdonlyFd, buf, 0)` is EBADF
            // rather than 0. It covers a pipe's read end — standard input among
            // them, which a launch onto pipes opens `O_RDONLY` — and a regular
            // file opened `O_RDONLY` alike, including a directory, which can
            // only ever be opened for reading.
            Error UnixError.EBADF
        else

        match description.Target with
        // An epoll instance and a kqueue have no write operation, so the
        // refusal is for the *kind* of object rather than for the access mode —
        // each permits writing and so passes the EBADF arm above. Measured,
        // Linux answers EINVAL for an epoll instance and Darwin ENXIO for a
        // kqueue.
        //
        // Ahead of the buffer screen and of the zero-size no-op, on both
        // platforms: measured, `write(queue, (void*)-1, 8)` is EINVAL/ENXIO
        // rather than EFAULT, and no length is a no-op.
        | OpenFileTarget.Epoll _ -> Error UnixError.EINVAL
        | OpenFileTarget.Kqueue _ -> Error UnixError.ENXIO
        | OpenFileTarget.Fifo (inode, _) -> ReservedFifo.fail "UnixReadWrite.write" inode
        | OpenFileTarget.Socket socketId ->
            match SocketPhase.connectionEnd (UnixMachineState.socket socketId system.Machine).Phase with
            | Some (connectionId, connectionEnd) ->
                Ok (
                    WriteTarget.Connection (
                        socketId,
                        connectionId,
                        connectionEnd,
                        descriptionId,
                        description.NonBlocking
                    )
                )
            | None -> Ok (WriteTarget.Socket socketId)
        | OpenFileTarget.CharacterDevice (inode, device, _) ->
            Ok (WriteTarget.CharacterDevice (inode, device, ReachedDescription.through "UnixReadWrite.write" reached))
        | OpenFileTarget.File (inode, offset) ->
            Ok (WriteTarget.File (inode, offset, ReachedDescription.through "UnixReadWrite.write" reached))
        | OpenFileTarget.Pipe (pipeId, PipeEnd.Write) ->
            Ok (WriteTarget.Pipe (pipeId, descriptionId, description.NonBlocking))
        | OpenFileTarget.Pipe (pipeId, PipeEnd.Read) ->
            failwith
                $"UnixReadWrite.write: fd %d{fd} names the read end of pipe %O{pipeId}, whose access mode permits writing. `pipe(2)` opens the read end O_RDONLY and nothing reopens it (this is a bug in this library)."
        | OpenFileTarget.Directory (inode, _) ->
            failwith
                $"UnixReadWrite.write: fd %d{fd} names directory %O{inode} with an access mode that permits writing. A directory can only be opened for reading (open answers EISDIR otherwise), so UnixSystem.checkInvariants reports this as WritableDirectory (this is a bug in this library)."
        | OpenFileTarget.Inotify _ ->
            failwith
                $"UnixReadWrite.write: fd %d{fd} names an inotify instance with an access mode that permits writing. `inotify_init1` opens one for reading only, so UnixSystem.checkInvariants reports this as InotifyNotReadOnly (this is a bug in this library)."

    /// `thread` asleep in a write of `count` bytes through `writer`, made through
    /// the descriptor `fd`, the first `written` of them in already.
    let private parkWrite<'Answer, 'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (writer : OpenFileDescriptionId)
        (fd : int)
        (buffer : TransferBuffer<'Address>)
        (count : int)
        (written : int)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : WriteStep<'Answer, ProcessView<'Thread, 'Handler, 'Address>, 'Thread>
        =
        let reads =
            match OpenFileTable.tryFind writer system.Machine.OpenFiles with
            | Some {
                       Target = OpenFileTarget.Pipe (pipeId, PipeEnd.Write)
                   } -> (UnixMachineState.pipe pipeId system.Machine).Reads
            | other ->
                failwith
                    $"UnixReadWrite: a write parking on open file description %O{writer} found %A{other} rather than a pipe's write end (this is a bug in this library)."

        let parked =
            ParkedSyscall.PipeWrite
                {
                    Writer = SleepTarget.Waiting (writer, fd)
                    Buffer = buffer
                    Count = count
                    Written = written
                    ReadsSeen = reads
                }

        WriteStep.WouldBlock (WakeCondition.ofPark parked, Parking.parkWaiting thread parked system)

    /// Whether the bytes a write has just put into `connectionEnd` of
    /// `connectionId` reset the connection: they reached a peer that had
    /// closed, or one that answers an arrival with a reset. The end could
    /// still send when the write took them, so the reset is theirs.
    let private resetByOwnBytes<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (connectionId : ConnectionId)
        (connectionEnd : ConnectionEnd)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : bool
        =
        TcpTransfer.hasBeenReset connectionEnd (UnixMachineState.connection connectionId system.Machine).Transfer

    /// `thread` asleep in `parked`, a call that sends to `connectionEnd` of
    /// `connectionId` and has more to send than it had room for.
    let private parkSending<'Answer, 'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (parked : ParkedSyscall<'Address>)
        (connectionId : ConnectionId)
        (connectionEnd : ConnectionEnd)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : WriteStep<'Answer, ProcessView<'Thread, 'Handler, 'Address>, 'Thread>
        =
        let asleep =
            if not (resetByOwnBytes connectionId connectionEnd system) then
                Parking.parkWaiting thread parked system
            else

            match SimulatedUnixPlatform.flavour system.Machine.UnixPlatform with
            | SimulatedUnixFlavour.Linux ->
                failwith
                    $"UnixReadWrite: thread %O{thread}'s write to %A{connectionEnd} of connection %O{connectionId} parks, but its own bytes have reset the connection, and a Linux write answers that rather than sleeping (this is a bug in this library)."
            // Measured on Darwin 27.0.0 (`connection-write-reset.c`, sections
            // A and B): a write whose own bytes reset the connection sleeps
            // until the reset arrives, on another thread, and then answers
            // EPIPE; a signal before it ends the write with its count. This
            // kernel delivers the reset with the bytes, so the call's wake
            // condition already holds as it parks: the reset has arrived, and
            // the client wakes it at once into the reset's answer.
            | SimulatedUnixFlavour.Darwin -> Parking.park thread parked system

        WriteStep.WouldBlock (WakeCondition.ofPark parked, asleep)

    /// `thread` asleep in `call`, writing `count` bytes to `connectionEnd` of
    /// `connectionId` through `writer`, made through the descriptor `fd`, the
    /// first `written` of them taken already, giving up at `deadline`.
    let private parkConnectionWrite<'Answer, 'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (call : TcpSendCall)
        (writer : OpenFileDescriptionId)
        (fd : int)
        (buffer : TransferBuffer<'Address>)
        (count : int)
        (written : int)
        (deadline : SocketDeadline)
        (connectionId : ConnectionId)
        (connectionEnd : ConnectionEnd)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : WriteStep<'Answer, ProcessView<'Thread, 'Handler, 'Address>, 'Thread>
        =
        let parked =
            ParkedSyscall.ConnectionWrite
                {
                    Socket = SleepTarget.Waiting (writer, fd)
                    Buffer = buffer
                    Count = count
                    Written = written
                    Call = call
                    Deadline = deadline
                }

        parkSending thread parked connectionId connectionEnd system

    /// Whether a blocking write that has just put bytes into `connectionEnd`
    /// of `connectionId`, with more of its own still to take, returns the
    /// count it has taken rather than sleeping for the rest: under Linux, when
    /// those bytes reset the connection, the reset's error left pending and
    /// no signal raised.
    let private returnsOnOwnReset<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (connectionId : ConnectionId)
        (connectionEnd : ConnectionEnd)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : bool
        =
        // Measured on Linux 6.18.5 (`connection-write-reset.c`, sections A
        // and C): such a write, made fresh or woken, never slept, and returned
        // the count it took, with EPIPE in SO_ERROR. By its source,
        // `tcp_sendmsg` takes the reset from the socket's backlog, which it
        // flushes every sixteen segments it queues, before it would wait for
        // room. How far it gets first (524288 bytes, measured) is not
        // modelled: this kernel's write takes the room there is.
        match SimulatedUnixPlatform.flavour system.Machine.UnixPlatform with
        | SimulatedUnixFlavour.Linux -> resetByOwnBytes connectionId connectionEnd system
        | SimulatedUnixFlavour.Darwin -> false

    /// `bytes`, which `writer` writes to `connectionId`, taken by the
    /// connection, and the wakes they raise signalled.
    let private intoConnection<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (connectionId : ConnectionId)
        (writer : ConnectionEnd)
        (bytes : ImmutableArray<byte>)
        (transfer : TcpTransfer)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : ProcessView<'Thread, 'Handler, 'Address>
        =
        let wakes, transfer = TcpTransfer.write writer bytes transfer

        { system with
            Machine =
                UnixMachineState.withTransfer
                    system.Scheduling.NanosecondsSinceBoot
                    connectionId
                    transfer
                    system.Machine
        }
        |> SocketWake.signalTransfer connectionId wakes

    /// The socket the open file description `description`, which a write to a
    /// connection goes through, names.
    let private writtenSocket<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (description : OpenFileDescriptionId)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : SocketId
        =
        match OpenFileTable.tryFind description system.Machine.OpenFiles with
        | Some {
                   Target = OpenFileTarget.Socket socketId
               } -> socketId
        | found ->
            failwith
                $"UnixReadWrite: a connection write goes through open file description %O{description}, which is %A{found} rather than a live socket's (this is a bug in this library)."

    /// Whether a close has drained the socket the open file description
    /// `description` names (`SocketDescription.Drained`).
    let private socketDrainedThrough<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (description : OpenFileDescriptionId)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : bool
        =
        (UnixMachineState.socket (writtenSocket description system) system.Machine).Drained

    /// A blocking `call` by `thread`, of `count` bytes from `buffer` to
    /// `connectionEnd` of `connectionId` through `writer` and `fd`, once it has
    /// put the first `taken` of them, fewer than all, in: the count it has
    /// taken if `returnsOnOwnReset`, `EBADF` if a close has drained the socket,
    /// and otherwise `thread` asleep for the rest.
    let private tookPart<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (call : TcpSendCall)
        (writer : OpenFileDescriptionId)
        (fd : int)
        (buffer : TransferBuffer<'Address>)
        (count : int)
        (taken : int)
        (connectionId : ConnectionId)
        (connectionEnd : ConnectionEnd)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : WriteStep<WriteAnswer, ProcessView<'Thread, 'Handler, 'Address>, 'Thread>
        =
        if returnsOnOwnReset connectionId connectionEnd system then
            WriteStep.Returns (WriteAnswer.Completed (int64 taken), system)
        elif socketDrainedThrough writer system then
            // Measured on Darwin 27.0.0 (`tcp-close-drain.c`, T21): the bytes
            // taken stay queued, and a `write` that took some marks its
            // description written, as one a close ends does.
            let system =
                match call with
                | TcpSendCall.Write when taken > 0 -> markWritten writer system
                | TcpSendCall.Write
                | TcpSendCall.Send _
                | TcpSendCall.SendMsg _ -> system

            WriteStep.Returns (WriteAnswer.Failed UnixError.EBADF, system)
        else
            let deadline = sleepDeadline _.SendTimeout (writtenSocket writer system) system

            parkConnectionWrite thread call writer fd buffer count taken deadline connectionId connectionEnd system

    /// What `call` by `thread`, through the descriptor `fd` and the description
    /// `descriptionId`, of `count` bytes (one call's worth) to `connectionEnd`
    /// of `connectionId`, which `socketId` is, answers before it reads the
    /// caller's buffer, and otherwise how many bytes to extract and where they
    /// go: see `tryAdmitWrite`.
    let private admitConnectionWrite<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (fd : int)
        (descriptionId : OpenFileDescriptionId)
        (buffer : TransferBuffer<'Address>)
        (count : int)
        (call : TcpSendCall)
        (nonBlocking : bool)
        (socketId : SocketId)
        (connectionId : ConnectionId)
        (connectionEnd : ConnectionEnd)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<WriteStep<WriteAdmission<'Address>, ProcessView<'Thread, 'Handler, 'Address>, 'Thread>, WriteRefusal>
        =
        let withTransfer (transfer : TcpTransfer) : ProcessView<'Thread, 'Handler, 'Address> =
            { system with
                Machine =
                    UnixMachineState.withTransfer
                        system.Scheduling.NanosecondsSinceBoot
                        connectionId
                        transfer
                        system.Machine
            }

        // The bytes taken now are read now; the rest only as room appears.
        let reading (taken : int) (admission : WriteAdmission<'Address>) (transfer : TcpTransfer) =
            match TransferBuffer.copy 0 taken buffer with
            | TransferCopy.Whole -> Ok (WriteStep.Returns (admission, withTransfer transfer))
            | TransferCopy.Faults
            | TransferCopy.FaultsPartWay -> Error (WriteRefusal.ConnectionFault socketId)
            | TransferCopy.Refused refusal -> Error (WriteRefusal.Buffer refusal)

        match
            connectionWriteStep
                connectionEnd
                nonBlocking
                count
                (UnixMachineState.connection connectionId system.Machine).Transfer
        with
        | ConnectionWriteStep.Answered (answer, transfer) ->
            Ok (WriteStep.Returns (WriteAdmission.Answered answer, withTransfer transfer))
        | ConnectionWriteStep.Broken transfer ->
            brokenFor
                call
                (WriteAdmission.Answered (WriteAnswer.Failed UnixError.EPIPE))
                thread
                (BrokenWriteTarget.Connection socketId)
                (withTransfer transfer)
        | ConnectionWriteStep.Takes (taken, transfer) ->
            reading taken (WriteAdmission.Transfer (taken, WriteInto.Connection (connectionId, connectionEnd))) transfer
        | ConnectionWriteStep.TakesThenSleeps (taken, transfer) ->
            let into =
                WriteIntoThenSleep.Connection (connectionId, connectionEnd, call, descriptionId, fd, buffer)

            reading taken (WriteAdmission.TransferThenSleep (taken, count, into)) transfer
        // Measured on Darwin 27.0.0 (`tcp-close-drain.c`, T15, T17 and T18):
        // a write that would sleep on a drained socket answers EBADF at once.
        | ConnectionWriteStep.Sleeps transfer when (UnixMachineState.socket socketId system.Machine).Drained ->
            Ok (WriteStep.Returns (WriteAdmission.Answered (WriteAnswer.Failed UnixError.EBADF), withTransfer transfer))
        // Nothing is copied before the write sleeps, so the buffer is not
        // looked at until there is room.
        | ConnectionWriteStep.Sleeps transfer ->
            let deadline = sleepDeadline _.SendTimeout socketId system

            withTransfer transfer
            |> parkConnectionWrite thread call descriptionId fd buffer count 0 deadline connectionId connectionEnd
            |> Ok

    /// What a `write` or `pwrite` of `count` bytes at `offset` into the file
    /// `inode`, reached `through` a name, does to the file before its copy
    /// from the caller's buffer faults at the first byte: the system the
    /// call's EFAULT is answered against.
    let private tryWriteFaulted<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (inode : InodeNumber)
        (offset : int64)
        (count : int)
        (through : ReachedThrough)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<ProcessView<'Thread, 'Handler, 'Address>, FaultedWriteRefusal>
        =
        let platform = system.Machine.UnixPlatform

        VirtualFileSystem.writeFaulted
            inode
            offset
            count
            (SimulatedUnixPlatform.setGroupIdOnWrite platform)
            (SimulatedUnixPlatform.faultedWriteRule platform)
            (match UnixMachineState.fileSystemOf inode system.Machine with
             | InodeFileSystem.Typed fileSystem -> EmulatedFileSystemType.faultedWriteAllocation fileSystem
             | InodeFileSystem.Devfs ->
                 failwith
                     $"UnixReadWrite: a faulted write to inode %O{inode}, on devfs, which holds no regular file (this is a bug in this library).")
            system.Process.Credentials
            (UnixMachineState.realtime system.Scheduling system.Machine)
            system.Machine.FileSystem
        |> Result.map (fun mutation ->
            { system with
                Machine = UnixMachineState.commitFileSystem (ChangeNotice.FaultedWrite through) mutation system.Machine
            }
        )

    /// What a write by `thread` through `fd` of `count` bytes of `buffer` comes
    /// to at `target`, short of the copy, once everything ahead of the object
    /// has let it through: see `tryAdmitWrite`.
    let private admitWriteTo<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (fd : int)
        (target : WriteTarget)
        (buffer : TransferBuffer<'Address>)
        (count : uint64)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<WriteStep<WriteAdmission<'Address>, ProcessView<'Thread, 'Handler, 'Address>, 'Thread>, WriteRefusal>
        =
        let platform = system.Machine.UnixPlatform

        let unchanged (admission : WriteAdmission<'Address>) = WriteStep.Returns (admission, system)

        // **After the screen, and before the zero-length no-op.** Both halves
        // are measured. Linux screens the address before the object's own write
        // operation, so `write(socket, (void*)-1, n)` there is EFAULT for every
        // `n` including 0: the screen answers and the socket is never consulted.
        // Darwin screens nothing, so the same call reaches the socket and earns
        // its own answer (ENOTCONN for a stream socket with no peer,
        // EDESTADDRREQ for a datagram one).
        //
        // And the no-op does *not* precede it: measured on both for an
        // unconnected socket, `write(socket, buf, 0)` is the socket's own
        // error rather than 0, and for a connected one a reset's error
        // (`tcp-transfer.c`, section S).
        match target with
        | WriteTarget.Socket socketId -> socketWrite thread socketId (TransferBuffer.asOne buffer) count system
        | WriteTarget.Connection (socketId, connectionId, connectionEnd, descriptionId, nonBlocking) ->
            admitConnectionWrite
                thread
                fd
                descriptionId
                buffer
                (oneCallsWorth platform count)
                TcpSendCall.Write
                nonBlocking
                socketId
                connectionId
                connectionEnd
                system
        | WriteTarget.CharacterDevice (inode, device, through) ->
            // No position check, as for a read: a device's position is always
            // 0.
            let count = oneCallsWorth platform count

            match deviceWriteWithoutBytes device buffer count with
            | Error refusal -> Error (WriteRefusal.ofTransfer refusal)
            | Ok (Some answer) ->
                Ok (WriteStep.Returns (WriteAdmission.Answered answer, deviceWritten inode through answer system))
            | Ok None -> Ok (unchanged (WriteAdmission.Transfer (count, WriteInto.Device (inode, through))))
        | WriteTarget.Pipe (pipeId, descriptionId, nonBlocking) ->
            // A pipe has no position, and its own write decides the zero-length
            // case, which it answers differently from a file.
            let count = oneCallsWorth platform count

            match pipeWriteStep pipeId nonBlocking count buffer system with
            | PipeWriteStep.Refused refusal -> Error refusal
            | PipeWriteStep.Broken ->
                broken
                    (WriteAdmission.Answered (WriteAnswer.Failed UnixError.EPIPE))
                    thread
                    (BrokenWriteTarget.Pipe pipeId)
                    system
            | PipeWriteStep.Answered answer ->
                Ok (WriteStep.Returns (WriteAdmission.Answered answer, touchedByWrite pipeId system))
            | PipeWriteStep.TakesNothing answer ->
                Ok (
                    WriteStep.Returns (
                        WriteAdmission.Answered answer,
                        touchedByWrite pipeId (leftUntaken pipeId count system)
                    )
                )
            // A write that sleeps moves no timestamp until it ends, measured on
            // Darwin (pipe-blocking.c section L).
            | PipeWriteStep.Sleeps ->
                leftUntaken pipeId count system
                |> parkWrite thread descriptionId fd buffer count 0
                |> Ok
            // Only the bytes the pipe will take: a short write never reads the
            // rest of the caller's buffer, and `write` offered this prefix takes
            // all of it and leaves the pipe as the whole would have.
            | PipeWriteStep.Takes taken ->
                Ok (
                    WriteStep.Returns (
                        WriteAdmission.Transfer (taken, WriteInto.Pipe pipeId),
                        touchedByWrite pipeId system
                    )
                )
            | PipeWriteStep.TakesThenSleeps taken ->
                let into = WriteIntoThenSleep.Pipe (pipeId, descriptionId, fd, buffer)
                Ok (WriteStep.Returns (WriteAdmission.TransferThenSleep (taken, count, into), system))
        | WriteTarget.File (inode, offset, through) ->

        // Ahead of the zero-length no-op below: Darwin's EFBIG at INT64_MAX
        // answers a count of zero too, measured.
        match writeFailedByPosition (positionCheck platform offset count) with
        | Some error -> Ok (unchanged (WriteAdmission.Answered (WriteAnswer.Failed error)))
        | None ->

        let count = oneCallsWorth platform count

        if count = 0 then
            // A no-op on both platforms, and specifically one that moves no
            // timestamp: measured, a zero-length write leaves `mtime` and
            // `ctime` where they were and does not extend the file, even at an
            // offset past its end. The buffer is not resolved: any address that
            // got past the screen is permitted, because it is not dereferenced.
            Ok (unchanged (WriteAdmission.Answered (WriteAnswer.Completed 0L)))
        else

        match TransferBuffer.copy 0 count buffer with
        | TransferCopy.Faults ->
            // An address the screen above let through, null included, reaches
            // the file's write, which changes the file before its copy faults
            // (`FaultedWriteRule`).
            match tryWriteFaulted inode offset count through system with
            | Ok faulted ->
                Ok (WriteStep.Returns (WriteAdmission.Answered (WriteAnswer.Failed UnixError.EFAULT), faulted))
            | Error (FaultedWriteRefusal.WouldExceedMaxLength offset) ->
                Error (WriteRefusal.ExceedsRepresentableLength (inode, offset, count))
        | TransferCopy.FaultsPartWay -> Error WriteRefusal.PartialFault
        | TransferCopy.Refused refusal -> Error (WriteRefusal.Buffer refusal)
        | TransferCopy.Whole ->
            Ok (unchanged (WriteAdmission.Transfer (count, WriteInto.File (fd, inode, offset, through))))

    /// Every answer `write(2)` by `thread` gives *without* reading the caller's
    /// buffer, and otherwise how many bytes to extract and where they go: the
    /// step before the copy, which `write` answers as a `CallProgress`, and
    /// which describes each answer. The system that comes back is the one the
    /// copy, or the answer, is made against. `thread` is not checked here:
    /// `write` checks its caller before it reaches this step.
    let internal tryAdmitWrite<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (fd : int)
        (buffer : UserBuffer<'Address>)
        (count : uint64)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<WriteStep<WriteAdmission<'Address>, ProcessView<'Thread, 'Handler, 'Address>, 'Thread>, WriteRefusal>
        =
        let platform = system.Machine.UnixPlatform

        let unchanged (admission : WriteAdmission<'Address>) = WriteStep.Returns (admission, system)

        if countRefused platform count then
            Ok (unchanged (WriteAdmission.Answered (WriteAnswer.Failed UnixError.EINVAL)))
        else

        match writeTarget fd system with
        | Error error -> Ok (unchanged (WriteAdmission.Answered (WriteAnswer.Failed error)))
        | Ok target ->

        // `vfs_write` screens the buffer between the access mode above and the
        // file operation, so on Linux this beats the zero-size no-op below:
        // measured, `write(1, (void*)-1, 0)` is EFAULT there and 0 on macOS.
        match
            UserBufferCheck.faultsBeforeOperationFor (UnixMachineState.userBufferCheck system.Machine) buffer count
        with
        | Error refusal -> Error (WriteRefusal.Buffer refusal)
        | Ok true -> Ok (unchanged (WriteAdmission.Answered (WriteAnswer.Failed UnixError.EFAULT)))
        | Ok false ->

        admitWriteTo thread fd target (TransferBuffer.Single buffer) count system

    /// The step after the copy of a `write` or `send` its admission said to
    /// transfer (`WriteAdmission.Transfer`): `bytes`, exactly the ones it
    /// named, go into `into`, and the call returns their count. `system` must
    /// be the one the admission answered with.
    ///
    /// Beside the step, the `Delivery` the bytes made if `into` is a pipe a
    /// client drains, which read them as they went in; `None` for any other.
    let internal tryApplyWrite<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (into : WriteInto)
        (bytes : ImmutableArray<byte>)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<
              WriteStep<WriteAnswer, ProcessView<'Thread, 'Handler, 'Address>, 'Thread> * Delivery option,
              WriteRefusal
           >
        =
        let returnsDelivering (delivery : Delivery option) (system : ProcessView<'Thread, 'Handler, 'Address>) =
            Ok (WriteStep.Returns (WriteAnswer.Completed (int64 bytes.Length), system), delivery)

        let returns (system : ProcessView<'Thread, 'Handler, 'Address>) = returnsDelivering None system

        match into with
        // Both devices take every byte they are given and keep none of it.
        | WriteInto.Device (inode, through) ->
            returns (deviceWritten inode through (WriteAnswer.Completed (int64 bytes.Length)) system)
        | WriteInto.Datagram (sender, destination) ->
            match DatagramDelivery.deliver sender destination bytes system with
            | Ok (_, system) -> returns system
            | Error refusal -> Error (WriteRefusal.Delivery refusal)
        | WriteInto.Connection (connectionId, connectionEnd) ->
            let transfer = (UnixMachineState.connection connectionId system.Machine).Transfer
            returns (intoConnection connectionId connectionEnd bytes transfer system)
        | WriteInto.Pipe pipeId ->
            let pipe = UnixMachineState.pipe pipeId system.Machine

            match PipeState.drainedBy pipe with
            | Some endpoint ->
                let buffer, filled = drainedThrough bytes pipe.Buffer

                // Measured on Linux 6.18.5 (drained-pipe-epoll.c): an
                // edge-triggered `EPOLLOUT` registration on the write end
                // sees nothing from a write, and an edge from the reader's
                // drain exactly when the write had filled the pipe (65535
                // and 65536 bytes did; 61440 did not). The reader's wake
                // carries `EPOLLOUT | EPOLLWRNORM` (`pipe_read`).
                let openFiles =
                    if filled then
                        OpenFileTable.signalEpollInstances
                            (UnixMachineState.descriptionsNamingPipeEnd pipeId PipeEnd.Write system.Machine)
                            (Some (EpollEvents.Out ||| EpollEvents.WrNorm))
                            system.Machine.OpenFiles
                    else
                        system.Machine.OpenFiles

                { system with
                    Machine =
                        { system.Machine with
                            OpenFiles = openFiles
                            Pipes =
                                Map.add
                                    pipeId
                                    { pipe with
                                        Buffer = buffer
                                    }
                                    system.Machine.Pipes
                        }
                }
                |> touchedByWrite pipeId
                |> returnsDelivering (
                    Some
                        {
                            Endpoint = endpoint
                            Bytes = bytes
                        }
                )
            | None ->

            let written, buffer = PipeBuffer.write bytes pipe.Buffer

            if written <> bytes.Length then
                failwith
                    $"UnixReadWrite.writeWithBytes: pipe %O{pipeId} was to take all of %d{bytes.Length} bytes and took %d{written}; the write's admission and PipeBuffer.write disagree (this is a bug in this library)."

            withPipe
                pipeId
                { pipe with
                    Buffer = buffer
                }
                system
            |> touchedByWrite pipeId
            |> returns
        | WriteInto.File (fd, inode, offset, through) ->

        let now = UnixMachineState.realtime system.Scheduling system.Machine

        // A content-changing write strips a file's set-user-ID and set-group-ID
        // bits unless the writer is root; measured on both platforms, which
        // disagree only about `S_ISGID` on a file that is not group-executable.
        let rule = SimulatedUnixPlatform.setGroupIdOnWrite system.Machine.UnixPlatform

        match
            VirtualFileSystem.writeFile inode offset bytes rule system.Process.Credentials now system.Machine.FileSystem
        with
        | Error (FileWriteRefusal.WouldExceedMaxLength (offset, count)) ->
            Error (WriteRefusal.ExceedsRepresentableLength (inode, offset, count))
        | Ok mutation ->

        // At the description's own offset, and advancing it by what moved — the
        // entire difference from `pwrite`, which takes the offset as an argument
        // and leaves the description alone. Both measured.
        //
        // The commit comes first, so the advance cannot overflow: a write that
        // would carry the offset past what the model can represent has already
        // been refused there.
        // The offset is set on the committed system's descriptions, which hold
        // the records the commit queued.
        let committed =
            { system with
                Machine = UnixMachineState.commitFileSystem (ChangeNotice.Written through) mutation system.Machine
            }

        UnixSystemState.withFileDescriptors
            (FileDescriptorRegistry.setOffset
                fd
                (offset + int64 bytes.Length)
                (UnixSystemState.fileDescriptors committed))
            committed
        |> returns

    /// The step after the copy of a blocking `write` or `send` its admission
    /// said to transfer part of and sleep (`WriteAdmission.TransferThenSleep`):
    /// `bytes`, exactly the first ones it named of `total`, go into `into`,
    /// and `thread` sleeps for the rest, or the call returns their count where
    /// they reset a Linux connection. `system` must be the one the admission
    /// answered with.
    let internal applyWriteThenSleep<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (total : int)
        (into : WriteIntoThenSleep<'Address>)
        (bytes : ImmutableArray<byte>)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : WriteStep<WriteAnswer, ProcessView<'Thread, 'Handler, 'Address>, 'Thread>
        =
        match into with
        | WriteIntoThenSleep.Pipe (pipeId, writer, fd, buffer) ->
            let pipe = UnixMachineState.pipe pipeId system.Machine

            withPipe
                pipeId
                { pipe with
                    Buffer = PipeBuffer.writeWith total bytes pipe.Buffer
                }
                system
            |> parkWrite thread writer fd buffer total bytes.Length
        | WriteIntoThenSleep.Connection (connectionId, connectionEnd, call, writer, fd, buffer) ->
            let transfer = (UnixMachineState.connection connectionId system.Machine).Transfer

            system
            |> intoConnection connectionId connectionEnd bytes transfer
            |> tookPart thread call writer fd buffer total bytes.Length connectionId connectionEnd

    /// `outcome` with `release` applied to each system the write carries on
    /// in, for `ObjectLifetime.finishReleasingParkWith`: every one but what a
    /// process's end left.
    let private returnedInWrite<'Answer, 'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (release : ProcessView<'Thread, 'Handler, 'Address> -> ProcessView<'Thread, 'Handler, 'Address>)
        (outcome : WriteStep<'Answer, ProcessView<'Thread, 'Handler, 'Address>, 'Thread>)
        : WriteStep<'Answer, ProcessView<'Thread, 'Handler, 'Address>, 'Thread>
        =
        match outcome with
        | WriteStep.Returns (answer, system) -> WriteStep.Returns (answer, release system)
        | WriteStep.ReturnsRaising (answer, signal, system) -> WriteStep.ReturnsRaising (answer, signal, release system)
        | WriteStep.WouldBlock (condition, system) -> WriteStep.WouldBlock (condition, release system)
        | WriteStep.Interrupted system -> WriteStep.Interrupted (release system)
        // The process's end released everything nothing references any more.
        | WriteStep.ProcessEnded _ -> outcome

    /// The description the write `thread` is asleep in was made through, and
    /// how many bytes it has moved so far; `None` once a close has ended it,
    /// which marked the description then (`UnixDescriptor.close`), and for a
    /// `send`, which marks none (measured on Darwin, `tcp-recv-send.c`
    /// section W).
    let private waitingWriter<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : (OpenFileDescriptionId * int) option
        =
        match UnixThreadTable.parkedFor thread system.Threads with
        | Some (ParkedSyscall.PipeWrite {
                                            Writer = SleepTarget.Waiting (description, _)
                                            Written = written
                                        })
        | Some (ParkedSyscall.ConnectionWrite {
                                                  Socket = SleepTarget.Waiting (description, _)
                                                  Written = written
                                                  Call = TcpSendCall.Write
                                              }) -> Some (description, written)
        | Some (ParkedSyscall.PipeWrite _)
        | Some (ParkedSyscall.ConnectionWrite _)
        | Some (ParkedSyscall.SendFile _)
        | Some (ParkedSyscall.ConnectionRead _)
        | Some (ParkedSyscall.PipeRead _)
        | Some (ParkedSyscall.Accept _)
        | Some (ParkedSyscall.EpollWait _)
        | Some (ParkedSyscall.Kevent _)
        | Some (ParkedSyscall.Flock _)
        | Some (ParkedSyscall.Poll _)
        | Some (ParkedSyscall.KqueuePoll _)
        | Some ParkedSyscall.SigSuspend
        | Some (ParkedSyscall.Sleep _)
        | Some (ParkedSyscall.SignalWait _)
        | Some (ParkedSyscall.FifoOpen _)
        | Some (ParkedSyscall.InotifyRead _)
        | Some (ParkedSyscall.Select _)
        | Some (ParkedSyscall.DatagramReceive _)
        | Some (ParkedSyscall.DatagramSend _)
        | Some (ParkedSyscall.Connect _)
        | Some (ParkedSyscall.Futex _)
        | None -> None

    /// The write `thread` is asleep in.
    let private parkedWrite<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (syscall : string)
        (thread : 'Thread)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : ParkedPipeWrite<'Address>
        =
        UnixThreadTable.expectParked
            $"UnixReadWrite.%s{syscall}"
            (fun parked ->
                match parked with
                | ParkedSyscall.PipeWrite parked -> Some parked
                | _ -> None
            )
            thread
            system.Threads

    /// After a sleeping write has put bytes in, its count `parked.Count` not
    /// all in yet: whether it sleeps on, or ends with the count it has put in,
    /// as it does when a signal is pending or `givesUp`, with `system` the one
    /// it is in by now.
    ///
    /// Measured on both (pipe-blocking.c sections D and H): a write asleep
    /// with bytes in returns their count when signalled, under SA_RESTART or
    /// not, so the handlers' flags are not asked.
    let private afterPartWritten<'Thread, 'Handler, 'Address, 'Answer
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (pipeId : PipeId)
        (writer : OpenFileDescriptionId)
        (fd : int)
        (parked : ParkedPipeWrite<'Address>)
        (givesUp : bool)
        (answered : WriteAnswer -> 'Answer)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<WriteStep<'Answer, ProcessView<'Thread, 'Handler, 'Address>, 'Thread>, WriteRefusal>
        =
        match SyscallInterruption.interrupts thread system with
        | Error refusal -> Error (WriteRefusal.Interruption refusal)
        | Ok interrupted when interrupted || givesUp ->
            let finished = (UnixParkState.unpark thread system) |> touchedByWrite pipeId

            Ok (WriteStep.Returns (answered (WriteAnswer.Completed (int64 parked.Written)), finished))
        | Ok _ -> Ok (parkWrite thread writer fd parked.Buffer parked.Count parked.Written system)

    /// `tryAdmitFinishWrite` of a write asleep on a connected socket.
    let private admitFinishConnectionWrite<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (parked : ParkedConnectionWrite<'Address>)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<WriteStep<WriteResumption<'Address>, ProcessView<'Thread, 'Handler, 'Address>, 'Thread>, WriteRefusal>
        =
        let answered (answer : WriteAnswer) (system : ProcessView<'Thread, 'Handler, 'Address>) =
            Ok (WriteStep.Returns (WriteResumption.Answered answer, system))

        match parked.Socket with
        | SleepTarget.EndedByClose _ ->
            // Measured on Darwin 27.0.0 (`tcp-blocking.c`, section W-close):
            // closing the descriptor the write was made through ends it with
            // EBADF, whatever it had taken, and raises no SIGPIPE.
            answered (WriteAnswer.Failed UnixError.EBADF) (UnixParkState.unpark thread system)
        | SleepTarget.Waiting (writer, fd) ->

        let socketId, connectionId, connectionEnd =
            parkedConnection "finishWrite" thread writer system

        let transfer = (UnixMachineState.connection connectionId system.Machine).Transfer
        let finished = UnixParkState.unpark thread system
        let remaining = parked.Count - parked.Written

        let withTransfer (transfer : TcpTransfer) (system : ProcessView<'Thread, 'Handler, 'Address>) =
            { system with
                Machine =
                    UnixMachineState.withTransfer
                        system.Scheduling.NanosecondsSinceBoot
                        connectionId
                        transfer
                        system.Machine
            }

        // The count the write has taken, or with nothing taken `EAGAIN`
        // (measured, `docs/probes/socket-timeout` section W).
        let givesUp (system : ProcessView<'Thread, 'Handler, 'Address>) =
            if parked.Written > 0 then
                answered (WriteAnswer.Completed (int64 parked.Written)) system
            else
                answered (WriteAnswer.Failed UnixError.EAGAIN) system

        match wokenByDeadline thread parked.Deadline system with
        | Error refusal -> Error (WriteRefusal.Interruption refusal)
        | Ok true -> givesUp finished
        | Ok false ->

        // The end can send no more: a reset reached it, or its own
        // `shutdown(SHUT_WR)` (or `SHUT_RDWR`) shut its send side.
        let cannotSend =
            match (TcpTransfer.towards connectionEnd transfer).Receiver with
            | TcpEndState.Reset _ -> true
            | TcpEndState.Open _ -> TcpTransfer.sendShut connectionEnd transfer
            | TcpEndState.Closed _ ->
                failwith
                    $"UnixReadWrite.finishWrite: thread %O{thread} sleeps on socket %O{socketId}, whose end of the connection is closed, but the call holds the socket (this is a bug in this library)."

        if cannotSend then
            // Linux's `sk_stream_wait_memory` looks for the error, and for
            // the send side being shut, before it looks for a signal; on
            // Darwin a pending signal beats them
            // (`SyscallInterruption.beforeCompleting`), and the write returns
            // what it had taken, or with nothing taken is interrupted.
            match SyscallInterruption.beforeCompleting thread system with
            | Error refusal -> Error (WriteRefusal.Interruption refusal)
            | Ok (SyscallInterruption.Completion.Interrupted _) when parked.Written > 0 ->
                answered (WriteAnswer.Completed (int64 parked.Written)) finished
            | Ok (SyscallInterruption.Completion.Interrupted interruption) ->
                Ok (WriteStep.Interrupted (OwedReturns.interrupt thread interruption finished))
            | Ok SyscallInterruption.Completion.Completes ->

            // Measured (`tcp-blocking.c`, section W-reset, and
            // `tcp-shutdown.c`, section B): Linux's write returned the count
            // it had taken, leaving any error pending and raising no SIGPIPE,
            // or, having taken nothing, answered as a write made now does
            // (a reset's ECONNRESET, no SIGPIPE; a shut send side's EPIPE and
            // SIGPIPE); Darwin's answered EPIPE and raised SIGPIPE whatever it
            // had taken, leaving any error pending. Each is what a write made
            // now answers, but for Linux's count.
            match SimulatedUnixPlatform.flavour system.Machine.UnixPlatform with
            | SimulatedUnixFlavour.Linux when parked.Written > 0 ->
                answered (WriteAnswer.Completed (int64 parked.Written)) finished
            | SimulatedUnixFlavour.Linux
            | SimulatedUnixFlavour.Darwin ->

            match connectionWriteStep connectionEnd false remaining transfer with
            | ConnectionWriteStep.Broken after ->
                brokenFor
                    parked.Call
                    (WriteResumption.Answered (WriteAnswer.Failed UnixError.EPIPE))
                    thread
                    (BrokenWriteTarget.Connection socketId)
                    (withTransfer after finished)
            | ConnectionWriteStep.Answered (answer, after) -> answered answer (withTransfer after finished)
            | step ->
                failwith
                    $"UnixReadWrite.finishWrite: socket %O{socketId}'s end can send no more, and a write there takes bytes (%A{step}) (this is a bug in this library)."
        elif timedOut parked.Deadline system then
            let wakes, after =
                TcpTransfer.writeTimedOut connectionEnd (parked.Written > 0) transfer

            withTransfer after finished
            |> SocketWake.signalTransfer connectionId wakes
            |> givesUp
        else

        let step = connectionWriteStep connectionEnd false remaining transfer

        // How much the woken write takes, and the transfer as taking it leaves
        // it: Linux's socket marked out of space if it takes only part.
        let room =
            match step with
            | ConnectionWriteStep.Takes (taken, after)
            | ConnectionWriteStep.TakesThenSleeps (taken, after) -> Some (taken, after)
            | ConnectionWriteStep.Sleeps _ -> None
            | ConnectionWriteStep.Answered _
            | ConnectionWriteStep.Broken _ ->
                failwith
                    $"UnixReadWrite.finishWrite: socket %O{socketId}'s end can still send, and a write there answers %A{step} (this is a bug in this library)."

        match SyscallInterruption.interrupts thread system with
        | Error refusal -> Error (WriteRefusal.Interruption refusal)
        | Ok true ->
            // Measured on Linux 6.18.5 (`tcp-blocking.c`, section D-write): a
            // writer given room and signalled, held off the CPU until both had
            // happened, took none of the room in 40 trials of 40, whichever
            // came first, and returned the count it had taken, as
            // `sk_stream_wait_memory` looks for a signal before it looks for
            // room; and so did Darwin's, held off the CPU from its wake by room
            // until it was signalled or the other way round
            // (`docs/probes/first-wake`, the tcp-write rows), with nothing
            // taken. With no room, measured on both (sections W-partial and
            // W-empty): the count taken, under SA_RESTART or not, or with
            // nothing taken EINTR, or a restart under SA_RESTART; with nothing
            // taken through a description made non-blocking while it slept
            // too, unlike a Linux pipe write (`docs/probes/nonblocking-asleep`,
            // row T-write0).
            if parked.Written > 0 then
                answered (WriteAnswer.Completed (int64 parked.Written)) finished
            else

            match SyscallInterruption.ofPark thread system with
            | Error refusal -> Error (WriteRefusal.Interruption refusal)
            | Ok (Some interruption) -> Ok (WriteStep.Interrupted (OwedReturns.interrupt thread interruption finished))
            | Ok None ->
                failwith
                    $"UnixReadWrite.finishWrite: a signal interrupts thread %O{thread}'s write, and SyscallInterruption.ofPark says none does (this is a bug in this library)."
        | Ok false ->

        match room with
        | Some (taken, after) ->
            match TransferBuffer.copy parked.Written taken parked.Buffer with
            | TransferCopy.Whole ->
                let into =
                    WriteResumed.Connection (socketId, connectionId, connectionEnd, writer, fd, parked)

                Ok (
                    WriteStep.Returns (
                        WriteResumption.Transfer (parked.Written, taken, into),
                        withTransfer after system
                    )
                )
            | TransferCopy.Faults
            | TransferCopy.FaultsPartWay -> Error (WriteRefusal.ConnectionFault socketId)
            | TransferCopy.Refused refusal -> Error (WriteRefusal.Buffer refusal)
        | None ->

        // No signal is there to interrupt the write, but one that woke it and
        // has gone since may have been, and what a timed one then does is
        // unmeasured.
        match SyscallInterruption.ofPark thread system with
        | Error refusal -> Error (WriteRefusal.Interruption refusal)
        | Ok (Some interruption) ->
            failwith
                $"UnixReadWrite.finishWrite: no signal interrupts thread %O{thread}'s write, and SyscallInterruption.ofPark says one does (%A{interruption}) (this is a bug in this library)."
        | Ok None when nonBlockingNow writer system -> Error (WriteRefusal.ConnectionBecameNonBlocking socketId)
        | Ok None ->
            let after =
                match step with
                | ConnectionWriteStep.Sleeps after -> after
                | _ -> transfer

            // Woken and beaten to the room: asleep again, the write that found
            // no room having marked Linux's socket out of space.
            Ok (
                parkConnectionWrite
                    thread
                    parked.Call
                    writer
                    fd
                    parked.Buffer
                    parked.Count
                    parked.Written
                    (nextSleepDeadline _.SendTimeout socketId parked.Deadline system)
                    connectionId
                    connectionEnd
                    (withTransfer after system)
            )

    /// `tryApplyResumedWrite` of `parked`, a write asleep on `connectionEnd` of
    /// `connectionId`, which the socket `socketId` is, made through `writer`
    /// and `fd`.
    let private applyResumedConnectionWrite<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (socketId : SocketId)
        (connectionId : ConnectionId)
        (connectionEnd : ConnectionEnd)
        (writer : OpenFileDescriptionId)
        (fd : int)
        (parked : ParkedConnectionWrite<'Address>)
        (bytes : ImmutableArray<byte>)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<WriteStep<WriteAnswer, ProcessView<'Thread, 'Handler, 'Address>, 'Thread>, WriteRefusal>
        =
        let transfer = (UnixMachineState.connection connectionId system.Machine).Transfer
        let system = intoConnection connectionId connectionEnd bytes transfer system
        let written = parked.Written + bytes.Length

        // With more left, the room is gone, so the write sleeps again; or the
        // bytes reset the connection, and it returns under Linux and sleeps
        // until the reset under Darwin. No signal is pending to end it:
        // `tryAdmitFinishWrite` answers one before it names any bytes.
        if written = parked.Count then
            Ok (WriteStep.Returns (WriteAnswer.Completed (int64 parked.Count), UnixParkState.unpark thread system))
        elif returnsOnOwnReset connectionId connectionEnd system then
            Ok (WriteStep.Returns (WriteAnswer.Completed (int64 written), UnixParkState.unpark thread system))
        elif nonBlockingNow writer system then
            Error (WriteRefusal.ConnectionBecameNonBlocking socketId)
        else
            Ok (
                parkConnectionWrite
                    thread
                    parked.Call
                    writer
                    fd
                    parked.Buffer
                    parked.Count
                    written
                    (nextSleepDeadline _.SendTimeout socketId parked.Deadline system)
                    connectionId
                    connectionEnd
                    system
            )

    let private admitFinishWriteHolding<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<WriteStep<WriteResumption<'Address>, ProcessView<'Thread, 'Handler, 'Address>, 'Thread>, WriteRefusal>
        =
        match UnixThreadTable.parkedFor thread system.Threads with
        | Some (ParkedSyscall.ConnectionWrite parked) -> admitFinishConnectionWrite thread parked system
        | _ ->

        let parked = parkedWrite "finishWrite" thread system

        match parked.Writer with
        | SleepTarget.EndedByClose pipeId ->
            // Measured on Darwin 27.0.0 (`close-ends-call.c`, sections P2-P4
            // and P7): EPIPE, whatever the write had put in, and SIGPIPE, which
            // ran on the main thread as it does for a write into a pipe with no
            // reader. The close generated the signal and moved the write end's
            // mtime and ctime as it ended the call (section P8): the write had
            // returned before the close did.
            Ok (
                WriteStep.ReturnsRaising (
                    WriteResumption.Answered (WriteAnswer.Failed UnixError.EPIPE),
                    {
                        Signal = Signal.SIGPIPE
                        Target = ValueNone
                    },
                    (UnixParkState.unpark thread system)
                )
            )
        | SleepTarget.Waiting (writer, fd) ->

        let pipeId = parkedPipe "finishWrite" thread writer PipeEnd.Write system
        let pipe = UnixMachineState.pipe pipeId system.Machine

        // Measured on Darwin (pipe-blocking.c section L): a sleeping write
        // moves the write end's mtime and ctime when it ends, however it ends
        // (bytes in, EINTR, a count, EPIPE once the reader has gone, a
        // restart), and not while it sleeps. A write that answers EPIPE
        // without sleeping moves none (pipe-epipe-sweep.c).
        let finished = (UnixParkState.unpark thread system) |> touchedByWrite pipeId

        let answered (answer : WriteAnswer) (system : ProcessView<'Thread, 'Handler, 'Address>) =
            Ok (WriteStep.Returns (WriteResumption.Answered answer, system))

        if not (UnixMachineState.pipeEndOpen pipeId pipe PipeEnd.Read system.Machine) then
            // Measured (pipe-blocking.c section E): the reader leaving answered
            // EPIPE if the write had put nothing in, on both, and on Linux the
            // count it had put in otherwise, where Darwin answered EPIPE; SIGPIPE
            // ran on the writing thread on Linux and the main thread on Darwin,
            // in every case. Linux's `pipe_write` checks for a reader before it
            // checks for a signal.
            //
            // Measured on Darwin 27.0.0 (`docs/probes/first-wake`, the write
            // rows with the close): the close of the read end waits for the
            // writer asleep on the pipe to leave its call, so a writer woken
            // by the close answered EPIPE before a signal sent after it, and
            // one woken by a signal, the close coming after, answered EINTR,
            // as a pending signal beats room too. A writer woken by room, the
            // close and a signal both coming after, answered as their order
            // says, which nothing records.
            let epipe () =
                let answer =
                    match SimulatedUnixPlatform.flavour system.Machine.UnixPlatform with
                    | SimulatedUnixFlavour.Linux when parked.Written > 0 ->
                        WriteResumption.Answered (WriteAnswer.Completed (int64 parked.Written))
                    | SimulatedUnixFlavour.Linux
                    | SimulatedUnixFlavour.Darwin -> WriteResumption.Answered (WriteAnswer.Failed UnixError.EPIPE)

                broken answer thread (BrokenWriteTarget.Pipe pipeId) finished

            match SyscallInterruption.beforeCompleting thread system with
            | Error refusal -> Error (WriteRefusal.Interruption refusal)
            | Ok SyscallInterruption.Completion.Completes -> epipe ()
            | Ok (SyscallInterruption.Completion.Interrupted interruption) ->
                let fired = SyscallInterruption.wokenBy thread system

                let byClose =
                    fired
                    |> Set.exists (fun primitive ->
                        match primitive with
                        | WakePrimitive.PipeReadEndClosed _ -> true
                        | _ -> false
                    )

                let bySignal = Set.contains WakePrimitive.SignalDeliverable fired

                match byClose, bySignal with
                | true, false -> epipe ()
                | false, true when parked.Written > 0 ->
                    WriteStep.Returns (
                        WriteResumption.Answered (WriteAnswer.Completed (int64 parked.Written)),
                        finished
                    )
                    |> Ok
                | false, true -> Ok (WriteStep.Interrupted (OwedReturns.interrupt thread interruption finished))
                | true, true
                | false, false ->
                    Error (
                        WriteRefusal.Interruption (
                            SyscallInterruptionRefusal.SignalBesideCompletion SimulatedUnixFlavour.Darwin
                        )
                    )
        else

        let taking = PipeBuffer.resumeTakes parked.Count parked.Written pipe.Buffer

        if taking > 0 then
            // On Darwin a pending signal beats room
            // (`SyscallInterruption.beforeCompleting`): measured, with nothing
            // put in, EINTR (`docs/probes/first-wake`), and with some put in,
            // the count (`pipe-blocking.c` section J-partial).
            match SyscallInterruption.beforeCompleting thread system with
            | Error refusal -> Error (WriteRefusal.Interruption refusal)
            | Ok (SyscallInterruption.Completion.Interrupted _) when parked.Written > 0 ->
                answered (WriteAnswer.Completed (int64 parked.Written)) finished
            | Ok (SyscallInterruption.Completion.Interrupted interruption) ->
                Ok (WriteStep.Interrupted (OwedReturns.interrupt thread interruption finished))
            | Ok SyscallInterruption.Completion.Completes ->

            match TransferBuffer.copy parked.Written taking parked.Buffer with
            | TransferCopy.Faults ->
                // Measured on both (pipe-blocking.c section G2): the woken write
                // answers EFAULT and puts nothing in.
                answered (WriteAnswer.Failed UnixError.EFAULT) finished
            | TransferCopy.FaultsPartWay -> Error WriteRefusal.PartialFault
            | TransferCopy.Refused refusal -> Error (WriteRefusal.Buffer refusal)
            | TransferCopy.Whole ->
                let into = WriteResumed.Pipe (pipeId, writer, fd, parked)
                Ok (WriteStep.Returns (WriteResumption.Transfer (parked.Written, taking, into), system))
        elif parked.Written > 0 then
            afterPartWritten
                thread
                pipeId
                writer
                fd
                parked
                (givesUpWhenBeaten writer system)
                WriteResumption.Answered
                system
        else

        match SimulatedUnixPlatform.flavour system.Machine.UnixPlatform with
        | SimulatedUnixFlavour.Linux when nonBlockingNow writer system ->
            // Measured on Linux 6.18.5 (`docs/probes/nonblocking-asleep`, row
            // P-write0): a write asleep with nothing in, whose description
            // became non-blocking while it slept, answered EAGAIN to a signal,
            // under SA_RESTART or not, where Darwin's answered EINTR. Linux's
            // `pipe_write` looks at O_NONBLOCK before it looks for a signal, so
            // the handlers' flags never come into it. Woken without one, it
            // sleeps on (pipe-blocking.c section N3).
            match SyscallInterruption.interrupts thread system with
            | Error refusal -> Error (WriteRefusal.Interruption refusal)
            | Ok true -> answered (WriteAnswer.Failed UnixError.EAGAIN) finished
            | Ok false -> Ok (parkWrite thread writer fd parked.Buffer parked.Count parked.Written system)
        | SimulatedUnixFlavour.Linux
        | SimulatedUnixFlavour.Darwin ->

        // Measured on both (pipe-blocking.c section D): a write asleep with
        // nothing in returned EINTR without SA_RESTART and slept on with it.
        match SyscallInterruption.ofPark thread system with
        | Error refusal -> Error (WriteRefusal.Interruption refusal)
        | Ok (Some interruption) -> Ok (WriteStep.Interrupted (OwedReturns.interrupt thread interruption finished))
        | Ok None when givesUpWhenBeaten writer system -> answered (WriteAnswer.Failed UnixError.EAGAIN) finished
        | Ok None ->
            // Measured on both (pipe-blocking.c section B): a writer that finds
            // no room again sleeps at the back of the queue.
            Ok (parkWrite thread writer fd parked.Buffer parked.Count parked.Written system)

    /// Every answer the `write` or `send` `thread` is asleep in gives without
    /// reading more of the caller's buffer, and otherwise which of its bytes to
    /// extract next and where they go: the step before the copy, which
    /// `finishWrite` answers as a `CallProgress`, and which describes each
    /// answer.
    let internal tryAdmitFinishWrite<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<WriteStep<WriteResumption<'Address>, ProcessView<'Thread, 'Handler, 'Address>, 'Thread>, WriteRefusal>
        =
        // An admission that answers is the call returning.
        let moved (written : int) (resumption : WriteResumption<'Address>) : bool =
            match resumption with
            | WriteResumption.Answered answer -> returnsHavingMoved written answer
            | WriteResumption.Transfer _ -> false

        let marking = waitingWriter thread system

        let admit
            (system : ProcessView<'Thread, 'Handler, 'Address>)
            : Result<
                  WriteStep<WriteResumption<'Address>, ProcessView<'Thread, 'Handler, 'Address>, 'Thread>,
                  WriteRefusal
               >
            =
            admitFinishWriteHolding thread system
            |> Result.map (fun outcome ->
                match marking with
                | Some (description, written) -> markedAfterWrite description (moved written) outcome
                | None -> outcome
            )

        // The call's reference to the write end goes as it returns, and with it
        // the write end, if no descriptor names it any more
        // (`open-file-references.c` section C1). One to be given more bytes
        // still sleeps, and holds it yet.
        ObjectLifetime.finishReleasingParkWith "UnixReadWrite.finishWrite" thread returnedInWrite admit system

    /// `tryApplyResumedWrite` of `parked`, a write asleep on the pipe `pipeId`,
    /// made through `writer` and `fd`.
    let private applyResumedPipeWrite<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (pipeId : PipeId)
        (writer : OpenFileDescriptionId)
        (fd : int)
        (parked : ParkedPipeWrite<'Address>)
        (bytes : ImmutableArray<byte>)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<WriteStep<WriteAnswer, ProcessView<'Thread, 'Handler, 'Address>, 'Thread>, WriteRefusal>
        =
        let pipe = UnixMachineState.pipe pipeId system.Machine

        let system =
            withPipe
                pipeId
                { pipe with
                    Buffer = PipeBuffer.resumeWith parked.Count parked.Written bytes pipe.Buffer
                }
                system

        let parked =
            { parked with
                Written = parked.Written + bytes.Length
            }

        if parked.Written = parked.Count then
            let finished = (UnixParkState.unpark thread system) |> touchedByWrite pipeId

            Ok (WriteStep.Returns (WriteAnswer.Completed (int64 parked.Count), finished))
        else
            // Measured on Linux 6.18.5 (pipe-blocking.c sections H2, H3): a
            // writer given room and a signal fills the room, then returns its
            // count rather than sleeping again. Under Darwin a signal and room
            // at once were refused before the room was filled. Measured on both
            // (section N1, N2): one whose description became non-blocking
            // while it slept fills the room and returns its count too.
            let nonBlocking =
                (OpenFileTable.get "UnixReadWrite" writer system.Machine.OpenFiles).NonBlocking

            afterPartWritten thread pipeId writer fd parked nonBlocking id system

    /// The step after the copy of a woken `write` or `send`, which
    /// `tryAdmitFinishWrite` said to transfer more of
    /// (`WriteResumption.Transfer`): `bytes`, exactly the ones it named, go
    /// into what `into` writes to, and the call returns, or sleeps again for
    /// the rest. `system` must be the one the admission answered with.
    let internal tryApplyResumedWrite<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (into : WriteResumed<'Address>)
        (bytes : ImmutableArray<byte>)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<WriteStep<WriteAnswer, ProcessView<'Thread, 'Handler, 'Address>, 'Thread>, WriteRefusal>
        =
        // The description a `write` marks written if it returns having moved
        // bytes, as `waitingWriter` finds it: a `send` marks none.
        let marking =
            match into with
            | WriteResumed.Pipe (_, writer, _, parked) -> Some (writer, parked.Written)
            | WriteResumed.Connection (_, _, _, writer, _, parked) ->
                match parked.Call with
                | TcpSendCall.Write -> Some (writer, parked.Written)
                | TcpSendCall.Send _
                | TcpSendCall.SendMsg _ -> None

        let apply
            (system : ProcessView<'Thread, 'Handler, 'Address>)
            : Result<WriteStep<WriteAnswer, ProcessView<'Thread, 'Handler, 'Address>, 'Thread>, WriteRefusal>
            =
            let outcome =
                match into with
                | WriteResumed.Pipe (pipeId, writer, fd, parked) ->
                    applyResumedPipeWrite thread pipeId writer fd parked bytes system
                | WriteResumed.Connection (socketId, connectionId, connectionEnd, writer, fd, parked) ->
                    applyResumedConnectionWrite thread socketId connectionId connectionEnd writer fd parked bytes system

            outcome
            |> Result.map (fun outcome ->
                match marking with
                | Some (description, written) -> markedAfterWrite description (returnsHavingMoved written) outcome
                | None -> outcome
            )

        // The call's reference to the write end goes as it returns, as the
        // admission's does: `system`, the one the admission answered with,
        // still has the thread parked on it.
        ObjectLifetime.finishReleasingParkWith "UnixReadWrite.writeWithBytes" thread returnedInWrite apply system

    /// A `WriteRefusal` from the connected-socket path `send` shares with
    /// `write`, as `send`'s own.
    let private sendRefusalOf (refusal : WriteRefusal) : SendRefusal =
        match refusal with
        | WriteRefusal.Buffer refusal -> SendRefusal.Buffer refusal
        | WriteRefusal.ConnectionFault socket -> SendRefusal.ConnectionFault socket
        | WriteRefusal.SignalReceiver (target, refusal) -> SendRefusal.SignalReceiver (target, refusal)
        | WriteRefusal.InitProcess target -> SendRefusal.InitProcess target
        | WriteRefusal.ProcessEnd (target, refusal) -> SendRefusal.ProcessEnd (target, refusal)
        | WriteRefusal.Delivery refusal -> SendRefusal.Delivery refusal
        | WriteRefusal.Inet6Binding socket -> SendRefusal.Inet6Binding socket
        | WriteRefusal.UnmodelledSocketPhase (socket, domain, kind, phase) ->
            SendRefusal.UnmodelledSocketPhase (socket, domain, kind, phase)
        | WriteRefusal.ConnectionBecameNonBlocking _
        | WriteRefusal.SendBuffer _
        | WriteRefusal.ExceedsRepresentableLength _
        | WriteRefusal.PartialFault
        | WriteRefusal.Interruption _ ->
            failwith
                $"UnixReadWrite: a send to a connected socket was refused with %A{refusal}, which only a write to another object, or a woken write, gives (this is a bug in this library)."

    /// `tryApplyWrite` for a `send`, whose admission names only a connected
    /// socket, with its refusals as `send`'s own.
    let internal tryApplySend<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (into : WriteInto)
        (bytes : ImmutableArray<byte>)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<WriteStep<WriteAnswer, ProcessView<'Thread, 'Handler, 'Address>, 'Thread>, SendRefusal>
        =
        match tryApplyWrite into bytes system with
        | Error refusal -> Error (sendRefusalOf refusal)
        | Ok (step, None) -> Ok step
        | Ok (_, Some delivery) ->
            failwith
                $"UnixReadWrite: a send delivered %d{delivery.Bytes.Length} bytes to %O{delivery.Endpoint}, but a send's admission names only a connected socket, never a pipe (this is a bug in this library)."

    /// What a `send` writes to, past its flag word and its descriptor.
    [<RequireQualifiedAccess>]
    type private SendTarget =
        /// A connected stream socket, through the description it was reached
        /// through, non-blocking or not.
        | Connection of
            description : OpenFileDescriptionId *
            nonBlocking : bool *
            socket : SocketId *
            connection : ConnectionId *
            connectionEnd : ConnectionEnd
        /// A UDP socket.
        | Datagram of socket : SocketId

    /// The connected socket a `send` through `fd` writes to, past the flag
    /// word and the descriptor: the description, whether the call is
    /// non-blocking, and the connection; or the answer or refusal the call
    /// gets first.
    ///
    /// `MSG_DONTWAIT` makes a Linux `send` non-blocking, and changes nothing
    /// on Darwin. Measured (`tcp-recv-send.c` section D): with no room, a
    /// Linux `send(MSG_DONTWAIT)` on a blocking socket answers `EAGAIN`, and
    /// Darwin's sleeps until its bytes are taken.
    let private sendTarget<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (fd : int)
        (flags : SendFlags)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<Result<SendTarget, UnixError>, SendRefusal>
        =
        match socketOf fd system with
        | Error error -> Ok (Error error)
        | Ok (descriptionId, description, socketId) ->

        let socket = UnixMachineState.socket socketId system.Machine

        // A UDP send never waits, so neither O_NONBLOCK nor MSG_DONTWAIT
        // changes it (`docs/probes/datagram-park`, row S1).
        if SocketTable.receivesDatagrams socket then
            Ok (Ok (SendTarget.Datagram socketId))
        else

        match SocketPhase.connectionEnd socket.Phase with
        | None -> Error (SendRefusal.UnmodelledSocketPhase (socketId, socket.Domain, socket.Kind, socket.Phase))
        | Some (connectionId, connectionEnd) ->

        let dontWait =
            match SimulatedUnixPlatform.flavour system.Machine.UnixPlatform with
            | SimulatedUnixFlavour.Linux -> flags.DontWait
            | SimulatedUnixFlavour.Darwin -> false

        Ok (
            Ok (
                SendTarget.Connection (
                    descriptionId,
                    description.NonBlocking || dontWait,
                    socketId,
                    connectionId,
                    connectionEnd
                )
            )
        )

    /// Every answer `send(2)` by `thread` gives without reading the caller's
    /// buffer, and otherwise how many bytes to extract and where they go, as
    /// `tryAdmitWrite` is for `write`: the step before the copy, which `send`
    /// answers as a `CallProgress`. `thread` is not checked here: `send`
    /// checks its caller before it reaches this step.
    let internal tryAdmitSend<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (fd : int)
        (buffer : UserBuffer<'Address>)
        (count : uint64)
        (flags : int)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<WriteStep<WriteAdmission<'Address>, ProcessView<'Thread, 'Handler, 'Address>, 'Thread>, SendRefusal>
        =
        let platform = system.Machine.UnixPlatform

        match SendFlags.decode (SimulatedUnixPlatform.flavour platform) flags with
        | Error unmodelled -> Error (SendRefusal.UnmodelledFlags unmodelled)
        | Ok flags ->

        if count > uint64 System.Int32.MaxValue then
            Error (SendRefusal.UnmeasuredCount count)
        else

        let count = oneCallsWorth platform count

        let answered (answer : WriteAnswer) =
            Ok (WriteStep.Returns (WriteAdmission.Answered answer, system))

        match screenedFirst buffer count system with
        | Error refusal -> Error (SendRefusal.Buffer refusal)
        | Ok true -> answered (WriteAnswer.Failed UnixError.EFAULT)
        | Ok false ->

        match sendTarget fd flags system with
        | Error refusal -> Error refusal
        | Ok (Error error) -> answered (WriteAnswer.Failed error)
        // A send on a UDP socket answers as a write does: to its peer if it
        // is connected, and as an unconnected socket's write otherwise
        // (measured, `udp-transfer.c` K1 and W9).
        | Ok (Ok (SendTarget.Datagram socketId)) ->
            socketWrite thread socketId buffer (uint64 count) system
            |> Result.mapError sendRefusalOf
        | Ok (Ok (SendTarget.Connection (descriptionId, nonBlocking, socketId, connectionId, connectionEnd))) ->

        admitConnectionWrite
            thread
            fd
            descriptionId
            (TransferBuffer.Single buffer)
            count
            (TcpSendCall.Send flags.NoSignal)
            nonBlocking
            socketId
            connectionId
            connectionEnd
            system
        |> Result.mapError sendRefusalOf

    /// What a `pwrite` will write into, once every question that precedes the
    /// buffer screen has been settled.
    ///
    /// Only a regular file or a device reaches it: `pwrite` needs a seekable
    /// object, and a directory can only ever be opened for reading, so `pwrite`
    /// to one is the access mode's EBADF rather than a kind's EISDIR.
    let private pwriteTarget<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (fd : int)
        (offset : int64)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<PWriteTarget, UnixError>
        =
        // **Ahead of the descriptor, on both flavours** — which is exactly where
        // `pwrite` differs from `pread`, and it is measured rather than inferred
        // from the symmetry. Every second fault gives way to it:
        //
        //   negative offset with...    Linux    Darwin
        //   a bad descriptor           EINVAL   EINVAL
        //   a pipe's read end          EINVAL   EINVAL
        //   a pipe's write end         EINVAL   EINVAL
        //   a read-only file           EINVAL   EINVAL
        //   a directory                EINVAL   EINVAL
        //   a socket                   EINVAL   EINVAL
        //   an event queue             EINVAL   EINVAL
        //   an unscreenable address    EINVAL   EINVAL
        //   a zero length              EINVAL   EINVAL
        //
        // `pread` needs a per-flavour flag for the same question, Darwin
        // resolving the descriptor first and answering EBADF or ESPIPE for these
        // shapes. Do not copy that flag here: the two syscalls genuinely differ.
        if offset < 0L then
            Error UnixError.EINVAL
        else

        match FileDescriptorRegistry.tryFindReached fd (UnixSystemState.fileDescriptors system) with
        | None -> Error UnixError.EBADF
        | Some reached ->

        let description = reached.Description

        // Whether this description was opened for writing at all. Two arms below
        // need it and neither may guess: for a pipe it breaks the ESPIPE/EBADF
        // tie, and for a regular file it is the whole answer.
        let writable = FileAccessMode.permitsWrite description.AccessMode

        // What a seekable object answers ahead of the buffer screen.
        let seekable (target : PWriteTarget) : Result<PWriteTarget, UnixError> =
            if not writable then
                // `vfs_write`'s EBADF for a descriptor whose `FMODE_WRITE` is clear,
                // and it precedes both the buffer screen and the zero-length no-op:
                // measured, `pwrite(rdonlyFd, (void*)-1, 4, 0)` is EBADF rather than
                // EFAULT and `pwrite(rdonlyFd, buf, 0, 0)` is EBADF rather than 0.
                //
                // This is also what makes a directory unreachable below: one can only
                // be opened for reading, so it never gets past here.
                Error UnixError.EBADF
            else
                Ok target

        match description.Target with
        | OpenFileTarget.Pipe _ ->
            // The mirror of `pread`'s tie, with the roles swapped: `pwrite` needs
            // a seekable object, a pipe is not one, and a read end therefore fails
            // two tests at once — neither seekable nor open for writing.
            // Measured:
            //
            //   descriptor                        Linux    Darwin
            //   pipe write end (unseekable)       ESPIPE   ESPIPE
            //   pipe read end (also unwritable)   ESPIPE   EBADF
            //   regular file O_RDONLY (seekable)  EBADF    EBADF
            //
            // Linux lets unseekability win and Darwin lets unwritability win,
            // exactly as they do for `pread`. The third row is the control that
            // shows this is about the tie rather than about writability
            // generally, and it is the `not writable` arm further down.
            //
            // Ahead of the buffer screen on both, and measured that way rather
            // than assumed: `pwrite(pipeReadEnd, (void*)-1, 4, 0)` is ESPIPE on
            // Linux and EBADF on Darwin, not EFAULT.
            match SimulatedUnixPlatform.flavour system.Machine.UnixPlatform with
            | SimulatedUnixFlavour.Darwin when not writable -> Error UnixError.EBADF
            | SimulatedUnixFlavour.Darwin
            | SimulatedUnixFlavour.Linux -> Error UnixError.ESPIPE
        | OpenFileTarget.Fifo (inode, _) -> ReservedFifo.fail "UnixReadWrite.pwrite" inode
        | OpenFileTarget.Kqueue _
        | OpenFileTarget.Epoll _ ->
            // Unseekable on both, with no tie to break: an event queue's description is
            // `ReadWrite`, so the unwritability arm above cannot apply to it.
            // Measured ESPIPE at length 8, at length 0, and with an unscreenable
            // address — so unseekability precedes both the no-op and the screen.
            //
            // Note that this is *not* what `write` says of the same descriptor,
            // which is EINVAL on Linux and ENXIO on Darwin: the object has no
            // write operation at all, and `pwrite` never gets as far as asking.
            Error UnixError.ESPIPE
        // Read-only, but unseekability wins the tie on Linux, as for a pipe's
        // read end: measured ESPIPE (`inotify-descriptor-probe.c` row D
        // pwrite).
        | OpenFileTarget.Inotify _ -> Error UnixError.ESPIPE
        | OpenFileTarget.Socket _ ->
            // Unseekable on both, for the same reason the event queue is, and measured
            // on a TCP, a UDP and a Unix-domain socket alike.
            //
            // Unlike `write`, this does not depend on the socket's phase: every
            // socket is unseekable whatever it is connected to, so `pwrite`
            // never reaches the socket's own write operation. That is why
            // `PWriteRefusal` has no socket case.
            Error UnixError.ESPIPE
        | OpenFileTarget.File (inode, _)
        | OpenFileTarget.Directory (inode, _) ->
            seekable (PWriteTarget.File (inode, ReachedDescription.through "UnixReadWrite.pwrite" reached))
        // Seekable as far as `pwrite` asks: measured on Linux, 16@0 answers as
        // `write` does (`devices.c`, PWRITE rows).
        | OpenFileTarget.CharacterDevice (inode, device, _) ->
            seekable (
                PWriteTarget.CharacterDevice (inode, device, ReachedDescription.through "UnixReadWrite.pwrite" reached)
            )

    /// What `target`'s own write operation makes of a write of `count` bytes of
    /// `buffer` at `offset`, short of the copy, once the buffer screen has let
    /// it through. Changes nothing.
    let private admitWriteAt<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (target : PWriteTarget)
        (buffer : TransferBuffer<'Address>)
        (count : uint64)
        (offset : int64)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<PWriteAdmission, PWriteRefusal>
        =
        let platform = system.Machine.UnixPlatform

        // Ahead of the zero-length no-op below: Darwin's EFBIG at INT64_MAX
        // answers a count of zero too, measured.
        match writeFailedByPosition (positionCheck platform offset count) with
        | Some error -> Ok (PWriteAdmission.Answered (WriteAnswer.Failed error))
        | None ->

        let count = oneCallsWorth platform count

        if count = 0 then
            // A no-op on both flavours, and specifically one that moves no
            // timestamp: measured, a zero-length `pwrite` leaves `mtime` and
            // `ctime` where they were and does not extend the file, even at an
            // offset far past its end. The buffer is not resolved, because
            // nothing is read through it — a null pointer is an ordinary user
            // address, so it reaches here rather than being screened above, and
            // `pwrite(f, NULL, 0, 0)` is 0 on both.
            Ok (PWriteAdmission.Answered (WriteAnswer.Completed 0L))
        else

        match target with
        | PWriteTarget.CharacterDevice (inode, device, through) ->
            match deviceWriteWithoutBytes device buffer count with
            | Error refusal -> Error (PWriteRefusal.ofTransfer refusal)
            | Ok (Some answer) -> Ok (PWriteAdmission.DeviceAnswered (answer, inode, through))
            | Ok None -> Ok (PWriteAdmission.Transfer (count, PWriteInto.Device (inode, through)))
        | PWriteTarget.File (inode, through) ->

        match TransferBuffer.copy 0 count buffer with
        // An address the screen above let through, null included, reaches the
        // file's write, which changes the file before its copy faults.
        | TransferCopy.Faults -> Ok (PWriteAdmission.Faults (count, inode, through))
        | TransferCopy.FaultsPartWay -> Error PWriteRefusal.PartialFault
        | TransferCopy.Refused refusal -> Error (PWriteRefusal.Buffer refusal)
        | TransferCopy.Whole -> Ok (PWriteAdmission.Transfer (count, PWriteInto.File (inode, through)))

    /// Every answer `pwrite(2)` gives without reading the caller's buffer, and
    /// otherwise how many bytes to extract and where they go: the step before
    /// the copy, which `pwrite` answers as a `CallProgress`. Changes nothing.
    let internal tryAdmitPWrite<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (fd : int)
        (buffer : UserBuffer<'Address>)
        (count : uint64)
        (offset : int64)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<PWriteAdmission, PWriteRefusal>
        =
        let platform = system.Machine.UnixPlatform

        if countRefused platform count then
            Ok (PWriteAdmission.Answered (WriteAnswer.Failed UnixError.EINVAL))
        else

        match pwriteTarget fd offset system with
        | Error error -> Ok (PWriteAdmission.Answered (WriteAnswer.Failed error))
        | Ok target ->

        // `vfs_write` screens the buffer between the access mode above and the
        // file operation, so under a screening flavour this beats the no-op
        // below: measured, `pwrite(f, (void*)-1, 0, 0)` is EFAULT on Linux and 0
        // on Darwin.
        match
            UserBufferCheck.faultsBeforeOperationFor (UnixMachineState.userBufferCheck system.Machine) buffer count
        with
        | Error refusal -> Error (PWriteRefusal.Buffer refusal)
        | Ok true -> Ok (PWriteAdmission.Answered (WriteAnswer.Failed UnixError.EFAULT))
        | Ok false -> admitWriteAt target (TransferBuffer.Single buffer) count offset system

    /// The answer of a `pwrite` through `fd` that moved `count` bytes and left
    /// `system`, with the description it was made through marked as a write marks
    /// it (`markedAfterWrite`).
    let private pwriteMoved<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (fd : int)
        (count : int)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : WriteAnswer * ProcessView<'Thread, 'Handler, 'Address>
        =
        let system =
            match FileDescriptorRegistry.tryFindId fd (UnixSystemState.fileDescriptors system) with
            | Some id when count > 0 -> markWritten id system
            | Some _
            | None -> system

        WriteAnswer.Completed (int64 count), system

    /// What a `pwrite` of `count` bytes leaves the character device `inode`,
    /// reached `through` a name, once it has copied them. Each device takes every
    /// byte it is given and keeps none of it.
    let private takenByDevice<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (inode : InodeNumber)
        (through : ReachedThrough)
        (count : int)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : ProcessView<'Thread, 'Handler, 'Address>
        =
        deviceWritten inode through (WriteAnswer.Completed (int64 count)) system

    /// The step after the copy of a `pwrite` through `fd` at `offset` its
    /// admission said to transfer (`PWriteAdmission.Transfer`): `bytes`,
    /// exactly the ones it named, go into `into`, and the call returns their
    /// count. `system` must be the one the admission answered with.
    let internal tryApplyPWrite<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (fd : int)
        (offset : int64)
        (into : PWriteInto)
        (bytes : ImmutableArray<byte>)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<WriteAnswer * ProcessView<'Thread, 'Handler, 'Address>, PWriteRefusal>
        =
        let written =
            match into with
            | PWriteInto.Device (inode, through) -> Ok (takenByDevice inode through bytes.Length system)
            | PWriteInto.File (inode, through) ->

            let now = UnixMachineState.realtime system.Scheduling system.Machine

            // A content-changing write strips a file's set-user-ID and
            // set-group-ID bits unless the writer is root, exactly as `write`'s
            // does: the bits follow the content changing, not which syscall
            // changed it.
            let rule = SimulatedUnixPlatform.setGroupIdOnWrite system.Machine.UnixPlatform

            match
                VirtualFileSystem.writeFile
                    inode
                    offset
                    bytes
                    rule
                    system.Process.Credentials
                    now
                    system.Machine.FileSystem
            with
            | Error (FileWriteRefusal.WouldExceedMaxLength (offset, count)) ->
                Error (PWriteRefusal.ExceedsRepresentableLength (inode, offset, count))
            | Ok mutation ->

            // The description is left exactly where it was — the whole of
            // what `pwrite` does differently from `write`, and measured on
            // both flavours.
            Ok
                { system with
                    Machine = UnixMachineState.commitFileSystem (ChangeNotice.Written through) mutation system.Machine
                }

        written |> Result.map (pwriteMoved fd bytes.Length)

    /// The step after a `pwrite` at `offset` whose admission said its copy
    /// faults (`PWriteAdmission.Faults`): what the write does to the file
    /// `inode` before the copy, reported under `through`, and the EFAULT it
    /// answers. `system` must be the one the admission was made against.
    let internal tryApplyPWriteFault<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (offset : int64)
        (count : int)
        (inode : InodeNumber)
        (through : ReachedThrough)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<WriteAnswer * ProcessView<'Thread, 'Handler, 'Address>, PWriteRefusal>
        =
        match tryWriteFaulted inode offset count through system with
        | Ok faulted -> Ok (WriteAnswer.Failed UnixError.EFAULT, faulted)
        | Error (FaultedWriteRefusal.WouldExceedMaxLength offset) ->
            Error (PWriteRefusal.ExceedsRepresentableLength (inode, offset, count))

    /// The step after a `pwrite` whose admission the driver of the character
    /// device `inode` answered without the buffer
    /// (`PWriteAdmission.DeviceAnswered`): `answer`, with the write reported
    /// under `through` if it moved bytes. `system` must be the one the
    /// admission was made against.
    let internal applyPWriteDeviceAnswer<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (answer : WriteAnswer)
        (inode : InodeNumber)
        (through : ReachedThrough)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : WriteAnswer * ProcessView<'Thread, 'Handler, 'Address>
        =
        answer, deviceWritten inode through answer system

    /// A write's or a send's last step, as the call answers it.
    let private fateOf<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (step : WriteStep<WriteAnswer, ProcessView<'Thread, 'Handler, 'Address>, 'Thread>)
        : ViewFate<WriteOutcome<'Thread>, ProcessView<'Thread, 'Handler, 'Address>>
        =
        match step with
        | WriteStep.Returns (answer, system) -> ViewFate.Continues (WriteOutcome.Returns answer, system)
        | WriteStep.ReturnsRaising (answer, signal, system) ->
            ViewFate.Continues (WriteOutcome.ReturnsRaising (answer, signal), system)
        | WriteStep.ProcessEnded (ended, dead) -> ViewFate.ProcessEnded (ended, dead)
        | WriteStep.WouldBlock (condition, system) -> ViewFate.Continues (WriteOutcome.WouldBlock condition, system)
        | WriteStep.Interrupted system -> ViewFate.Continues (WriteOutcome.Interrupted, system)

    /// A write's or a send's step before the copy, as the call's progress:
    /// answered, or stopped at the copy, as `decide` says of the step's own
    /// answer, with the paused call made against the system the step answered
    /// with.
    let private progressOf<'Admission, 'Paused, 'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : string)
        (decide : 'Admission -> Choice<WriteAnswer, ProcessView<'Thread, 'Handler, 'Address> -> 'Paused>)
        (step : WriteStep<'Admission, ProcessView<'Thread, 'Handler, 'Address>, 'Thread>)
        : CallProgress<'Paused, ViewFate<WriteOutcome<'Thread>, ProcessView<'Thread, 'Handler, 'Address>>>
        =
        match step with
        | WriteStep.Returns (admission, system) ->
            match decide admission with
            | Choice1Of2 answer -> CallProgress.Answered (ViewFate.Continues (WriteOutcome.Returns answer, system))
            | Choice2Of2 pause -> CallProgress.NeedsCopyIn (pause system)
        | WriteStep.ReturnsRaising (admission, signal, system) ->
            match decide admission with
            | Choice1Of2 answer ->
                CallProgress.Answered (ViewFate.Continues (WriteOutcome.ReturnsRaising (answer, signal), system))
            | Choice2Of2 _ ->
                failwith
                    $"%s{caller}: the call raised %O{signal} and still reached the copy (%A{admission}), which no write does (this is a bug in this library)."
        | WriteStep.ProcessEnded (ended, dead) -> CallProgress.Answered (ViewFate.ProcessEnded (ended, dead))
        | WriteStep.WouldBlock (condition, system) ->
            CallProgress.Answered (ViewFate.Continues (WriteOutcome.WouldBlock condition, system))
        | WriteStep.Interrupted system -> CallProgress.Answered (ViewFate.Continues (WriteOutcome.Interrupted, system))

    /// The `write` of `buffer` by `thread` through `fd` that `step` admitted:
    /// its answer, or the call stopped at its copy.
    let private writeProgress<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (fd : int)
        (buffer : TransferBuffer<'Address>)
        (step : WriteStep<WriteAdmission<'Address>, ProcessView<'Thread, 'Handler, 'Address>, 'Thread>)
        : CallProgress<
              PausedWrite<'Thread, 'Handler, 'Address>,
              ViewFate<WriteOutcome<'Thread>, ProcessView<'Thread, 'Handler, 'Address>>
           >
        =
        let paused
            (call : PausedWriteCall<'Address>)
            (count : int)
            (system : ProcessView<'Thread, 'Handler, 'Address>)
            : PausedWrite<'Thread, 'Handler, 'Address>
            =
            {
                Thread = thread
                Call = call
                Buffer = buffer
                Range = CopyRange.fromStart count
                System = system
            }

        step
        |> progressOf
            "UnixReadWrite.write"
            (fun admission ->
                match admission with
                | WriteAdmission.Answered answer -> Choice1Of2 answer
                | WriteAdmission.Transfer (count, into) -> Choice2Of2 (paused (PausedWriteCall.Write (fd, into)) count)
                | WriteAdmission.TransferThenSleep (count, total, into) ->
                    Choice2Of2 (paused (PausedWriteCall.WriteThenSleep (total, into)) count)
            )

    /// `tryWrite` once `Entry` has admitted its caller.
    let private tryWriteIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (fd : int)
        (buffer : UserBuffer<'Address>)
        (count : uint64)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedWrite<'Thread, 'Handler, 'Address>,
                  ViewFate<WriteOutcome<'Thread>, ProcessView<'Thread, 'Handler, 'Address>>
               >,
              WriteRefusal
           >
        =
        tryAdmitWrite thread fd buffer count system
        |> Result.map (writeProgress thread fd (TransferBuffer.Single buffer))

    /// `write`, with a refusal answered as the `Error` rather than raised.
    let internal tryWrite<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (buffer : UserBuffer<'Address>)
        (count : uint64)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedWrite<'Thread, 'Handler, 'Address>,
                  ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, 'Address>
               >,
              WriteRefusal
           >
        =
        Entry.call
            "UnixReadWrite.write"
            CallerRequirement.Running
            caller
            (Shape.result (Shape.progress Shape.fate))
            (tryWriteIn (Caller.thread caller) fd buffer count)
            system

    /// <summary>
    /// `write(2)` by `caller`: write `count` bytes of `buffer` to `fd`.
    /// </summary>
    /// <remarks>
    /// Every answer the call gives *without* reading the buffer comes first, as
    /// `CallProgress.Answered`. Otherwise the call stops where the kernel
    /// copies from the buffer (`CallProgress.NeedsCopyIn`), and
    /// `writeWithBytes`, given the bytes `PausedWrite.copyRange` names,
    /// finishes it.
    ///
    /// The system that comes with an answer, or with the paused call, is the
    /// one a real kernel is in by the time it either answers or copies. It is
    /// the one that arrived, except that on Darwin a write reaching a pipe
    /// moves the pipe's timestamps whatever it answers but `EPIPE`, that a
    /// write into a pipe with no reader raises `SIGPIPE`, and that a write of
    /// at least one byte to a regular file through an unmapped buffer the
    /// address check let through answers `EFAULT` only after the file's write
    /// has run: it strips the set-ID bits a successful write would, grows the
    /// file to the write's offset, and moves its `mtime` and `ctime` (on
    /// Darwin, only when the write reaches past the file's end).
    ///
    /// A write into a pipe with no reader answers `EPIPE` without the buffer,
    /// ahead of `EAGAIN`, `EFAULT` and a short count, and raises `SIGPIPE`
    /// before it returns. That is a zero-length write too, except on Linux,
    /// where one answers 0 and raises nothing. The signal is the caller's own on
    /// Linux and the process's on Darwin; what it does is then what any
    /// generated signal does (see `UnixSignal.kill`), and if its disposition
    /// is the default, it ends the process.
    ///
    /// A blocking write into a pipe with no room for any of it sleeps
    /// (`WriteOutcome.WouldBlock`) without reading the buffer; one with room
    /// for part of it copies that part, puts it in, and sleeps for the rest,
    /// which `finishWrite` copies as room appears, as a real kernel copies it.
    /// Otherwise a write is short only when its count is more than one call
    /// moves (`TransferCountLimit`), or when it is non-blocking, into a pipe or
    /// to a connected socket that has room for only part of it: this kernel's
    /// filesystem cannot run out of space. A write into a pipe that the client
    /// drains (`LaunchDescriptor.Drained`) never waits, and `writeWithBytes`
    /// answers the bytes it delivered as a `Delivery`.
    ///
    /// A connected UDP socket sends the bytes as one datagram to its peer,
    /// which the socket bound there holds if it has room, and which is lost
    /// otherwise, the write succeeding all the same. A datagram larger than
    /// the flavour sends is `EMSGSIZE`: above 65507 bytes on Linux, and on
    /// Darwin above `net.inet.udp.maxdgram`, 9216 by default. That is judged
    /// ahead of the buffer, which is `EFAULT` if it is not mapped; a
    /// zero-length write sends an empty datagram whatever the buffer. A
    /// datagram no socket takes, which a real kernel answers with an ICMP
    /// error, is refused, as is one that two sockets are equally placed to
    /// take.
    ///
    /// Any other socket with no peer (fresh from `socket(2)`, bound, or
    /// listening) answers without the buffer, as its flavour does for its
    /// domain and kind, at every length including zero; on Linux a stream
    /// socket's `EPIPE` raises `SIGPIPE` as a pipe's does. A connected stream socket
    /// answers from its connection: how many bytes it takes now, `EAGAIN`, or
    /// a reset's error, whose `EPIPE` raises `SIGPIPE`. A blocking write it has
    /// no room for the whole of takes what fits and sleeps for the rest, as
    /// one into a pipe does; under Linux, if what it takes resets the
    /// connection, it returns their count instead. One that would copy from
    /// an unmapped buffer is refused. A socket with a refused connection's
    /// error is refused.
    ///
    /// Fails loudly if `caller` is not a thread of one of the system's processes, or is
    /// already asleep in a syscall.
    /// </remarks>
    let write<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (buffer : UserBuffer<'Address>)
        (count : uint64)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : CallProgress<
              PausedWrite<'Thread, 'Handler, 'Address>,
              ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, 'Address>
           >
        =
        tryWrite caller fd buffer count system
        |> Refusal.orRaise "UnixReadWrite.write" WriteRefusal.kind WriteRefusal.describe

    /// The write, send, `sendmsg` or `writev` `thread` is asleep in, woken: its
    /// answer, or the call stopped at its next copy.
    let private finishWriting<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedWrite<'Thread, 'Handler, 'Address>,
                  ViewFate<WriteOutcome<'Thread>, ProcessView<'Thread, 'Handler, 'Address>>
               >,
              WriteRefusal
           >
        =
        tryAdmitFinishWrite thread system
        |> Result.map (
            progressOf
                "UnixReadWrite.finishWrite"
                (fun resumption ->
                    match resumption with
                    | WriteResumption.Answered answer -> Choice1Of2 answer
                    | WriteResumption.Transfer (offset, count, into) ->
                        Choice2Of2 (fun system ->
                            {
                                Thread = thread
                                Call = PausedWriteCall.Finish into
                                Buffer = WriteResumed.buffer into
                                Range =
                                    {
                                        FirstByte = offset
                                        ByteCount = count
                                    }
                                System = system
                            }
                        )
                )
        )

    /// `tryFinishWrite` once `Entry` has admitted its caller.
    let internal tryFinishWriteIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedWrite<'Thread, 'Handler, 'Address>,
                  ViewFate<WriteOutcome<'Thread>, ProcessView<'Thread, 'Handler, 'Address>>
               >,
              WriteRefusal
           >
        =
        match UnixThreadTable.parkedFor thread system.Threads with
        | Some (ParkedSyscall.ConnectionWrite {
                                                  Call = TcpSendCall.SendMsg _
                                              }) ->
            invalidOp
                "UnixReadWrite.finishWrite: the thread is asleep in a sendmsg, whose bytes come from its iovecs rather than from one buffer; finish it with finishSendMsg (this is a bug in the caller)."
        | Some (ParkedSyscall.ConnectionWrite {
                                                  Buffer = TransferBuffer.Vectors _
                                              })
        | Some (ParkedSyscall.PipeWrite {
                                            Buffer = TransferBuffer.Vectors _
                                        }) ->
            invalidOp
                "UnixReadWrite.finishWrite: the thread is asleep in a writev, whose bytes come from its iovecs rather than from one buffer; finish it with finishWriteV (this is a bug in the caller)."
        | _ -> ()

        finishWriting thread system

    /// `finishWrite`, with a refusal answered as the `Error` rather than raised.
    let internal tryFinishWrite<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedWrite<'Thread, 'Handler, 'Address>,
                  ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, 'Address>
               >,
              WriteRefusal
           >
        =
        Entry.call
            "UnixReadWrite.finishWrite"
            CallerRequirement.Woken
            caller
            (Shape.result (Shape.progress Shape.fate))
            (tryFinishWriteIn (Caller.thread caller))
            system

    /// <summary>
    /// The `write` or `send` `caller` is asleep in, woken: every answer it gives
    /// without reading more of the caller's buffer, as `CallProgress.Answered`,
    /// or the call stopped where it copies the next of its bytes, which
    /// `writeWithBytes` takes.
    /// </summary>
    /// <remarks>
    /// The pipe is looked at again, as a woken real write does:
    ///
    /// - **No reader is left.** On Linux the call answers the count it had put
    ///   in, or `EPIPE` if none; on Darwin, `EPIPE` whatever it had put in.
    ///   Either way it raises `SIGPIPE`, as `write` describes.
    /// - **There is room** for the rest, or (for a write of more than
    ///   `PIPE_BUF` bytes) for some of it: the call stops at the copy, and
    ///   `PausedWrite.copyRange` names the bytes, which start past those
    ///   already in the pipe. A buffer naming no storage answers `EFAULT`, the
    ///   write having put nothing in.
    /// - **Neither**, and a signal with a handler is pending for the thread: a
    ///   write that had put bytes in returns their count, whatever the
    ///   handlers' flags; one that had not is interrupted as `read` is,
    ///   `WriteOutcome.Interrupted`.
    /// - **Neither, and no signal**: the thread sleeps again, behind every other
    ///   park; except that on Darwin, whose every sleeper wakes, one whose
    ///   description has since become non-blocking gives up, answering the
    ///   count it had put in, or `EAGAIN` if none.
    /// - **A close has ended it** (`SleepTarget.EndedByClose`, under Darwin):
    ///   `EPIPE` whatever it had put in, whatever the pipe holds by now and
    ///   whatever signal is pending, reported as raising `SIGPIPE`, which the
    ///   close generated as it moved the timestamps and released the write
    ///   end.
    ///
    /// Under Linux the first two beat a pending signal, whose handlers run as
    /// the call returns. Under Darwin a signal with a handler pending beats
    /// room, as it does when there is neither; and beside a reader gone, what
    /// woke the thread (`ParkState.Woken`) decides, since Darwin's close of the
    /// read end waits for the writer to leave its call: the close, `EPIPE`; the
    /// signal, as when there is neither; and refused where the wake found both,
    /// or found room, the close and the signal coming after, since Darwin then
    /// answers whichever came first. An answer, `Interrupted` included, clears the park, and
    /// on Darwin moves the pipe's timestamps, which do not move while the call
    /// sleeps.
    ///
    /// A write or `send` asleep on a connected socket looks at the connection
    /// again:
    ///
    /// - **Its end was reset.** On Linux the call answers the count it had
    ///   taken, leaving the error pending, or, having taken nothing, what a
    ///   write made now answers: the pending error, which it takes, or `EPIPE`
    ///   with `SIGPIPE`. On Darwin, `EPIPE` with `SIGPIPE` whatever it had
    ///   taken. A `send` with `MSG_NOSIGNAL` raises no `SIGPIPE`. Under
    ///   Darwin, a signal with a handler beside it beats the reset, as below.
    /// - **A signal with a handler is pending.** The count it had taken, or
    ///   with nothing taken `Interrupted`. This beats room under either
    ///   flavour.
    /// - **There is room**, as a write made now would take: the call stops at
    ///   the copy, as for a pipe. A buffer naming no storage is refused.
    /// - **Neither**: the thread sleeps again, refused instead if its
    ///   description has become non-blocking.
    /// - **A close has ended it**, under Darwin: `EBADF`, whatever it had
    ///   taken.
    /// - **Its deadline has ended it** (`ParkedConnectionWrite.Deadline`, from
    ///   the socket's `SO_SNDTIMEO`): the count it had taken, or `EAGAIN` if
    ///   none. Under Linux that is when the deadline has passed by now, which
    ///   beats a signal and room but not a reset, and a write that sleeps again
    ///   keeps its deadline. Under Darwin it is when its deadline alone woke it,
    ///   whatever has come since; one that something else woke is as one with
    ///   no timeout, and if it sleeps again has a new deadline from the option
    ///   as it then is; and one that a single wake found both its deadline and
    ///   something else for is refused, since Darwin answers whichever came
    ///   first.
    ///
    /// If a signal woke a write with a timeout and has gone since, and nothing
    /// else ends the write or gives it room, it is refused: what a real one then
    /// does is unmeasured.
    ///
    /// `caller` must be parked in a `write` or a `send`, and woken
    /// (`UnixWait.wake`). A `sendmsg` is finished by `finishSendMsg` instead, and
    /// a `writev` by `finishWriteV`, and this fails with
    /// `InvalidOperationException` for one.
    /// </remarks>
    let finishWrite<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : CallProgress<
              PausedWrite<'Thread, 'Handler, 'Address>,
              ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, 'Address>
           >
        =
        tryFinishWrite caller system
        |> Refusal.orRaise "UnixReadWrite.finishWrite" WriteRefusal.kind WriteRefusal.describe

    /// `tryWriteWithBytes` before `Entry.resume` hands back the system it
    /// answers in.
    let internal tryWriteWithBytesIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (bytes : ImmutableArray<byte>)
        (paused : PausedWrite<'Thread, 'Handler, 'Address>)
        : Result<
              ViewFate<WriteOutcome<'Thread>, ProcessView<'Thread, 'Handler, 'Address>> * Delivery option,
              WriteRefusal
           >
        =
        CallProgress.requirePaused "UnixReadWrite.writeWithBytes" "UnixReadWrite.write or finishWrite" paused
        CopyRange.require "UnixReadWrite.writeWithBytes" paused.Range bytes

        // Only a `PausedWriteCall.Write` can deliver: a blocking write into a
        // pipe a client drains never sleeps, so neither a write that sleeps
        // for its rest nor a woken one is ever into such a pipe.
        match paused.Call with
        | PausedWriteCall.Write (fd, into) ->
            tryApplyWrite into bytes paused.System
            |> Result.map (fun (step, delivery) -> markedThrough fd paused.System step, delivery)
        | PausedWriteCall.WriteThenSleep (total, into) ->
            let fd =
                match into with
                | WriteIntoThenSleep.Pipe (_, _, fd, _)
                | WriteIntoThenSleep.Connection (_, _, _, _, fd, _) -> fd

            Ok (
                applyWriteThenSleep paused.Thread total into bytes paused.System
                |> markedThrough fd paused.System,
                None
            )
        | PausedWriteCall.Finish into ->
            tryApplyResumedWrite paused.Thread into bytes paused.System
            |> Result.map (fun step -> step, None)
        |> Result.map (fun (step, delivery) -> fateOf step, delivery)

    /// `writeWithBytes`, with a refusal answered as the `Error` rather than raised.
    let internal tryWriteWithBytes<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (bytes : ImmutableArray<byte>)
        (paused : PausedWrite<'Thread, 'Handler, 'Address>)
        : Result<ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, 'Address> * Delivery option, WriteRefusal>
        =
        Entry.resume (Shape.result (Shape.beside Shape.fate)) (tryWriteWithBytesIn bytes paused)

    /// <summary>
    /// The rest of the write `paused` stopped: `bytes`, exactly the ones
    /// `PausedWrite.copyRange` names, go into the file, the pipe or the
    /// connection.
    /// </summary>
    /// <remarks>
    /// A write `write` stopped returns the count it put in, as `write`
    /// describes, unless it was a blocking one with room for only part of it,
    /// which puts that part in and sleeps for the rest
    /// (`WriteOutcome.WouldBlock`). Under Linux, one to a connected socket
    /// whose part resets the connection, because the peer has closed or
    /// resets what reaches it, returns the part's count instead.
    ///
    /// A woken write or `send` (`finishWrite`) returns its whole count if
    /// that was the last of it. Otherwise a signal with a handler pending for
    /// the thread, or `O_NONBLOCK` set on the description while the call slept,
    /// ends it with the count it has put in by now, and with neither, it
    /// sleeps again for the rest. A write to a connected socket sleeps again
    /// for the rest, or is refused if its description has become
    /// non-blocking, unless, under Linux, the bytes it put in reset the
    /// connection, when it returns the count it has put in by now. A signal
    /// never reaches it here, `finishWrite` having answered one first.
    ///
    /// Beside the fate is the `Delivery` the write made if it went into a pipe
    /// that a client drains (`LaunchDescriptor.Drained`): the bytes the client
    /// read, which have left the machine, so that no later system holds them.
    /// It is `None` for a write into anything else.
    ///
    /// Resuming the same paused call twice resumes it twice from the same
    /// system, which is what a value is.
    /// </remarks>
    /// <exception cref="T:System.InvalidOperationException">`bytes` is not exactly `PausedWrite.copyRange`'s count long.</exception>
    let writeWithBytes<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (bytes : ImmutableArray<byte>)
        (paused : PausedWrite<'Thread, 'Handler, 'Address>)
        : ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, 'Address> * Delivery option
        =
        tryWriteWithBytes bytes paused
        |> Refusal.orRaise "UnixReadWrite.writeWithBytes" WriteRefusal.kind WriteRefusal.describe

    /// `trySend` once `Entry` has admitted its caller.
    let internal trySendIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (fd : int)
        (buffer : UserBuffer<'Address>)
        (count : uint64)
        (flags : int)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedSend<'Thread, 'Handler, 'Address>,
                  ViewFate<WriteOutcome<'Thread>, ProcessView<'Thread, 'Handler, 'Address>>
               >,
              SendRefusal
           >
        =
        let paused
            (call : PausedSendCall<'Address>)
            (count : int)
            (system : ProcessView<'Thread, 'Handler, 'Address>)
            : PausedSend<'Thread, 'Handler, 'Address>
            =
            {
                Thread = thread
                Call = call
                Range = CopyRange.fromStart count
                System = system
            }

        tryAdmitSend thread fd buffer count flags system
        |> Result.map (
            progressOf
                "UnixReadWrite.send"
                (fun admission ->
                    match admission with
                    | WriteAdmission.Answered answer -> Choice1Of2 answer
                    | WriteAdmission.Transfer (count, into) -> Choice2Of2 (paused (PausedSendCall.Send into) count)
                    | WriteAdmission.TransferThenSleep (count, total, into) ->
                        Choice2Of2 (paused (PausedSendCall.SendThenSleep (total, into)) count)
                )
        )

    /// `send`, with a refusal answered as the `Error` rather than raised.
    let internal trySend<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (buffer : UserBuffer<'Address>)
        (count : uint64)
        (flags : int)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedSend<'Thread, 'Handler, 'Address>,
                  ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, 'Address>
               >,
              SendRefusal
           >
        =
        Entry.call
            "UnixReadWrite.send"
            CallerRequirement.Running
            caller
            (Shape.result (Shape.progress Shape.fate))
            (trySendIn (Caller.thread caller) fd buffer count flags)
            system

    /// <summary>
    /// `send(2)` by `caller`: send `count` bytes of `buffer` through `fd`, with
    /// the flag word `flags`, raw, in the flavour's numbering
    /// (`MessageFlag.number`).
    /// </summary>
    /// <remarks>
    /// It answers, or stops at the copy, as `write` does, and
    /// `sendWithBytes` takes the bytes `PausedSend.copyRange` names.
    ///
    /// It is `write(2)` to a connected socket but for what the measurements
    /// part (`tcp-transfer.c` section S, `tcp-recv-send.c`):
    ///
    /// - **The order.** On Linux the buffer is screened before the descriptor
    ///   is looked up, so an out-of-range buffer is `EFAULT` ahead of `EBADF`
    ///   and `ENOTSOCK`. A descriptor that names no socket is `ENOTSOCK`.
    /// - **`MSG_DONTWAIT`** makes a Linux `send` non-blocking whatever the
    ///   description says. Darwin's `send` ignores it.
    /// - **`MSG_NOSIGNAL`**: an `EPIPE` raises no `SIGPIPE`, whether the
    ///   call answers it at once or once it has slept.
    /// - **No description is marked written** (Darwin's `FWASWRITTEN`, which
    ///   a `write` that moves bytes sets).
    ///
    /// On a UDP socket it is `write`, which never waits, so `MSG_DONTWAIT`
    /// changes nothing there.
    ///
    /// Every other flag is refused, as is a count above `INT_MAX` and a socket
    /// that is neither a UDP socket nor an end of a connection. A call that
    /// sleeps is woken by `finishWrite`, as a `write` is.
    ///
    /// Fails loudly if `caller` is not a thread of one of the system's processes, or is
    /// already asleep in a syscall.
    /// </remarks>
    let send<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (buffer : UserBuffer<'Address>)
        (count : uint64)
        (flags : int)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : CallProgress<
              PausedSend<'Thread, 'Handler, 'Address>,
              ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, 'Address>
           >
        =
        trySend caller fd buffer count flags system
        |> Refusal.orRaise "UnixReadWrite.send" SendRefusal.kind SendRefusal.describe

    /// `trySendWithBytes` before `Entry.resume` hands back the system it
    /// answers in.
    let internal trySendWithBytesIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (bytes : ImmutableArray<byte>)
        (paused : PausedSend<'Thread, 'Handler, 'Address>)
        : Result<ViewFate<WriteOutcome<'Thread>, ProcessView<'Thread, 'Handler, 'Address>>, SendRefusal>
        =
        CallProgress.requirePaused "UnixReadWrite.sendWithBytes" "UnixReadWrite.send" paused
        CopyRange.require "UnixReadWrite.sendWithBytes" paused.Range bytes

        match paused.Call with
        | PausedSendCall.Send into -> tryApplySend into bytes paused.System |> Result.map fateOf
        | PausedSendCall.SendThenSleep (total, into) ->
            applyWriteThenSleep paused.Thread total into bytes paused.System |> fateOf |> Ok

    /// `sendWithBytes`, with a refusal answered as the `Error` rather than raised.
    let internal trySendWithBytes<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (bytes : ImmutableArray<byte>)
        (paused : PausedSend<'Thread, 'Handler, 'Address>)
        : Result<ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, 'Address>, SendRefusal>
        =
        Entry.resume (Shape.result Shape.fate) (trySendWithBytesIn bytes paused)

    /// <summary>
    /// The rest of the `send` `paused` stopped: `bytes`, exactly the ones
    /// `PausedSend.copyRange` names, go to the connection.
    /// </summary>
    /// <remarks>
    /// The call returns the count the connection took, unless it was a
    /// blocking one with room for only part of it, which puts that part in and
    /// sleeps for the rest (`WriteOutcome.WouldBlock`), to be woken by
    /// `finishWrite`. Under Linux, one whose part resets the connection,
    /// because the peer has closed or resets what reaches it, returns the
    /// part's count instead.
    /// </remarks>
    /// <exception cref="T:System.InvalidOperationException">`bytes` is not exactly `PausedSend.copyRange`'s count long.</exception>
    let sendWithBytes<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (bytes : ImmutableArray<byte>)
        (paused : PausedSend<'Thread, 'Handler, 'Address>)
        : ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, 'Address>
        =
        trySendWithBytes bytes paused
        |> Refusal.orRaise "UnixReadWrite.sendWithBytes" SendRefusal.kind SendRefusal.describe

    /// What a `sendto` from the UDP socket `socketId` decides before it reads
    /// the caller's buffer, once it holds `copied`, every byte its copy took
    /// of the destination the caller declared `declaredLength` bytes long:
    /// its answer without the buffer, or how many bytes to copy and where
    /// they go. Every rung is measured on both flavours (`udp-sendto.c` Z1
    /// and Z4, in docs/plans/2026-10-18-udp-data-path; the plan's section
    /// 2.15 lists them in order).
    let private admitSendTo<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (socketId : SocketId)
        (buffer : UserBuffer<'Address>)
        (count : int)
        (declaredLength : uint32)
        (copied : ImmutableArray<byte>)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<WriteStep<WriteAdmission<'Address>, ProcessView<'Thread, 'Handler, 'Address>, 'Thread>, SendRefusal>
        =
        let platform = system.Machine.UnixPlatform

        let failed (error : UnixError) (system : ProcessView<'Thread, 'Handler, 'Address>) =
            Ok (WriteStep.Returns (WriteAdmission.Answered (WriteAnswer.Failed error), system))

        // A Darwin sendto whose destination's copy succeeded marks the
        // socket as having sent, whatever it then answers; one whose copy
        // failed does not (Z4).
        let system =
            { system with
                Machine =
                    UnixMachineState.withDatagramReceiver
                        socketId
                        (DatagramReceiver.sent (UnixMachineState.datagramReceiver socketId system.Machine))
                        system.Machine
            }

        let decoded = SimulatedUnixPlatform.decodeInternetSockaddr platform copied

        // The destination the bytes name, which a caller of this has checked
        // the copy reached.
        let named () : Ipv4Endpoint =
            match decoded.Endpoint with
            | Some endpoint -> endpoint
            | None ->
                failwith
                    $"UnixReadWrite.sendto: a destination of %d{copied.Length} bytes reached the rung that reads its address (this is a bug in this library)."

        // The socket bound, if it has no port, as a datagram send binds it.
        let bound
            (system : ProcessView<'Thread, 'Handler, 'Address>)
            : Result<Result<ProcessView<'Thread, 'Handler, 'Address>, UnixError>, SendRefusal>
            =
            match (UnixMachineState.socket socketId system.Machine).Ipv4Binding with
            | Some binding when binding.Endpoint.Port <> 0us -> Ok (Ok system)
            | _ ->

            match datagramAutobind socketId system with
            | Ok system -> Ok (Ok system)
            | Error DatagramAutobindFailure.Inet6 -> Error (SendRefusal.Inet6Binding socketId)
            | Error DatagramAutobindFailure.Exhausted ->
                match SimulatedUnixPlatform.ephemeralPortsExhausted platform EphemeralSearchCall.DatagramAutobind with
                | Some error -> Ok (Error error)
                | None -> Error (SendRefusal.EphemeralPortsExhausted system.Machine.EphemeralPortRange)

        let send (destination : Ipv4Endpoint) (system : ProcessView<'Thread, 'Handler, 'Address>) =
            datagramWrite socketId destination buffer (uint64 count) system
            |> Result.mapError sendRefusalOf

        let unspecified = 0
        let inet = SimulatedUnixPlatform.internetAddressFamily

        match SimulatedUnixPlatform.flavour platform with
        | SimulatedUnixFlavour.Linux ->
            match bound system with
            | Error refusal -> Error refusal
            | Ok (Error error) -> failed error system
            | Ok (Ok system) ->

            if count > 65535 then
                failed UnixError.EMSGSIZE system
            elif declaredLength < uint32 SimulatedUnixPlatform.internetSocketAddressSize then
                failed UnixError.EINVAL system
            else

            match decoded.Family with
            | Some family when family <> inet && family <> unspecified -> failed UnixError.EAFNOSUPPORT system
            | _ ->

            let destination = named ()

            if destination.Port = 0us then
                failed UnixError.EINVAL system
            elif destination.Address = Ipv4Address.broadcast then
                failed UnixError.EACCES system
            elif SimulatedUnixPlatform.isBroadcastOrMulticast destination.Address then
                Error (SendRefusal.GroupDestination destination)
            elif destination.Address = Ipv4Address.any then
                // The wildcard is the socket's own address, or loopback, as
                // for `connect(2)` (Z1: delivered as to 127.0.0.1 from a
                // socket bound to the wildcard or to 127.0.0.1).
                let address =
                    match (UnixMachineState.socket socketId system.Machine).Ipv4Binding with
                    | Some binding when binding.Endpoint.Address <> Ipv4Address.any -> binding.Endpoint.Address
                    | _ -> Ipv4Address.loopback

                send
                    { destination with
                        Address = address
                    }
                    system
            else
                send destination system
        | SimulatedUnixFlavour.Darwin ->
            match takePendingError socketId system with
            | Some (error, system) -> failed error system
            | None ->

            if count > system.Machine.UdpSendSpace then
                failed UnixError.EMSGSIZE system
            else

            match buffer with
            | UserBuffer.Unmapped _ when count > 0 -> failed UnixError.EFAULT system
            | UserBuffer.Opaque when count > 0 -> Error (SendRefusal.Buffer BufferRefusal.OpaqueAtTransfer)
            | UserBuffer.Addressless when count > 0 -> Error (SendRefusal.Buffer BufferRefusal.AddresslessAtTransfer)
            | _ ->

            let socket = UnixMachineState.socket socketId system.Machine

            match socket.Phase with
            | SocketPhase.DatagramPeer _ -> failed UnixError.EISCONN system
            | _ ->

            // A socket bound to a concrete address checks nothing of the
            // destination but what its copy did, reading a port and an
            // address from whatever family the bytes hold; one bound to the
            // wildcard, or to no port, checks each.
            let concrete =
                match socket.Ipv4Binding with
                | Some binding -> binding.Endpoint.Port <> 0us && binding.Endpoint.Address <> Ipv4Address.any
                | None -> false

            let checkedDestination : Result<Result<Ipv4Endpoint, UnixError>, SendRefusal> =
                if concrete then
                    if declaredLength < 8u then
                        Error (SendRefusal.ShortDestination declaredLength)
                    else
                        Ok (Ok (named ()))
                elif declaredLength <> uint32 SimulatedUnixPlatform.internetSocketAddressSize then
                    Ok (Error UnixError.EINVAL)
                else

                // Darwin's copy reads AF_UNSPEC as AF_INET, for an address of
                // a `struct sockaddr_in`'s length.
                match decoded.Family with
                | Some family when family = inet || family = unspecified ->
                    let destination = named ()

                    if destination.Port = 0us then
                        Ok (Error UnixError.EADDRNOTAVAIL)
                    else
                        Ok (Ok destination)
                | _ -> Ok (Error UnixError.EAFNOSUPPORT)

            match checkedDestination with
            | Error refusal -> Error refusal
            | Ok (Error error) -> failed error system
            | Ok (Ok destination) ->

            // Measured: what a send to 255.255.255.255 from the wildcard answers
            // follows from the host's routes. It is EACCES or ENETUNREACH on one
            // network (`udp-mbufs.c` section 6), and EHOSTUNREACH on another
            // (`udp-sendto.c` Z1).
            if
                SimulatedUnixPlatform.isBroadcastOrMulticast destination.Address
                && (destination.Address <> Ipv4Address.broadcast || not concrete)
            then
                Error (SendRefusal.GroupDestination destination)
            else

            match bound system with
            | Error refusal -> Error refusal
            | Ok (Error error) -> failed error system
            | Ok (Ok system) ->

            if destination.Address = Ipv4Address.any then
                // It fails, but the socket lays out its datagrams from then on as
                // if this one had gone (measured, `udp-mbufs.c` section 5).
                { system with
                    Machine =
                        UnixMachineState.withDatagramReceiver
                            socketId
                            (snd (
                                DatagramReceiver.transmitted (UnixMachineState.datagramReceiver socketId system.Machine)
                            ))
                            system.Machine
                }
                |> failed UnixError.EHOSTUNREACH
            elif destination.Address = Ipv4Address.broadcast then
                failed UnixError.EACCES system
            else
                send destination system

    /// The UDP socket a `sendto` or `recvfrom` through `fd` reached, which
    /// the call found there before it stopped.
    let private datagramSocketOf<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (operation : string)
        (fd : int)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : SocketId
        =
        match socketOf fd system with
        | Ok (_, _, socketId) when SocketTable.receivesDatagrams (UnixMachineState.socket socketId system.Machine) ->
            socketId
        | other ->
            failwith
                $"%s{operation}: fd %d{fd} answers %A{other}, yet the call reached a UDP socket through it before it stopped (this is a bug in this library)."

    /// The rest of a `sendto` by `thread` once it holds `copied`, the bytes
    /// its copy took of the destination: what `sendtoWithAddress` answers.
    let private sendToCopied<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (fd : int)
        (buffer : UserBuffer<'Address>)
        (count : int)
        (declaredLength : uint32)
        (copied : ImmutableArray<byte>)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedSend<'Thread, 'Handler, 'Address>,
                  ViewFate<WriteOutcome<'Thread>, ProcessView<'Thread, 'Handler, 'Address>>
               >,
              SendRefusal
           >
        =
        let socketId = datagramSocketOf "UnixReadWrite.sendtoWithAddress" fd system

        admitSendTo socketId buffer count declaredLength copied system
        |> Result.map (
            progressOf
                "UnixReadWrite.sendto"
                (fun admission ->
                    match admission with
                    | WriteAdmission.Answered answer -> Choice1Of2 answer
                    | WriteAdmission.Transfer (count, into) ->
                        Choice2Of2 (fun system ->
                            ({
                                Thread = thread
                                Call = PausedSendCall.Send into
                                Range = CopyRange.fromStart count
                                System = system
                            }
                            : PausedSend<'Thread, 'Handler, 'Address>)
                        )
                    | WriteAdmission.TransferThenSleep _ ->
                        failwith
                            "UnixReadWrite.sendto: a datagram send would sleep, which no UDP send does (this is a bug in this library)."
                )
        )

    /// `trySendTo` once `Entry` has admitted its caller.
    let private trySendToIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (fd : int)
        (buffer : UserBuffer<'Address>)
        (count : uint64)
        (flags : int)
        (destination : UserBuffer<'Address>)
        (declaredLength : uint32)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedSendToAddress<'Thread, 'Handler, 'Address>,
                  CallProgress<
                      PausedSend<'Thread, 'Handler, 'Address>,
                      ViewFate<WriteOutcome<'Thread>, ProcessView<'Thread, 'Handler, 'Address>>
                   >
               >,
              SendRefusal
           >
        =
        match destination with
        // Each kernel's own `send(2)` is this call with a NULL destination,
        // whose length neither reads.
        | UserBuffer.Unmapped 0UL ->
            trySendIn thread fd buffer count flags system
            |> Result.map CallProgress.Answered
        | _ ->

        let platform = system.Machine.UnixPlatform
        let flavour = SimulatedUnixPlatform.flavour platform

        match SendFlags.decode flavour flags with
        | Error unmodelled -> Error (SendRefusal.UnmodelledFlags unmodelled)
        | Ok sendFlags ->

        if count > uint64 System.Int32.MaxValue then
            Error (SendRefusal.UnmeasuredCount count)
        else

        let count = oneCallsWorth platform count

        let answered (answer : WriteAnswer) =
            Ok (
                CallProgress.Answered (CallProgress.Answered (ViewFate.Continues (WriteOutcome.Returns answer, system)))
            )

        match screenedFirst buffer count system with
        | Error refusal -> Error (SendRefusal.Buffer refusal)
        | Ok true -> answered (WriteAnswer.Failed UnixError.EFAULT)
        | Ok false ->

        match socketOf fd system with
        | Error error -> answered (WriteAnswer.Failed error)
        | Ok (_, _, socketId) ->

        let socket = UnixMachineState.socket socketId system.Machine

        // A destination that is no address may be NULL, which makes the call
        // a `send`: everything before here, a `send` asks the same way.
        if destination = UserBuffer.Addressless then
            Error (SendRefusal.DestinationBuffer BufferRefusal.AddresslessAtScreen)
        elif not (SocketTable.receivesDatagrams socket && socket.Domain = SocketDomain.Inet) then
            Error (SendRefusal.UnmodelledSendTo (socketId, socket.Domain, socket.Kind))
        else

        // How much of the destination the copy takes, or what the call
        // answers before it copies any (Z1): Linux refuses a length above its
        // `sockaddr_storage`, and Darwin one above 255 or below the family's
        // end, neither binding the socket.
        let copyLength : Result<int, UnixError> =
            match flavour with
            | SimulatedUnixFlavour.Linux ->
                if declaredLength > 128u then
                    Error UnixError.EINVAL
                else
                    Ok (int declaredLength)
            | SimulatedUnixFlavour.Darwin ->
                if declaredLength > 255u then Error UnixError.ENAMETOOLONG
                elif declaredLength < 2u then Error UnixError.EINVAL
                else Ok (int declaredLength)

        match copyLength with
        | Error error -> answered (WriteAnswer.Failed error)
        | Ok 0 ->
            sendToCopied thread fd buffer count declaredLength ImmutableArray.Empty system
            |> Result.map CallProgress.Answered
        | Ok length ->

        match destination with
        | UserBuffer.Unmapped _ -> answered (WriteAnswer.Failed UnixError.EFAULT)
        | UserBuffer.Opaque -> Error (SendRefusal.DestinationBuffer BufferRefusal.OpaqueAtTransfer)
        | UserBuffer.Addressless -> Error (SendRefusal.DestinationBuffer BufferRefusal.AddresslessAtTransfer)
        | UserBuffer.Mapped _ ->
            ({
                Thread = thread
                Fd = fd
                Buffer = buffer
                Count = count
                Flags = sendFlags
                DeclaredLength = declaredLength
                Range = CopyRange.fromStart length
                System = system
            }
            : PausedSendToAddress<'Thread, 'Handler, 'Address>)
            |> CallProgress.NeedsCopyIn
            |> Ok

    /// `sendto`, with a refusal answered as the `Error` rather than raised.
    let internal trySendTo<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (buffer : UserBuffer<'Address>)
        (count : uint64)
        (flags : int)
        (destination : UserBuffer<'Address>)
        (declaredLength : uint32)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedSendToAddress<'Thread, 'Handler, 'Address>,
                  CallProgress<
                      PausedSend<'Thread, 'Handler, 'Address>,
                      ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, 'Address>
                   >
               >,
              SendRefusal
           >
        =
        Entry.call
            "UnixReadWrite.sendto"
            CallerRequirement.Running
            caller
            (Shape.result (Shape.progress (Shape.progress Shape.fate)))
            (trySendToIn (Caller.thread caller) fd buffer count flags destination declaredLength)
            system

    /// <summary>
    /// `sendto(2)` by `caller`: send `count` bytes of `buffer` through `fd`
    /// to the `struct sockaddr` the caller declared `declaredLength` bytes
    /// long at `destination`, with the flag word `flags`, raw, in the
    /// flavour's numbering (`MessageFlag.number`).
    /// </summary>
    /// <remarks>
    /// With a NULL `destination` (`UserBuffer.Unmapped 0UL`) it is `send`,
    /// whatever `declaredLength` says, as each kernel's own `send` is: the
    /// answer is `send`'s progress, and `sendWithBytes` takes its bytes.
    ///
    /// Otherwise it answers, or stops at the copy of the destination, which
    /// `sendtoWithAddress` takes the bytes `PausedSendToAddress.copyRange`
    /// names of; that answers, or stops at the copy of the buffer, which is
    /// `send`'s. Both kernels copy the destination first.
    ///
    /// A destination is modelled on an IPv4 UDP socket alone, and is refused
    /// on any other. What each flavour answers, and in which order, is plan
    /// section 2.15 (`udp-sendto.c`), and, briefly:
    ///
    /// - **Linux** binds the socket first, but for a destination too long to
    ///   copy or that faults, and sends to the destination it is given
    ///   whether or not the socket is connected. 0.0.0.0 is the socket's own
    ///   address, or 127.0.0.1, and 255.255.255.255 is `EACCES`.
    /// - **Darwin** answers `EISCONN` for any destination on a connected
    ///   socket, binds the socket only on a send it makes or `EHOSTUNREACH`,
    ///   and checks the destination's length, family and port only on a
    ///   socket whose address is the wildcard: one bound to a concrete
    ///   address sends to whatever address and port the bytes hold.
    ///
    /// Every flag but `MSG_DONTWAIT` and `MSG_NOSIGNAL`, which change
    /// nothing on a UDP socket, is refused, `MSG_OOB` included, as is a
    /// destination that is broadcast or multicast, other than
    /// 255.255.255.255 on Linux or from a Darwin socket bound to a concrete
    /// address.
    ///
    /// Fails loudly if `caller` is not a thread of one of the system's
    /// processes, or is already asleep in a syscall.
    /// </remarks>
    let sendto<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (buffer : UserBuffer<'Address>)
        (count : uint64)
        (flags : int)
        (destination : UserBuffer<'Address>)
        (declaredLength : uint32)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : CallProgress<
              PausedSendToAddress<'Thread, 'Handler, 'Address>,
              CallProgress<
                  PausedSend<'Thread, 'Handler, 'Address>,
                  ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, 'Address>
               >
           >
        =
        trySendTo caller fd buffer count flags destination declaredLength system
        |> Refusal.orRaise "UnixReadWrite.sendto" SendRefusal.kind SendRefusal.describe

    /// `trySendToWithAddress` before `Entry.resume` hands back the system it
    /// answers in.
    let private trySendToWithAddressIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (copied : ImmutableArray<byte>)
        (paused : PausedSendToAddress<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedSend<'Thread, 'Handler, 'Address>,
                  ViewFate<WriteOutcome<'Thread>, ProcessView<'Thread, 'Handler, 'Address>>
               >,
              SendRefusal
           >
        =
        CallProgress.requirePaused "UnixReadWrite.sendtoWithAddress" "UnixReadWrite.sendto" paused
        CopyRange.require "UnixReadWrite.sendtoWithAddress" paused.Range copied
        sendToCopied paused.Thread paused.Fd paused.Buffer paused.Count paused.DeclaredLength copied paused.System

    /// `sendtoWithAddress`, with a refusal answered as the `Error` rather
    /// than raised.
    let internal trySendToWithAddress<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (copied : ImmutableArray<byte>)
        (paused : PausedSendToAddress<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedSend<'Thread, 'Handler, 'Address>,
                  ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, 'Address>
               >,
              SendRefusal
           >
        =
        Entry.resume (Shape.result (Shape.progress Shape.fate)) (trySendToWithAddressIn copied paused)

    /// <summary>
    /// The rest of the `sendto` `paused` stopped: `copied`, exactly the bytes
    /// `PausedSendToAddress.copyRange` names, is the destination, read as a
    /// `struct sockaddr_in`. The call answers, or stops at the copy of the
    /// buffer, which `sendWithBytes` finishes. See `sendto`.
    /// </summary>
    /// <exception cref="T:System.InvalidOperationException">`copied` is not exactly `PausedSendToAddress.copyRange`'s count long.</exception>
    let sendtoWithAddress<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (copied : ImmutableArray<byte>)
        (paused : PausedSendToAddress<'Thread, 'Handler, 'Address>)
        : CallProgress<
              PausedSend<'Thread, 'Handler, 'Address>,
              ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, 'Address>
           >
        =
        trySendToWithAddress copied paused
        |> Refusal.orRaise "UnixReadWrite.sendtoWithAddress" SendRefusal.kind SendRefusal.describe

    /// Whether `socketId` is a socket `sendmsg` and `recvmsg` are modelled on: an IPv4 UDP
    /// one, or an IPv4 stream socket that is an end of a connection.
    let private carriesMessages<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (socketId : SocketId)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : bool
        =
        let socket = UnixMachineState.socket socketId system.Machine

        socket.Domain = SocketDomain.Inet
        && (SocketTable.receivesDatagrams socket
            || (SocketPhase.connectionEnd socket.Phase).IsSome)

    /// Whether `recvmsg` with `flags` is modelled on `socketId`: on any TCP or UDP
    /// socket for one that takes from the error queue, and otherwise where
    /// `carriesMessages` says.
    let private takesMessages<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (flags : ReceiveFlags)
        (socketId : SocketId)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : bool
        =
        if flags.ErrorQueue then
            match (UnixMachineState.socket socketId system.Machine).Domain with
            | SocketDomain.Inet
            | SocketDomain.Inet6 -> true
            | SocketDomain.Unix -> false
        else
            carriesMessages socketId system

    /// The range `gathered` of the bytes of `vectors`, gathered in order, as a
    /// range of each iovec's own bytes beside its base (`CopyRange.acrossVectors`).
    /// Every length is a cut one, so fits an `int`.
    let private vectorRanges
        (vectors : IoVector<'Address> list)
        (gathered : CopyRange)
        : ImmutableArray<UserBuffer<'Address> * CopyRange>
        =
        let ranges =
            CopyRange.acrossVectors (vectors |> List.map (fun vector -> int vector.VectorLength)) gathered

        Seq.zip (vectors |> Seq.map (fun vector -> vector.VectorBase)) ranges
        |> ImmutableArray.CreateRange

    /// What a call answers of the iovecs it has copied in, from their lengths and
    /// storage alone, or their total, the count it transfers. Measured on both,
    /// for `sendmsg` (`udp-msg.c` Y1 and Y6, in
    /// docs/plans/2026-10-18-udp-data-path; the plan's section 2.17) and for
    /// `preadv` and `pwritev` (`docs/probes/preadv-pwritev`).
    let private vectorTotal<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (vectors : ImmutableArray<IoVector<'Address>>)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<Result<int, UnixError>, BufferRefusal>
        =
        let platform = system.Machine.UnixPlatform

        match SimulatedUnixPlatform.flavour platform with
        | SimulatedUnixFlavour.Linux ->
            let maxTransfer =
                uint64 (TransferCountLimit.maxTransfer (SimulatedUnixPlatform.transferCountLimit platform))

            // A length negative as an `ssize_t`, then each iovec's range: on
            // its whole length where there are several, and on at most one
            // call's worth where there is one. The total is cut to one call's
            // worth.
            if vectors |> Seq.exists (fun vector -> int64 vector.VectorLength < 0L) then
                Ok (Error UnixError.EINVAL)
            else

            // In order, up to the first that faults or has no answer.
            let screened =
                vectors
                |> Seq.map (fun vector ->
                    let length =
                        if vectors.Length = 1 then
                            min vector.VectorLength maxTransfer
                        else
                            vector.VectorLength

                    UserBufferCheck.faultsBeforeOperationFor
                        (UnixMachineState.userBufferCheck system.Machine)
                        vector.VectorBase
                        length
                )
                |> Seq.tryFind (fun screen -> screen <> Ok false)

            match screened with
            | Some (Error refusal) -> Error refusal
            | Some (Ok _) -> Ok (Error UnixError.EFAULT)
            | None ->
                let total =
                    (0UL, vectors)
                    ||> Seq.fold (fun total vector -> total + min vector.VectorLength (maxTransfer - total))

                Ok (Ok (int total))
        | SimulatedUnixFlavour.Darwin ->
            // A total above INT_MAX, one iovec or several.
            let limit = uint64 System.Int32.MaxValue

            let total =
                (Some 0UL, vectors)
                ||> Seq.fold (fun total vector ->
                    match total with
                    | Some total when vector.VectorLength <= limit && total + vector.VectorLength <= limit ->
                        Some (total + vector.VectorLength)
                    | _ -> None
                )

            match total with
            | None -> Ok (Error UnixError.EINVAL)
            | Some total -> Ok (Ok (int total))

    /// The iovecs of `vectors`, each length cut so that together they hold the
    /// first `count` bytes of them.
    let private cutVectors (count : int) (vectors : ImmutableArray<IoVector<'Address>>) : IoVector<'Address> list =
        (count, List.ofSeq vectors)
        ||> List.mapFold (fun left vector ->
            let taken = int (min vector.VectorLength (uint64 left))

            { vector with
                VectorLength = uint64 taken
            },
            left - taken
        )
        |> fst

    /// Fails loudly unless `vectors` is exactly the `count` iovecs a call
    /// copies: `resume` names the function the client called with them, and
    /// `counted` the one that says how many.
    let private requireVectors
        (resume : string)
        (counted : string)
        (count : int)
        (vectors : ImmutableArray<IoVector<'Address>>)
        : unit
        =
        if vectors.IsDefault then
            invalidOp
                $"%s{resume}: vectors is the default ImmutableArray, whose underlying array is null; pass the iovecs %s{counted} names."

        if vectors.Length <> count then
            invalidOp
                $"%s{resume}: the call copies %d{count} iovecs, but %d{vectors.Length} were supplied. Supply exactly the iovecs %s{counted} names (this is a bug in the caller)."

    /// Fails loudly unless `bytes` holds, for each of `ranges`, exactly its
    /// bytes: `resume` names the function the client called with them, and
    /// `named` the one that says which.
    let internal requireRanges
        (resume : string)
        (named : string)
        (ranges : ImmutableArray<UserBuffer<'Address> * CopyRange>)
        (bytes : ImmutableArray<ImmutableArray<byte>>)
        : unit
        =
        if bytes.IsDefault then
            invalidOp
                $"%s{resume}: bytes is the default ImmutableArray, whose underlying array is null; pass one array for each range %s{named} names."

        if bytes.Length <> ranges.Length then
            invalidOp
                $"%s{resume}: the call copies from %d{ranges.Length} iovecs, but bytes of %d{bytes.Length} were supplied. Supply one array for each range %s{named} names (this is a bug in the caller)."

        Seq.iter2 (fun (_, range) -> CopyRange.require resume range) ranges bytes

    /// The rest of a `sendmsg` from what `soFar` has read and decided: each
    /// rung of its flavour's ladder that `soFar` has not passed, in order, up
    /// to its answer or the next copy. Measured on both (`udp-msg.c`, in
    /// docs/plans/2026-10-18-udp-data-path; the plan's section 2.17 lists the
    /// rungs). From the bind on (Linux) or `MSG_OOB` on (Darwin) it is
    /// `sendto`'s, with the iovecs' total as the count and the name as the
    /// destination, or `send`'s without a name.
    let rec private advanceSendMsg<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (soFar : SendMsgSoFar<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  SendMsgCopy<'Thread, 'Handler, 'Address>,
                  ViewFate<WriteOutcome<'Thread>, ProcessView<'Thread, 'Handler, 'Address>>
               >,
              SendRefusal
           >
        =
        let system = soFar.System
        let header = soFar.Header
        let flavour = SimulatedUnixPlatform.flavour system.Machine.UnixPlatform

        let answered (error : UnixError) =
            Ok (CallProgress.Answered (ViewFate.Continues (WriteOutcome.Returns (WriteAnswer.Failed error), system)))

        let stop (copy : SendMsgCopy<'Thread, 'Handler, 'Address>) = Ok (CallProgress.NeedsCopyIn copy)

        let nameNull = header.MessageName = UserBuffer.Unmapped 0UL

        // The name, which the call goes on without, stops to copy, or
        // answers for.
        let readName () =
            let copy (length : uint32) =
                match header.MessageName with
                | UserBuffer.Unmapped _ -> answered UnixError.EFAULT
                | UserBuffer.Opaque -> Error (SendRefusal.DestinationBuffer BufferRefusal.OpaqueAtTransfer)
                | UserBuffer.Addressless -> Error (SendRefusal.DestinationBuffer BufferRefusal.AddresslessAtTransfer)
                | UserBuffer.Mapped _ ->
                    stop (
                        SendMsgCopy.Name
                            {
                                SoFar = soFar
                                Range = CopyRange.fromStart (int length)
                            }
                    )

            let absent () =
                advanceSendMsg
                    { soFar with
                        Name = SendMsgName.Absent
                    }

            let length = header.MessageNameLength

            match flavour with
            | SimulatedUnixFlavour.Linux ->
                // Linux reads the length as an `int`, and cuts one above its
                // `sockaddr_storage` to 128.
                if nameNull then
                    if int32 length < 0 then
                        Error (SendRefusal.UnmeasuredNameLength length)
                    else
                        absent ()
                elif header.MessageName = UserBuffer.Addressless then
                    Error (SendRefusal.DestinationBuffer BufferRefusal.AddresslessAtScreen)
                elif int32 length < 0 then
                    answered UnixError.EINVAL
                elif length = 0u then
                    absent ()
                else
                    copy (min length 128u)
            | SimulatedUnixFlavour.Darwin ->
                // As `sendto`'s copy of its destination.
                if nameNull then
                    absent ()
                elif header.MessageName = UserBuffer.Addressless then
                    Error (SendRefusal.DestinationBuffer BufferRefusal.AddresslessAtScreen)
                elif length > 255u then
                    answered UnixError.ENAMETOOLONG
                elif length < 2u then
                    answered UnixError.EINVAL
                else
                    copy length

        // The iovec array, which the call stops to copy, or answers for.
        let readVectors () =
            let count = header.MessageVectorCount

            let tooMany =
                match flavour with
                | SimulatedUnixFlavour.Linux -> count > 1024UL
                // Darwin's count is an `int`, and must be from 1 to 1024.
                | SimulatedUnixFlavour.Darwin ->
                    let count = int32 (uint32 count)
                    count <= 0 || count > 1024

            if tooMany then
                answered UnixError.EMSGSIZE
            elif count = 0UL then
                advanceSendMsg
                    { soFar with
                        Vectors = Some ImmutableArray.Empty
                    }
            else

            match header.MessageVectors with
            | UserBuffer.Unmapped _ -> answered UnixError.EFAULT
            | UserBuffer.Opaque -> Error (SendRefusal.VectorArrayBuffer BufferRefusal.OpaqueAtTransfer)
            | UserBuffer.Addressless -> Error (SendRefusal.VectorArrayBuffer BufferRefusal.AddresslessAtTransfer)
            | UserBuffer.Mapped _ ->
                stop (
                    SendMsgCopy.Vectors
                        {
                            SoFar = soFar
                            Count = int count
                        }
                )

        // The control buffer, then the send itself.
        let send (vectors : ImmutableArray<IoVector<'Address>>) (total : int) =
            if header.MessageControlLength <> 0UL then
                Error (SendRefusal.ControlData header.MessageControlLength)
            else

            let count = oneCallsWorth system.Machine.UnixPlatform (uint64 total)

            let cut = cutVectors count vectors

            // The call stops for the first `taken` bytes of the iovecs,
            // gathered; `sleeps` says whether it may then sleep for the rest.
            let decide (sleeps : bool) (admission : WriteAdmission<'Address>) =
                let bytes (call : PausedSendCall<'Address>) (taken : int) =
                    Choice2Of2 (fun system ->
                        SendMsgCopy.Bytes
                            {
                                Call =
                                    PausedSendMsgBytesCall.First
                                        {
                                            Thread = soFar.Thread
                                            Call = call
                                            Range = CopyRange.fromStart taken
                                            System = system
                                        }
                                Ranges = vectorRanges cut (CopyRange.fromStart taken)
                            }
                    )

                match admission with
                | WriteAdmission.Answered answer -> Choice1Of2 answer
                | WriteAdmission.Transfer (taken, into) -> bytes (PausedSendCall.Send into) taken
                | WriteAdmission.TransferThenSleep (taken, total, into) when sleeps ->
                    bytes (PausedSendCall.SendThenSleep (total, into)) taken
                | WriteAdmission.TransferThenSleep _ ->
                    failwith
                        "UnixReadWrite.sendmsg: a datagram send would sleep, which no UDP send does (this is a bug in this library)."

            match sendTarget soFar.Fd soFar.Flags system with
            | Error refusal -> Error refusal
            | Ok (Error error) -> answered error
            // `MSG_DONTWAIT` and `MSG_NOSIGNAL` change nothing on a UDP
            // socket, which never waits and raises no SIGPIPE.
            | Ok (Ok (SendTarget.Datagram socketId)) ->
                let buffer = TransferBuffer.asOne (TransferBuffer.Vectors cut)

                let step =
                    match soFar.Name with
                    | SendMsgName.Copied (bytes, declaredLength) ->
                        admitSendTo socketId buffer count declaredLength bytes system
                    | SendMsgName.Absent ->
                        socketWrite soFar.Thread socketId buffer (uint64 count) system
                        |> Result.mapError sendRefusalOf
                    | SendMsgName.Unread ->
                        failwith
                            "UnixReadWrite.sendmsg: the call reached its send without reading its name (this is a bug in this library)."

                step |> Result.map (progressOf "UnixReadWrite.sendmsg" (decide false))
            // On a connection the call is `send(2)` of the iovecs' bytes,
            // gathered: the name it copied names nothing (`tcp-sendmsg.c`
            // T1, on both flavours).
            | Ok (Ok (SendTarget.Connection (descriptionId, nonBlocking, socketId, connectionId, connectionEnd))) ->
                admitConnectionWrite
                    soFar.Thread
                    soFar.Fd
                    descriptionId
                    (TransferBuffer.Vectors cut)
                    count
                    (TcpSendCall.SendMsg soFar.Flags.NoSignal)
                    nonBlocking
                    socketId
                    connectionId
                    connectionEnd
                    system
                |> Result.mapError sendRefusalOf
                |> Result.map (progressOf "UnixReadWrite.sendmsg" (decide true))

        match flavour with
        | SimulatedUnixFlavour.Linux ->
            match soFar.Name, soFar.Vectors with
            | SendMsgName.Unread, _ -> readName ()
            | _, None -> readVectors ()
            | _, Some vectors ->

            match vectorTotal vectors system with
            | Error refusal -> Error (SendRefusal.Buffer refusal)
            | Ok (Error error) -> answered error
            | Ok (Ok total) -> send vectors total
        | SimulatedUnixFlavour.Darwin ->
            match soFar.Vectors with
            | None -> readVectors ()
            | Some vectors ->

            match vectorTotal vectors system with
            | Error refusal -> Error (SendRefusal.Buffer refusal)
            | Ok (Error error) -> answered error
            | Ok (Ok total) ->

            // Darwin looks the descriptor up only once it holds the iovecs
            // (Y4).
            match socketOf soFar.Fd system with
            | Error error -> answered error
            | Ok (_, _, socketId) when not (carriesMessages socketId system) ->
                let socket = UnixMachineState.socket socketId system.Machine
                Error (SendRefusal.UnmodelledSendMsg (socketId, socket.Domain, socket.Kind))
            | Ok _ ->

            match soFar.Name with
            | SendMsgName.Unread -> readName ()
            | SendMsgName.Absent
            | SendMsgName.Copied _ -> send vectors total

    /// `trySendMsg` once `Entry` has admitted its caller.
    let private trySendMsgIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (fd : int)
        (message : UserBuffer<'Address>)
        (flags : int)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedSendMsgHeader<'Thread, 'Handler, 'Address>,
                  ViewFate<WriteOutcome<'Thread>, ProcessView<'Thread, 'Handler, 'Address>>
               >,
              SendRefusal
           >
        =
        let flavour = SimulatedUnixPlatform.flavour system.Machine.UnixPlatform

        match SendFlags.decode flavour flags with
        | Error unmodelled -> Error (SendRefusal.UnmodelledFlags unmodelled)
        | Ok flags ->

        let answered (error : UnixError) =
            Ok (CallProgress.Answered (ViewFate.Continues (WriteOutcome.Returns (WriteAnswer.Failed error), system)))

        let header () =
            match message with
            | UserBuffer.Unmapped _ -> answered UnixError.EFAULT
            | UserBuffer.Opaque -> Error (SendRefusal.MessageBuffer BufferRefusal.OpaqueAtTransfer)
            | UserBuffer.Addressless -> Error (SendRefusal.MessageBuffer BufferRefusal.AddresslessAtTransfer)
            | UserBuffer.Mapped _ ->
                ({
                    Thread = thread
                    Fd = fd
                    Flags = flags
                    System = system
                }
                : PausedSendMsgHeader<'Thread, 'Handler, 'Address>)
                |> CallProgress.NeedsCopyIn
                |> Ok

        match flavour with
        // Measured (`udp-msg.c` Y4): Linux looks the descriptor up before it
        // copies the header, and Darwin after it has copied the iovecs.
        | SimulatedUnixFlavour.Linux ->
            match socketOf fd system with
            | Error error -> answered error
            | Ok (_, _, socketId) when not (carriesMessages socketId system) ->
                let socket = UnixMachineState.socket socketId system.Machine
                Error (SendRefusal.UnmodelledSendMsg (socketId, socket.Domain, socket.Kind))
            | Ok _ -> header ()
        | SimulatedUnixFlavour.Darwin -> header ()

    /// `sendmsg`, with a refusal answered as the `Error` rather than raised.
    let internal trySendMsg<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (message : UserBuffer<'Address>)
        (flags : int)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedSendMsgHeader<'Thread, 'Handler, 'Address>,
                  ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, 'Address>
               >,
              SendRefusal
           >
        =
        Entry.call
            "UnixReadWrite.sendmsg"
            CallerRequirement.Running
            caller
            (Shape.result (Shape.progress Shape.fate))
            (trySendMsgIn (Caller.thread caller) fd message flags)
            system

    /// `sendmsg(2)` by `caller`: send the bytes of the iovecs the
    /// `struct msghdr` at `message` names through `fd`, with the flag word
    /// `flags`, raw, in the flavour's numbering (`MessageFlag.number`).
    ///
    /// The call answers, or stops at the copy of the header, which
    /// `sendmsgWithHeader` takes. That answers, or stops at the next copy
    /// (`SendMsgCopy`): the name, the iovec array or the bytes it sends, in
    /// the flavour's order. Linux copies the name before the iovec array, and
    /// Darwin the iovec array before the name; each stops for its bytes last.
    ///
    /// Once it has read its header, its name and its iovecs, which each
    /// flavour checks in its own order, the call is `send(2)` of the iovecs'
    /// bytes gathered in order, or on a UDP socket with a name, `sendto(2)` of
    /// them to the name. A UDP socket sends them as one datagram. On a
    /// connection the name, once copied, names nothing, and the connection
    /// decides as it does for a `send`: how many of the bytes it takes now,
    /// `EAGAIN`, a reset's error, and `EPIPE` with `SIGPIPE` unless
    /// `MSG_NOSIGNAL`. A blocking call it has no room for the whole of takes
    /// what fits and sleeps for the rest, and `finishSendMsg` finishes it once
    /// woken. What each flavour answers, and in which order, is plan section
    /// 2.17 (`udp-msg.c`) and `tcp-sendmsg.c` (docs/probes/tcp-sendmsg),
    /// and, briefly:
    ///
    /// - **Linux** looks the descriptor up first. A name that is NULL, or 0
    ///   bytes long, is no name, and one longer than 128 bytes is cut to 128.
    ///   More than 1024 iovecs is `EMSGSIZE`, and none sends nothing: an
    ///   empty datagram, or no bytes on a connection, which answers 0 or
    ///   `EPIPE` as a `send` of none does.
    /// - **Darwin** copies the header and the iovecs before it looks the
    ///   descriptor up. A NULL name is no name, whatever its length. Fewer
    ///   than 1 or more than 1024 iovecs is `EMSGSIZE`, and a total above
    ///   `INT_MAX` is `EINVAL`. `MSG_DONTWAIT` changes nothing, so a blocking
    ///   call sleeps under it, as Darwin's `send` does.
    ///
    /// Refused: a socket that is neither an IPv4 UDP one nor an IPv4 stream
    /// socket that is an end of a connection, any `msg_controllen` but 0,
    /// every flag `send` refuses, and on a connection a call that has room for
    /// a byte of an iovec that is not real storage (`UserBuffer.Mapped`), as
    /// `send` refuses such a buffer. One that has room only for the bytes before
    /// it takes those, as a `send` of too many does; if it is blocking it sleeps,
    /// and `finishSendMsg` refuses it once there is room for that iovec.
    ///
    /// Fails loudly if `caller` is not a thread of one of the system's
    /// processes, or is already asleep in a syscall.
    let sendmsg<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (message : UserBuffer<'Address>)
        (flags : int)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : CallProgress<
              PausedSendMsgHeader<'Thread, 'Handler, 'Address>,
              ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, 'Address>
           >
        =
        trySendMsg caller fd message flags system
        |> Refusal.orRaise "UnixReadWrite.sendmsg" SendRefusal.kind SendRefusal.describe

    /// `trySendMsgWithHeader` before `Entry.resume` hands back the system it
    /// answers in.
    let private trySendMsgWithHeaderIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (header : MessageHeader<'Address>)
        (paused : PausedSendMsgHeader<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  SendMsgCopy<'Thread, 'Handler, 'Address>,
                  ViewFate<WriteOutcome<'Thread>, ProcessView<'Thread, 'Handler, 'Address>>
               >,
              SendRefusal
           >
        =
        CallProgress.requirePaused "UnixReadWrite.sendmsgWithHeader" "UnixReadWrite.sendmsg" paused

        let narrow =
            match SimulatedUnixPlatform.flavour paused.System.Machine.UnixPlatform with
            | SimulatedUnixFlavour.Linux -> None
            | SimulatedUnixFlavour.Darwin ->
                [
                    "msg_iovlen", header.MessageVectorCount
                    "msg_controllen", header.MessageControlLength
                ]
                |> List.tryFind (fun (_, value) -> value > uint64 System.UInt32.MaxValue)

        match narrow with
        | Some (field, value) -> Error (SendRefusal.HeaderFieldWidth (field, value))
        | None ->

        advanceSendMsg
            {
                Thread = paused.Thread
                Fd = paused.Fd
                Flags = paused.Flags
                Header = header
                Name = SendMsgName.Unread
                Vectors = None
                System = paused.System
            }

    /// `sendmsgWithHeader`, with a refusal answered as the `Error` rather than
    /// raised.
    let internal trySendMsgWithHeader<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (header : MessageHeader<'Address>)
        (paused : PausedSendMsgHeader<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  SendMsgCopy<'Thread, 'Handler, 'Address>,
                  ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, 'Address>
               >,
              SendRefusal
           >
        =
        Entry.resume (Shape.result (Shape.progress Shape.fate)) (trySendMsgWithHeaderIn header paused)

    /// The rest of the `sendmsg` `paused` stopped: `header` is the
    /// `struct msghdr` the caller's memory held. The call answers, or stops at
    /// its next copy. See `sendmsg`.
    ///
    /// Fails with `ArgumentOutOfRangeException` if, under Darwin, `header`'s `MessageVectorCount` or `MessageControlLength` is wider than the field's 32 bits.
    let sendmsgWithHeader<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (header : MessageHeader<'Address>)
        (paused : PausedSendMsgHeader<'Thread, 'Handler, 'Address>)
        : CallProgress<
              SendMsgCopy<'Thread, 'Handler, 'Address>,
              ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, 'Address>
           >
        =
        trySendMsgWithHeader header paused
        |> Refusal.orRaise "UnixReadWrite.sendmsgWithHeader" SendRefusal.kind SendRefusal.describe

    /// `trySendMsgWithName` before `Entry.resume` hands back the system it
    /// answers in.
    let private trySendMsgWithNameIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (copied : ImmutableArray<byte>)
        (paused : PausedSendMsgName<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  SendMsgCopy<'Thread, 'Handler, 'Address>,
                  ViewFate<WriteOutcome<'Thread>, ProcessView<'Thread, 'Handler, 'Address>>
               >,
              SendRefusal
           >
        =
        CallProgress.requirePaused "UnixReadWrite.sendmsgWithName" "UnixReadWrite.sendmsgWithHeader" paused
        CopyRange.require "UnixReadWrite.sendmsgWithName" paused.Range copied

        advanceSendMsg
            { paused.SoFar with
                Name = SendMsgName.Copied (copied, uint32 paused.Range.ByteCount)
            }

    /// `sendmsgWithName`, with a refusal answered as the `Error` rather than
    /// raised.
    let internal trySendMsgWithName<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (copied : ImmutableArray<byte>)
        (paused : PausedSendMsgName<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  SendMsgCopy<'Thread, 'Handler, 'Address>,
                  ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, 'Address>
               >,
              SendRefusal
           >
        =
        Entry.resume (Shape.result (Shape.progress Shape.fate)) (trySendMsgWithNameIn copied paused)

    /// The rest of the `sendmsg` `paused` stopped: `copied`, exactly the bytes
    /// `PausedSendMsgName.copyRange` names, is the name, read as a
    /// `struct sockaddr_in`. The call answers, or stops at its next copy. See
    /// `sendmsg`.
    ///
    /// Fails with `InvalidOperationException` if `copied` is not exactly `PausedSendMsgName.copyRange`'s count long.
    let sendmsgWithName<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (copied : ImmutableArray<byte>)
        (paused : PausedSendMsgName<'Thread, 'Handler, 'Address>)
        : CallProgress<
              SendMsgCopy<'Thread, 'Handler, 'Address>,
              ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, 'Address>
           >
        =
        trySendMsgWithName copied paused
        |> Refusal.orRaise "UnixReadWrite.sendmsgWithName" SendRefusal.kind SendRefusal.describe

    /// `trySendMsgWithVectors` before `Entry.resume` hands back the system it
    /// answers in.
    let private trySendMsgWithVectorsIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (vectors : ImmutableArray<IoVector<'Address>>)
        (paused : PausedSendMsgVectors<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  SendMsgCopy<'Thread, 'Handler, 'Address>,
                  ViewFate<WriteOutcome<'Thread>, ProcessView<'Thread, 'Handler, 'Address>>
               >,
              SendRefusal
           >
        =
        CallProgress.requirePaused "UnixReadWrite.sendmsgWithVectors" "UnixReadWrite.sendmsgWithHeader" paused

        requireVectors "UnixReadWrite.sendmsgWithVectors" "PausedSendMsgVectors.count" paused.Count vectors

        advanceSendMsg
            { paused.SoFar with
                Vectors = Some vectors
            }

    /// `sendmsgWithVectors`, with a refusal answered as the `Error` rather
    /// than raised.
    let internal trySendMsgWithVectors<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (vectors : ImmutableArray<IoVector<'Address>>)
        (paused : PausedSendMsgVectors<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  SendMsgCopy<'Thread, 'Handler, 'Address>,
                  ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, 'Address>
               >,
              SendRefusal
           >
        =
        Entry.resume (Shape.result (Shape.progress Shape.fate)) (trySendMsgWithVectorsIn vectors paused)

    /// The rest of the `sendmsg` `paused` stopped: `vectors`, exactly as many
    /// as `PausedSendMsgVectors.count` names, are the iovec array's first
    /// iovecs. The call answers, or stops at its next copy. See `sendmsg`.
    ///
    /// Fails with `InvalidOperationException` if `vectors` does not hold exactly `PausedSendMsgVectors.count` iovecs.
    let sendmsgWithVectors<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (vectors : ImmutableArray<IoVector<'Address>>)
        (paused : PausedSendMsgVectors<'Thread, 'Handler, 'Address>)
        : CallProgress<
              SendMsgCopy<'Thread, 'Handler, 'Address>,
              ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, 'Address>
           >
        =
        trySendMsgWithVectors vectors paused
        |> Refusal.orRaise "UnixReadWrite.sendmsgWithVectors" SendRefusal.kind SendRefusal.describe

    /// `trySendMsgWithBytes` before `Entry.resume` hands back the system it
    /// answers in.
    let internal trySendMsgWithBytesIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (bytes : ImmutableArray<ImmutableArray<byte>>)
        (paused : PausedSendMsgBytes<'Thread, 'Handler, 'Address>)
        : Result<ViewFate<WriteOutcome<'Thread>, ProcessView<'Thread, 'Handler, 'Address>>, SendRefusal>
        =
        CallProgress.requirePaused
            "UnixReadWrite.sendmsgWithBytes"
            "UnixReadWrite.sendmsgWithHeader or finishSendMsg"
            paused

        requireRanges "UnixReadWrite.sendmsgWithBytes" "PausedSendMsgBytes.copyRanges" paused.Ranges bytes

        let gathered = ImmutableArray.CreateRange (Seq.concat bytes)

        match paused.Call with
        | PausedSendMsgBytesCall.First send -> trySendWithBytesIn gathered send
        | PausedSendMsgBytesCall.Woken write ->
            match tryWriteWithBytesIn gathered write with
            | Error refusal -> Error (SendRefusal.Resumed refusal)
            | Ok (fate, None) -> Ok fate
            | Ok (_, Some delivery) ->
                failwith
                    $"UnixReadWrite.sendmsgWithBytes: a woken sendmsg delivered %d{delivery.Bytes.Length} bytes out of the machine, which only a write into a pipe a client drains does, and a sendmsg writes to no pipe (this is a bug in this library)."

    /// `sendmsgWithBytes`, with a refusal answered as the `Error` rather than
    /// raised.
    let internal trySendMsgWithBytes<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (bytes : ImmutableArray<ImmutableArray<byte>>)
        (paused : PausedSendMsgBytes<'Thread, 'Handler, 'Address>)
        : Result<ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, 'Address>, SendRefusal>
        =
        Entry.resume (Shape.result Shape.fate) (trySendMsgWithBytesIn bytes paused)

    /// The rest of the `sendmsg` `paused` stopped: `bytes` holds, for each
    /// range `PausedSendMsgBytes.copyRanges` names, exactly those bytes of its
    /// iovec, in order. A UDP socket sends them as one datagram, and the call
    /// returns their count. On a connection the call is then `sendWithBytes`
    /// of them gathered, as `sendmsg` first made it, or `writeWithBytes`, as
    /// `finishSendMsg` woke it: it returns, or sleeps again for the rest.
    ///
    /// Fails with `InvalidOperationException` if `bytes` does not hold one array for each range, or an array is not exactly its range's count long.
    let sendmsgWithBytes<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (bytes : ImmutableArray<ImmutableArray<byte>>)
        (paused : PausedSendMsgBytes<'Thread, 'Handler, 'Address>)
        : ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, 'Address>
        =
        trySendMsgWithBytes bytes paused
        |> Refusal.orRaise "UnixReadWrite.sendmsgWithBytes" SendRefusal.kind SendRefusal.describe

    /// `tryFinishSendMsg` once `Entry` has admitted its caller.
    let internal tryFinishSendMsgIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedSendMsgBytes<'Thread, 'Handler, 'Address>,
                  ViewFate<WriteOutcome<'Thread>, ProcessView<'Thread, 'Handler, 'Address>>
               >,
              SendRefusal
           >
        =
        let vectors =
            match UnixThreadTable.parkedFor thread system.Threads with
            | Some (ParkedSyscall.ConnectionWrite {
                                                      Call = TcpSendCall.SendMsg _
                                                      Buffer = TransferBuffer.Vectors vectors
                                                  }) -> vectors
            | parked ->
                invalidOp
                    $"UnixReadWrite.finishSendMsg: the thread is asleep in %A{parked}, not in a sendmsg; finish a write or a send with finishWrite, and a writev with finishWriteV (this is a bug in the caller)."

        tryAdmitFinishWrite thread system
        |> Result.mapError SendRefusal.Resumed
        |> Result.map (
            progressOf
                "UnixReadWrite.finishSendMsg"
                (fun resumption ->
                    match resumption with
                    | WriteResumption.Answered answer -> Choice1Of2 answer
                    | WriteResumption.Transfer (offset, count, into) ->
                        let range =
                            {
                                FirstByte = offset
                                ByteCount = count
                            }

                        Choice2Of2 (fun system ->
                            {
                                Call =
                                    PausedSendMsgBytesCall.Woken
                                        {
                                            Thread = thread
                                            Call = PausedWriteCall.Finish into
                                            Buffer = WriteResumed.buffer into
                                            Range = range
                                            System = system
                                        }
                                Ranges = vectorRanges vectors range
                            }
                        )
                )
        )

    /// `finishSendMsg`, with a refusal answered as the `Error` rather than
    /// raised.
    let internal tryFinishSendMsg<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedSendMsgBytes<'Thread, 'Handler, 'Address>,
                  ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, 'Address>
               >,
              SendRefusal
           >
        =
        Entry.call
            "UnixReadWrite.finishSendMsg"
            CallerRequirement.Woken
            caller
            (Shape.result (Shape.progress Shape.fate))
            (tryFinishSendMsgIn (Caller.thread caller))
            system

    /// The `sendmsg` `caller` is asleep in, woken: every answer it gives
    /// without reading more of its iovecs, as `CallProgress.Answered`, or the
    /// call stopped where it copies the next of their bytes, which
    /// `sendmsgWithBytes` takes.
    ///
    /// A `sendmsg` on a connection is `send(2)` of its iovecs' bytes gathered
    /// in order, and a woken one answers as `finishWrite` describes a woken
    /// `send`, with the same `MSG_NOSIGNAL`. Where `finishWrite` would stop
    /// at its copy, this stops at the copy of the same run of the gathered
    /// bytes, past those the connection has taken already, and
    /// `PausedSendMsgBytes.copyRanges` names the part of that run each iovec
    /// holds. `sendmsgWithBytes` then answers as `writeWithBytes` does.
    ///
    /// The call copied its iovec array when it was made: the client copies
    /// each range from the iovec the call copied then, at the base it held
    /// then, which `copyRanges` names beside the range, as that storage holds
    /// now, whatever the process's memory now holds at the iovec array. Both flavours were measured to
    /// (`tcp-sendmsg.c`, T9).
    ///
    /// `caller` must be parked in a `sendmsg`, and woken (`UnixWait.wake`);
    /// this fails with `InvalidOperationException` for any other call.
    let finishSendMsg<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : CallProgress<
              PausedSendMsgBytes<'Thread, 'Handler, 'Address>,
              ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, 'Address>
           >
        =
        tryFinishSendMsg caller system
        |> Refusal.orRaise "UnixReadWrite.finishSendMsg" SendRefusal.kind SendRefusal.describe

    /// A `recvfrom`'s length cell, as far as the call has read it.
    [<RequireQualifiedAccess>]
    type private LengthCell =
        /// The pointer is NULL.
        | Null
        /// The pointer names no storage: reading it faults.
        | Faults
        /// The cell holds this.
        | Holds of length : uint32
        /// The cell is real storage the call has not read yet.
        | Unread
        /// The cell is real storage whose contents the client cannot
        /// produce: reading it succeeds, and what it held is not known.
        | Opaque
        /// The pointer is no address, so whether it is NULL, and whether
        /// reading it faults, is not known.
        | Addressless

    /// The length cell at `sourceLength`, of which the call has read `read`.
    let private lengthCell (sourceLength : UserBuffer<'Address>) (read : uint32 option) : LengthCell =
        match sourceLength, read with
        | UserBuffer.Mapped _, Some length -> LengthCell.Holds length
        | UserBuffer.Mapped _, None -> LengthCell.Unread
        | UserBuffer.Unmapped 0UL, None -> LengthCell.Null
        | UserBuffer.Unmapped _, None -> LengthCell.Faults
        | UserBuffer.Opaque, None -> LengthCell.Opaque
        | UserBuffer.Addressless, None -> LengthCell.Addressless
        | _, Some _ ->
            failwith
                $"UnixReadWrite.recvfromWithLength: the call was given the value of a length cell at %A{sourceLength}, which it never reads (this is a bug in this library)."

    /// What a `recvfrom`'s receive, and its writes of the source, came to.
    [<RequireQualifiedAccess ; NoEquality ; NoComparison>]
    type private ReceivedFrom<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality> =
        | Answered of answer : RecvFromAnswer * system : ProcessView<'Thread, 'Handler, 'Address>
        /// The call stops to read the length cell, having put `received` in
        /// the caller's buffer, and is made again with what the cell holds.
        | StopsForTheCell of received : ImmutableArray<byte>
        /// The call is a blocking one, and the socket holds nothing to
        /// answer.
        | Sleeps

    /// A `recvfrom`'s receive of up to `count` bytes (one call's worth) from
    /// the IPv4 UDP socket `socketId` into `buffer`, peeking or not, with
    /// Linux's `MSG_TRUNC` or not, through a description that is
    /// non-blocking or not, and its writes of the source to `source` as
    /// `cell` allows.
    let private receiveFrom<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (peek : bool)
        (truncate : bool)
        (count : int)
        (nonBlocking : bool)
        (buffer : UserBuffer<'Address>)
        (source : UserBuffer<'Address>)
        (cell : LengthCell)
        (socketId : SocketId)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<ReceivedFrom<'Thread, 'Handler, 'Address>, ReceiveRefusal>
        =
        let platform = system.Machine.UnixPlatform

        let answered (answer : RecvFromAnswer) (system : ProcessView<'Thread, 'Handler, 'Address>) =
            Ok (ReceivedFrom.Answered (answer, system))

        let stopsForTheCell (received : ImmutableArray<byte>) =
            Ok (ReceivedFrom.StopsForTheCell received)

        // A source that is no address, where whether it is NULL decides the
        // answer.
        let sourceUnknown = Error (ReceiveRefusal.Buffer BufferRefusal.AddresslessAtScreen)

        let sourceIsNull = source = UserBuffer.Unmapped 0UL

        let receive () =
            takeDatagram
                (DatagramReceiveCall.Receive (peek, truncate))
                count
                nonBlocking
                (TransferBuffer.Single buffer)
                socketId
                system
            |> Result.mapError (fun refusal ->
                match refusal with
                | DatagramReceiveRefusal.Fault -> ReceiveRefusal.DatagramFault socketId
                | DatagramReceiveRefusal.PartialFault ->
                    failwith
                        "UnixReadWrite.recvfrom: the call's one buffer faults part of the way through it (this is a bug in this library)."
                | DatagramReceiveRefusal.Buffer refusal -> ReceiveRefusal.Buffer refusal
            )

        let sourceRefusal (buffer : UserBuffer<'Address>) : ReceiveRefusal option =
            match buffer with
            | UserBuffer.Opaque -> Some (ReceiveRefusal.Buffer BufferRefusal.OpaqueAtTransfer)
            | UserBuffer.Addressless -> Some (ReceiveRefusal.Buffer BufferRefusal.AddresslessAtTransfer)
            | UserBuffer.Mapped _
            | UserBuffer.Unmapped _ -> None

        // Measured on both (`udp-sendto.c` Z2; the plan's section 2.15).
        match SimulatedUnixPlatform.flavour platform with
        | SimulatedUnixFlavour.Linux ->
            // The receive comes first; the source's length cell and buffer
            // are read and written only once it has succeeded, and only if
            // the source is not NULL.
            match receive () with
            | Error refusal -> Error refusal
            | Ok (DatagramTaken.Sleeps, _) -> Ok ReceivedFrom.Sleeps
            | Ok (DatagramTaken.Failed error, system) -> answered (RecvFromAnswer.Failed error) system
            | Ok (DatagramTaken.Zero, _) ->
                failwith
                    "UnixReadWrite.recvfrom: a Linux receive returned 0 with no datagram, which only a zero-length read does (this is a bug in this library)."
            | Ok (DatagramTaken.Datagram (bytes, returned, from), system) ->

            let received (copy : PeerAddressCopy) =
                answered (RecvFromAnswer.Received (bytes, int64 returned, copy)) system

            let failedAfter (error : UnixError) (overwritten : uint32 option) =
                answered (RecvFromAnswer.FailedAfterReceiving (error, bytes, overwritten)) system

            if sourceIsNull then
                received PeerAddressCopy.NotRequested
            elif source = UserBuffer.Addressless then
                sourceUnknown
            else

            match cell with
            | LengthCell.Unread -> stopsForTheCell bytes
            | LengthCell.Opaque -> Error (ReceiveRefusal.Buffer BufferRefusal.OpaqueAtTransfer)
            | LengthCell.Addressless -> Error (ReceiveRefusal.Buffer BufferRefusal.AddresslessAtScreen)
            | LengthCell.Null
            | LengthCell.Faults -> failedAfter UnixError.EFAULT None
            // The cell is an `int`.
            | LengthCell.Holds length when length > uint32 System.Int32.MaxValue -> failedAfter UnixError.EINVAL None
            | LengthCell.Holds length ->

            let whole = SimulatedUnixPlatform.internetSocketAddressSize
            let copiedOut = SimulatedUnixPlatform.copyOutInternetSockaddr platform from length

            if copiedOut.IsEmpty then
                received (PeerAddressCopy.Written (copiedOut, whole))
            else

            match source with
            | UserBuffer.Mapped _ -> received (PeerAddressCopy.Written (copiedOut, whole))
            | UserBuffer.Unmapped _ ->
                // Through `move_addr_to_user`, as `getsockname(2)`'s copy is:
                // from 6.18 the length is written before the address faults.
                match SimulatedUnixPlatform.getSockNameFaultLength platform with
                | GetSockNameFaultLength.AlreadyReported -> failedAfter UnixError.EFAULT (Some (uint32 whole))
                | GetSockNameFaultLength.Untouched -> failedAfter UnixError.EFAULT None
            | UserBuffer.Opaque
            | UserBuffer.Addressless -> Error (sourceRefusal source |> Option.get)
        | SimulatedUnixFlavour.Darwin ->
            match receive () with
            | Error refusal -> Error refusal
            | Ok (DatagramTaken.Sleeps, _) -> Ok ReceivedFrom.Sleeps
            | Ok (DatagramTaken.Failed error, system) -> answered (RecvFromAnswer.Failed error) system
            | Ok (taken, system) ->

            let bytes, returned, from =
                match taken with
                | DatagramTaken.Datagram (bytes, returned, from) -> bytes, returned, Some from
                | _ -> ImmutableArray.Empty, 0, None

            let received (copy : PeerAddressCopy) =
                answered (RecvFromAnswer.Received (bytes, int64 returned, copy)) system

            if sourceIsNull then
                // The cell is written back as it was read.
                received PeerAddressCopy.NotRequested
            else

            match cell with
            // A NULL cell copies no address, wherever the source points.
            | LengthCell.Null -> received PeerAddressCopy.NotRequested
            | _ when source = UserBuffer.Addressless -> sourceUnknown
            | _ ->

            // A length of 0, or no datagram, writes 0 to the cell and nothing
            // to the address.
            match from, cell with
            | None, _
            | Some _, LengthCell.Holds 0u -> received (PeerAddressCopy.Written (ImmutableArray.Empty, 0))
            | Some _, LengthCell.Unread -> stopsForTheCell ImmutableArray.Empty
            | Some _, LengthCell.Opaque -> Error (ReceiveRefusal.Buffer BufferRefusal.OpaqueAtTransfer)
            | Some from, LengthCell.Holds length ->
                match source with
                | UserBuffer.Mapped _ ->
                    received (
                        PeerAddressCopy.Written (
                            SimulatedUnixPlatform.copyOutInternetSockaddr platform from length,
                            SimulatedUnixPlatform.internetSocketAddressSize
                        )
                    )
                // Measured (`udp-sendto.c` Z6): the fault is ignored, and the
                // cell written back as it was read, which shows where it lies
                // in the buffer the datagram was copied to.
                | UserBuffer.Unmapped _ when length > uint32 System.Int32.MaxValue ->
                    Error (ReceiveRefusal.UnrepresentableLength length)
                | UserBuffer.Unmapped _ -> received (PeerAddressCopy.Written (ImmutableArray.Empty, int length))
                | UserBuffer.Opaque
                | UserBuffer.Addressless -> Error (sourceRefusal source |> Option.get)
            | Some _, LengthCell.Null
            | Some _, LengthCell.Faults
            | Some _, LengthCell.Addressless ->
                failwith
                    $"UnixReadWrite.recvfrom: Darwin's length cell %A{cell} reached the copy of the source, past where it answers (this is a bug in this library)."

    /// `tryRecvFrom` once `Entry` has admitted its caller, given the value of
    /// the length cell if the call has read it.
    let private tryRecvFromIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (fd : int)
        (buffer : UserBuffer<'Address>)
        (count : uint64)
        (flags : int)
        (source : UserBuffer<'Address>)
        (sourceLength : UserBuffer<'Address>)
        (read : uint32 option)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedRecvFrom<'Thread, 'Handler, 'Address>,
                  RecvFromOutcome * ProcessView<'Thread, 'Handler, 'Address>
               >,
              ReceiveRefusal
           >
        =
        let platform = system.Machine.UnixPlatform
        let flavour = SimulatedUnixPlatform.flavour platform
        let made = system

        let answered (answer : RecvFromAnswer) (system : ProcessView<'Thread, 'Handler, 'Address>) =
            Ok (CallProgress.Answered (RecvFromOutcome.Answered answer, system))

        // The call stops to read the length cell, having put `received` in
        // the caller's buffer, and is made again from the start with what
        // the cell holds.
        let stopsForTheCell (received : ImmutableArray<byte>) =
            ({
                Thread = thread
                Call = PausedRecvFromCall.Call (fd, buffer, count, flags, source, sourceLength)
                Received = received
                Buffer = buffer
                LengthCell = sourceLength
                System = made
            }
            : PausedRecvFrom<'Thread, 'Handler, 'Address>)
            |> CallProgress.NeedsCopyIn
            |> Ok

        let cell = lengthCell sourceLength read

        match ReceiveFlags.decode flavour flags with
        | Error unmodelled -> Error (ReceiveRefusal.UnmodelledFlags unmodelled)
        | Ok flags ->

        if count > uint64 System.Int32.MaxValue then
            Error (ReceiveRefusal.UnmeasuredCount count)
        else

        let count = oneCallsWorth platform count

        // Measured (`udp-sendto.c` Z5, in
        // docs/plans/2026-10-18-udp-data-path): Darwin reads a length cell
        // that is not NULL before it looks the descriptor up, so one that
        // faults is EFAULT through a closed descriptor or a pipe too, and
        // before a blocking call sleeps (`udp-sleepers.c` V20). Only the
        // read's fault comes so early: what the cell held matters only once
        // a datagram is received.
        let readFirst =
            match flavour, cell with
            | SimulatedUnixFlavour.Darwin, LengthCell.Faults ->
                Some (answered (RecvFromAnswer.Failed UnixError.EFAULT) system)
            | SimulatedUnixFlavour.Darwin, LengthCell.Addressless ->
                Some (Error (ReceiveRefusal.Buffer BufferRefusal.AddresslessAtScreen))
            | _ -> None

        match readFirst with
        | Some answer -> answer
        | None ->

        match screenedFirst buffer count system with
        | Error refusal -> Error (ReceiveRefusal.Buffer refusal)
        | Ok true -> answered (RecvFromAnswer.Failed UnixError.EFAULT) system
        | Ok false ->

        match socketOf fd system with
        | Error error -> answered (RecvFromAnswer.Failed error) system
        | Ok (descriptionId, description, socketId) ->

        let socket = UnixMachineState.socket socketId system.Machine

        if not (SocketTable.receivesDatagrams socket && socket.Domain = SocketDomain.Inet) then
            Error (ReceiveRefusal.UnmodelledReceiveFrom (socketId, socket.Domain, socket.Kind))
        else

        match
            receiveFrom
                flags.Peek
                flags.Truncate
                count
                (description.NonBlocking || flags.DontWait)
                buffer
                source
                cell
                socketId
                system
        with
        | Error refusal -> Error refusal
        | Ok (ReceivedFrom.Answered (answer, system)) -> answered answer system
        | Ok (ReceivedFrom.StopsForTheCell received) -> stopsForTheCell received
        | Ok ReceivedFrom.Sleeps ->
            match flavour, cell with
            // Darwin reads the cell before it sleeps, as before anything
            // else, and its park keeps what it held; a NULL source makes no
            // use of it. Linux reads it only once a datagram has come, in the
            // finishing call.
            | SimulatedUnixFlavour.Darwin, LengthCell.Unread when source <> UserBuffer.Unmapped 0UL ->
                stopsForTheCell ImmutableArray.Empty
            | _ ->

            let lengthRead =
                match cell with
                | LengthCell.Holds length -> Some length
                | LengthCell.Null
                | LengthCell.Faults
                | LengthCell.Unread
                | LengthCell.Opaque
                | LengthCell.Addressless -> None

            let condition, parked =
                parkDatagramReceive
                    thread
                    fd
                    descriptionId
                    socketId
                    (TransferBuffer.Single buffer)
                    count
                    (ParkedDatagramReceiveCall.ReceiveFrom (
                        flags.Peek,
                        flags.Truncate,
                        source,
                        sourceLength,
                        lengthRead
                    ))
                    system

            Ok (CallProgress.Answered (RecvFromOutcome.WouldBlock condition, parked))

    /// `tryFinishRecvFromWith`, before the call's hold on the socket is let
    /// go of.
    let private finishRecvFromHolding<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (read : uint32 option)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedRecvFrom<'Thread, 'Handler, 'Address>,
                  RecvFromOutcome * ProcessView<'Thread, 'Handler, 'Address>
               >,
              ReceiveRefusal
           >
        =
        let parked, peek, truncate, source, sourceLength, lengthRead =
            UnixThreadTable.expectParked
                "UnixReadWrite.finishRecvFrom"
                (fun parked ->
                    match parked with
                    | ParkedSyscall.DatagramReceive ({
                                                         Call = ParkedDatagramReceiveCall.ReceiveFrom (peek,
                                                                                                       truncate,
                                                                                                       source,
                                                                                                       sourceLength,
                                                                                                       lengthRead)
                                                     } as receive) ->
                        Some (receive, peek, truncate, source, sourceLength, lengthRead)
                    | _ -> None
                )
                thread
                system.Threads

        let made = system
        let buffer = TransferBuffer.single "UnixReadWrite.finishRecvFrom" parked.Buffer
        let finished = UnixParkState.unpark thread system

        let answered (answer : RecvFromAnswer) (system : ProcessView<'Thread, 'Handler, 'Address>) =
            Ok (CallProgress.Answered (RecvFromOutcome.Answered answer, system))

        let read =
            match lengthRead, read with
            | Some _, Some _ ->
                failwith
                    $"UnixReadWrite.recvfromWithLength: thread %O{thread}'s recvfrom read its length cell before it slept, and was given it again (this is a bug in this library)."
            | Some length, None
            | None, Some length -> Some length
            | None, None -> None

        match wokenDatagramReceive "finishRecvFrom" thread parked system with
        | Error refusal -> Error (ReceiveRefusal.Interruption refusal)
        | Ok (WokenDatagramReceive.Fails error) -> answered (RecvFromAnswer.Failed error) finished
        | Ok (WokenDatagramReceive.Interrupted interruption) ->
            Ok (CallProgress.Answered (RecvFromOutcome.Interrupted, OwedReturns.interrupt thread interruption finished))
        | Ok (WokenDatagramReceive.SleepsAgain parkedAgain) ->
            match parked.Socket with
            | SleepTarget.Waiting (reader, _) when nonBlockingNow reader system ->
                Error (
                    ReceiveRefusal.DatagramBecameNonBlocking (
                        parkedDatagramSocket "finishRecvFrom" thread reader system
                    )
                )
            | _ ->
                Ok (
                    CallProgress.Answered (
                        RecvFromOutcome.WouldBlock (WakeCondition.ofPark parkedAgain),
                        Parking.parkWaiting thread parkedAgain system
                    )
                )
        | Ok (WokenDatagramReceive.Completes (_, _, socketId)) ->
            match
                receiveFrom
                    peek
                    truncate
                    parked.Count
                    false
                    buffer
                    source
                    (lengthCell sourceLength read)
                    socketId
                    finished
            with
            | Error refusal -> Error refusal
            | Ok (ReceivedFrom.Answered (answer, system)) -> answered answer system
            | Ok (ReceivedFrom.StopsForTheCell received) ->
                // The finishing call is made again from the start with what
                // the cell holds, from the system it was made in, in which the
                // thread is still parked.
                ({
                    Thread = thread
                    Call = PausedRecvFromCall.Finish
                    Received = received
                    Buffer = buffer
                    LengthCell = sourceLength
                    System = made
                }
                : PausedRecvFrom<'Thread, 'Handler, 'Address>)
                |> CallProgress.NeedsCopyIn
                |> Ok
            | Ok ReceivedFrom.Sleeps ->
                failwith
                    $"UnixReadWrite.finishRecvFrom: socket %O{socketId} has a datagram or an error for a receive, and the receive would sleep (this is a bug in this library)."

    /// `tryFinishRecvFrom` once `Entry` has admitted its caller, given the
    /// value of the length cell if the finishing call has read it.
    let private tryFinishRecvFromWith<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (read : uint32 option)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedRecvFrom<'Thread, 'Handler, 'Address>,
                  RecvFromOutcome * ProcessView<'Thread, 'Handler, 'Address>
               >,
              ReceiveRefusal
           >
        =
        // A call stopped for its length cell is still parked.
        let returnedIn
            (release : ProcessView<'Thread, 'Handler, 'Address> -> ProcessView<'Thread, 'Handler, 'Address>)
            (progress :
                CallProgress<
                    PausedRecvFrom<'Thread, 'Handler, 'Address>,
                    RecvFromOutcome * ProcessView<'Thread, 'Handler, 'Address>
                 >)
            : CallProgress<
                  PausedRecvFrom<'Thread, 'Handler, 'Address>,
                  RecvFromOutcome * ProcessView<'Thread, 'Handler, 'Address>
               >
            =
            progress
            |> CallProgress.mapAnswered (fun (outcome, after) -> outcome, release after)

        // The call's reference to the socket goes as it returns, and with it
        // the socket, if no descriptor names it any more, as a read's does.
        ObjectLifetime.finishReleasingParkWith
            "UnixReadWrite.finishRecvFrom"
            thread
            returnedIn
            (finishRecvFromHolding thread read)
            system

    /// `tryFinishRecvFrom` once `Entry` has admitted its caller.
    let internal tryFinishRecvFromIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedRecvFrom<'Thread, 'Handler, 'Address>,
                  RecvFromOutcome * ProcessView<'Thread, 'Handler, 'Address>
               >,
              ReceiveRefusal
           >
        =
        tryFinishRecvFromWith thread None system

    /// `finishRecvFrom`, with a refusal answered as the `Error` rather than
    /// raised.
    let internal tryFinishRecvFrom<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedRecvFrom<'Thread, 'Handler, 'Address>,
                  RecvFromOutcome * UnixSystem<'Thread, 'Handler, 'Address>
               >,
              ReceiveRefusal
           >
        =
        Entry.call
            "UnixReadWrite.finishRecvFrom"
            CallerRequirement.Woken
            caller
            (Shape.result (Shape.progress Shape.withSystem))
            (tryFinishRecvFromIn (Caller.thread caller))
            system

    /// <summary>
    /// Finish the `recvfrom` `caller` is asleep in, once `UnixWait.wake` has
    /// woken it: look at the socket again, as a woken real receive does, and
    /// answer as `recvfrom` would with what it finds, or sleep again.
    /// </summary>
    /// <remarks>
    /// A Linux call reads its length cell only now, once it has taken the
    /// datagram, so it may stop for it, as `recvfrom` does, naming the buffer
    /// and the cell it slept holding (`PausedRecvFrom.buffer`,
    /// `PausedRecvFrom.lengthCell`), and `recvfromWithLength` takes what the
    /// cell holds. A Darwin one read the cell before it slept, and never stops
    /// here.
    ///
    /// A datagram or the pending error beats a signal pending for the thread
    /// under Linux, and a signal with a handler beats them under Darwin,
    /// which answers `Interrupted`. A close of the descriptor a Darwin
    /// receive slept through, or of one another receive on the socket slept
    /// through, has ended it with `EBADF`. A receive that finds nothing,
    /// another having taken what woke it, sleeps again, but one whose
    /// description has become non-blocking meanwhile is refused. A deadline
    /// ends one as `finishRead` says.
    ///
    /// Throws `InvalidOperationException` unless `caller` is a thread of one
    /// of the system's processes, parked in a `recvfrom` and woken.
    /// </remarks>
    let finishRecvFrom<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : CallProgress<
              PausedRecvFrom<'Thread, 'Handler, 'Address>,
              RecvFromOutcome * UnixSystem<'Thread, 'Handler, 'Address>
           >
        =
        tryFinishRecvFrom caller system
        |> Refusal.orRaise "UnixReadWrite.finishRecvFrom" ReceiveRefusal.kind ReceiveRefusal.describe

    /// `recvfrom`, with a refusal answered as the `Error` rather than raised.
    let internal tryRecvFrom<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (buffer : UserBuffer<'Address>)
        (count : uint64)
        (flags : int)
        (source : UserBuffer<'Address>)
        (sourceLength : UserBuffer<'Address>)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedRecvFrom<'Thread, 'Handler, 'Address>,
                  RecvFromOutcome * UnixSystem<'Thread, 'Handler, 'Address>
               >,
              ReceiveRefusal
           >
        =
        Entry.call
            "UnixReadWrite.recvfrom"
            CallerRequirement.Running
            caller
            (Shape.result (Shape.progress Shape.withSystem))
            (tryRecvFromIn (Caller.thread caller) fd buffer count flags source sourceLength None)
            system

    /// <summary>
    /// `recvfrom(2)` by `caller`: move up to `count` bytes of the next
    /// datagram queued at the UDP socket `fd` names into the caller's buffer,
    /// by the flag word `flags`, raw in the flavour's numbering
    /// (`MessageFlag.number`), and write the datagram's source to `source`,
    /// as long as the `socklen_t` at `sourceLength` says.
    /// </summary>
    /// <remarks>
    /// A NULL `source` or `sourceLength` is `UserBuffer.Unmapped 0UL`.
    ///
    /// The call stops for the value in the length cell only where that value
    /// decides the answer, once a datagram is received for a source that is
    /// not NULL; `recvfromWithLength` takes the value and makes the call again
    /// with it. By then a Linux call has received the datagram, and the client
    /// stores its bytes (`PausedRecvFrom.received`) before it reads the cell,
    /// since a cell lying in the buffer holds them.
    /// Darwin reads a cell that is not NULL before anything else, so one
    /// that faults is `EFAULT` ahead of even a closed descriptor's `EBADF`;
    /// Linux reads it only once it uses it.
    ///
    /// It is `recv` but for the source and `MSG_TRUNC`, which Linux answers
    /// with the datagram's whole length (`RecvFromAnswer.Received`'s
    /// `returned`) and Darwin ignores. What each flavour writes, and in which
    /// order, is plan section 2.15 (`udp-sendto.c`), and, briefly:
    ///
    /// - **Linux** writes the source only after the datagram is received,
    ///   and fails if it cannot, though the datagram is taken and copied
    ///   (`RecvFromAnswer.FailedAfterReceiving`): a length cell that is NULL
    ///   or faults is `EFAULT`, one holding a negative `int` `EINVAL`, and an
    ///   address that faults `EFAULT`. A zero length writes the length alone.
    /// - **Darwin** answers `EFAULT` for a length cell that faults, before it
    ///   receives anything, ignores an address that faults, writing back the
    ///   length the cell held, and writes 0 to the cell for a length of 0 or
    ///   a receive of nothing.
    ///
    /// Both report the address's whole length, 16, whatever the cell held.
    ///
    /// A blocking call with nothing to receive sleeps
    /// (`RecvFromOutcome.WouldBlock`), and `finishRecvFrom` finishes it. A
    /// Darwin call whose length cell is real storage stops for it before it
    /// sleeps, as it reads it before anything else.
    ///
    /// Refused: a socket that is not an IPv4 UDP one, and every flag but
    /// `MSG_PEEK`, `MSG_DONTWAIT`, `MSG_TRUNC` and `MSG_NOSIGNAL`. So is a
    /// `UserBuffer.Opaque` cell where the call uses what it holds, and a
    /// `UserBuffer.Addressless` source or cell where whether it is NULL, or
    /// faults, decides the answer.
    ///
    /// Fails loudly if `caller` is not a thread of one of the system's
    /// processes, or is already asleep in a syscall.
    /// </remarks>
    let recvfrom<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (buffer : UserBuffer<'Address>)
        (count : uint64)
        (flags : int)
        (source : UserBuffer<'Address>)
        (sourceLength : UserBuffer<'Address>)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : CallProgress<
              PausedRecvFrom<'Thread, 'Handler, 'Address>,
              RecvFromOutcome * UnixSystem<'Thread, 'Handler, 'Address>
           >
        =
        tryRecvFrom caller fd buffer count flags source sourceLength system
        |> Refusal.orRaise "UnixReadWrite.recvfrom" ReceiveRefusal.kind ReceiveRefusal.describe

    /// `tryRecvFromWithLength` before `Entry.resume` hands back the system it
    /// answers in.
    let internal tryRecvFromWithLengthIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (length : uint32)
        (paused : PausedRecvFrom<'Thread, 'Handler, 'Address>)
        : Result<RecvFromOutcome * ProcessView<'Thread, 'Handler, 'Address>, ReceiveRefusal>
        =
        CallProgress.requirePaused "UnixReadWrite.recvfromWithLength" "UnixReadWrite.recvfrom" paused

        let resumed =
            match paused.Call with
            | PausedRecvFromCall.Call (fd, buffer, count, flags, source, sourceLength) ->
                tryRecvFromIn paused.Thread fd buffer count flags source sourceLength (Some length) paused.System
            | PausedRecvFromCall.Finish -> tryFinishRecvFromWith paused.Thread (Some length) paused.System

        resumed
        |> Result.map (fun progress ->
            match progress with
            | CallProgress.Answered answer -> answer
            | CallProgress.NeedsCopyIn _ ->
                failwith
                    "UnixReadWrite.recvfromWithLength: the call stopped for its length cell again, given what the cell holds (this is a bug in this library)."
        )

    /// `recvfromWithLength`, with a refusal answered as the `Error` rather
    /// than raised.
    let internal tryRecvFromWithLength<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (length : uint32)
        (paused : PausedRecvFrom<'Thread, 'Handler, 'Address>)
        : Result<RecvFromOutcome * UnixSystem<'Thread, 'Handler, 'Address>, ReceiveRefusal>
        =
        Entry.resume (Shape.result Shape.withSystem) (tryRecvFromWithLengthIn length paused)

    /// <summary>
    /// The rest of the `recvfrom` that `paused` stopped: `length` is the
    /// `socklen_t` in the process's length cell. See `recvfrom`.
    /// </summary>
    /// <remarks>
    /// The client first stores `PausedRecvFrom.received` at the start of the
    /// process's buffer (`PausedRecvFrom.buffer`), and only then reads the cell
    /// (`PausedRecvFrom.lengthCell`), so that a cell lying inside the buffer
    /// holds what the call has put there. The bytes of the answer begin with
    /// `received`, and the client stores only those past it, then the source
    /// and the cell.
    /// </remarks>
    let recvfromWithLength<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (length : uint32)
        (paused : PausedRecvFrom<'Thread, 'Handler, 'Address>)
        : RecvFromOutcome * UnixSystem<'Thread, 'Handler, 'Address>
        =
        tryRecvFromWithLength length paused
        |> Refusal.orRaise "UnixReadWrite.recvfromWithLength" ReceiveRefusal.kind ReceiveRefusal.describe

    /// What a `recvmsg` received, as far as its header's name and flags depend
    /// on it.
    [<RequireQualifiedAccess ; NoComparison>]
    type private MessageReceived =
        /// Bytes, or end of file, from a connection.
        | FromConnection
        /// A datagram from `source`, whether or not the iovecs took all of it.
        /// `information` is the `struct in_pktinfo` that goes with it, if one does.
        | Datagram of source : Ipv4Endpoint * cut : bool * information : ImmutableArray<byte> option
        /// Nothing: Darwin's receive of no bytes from a UDP socket holding
        /// none.
        | Nothing

    /// What a `recvmsg` that received does next.
    [<RequireQualifiedAccess ; NoEquality ; NoComparison>]
    type private MessageCompletion<'Address> =
        | Answers of RecvMsgAnswer<'Address>
        /// Linux reads `msg_namelen` again, now that `vectors` are stored, and
        /// `control` in the control buffer.
        | StopsForNameLength of vectors : ImmutableArray<ImmutableArray<byte>> * control : ImmutableArray<byte>

    /// The index of the loopback interface, `lo` on Linux and `lo0` on Darwin: 1 on
    /// both (measured, `docs/probes/packet-info` section A).
    let private loopbackInterfaceIndex : int = 1

    /// The `struct in_pktinfo` that a `recvmsg` of a socket whose `IP_PKTINFO` is
    /// `informationAsked` reports beside `datagram`, if it reports one.
    ///
    /// Measured (`docs/probes/packet-info` sections T and A). Darwin attaches it as
    /// the datagram arrives, and Linux writes it as the datagram is received, but
    /// with an interface index and a local address of 0 if the option was off as
    /// the datagram arrived.
    let private packetInformation
        (platform : SimulatedUnixPlatform)
        (informationAsked : bool)
        (datagram : QueuedDatagram)
        : ImmutableArray<byte> option
        =
        if not (Ipv4Prefix.contains datagram.Destination Ipv4Prefix.loopbackNetwork) then
            failwith
                $"UnixReadWrite.recvmsg: a datagram was delivered to %O{datagram.Destination}, though this library delivers none beyond loopback, whose interface is the only one it knows the index of (this is a bug in this library)."

        let reported, localAddress =
            match SimulatedUnixPlatform.flavour platform with
            | SimulatedUnixFlavour.Linux ->
                informationAsked,
                (if datagram.InformationAsked then
                     datagram.Destination
                 else
                     Ipv4Address.any)
            | SimulatedUnixFlavour.Darwin -> datagram.InformationAsked, Ipv4Address.any

        if not reported then
            None
        else

        // In network order.
        let addressBytes (Ipv4Address address) : byte array =
            let bytes = Array.zeroCreate<byte> 4
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian (System.Span<byte> bytes, address)
            bytes

        [
            SimulatedUnixPlatform.encodeCInt
                platform
                (if datagram.InformationAsked then
                     loopbackInterfaceIndex
                 else
                     0)
            addressBytes localAddress
            addressBytes datagram.Destination
        ]
        |> Array.concat
        |> ImmutableArray.Create<byte>
        |> Some

    /// What a `recvmsg` with the control buffer `buffer` of `length` bytes writes
    /// of the control message holding `information`: the bytes it stores there,
    /// what it writes to `msg_controllen`, and whether it sets `MSG_CTRUNC`.
    ///
    /// Measured (`docs/probes/packet-info` sections B and E).
    let private controlMessage
        (platform : SimulatedUnixPlatform)
        (buffer : UserBuffer<'Address>)
        (length : uint64)
        (information : ImmutableArray<byte>)
        : Result<struct (ImmutableArray<byte> * uint64 option * bool), ReceiveRefusal>
        =
        let flavour = SimulatedUnixPlatform.flavour platform
        let isNull = buffer = UserBuffer.Unmapped 0UL
        let level = SimulatedUnixPlatform.ipv4OptionLevel platform
        let kind = SimulatedUnixPlatform.packetInformationOption platform

        // A message of no data is its header alone.
        let headerSize = int (SimulatedUnixPlatform.controlMessageSpace platform 0)

        match flavour with
        | SimulatedUnixFlavour.Linux ->
            // Too short for the header, it does not matter what the buffer is.
            if isNull || length < uint64 headerSize then
                Ok (struct (ImmutableArray.Empty, Some 0UL, true))
            elif buffer = UserBuffer.Addressless then
                Error (ReceiveRefusal.HeaderBuffer BufferRefusal.AddresslessAtScreen)
            else

            let whole = headerSize + information.Length
            // `cmsg_len`, which is cut with the message.
            let cut = int (min length (uint64 whole))

            let message =
                [
                    SimulatedUnixPlatform.encodeInt64 platform (int64 cut)
                    SimulatedUnixPlatform.encodeCInt platform level
                    SimulatedUnixPlatform.encodeCInt platform kind
                    Array.ofSeq information
                ]
                |> Array.concat

            match buffer with
            // The fault is ignored, and the message not counted.
            | UserBuffer.Unmapped _ -> Ok (struct (ImmutableArray.Empty, Some 0UL, cut < whole))
            | UserBuffer.Mapped _ ->
                // Its padding counts too, if there is room.
                let counted =
                    min length (uint64 (SimulatedUnixPlatform.controlMessageSpace platform information.Length))

                Ok (struct (ImmutableArray.Create (message, 0, cut), Some counted, cut < whole))
            | UserBuffer.Opaque -> Error (ReceiveRefusal.HeaderBuffer BufferRefusal.OpaqueAtTransfer)
            | UserBuffer.Addressless -> Error (ReceiveRefusal.HeaderBuffer BufferRefusal.AddresslessAtTransfer)
        | SimulatedUnixFlavour.Darwin ->
            if buffer = UserBuffer.Addressless then
                Error (ReceiveRefusal.HeaderBuffer BufferRefusal.AddresslessAtScreen)
            elif isNull then
                Ok (struct (ImmutableArray.Empty, None, false))
            elif length = 0UL then
                Ok (struct (ImmutableArray.Empty, Some 0UL, false))
            else

            let whole = headerSize + information.Length
            let cut = int (min length (uint64 whole))

            let message =
                [
                    SimulatedUnixPlatform.encodeCInt platform whole
                    SimulatedUnixPlatform.encodeCInt platform level
                    SimulatedUnixPlatform.encodeCInt platform kind
                    Array.ofSeq information
                ]
                |> Array.concat

            match buffer with
            | UserBuffer.Unmapped _ -> Error ReceiveRefusal.ControlFault
            | UserBuffer.Mapped _ ->
                Ok (struct (ImmutableArray.Create (message, 0, cut), Some (uint64 cut), cut < whole))
            | UserBuffer.Opaque -> Error (ReceiveRefusal.HeaderBuffer BufferRefusal.OpaqueAtTransfer)
            | UserBuffer.Addressless -> Error (ReceiveRefusal.HeaderBuffer BufferRefusal.AddresslessAtTransfer)

    /// `bytes`, gathered, as what each of `vectors`, whose lengths are cut ones,
    /// takes of them: each filled before the next takes any.
    let private scattered
        (vectors : IoVector<'Address> list)
        (bytes : ImmutableArray<byte>)
        : ImmutableArray<ImmutableArray<byte>>
        =
        CopyRange.acrossVectors
            (vectors |> List.map (fun vector -> int vector.VectorLength))
            (CopyRange.fromStart bytes.Length)
        |> Seq.mapFold
            (fun taken (range : CopyRange) ->
                ImmutableArray.Create (bytes, taken, range.ByteCount), taken + range.ByteCount
            )
            0
        |> fst
        |> ImmutableArray.CreateRange

    /// What the `recvmsg` `message` describes, having received `bytes` into
    /// `vectors` and returning `returned`, answers and writes to its header;
    /// `lengthRead` is `msg_namelen` as a Linux call reads it once the bytes are
    /// stored, if it has. Measured on both (`udp-msg.c`, plan section 2.17 of
    /// docs/plans/2026-10-18-udp-data-path, and `docs/probes/tcp-recvmsg`).
    let private completeMessage
        (platform : SimulatedUnixPlatform)
        (message : ParkedReceiveMessage<'Address>)
        (vectors : IoVector<'Address> list)
        (bytes : ImmutableArray<byte>)
        (returned : int64)
        (received : MessageReceived)
        (lengthRead : uint32 option)
        : Result<MessageCompletion<'Address>, ReceiveRefusal>
        =
        let header = message.Header
        let flavour = SimulatedUnixPlatform.flavour platform
        let vectors = scattered vectors bytes
        let nameIsNull = header.MessageName = UserBuffer.Unmapped 0UL
        let sourceSize = SimulatedUnixPlatform.internetSocketAddressSize

        let truncated =
            MessageFlag.number flavour MessageFlag.Truncate
            |> Option.defaultWith (fun () ->
                failwith $"UnixReadWrite.recvmsg: %A{flavour} has no MSG_TRUNC (this is a bug in this library)."
            )

        let controlTruncated =
            MessageFlag.number flavour MessageFlag.ControlTruncate
            |> Option.defaultWith (fun () ->
                failwith $"UnixReadWrite.recvmsg: %A{flavour} has no MSG_CTRUNC (this is a bug in this library)."
            )

        let information =
            match received with
            | MessageReceived.Datagram (_, _, information) -> information
            | MessageReceived.FromConnection
            | MessageReceived.Nothing -> None

        let answered
            (restored : MessageHeader<'Address> option)
            (control : ImmutableArray<byte>)
            (controlLength : uint64 option)
            (flags : int)
            (name : PeerAddressCopy)
            =
            RecvMsgAnswer.Received (
                vectors,
                returned,
                {
                    Restored = restored
                    Name = name
                    Control = control
                    ControlLength = controlLength
                    Flags = flags
                }
            )
            |> MessageCompletion.Answers
            |> Ok

        // Whether the name is NULL decides the answer.
        if header.MessageName = UserBuffer.Addressless then
            Error (ReceiveRefusal.HeaderBuffer BufferRefusal.AddresslessAtScreen)
        else

        match flavour with
        | SimulatedUnixFlavour.Linux ->
            let control =
                match information with
                | None -> Ok (struct (ImmutableArray.Empty, Some 0UL, false))
                | Some information ->
                    controlMessage platform header.MessageControl header.MessageControlLength information

            match control with
            | Error refusal -> Error refusal
            | Ok (struct (control, controlLength, controlCut)) ->

            let answered =
                match received with
                | MessageReceived.Datagram (_, true, _) -> truncated
                | MessageReceived.Datagram (_, false, _)
                | MessageReceived.FromConnection
                | MessageReceived.Nothing -> 0
                ||| (if controlCut then controlTruncated else 0)
                |> answered None control controlLength

            if nameIsNull then
                answered PeerAddressCopy.NotRequested
            else

            let failedAfter (error : UnixError) (overwritten : uint32 option) =
                RecvMsgAnswer.FailedAfterReceiving (error, vectors, control, overwritten)
                |> MessageCompletion.Answers
                |> Ok

            match lengthRead with
            | None -> Ok (MessageCompletion.StopsForNameLength (vectors, control))
            | Some length when int32 length < 0 -> failedAfter UnixError.EINVAL None
            | Some length ->

            match received with
            | MessageReceived.FromConnection
            | MessageReceived.Nothing -> answered (PeerAddressCopy.Written (ImmutableArray.Empty, 0))
            | MessageReceived.Datagram (source, _, _) ->

            let copiedOut = SimulatedUnixPlatform.copyOutInternetSockaddr platform source length

            if copiedOut.IsEmpty then
                answered (PeerAddressCopy.Written (copiedOut, sourceSize))
            else

            match header.MessageName with
            | UserBuffer.Mapped _ -> answered (PeerAddressCopy.Written (copiedOut, sourceSize))
            | UserBuffer.Unmapped _ ->
                // As `recvfrom`'s source: from 6.18 the length is written before
                // the address faults.
                match SimulatedUnixPlatform.getSockNameFaultLength platform with
                | GetSockNameFaultLength.AlreadyReported -> failedAfter UnixError.EFAULT (Some (uint32 sourceSize))
                | GetSockNameFaultLength.Untouched -> failedAfter UnixError.EFAULT None
            | UserBuffer.Opaque -> Error (ReceiveRefusal.HeaderBuffer BufferRefusal.OpaqueAtTransfer)
            | UserBuffer.Addressless -> Error (ReceiveRefusal.HeaderBuffer BufferRefusal.AddresslessAtTransfer)
        | SimulatedUnixFlavour.Darwin ->
            if header.MessageControl = UserBuffer.Addressless then
                Error (ReceiveRefusal.HeaderBuffer BufferRefusal.AddresslessAtScreen)
            // It writes both pointers back, and these do not say what they are.
            elif
                header.MessageControl = UserBuffer.Opaque
                || header.MessageName = UserBuffer.Opaque
            then
                Error (ReceiveRefusal.HeaderBuffer BufferRefusal.OpaqueAtTransfer)
            else

            let control =
                match information with
                | None ->
                    let isNull = header.MessageControl = UserBuffer.Unmapped 0UL
                    Ok (struct (ImmutableArray.Empty, (if isNull then None else Some 0UL), false))
                | Some information ->
                    controlMessage platform header.MessageControl header.MessageControlLength information

            match control with
            | Error refusal -> Error refusal
            | Ok (struct (control, controlLength, controlCut)) ->

            // The call's own flags come back, with `MSG_TRUNC` for a datagram
            // cut short.
            let flags =
                match received with
                | MessageReceived.Datagram (_, true, _) -> message.Flags ||| truncated
                | MessageReceived.Datagram (_, false, _)
                | MessageReceived.FromConnection
                | MessageReceived.Nothing -> message.Flags
                ||| (if controlCut then controlTruncated else 0)

            let answered = answered (Some header) control controlLength flags

            if nameIsNull then
                answered PeerAddressCopy.NotRequested
            else

            match received with
            | MessageReceived.FromConnection
            | MessageReceived.Nothing -> answered (PeerAddressCopy.Written (ImmutableArray.Empty, 0))
            | MessageReceived.Datagram _ when header.MessageNameLength = 0u ->
                answered (PeerAddressCopy.Written (ImmutableArray.Empty, 0))
            | MessageReceived.Datagram (source, _, _) ->

            match header.MessageName with
            | UserBuffer.Mapped _ ->
                PeerAddressCopy.Written (
                    SimulatedUnixPlatform.copyOutInternetSockaddr platform source header.MessageNameLength,
                    sourceSize
                )
                |> answered
            // A fault is ignored, and the length written back as it was read.
            | UserBuffer.Unmapped _ when header.MessageNameLength > uint32 System.Int32.MaxValue ->
                Error (ReceiveRefusal.UnrepresentableLength header.MessageNameLength)
            | UserBuffer.Unmapped _ ->
                answered (PeerAddressCopy.Written (ImmutableArray.Empty, int header.MessageNameLength))
            | UserBuffer.Opaque -> Error (ReceiveRefusal.HeaderBuffer BufferRefusal.OpaqueAtTransfer)
            | UserBuffer.Addressless -> Error (ReceiveRefusal.HeaderBuffer BufferRefusal.AddresslessAtTransfer)

    /// The `recvmsg` `call`, made in `made` by `thread`, whose receive has left
    /// `after`, as `completion` has it: its answer, or the call stopped for its
    /// name's length.
    let private messageProgress<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (call : PausedRecvMsgCall<'Address>)
        (message : ParkedReceiveMessage<'Address>)
        (vectors : IoVector<'Address> list)
        (made : ProcessView<'Thread, 'Handler, 'Address>)
        (after : ProcessView<'Thread, 'Handler, 'Address>)
        (completion : MessageCompletion<'Address>)
        : CallProgress<
              PausedRecvMsgNameLength<'Thread, 'Handler, 'Address>,
              RecvMsgOutcome<'Address> * ProcessView<'Thread, 'Handler, 'Address>
           >
        =
        match completion with
        | MessageCompletion.Answers answer -> CallProgress.Answered (RecvMsgOutcome.Answered answer, after)
        | MessageCompletion.StopsForNameLength (stored, control) ->
            ({
                Thread = thread
                Call = call
                Message = message.Message
                Received =
                    [
                        yield! Seq.zip (vectors |> Seq.map (fun vector -> vector.VectorBase)) stored

                        if not control.IsEmpty then
                            yield message.Header.MessageControl, control
                    ]
                    |> ImmutableArray.CreateRange
                System = made
            }
            : PausedRecvMsgNameLength<'Thread, 'Handler, 'Address>)
            |> CallProgress.NeedsCopyIn

    /// What `message`, a `recvmsg` made in `made` whose receive of the UDP socket
    /// `socketId` took `taken`, does next: `None` if it sleeps.
    let private completeDatagramMessage<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (platform : SimulatedUnixPlatform)
        (message : ParkedReceiveMessage<'Address>)
        (vectors : IoVector<'Address> list)
        (count : int)
        (socketId : SocketId)
        (made : ProcessView<'Thread, 'Handler, 'Address>)
        (lengthRead : uint32 option)
        (taken : DatagramTaken)
        : Result<MessageCompletion<'Address> option, ReceiveRefusal>
        =
        match taken with
        | DatagramTaken.Sleeps -> Ok None
        | DatagramTaken.Failed error -> RecvMsgAnswer.Failed error |> MessageCompletion.Answers |> Some |> Ok
        | DatagramTaken.Zero ->
            completeMessage platform message vectors ImmutableArray.Empty 0L MessageReceived.Nothing lengthRead
            |> Result.map Some
        | DatagramTaken.Datagram (bytes, returned, source) ->
            // A receive that takes a datagram takes the oldest.
            let datagram =
                match DatagramReceiver.oldest (UnixMachineState.datagramReceiver socketId made.Machine) with
                | Some datagram -> datagram
                | None ->
                    failwith
                        "UnixReadWrite.recvmsg: a receive took a datagram from a socket that held none (this is a bug in this library)."

            let cut =
                match datagram.Payload.Length, SimulatedUnixPlatform.flavour platform with
                // Measured (`udp-msg.c` Y2): a Darwin receive of an empty
                // datagram into no bytes says it was cut.
                | 0, SimulatedUnixFlavour.Darwin -> count = 0
                | waiting, _ -> waiting > count

            let informationAsked =
                (UnixMachineState.socket socketId made.Machine).Options.PacketInformation

            completeMessage
                platform
                message
                vectors
                bytes
                (int64 returned)
                (MessageReceived.Datagram (source, cut, packetInformation platform informationAsked datagram))
                lengthRead
            |> Result.map Some

    let private messageRefusal (socketId : SocketId) (refusal : DatagramReceiveRefusal) : ReceiveRefusal =
        match refusal with
        | DatagramReceiveRefusal.Fault -> ReceiveRefusal.DatagramFault socketId
        | DatagramReceiveRefusal.PartialFault -> ReceiveRefusal.PartialFault
        | DatagramReceiveRefusal.Buffer refusal -> ReceiveRefusal.Buffer refusal

    /// What `message`, a `recvmsg` whose receive of a connection answered
    /// `answer`, does next.
    let private completeConnectionMessage
        (platform : SimulatedUnixPlatform)
        (message : ParkedReceiveMessage<'Address>)
        (vectors : IoVector<'Address> list)
        (lengthRead : uint32 option)
        (answer : ReadAnswer)
        : Result<MessageCompletion<'Address>, ReceiveRefusal>
        =
        match answer with
        | ReadAnswer.Failed error -> RecvMsgAnswer.Failed error |> MessageCompletion.Answers |> Ok
        | ReadAnswer.Completed bytes ->
            let bytes = CopyOutBytes.bytes bytes

            completeMessage
                platform
                message
                vectors
                bytes
                (int64 bytes.Length)
                MessageReceived.FromConnection
                lengthRead

    /// The receive of a `recvmsg` that has copied its header and its iovecs:
    /// each rung of its flavour's ladder from the iovecs' lengths on.
    let private receiveMessage<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (fd : int)
        (message : ParkedReceiveMessage<'Address>)
        (given : ImmutableArray<IoVector<'Address>>)
        (lengthRead : uint32 option)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedRecvMsgNameLength<'Thread, 'Handler, 'Address>,
                  RecvMsgOutcome<'Address> * ProcessView<'Thread, 'Handler, 'Address>
               >,
              ReceiveRefusal
           >
        =
        let platform = system.Machine.UnixPlatform
        let flavour = SimulatedUnixPlatform.flavour platform

        let failed (error : UnixError) =
            Ok (CallProgress.Answered (RecvMsgOutcome.Answered (RecvMsgAnswer.Failed error), system))

        match ReceiveFlags.decodeMessage flavour message.Flags with
        | Error unmodelled -> Error (ReceiveRefusal.UnmodelledFlags unmodelled)
        | Ok flags ->

        match vectorTotal given system with
        | Error refusal -> Error (ReceiveRefusal.Buffer refusal)
        | Ok (Error error) -> failed error
        | Ok (Ok total) ->

        // Linux has looked the descriptor up already, and found this.
        match socketOf fd system with
        | Error error -> failed error
        | Ok (descriptionId, description, socketId) ->

        let socket = UnixMachineState.socket socketId system.Machine

        if not (takesMessages flags socketId system) then
            Error (ReceiveRefusal.UnmodelledReceiveMessage (socketId, socket.Domain, socket.Kind))
        elif flags.ErrorQueue then
            // Nothing that fills a socket's error queue can be set here, and an
            // empty one never waits (measured, `docs/probes/socket-extras`
            // section Q: with or without `MSG_DONTWAIT`, whatever other flags,
            // and whether or not an error or data waits).
            failed UnixError.EAGAIN
        else

        let count = oneCallsWorth platform (uint64 total)
        let vectors = cutVectors count given
        let nonBlocking = description.NonBlocking || flags.DontWait

        let progress =
            messageProgress
                thread
                (PausedRecvMsgCall.Call (fd, message.Message, message.Flags, message.Header, given))
                message
                vectors
                system

        match SocketPhase.connectionEnd socket.Phase with
        | None ->
            takeDatagram
                (DatagramReceiveCall.Receive (flags.Peek, flags.Truncate))
                count
                nonBlocking
                (TransferBuffer.Vectors vectors)
                socketId
                system
            |> Result.mapError (messageRefusal socketId)
            |> Result.bind (fun (taken, after) ->
                completeDatagramMessage platform message vectors count socketId system lengthRead taken
                |> Result.map (fun completion ->
                    match completion with
                    | Some completion -> progress after completion
                    | None ->
                        let condition, parked =
                            parkDatagramReceive
                                thread
                                fd
                                descriptionId
                                socketId
                                (TransferBuffer.Vectors vectors)
                                count
                                (ParkedDatagramReceiveCall.ReceiveMessage (flags.Peek, flags.Truncate, message))
                                system

                        CallProgress.Answered (RecvMsgOutcome.WouldBlock condition, parked)
                )
            )
        | Some _ when flags.Truncate && flavour = SimulatedUnixFlavour.Linux ->
            // Measured (`docs/probes/tcp-recvmsg` R1): it discards the bytes.
            Error (ReceiveRefusal.UnmodelledFlags [ MessageFlag.Truncate ])
        | Some (connectionId, connectionEnd) ->
            readConnection
                thread
                fd
                descriptionId
                (TransferBuffer.Vectors vectors)
                count
                (if flags.Peek then
                     TcpReceiveCall.Peek
                 else
                     TcpReceiveCall.Receive)
                (Some message)
                nonBlocking
                socketId
                connectionId
                connectionEnd
                system
            |> Result.mapError (fun refusal ->
                match refusal with
                | ConnectionCopyRefusal.Fault socket -> ReceiveRefusal.ConnectionFault socket
                | ConnectionCopyRefusal.Buffer refusal -> ReceiveRefusal.Buffer refusal
            )
            |> Result.bind (fun (outcome, after) ->
                match outcome with
                | ReadOutcome.Answered answer ->
                    completeConnectionMessage platform message vectors lengthRead answer
                    |> Result.map (progress after)
                | ReadOutcome.WouldBlock condition ->
                    Ok (CallProgress.Answered (RecvMsgOutcome.WouldBlock condition, after))
                | ReadOutcome.Interrupted ->
                    failwith
                        "UnixReadWrite.recvmsg: a receive that has not slept was interrupted (this is a bug in this library)."
            )

    /// `tryRecvMsg` once `Entry` has admitted its caller.
    let private tryRecvMsgIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (fd : int)
        (message : UserBuffer<'Address>)
        (flags : int)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedRecvMsgHeader<'Thread, 'Handler, 'Address>,
                  RecvMsgOutcome<'Address> * ProcessView<'Thread, 'Handler, 'Address>
               >,
              ReceiveRefusal
           >
        =
        let flavour = SimulatedUnixPlatform.flavour system.Machine.UnixPlatform

        match ReceiveFlags.decodeMessage flavour flags with
        | Error unmodelled -> Error (ReceiveRefusal.UnmodelledFlags unmodelled)
        | Ok decoded ->

        let failed (error : UnixError) =
            Ok (CallProgress.Answered (RecvMsgOutcome.Answered (RecvMsgAnswer.Failed error), system))

        let header () =
            match message with
            | UserBuffer.Unmapped _ -> failed UnixError.EFAULT
            | UserBuffer.Opaque -> Error (ReceiveRefusal.MessageBuffer BufferRefusal.OpaqueAtTransfer)
            | UserBuffer.Addressless -> Error (ReceiveRefusal.MessageBuffer BufferRefusal.AddresslessAtTransfer)
            | UserBuffer.Mapped _ ->
                ({
                    Thread = thread
                    Fd = fd
                    Message = message
                    Flags = flags
                    System = system
                }
                : PausedRecvMsgHeader<'Thread, 'Handler, 'Address>)
                |> CallProgress.NeedsCopyIn
                |> Ok

        match flavour with
        // As for `sendmsg` (`udp-msg.c` Y4): Linux looks the descriptor up
        // before it copies the header, and Darwin after it has copied the iovecs.
        | SimulatedUnixFlavour.Linux ->
            match socketOf fd system with
            | Error error -> failed error
            | Ok (_, _, socketId) when not (takesMessages decoded socketId system) ->
                let socket = UnixMachineState.socket socketId system.Machine
                Error (ReceiveRefusal.UnmodelledReceiveMessage (socketId, socket.Domain, socket.Kind))
            | Ok _ -> header ()
        | SimulatedUnixFlavour.Darwin -> header ()

    /// `recvmsg`, with a refusal answered as the `Error` rather than raised.
    let internal tryRecvMsg<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (message : UserBuffer<'Address>)
        (flags : int)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedRecvMsgHeader<'Thread, 'Handler, 'Address>,
                  RecvMsgOutcome<'Address> * UnixSystem<'Thread, 'Handler, 'Address>
               >,
              ReceiveRefusal
           >
        =
        Entry.call
            "UnixReadWrite.recvmsg"
            CallerRequirement.Running
            caller
            (Shape.result (Shape.progress Shape.withSystem))
            (tryRecvMsgIn (Caller.thread caller) fd message flags)
            system

    /// `recvmsg(2)` by `caller`: receive from the socket `fd` names into the
    /// iovecs the `struct msghdr` at `message` names, with the flag word
    /// `flags`, raw in the flavour's numbering (`MessageFlag.number`).
    ///
    /// The call answers, or stops at the copy of the header, which
    /// `recvmsgWithHeader` takes. That answers, or stops at the copy of the
    /// iovec array, which `recvmsgWithVectors` takes.
    ///
    /// Then the call is `recv(2)` into the iovecs in order, each filled before
    /// the next, or on a UDP socket `recvfrom(2)`, with the header's name as its
    /// source: the bytes, end of file, an error, `EAGAIN`, or a sleep, which
    /// `finishRecvMsg` finishes once woken. A Linux call that has received, for
    /// a name that is not NULL, stops once more, at `PausedRecvMsgNameLength`,
    /// and `recvmsgWithNameLength` takes the `msg_namelen` that the header holds
    /// once the bytes are stored.
    ///
    /// `MessageHeaderWrite` says what a call that received writes to its header:
    ///
    /// - **The name** of a datagram's source, as `recvfrom` writes it; a
    ///   connection writes no name, and a length of 0. A NULL name has neither
    ///   written.
    /// - **The control message** that `IP_PKTINFO` asks for, on a UDP socket: a
    ///   `struct in_pktinfo` of the interface the datagram came by, which is the
    ///   loopback one's index, 1, and the address it was sent to. Linux also says
    ///   which of the machine's addresses that is. Darwin attaches it to each
    ///   datagram that arrives while the option is on, and Linux to each received
    ///   while it is on, with an index and a second address of 0 if it was off as
    ///   the datagram arrived. It is cut to the control buffer, Linux writing none
    ///   of it into one too short for its header.
    /// - **`msg_controllen`**: how much of the control buffer that took, and on
    ///   Linux its padding, or 0; but Darwin leaves it for a NULL control buffer.
    /// - **`msg_flags`**: `MSG_TRUNC` for a datagram the iovecs could not hold,
    ///   `MSG_CTRUNC` for a control message cut short (or, on Linux alone, one with
    ///   no control buffer to go to), and on Darwin the call's own flags too.
    ///
    /// Before it receives, **Linux** looks the descriptor up first. A name that
    /// is not NULL with a length negative as an `int` is `EINVAL`, more than
    /// 1024 iovecs is `EMSGSIZE`, and none receives no bytes. **Darwin** looks
    /// the descriptor up only once it holds the iovecs; fewer than 1 or more than
    /// 1024 is `EMSGSIZE`, and a total above `INT_MAX` is `EINVAL`.
    ///
    /// A header that the client can read is taken to be one the call can write.
    ///
    /// With Linux's `MSG_ERRQUEUE` the call takes from the error queue instead of
    /// receiving. Nothing that fills one can be set here, so once past those
    /// checks it is `EAGAIN` at once, on any TCP or UDP socket, and leaves a
    /// pending error pending.
    ///
    /// Refused: but for `MSG_ERRQUEUE`, a socket that is neither an IPv4 UDP one
    /// nor an IPv4 stream socket that is an end of a connection; every flag but
    /// `MSG_PEEK`, `MSG_DONTWAIT`, `MSG_TRUNC`, `MSG_NOSIGNAL` and Linux's
    /// `MSG_ERRQUEUE` (with which it takes `MSG_RST` too), with `MSG_TRUNC` on a
    /// Linux connection but without
    /// `MSG_ERRQUEUE`; and, but for a datagram Linux takes or either peeks at
    /// whose first iovec is `UserBuffer.Unmapped`, a receive of bytes for an
    /// iovec that is not real storage (`UserBuffer.Mapped`). So is a Darwin call
    /// that received with a name or a control buffer that is
    /// `UserBuffer.Opaque`, since Darwin writes those pointers back.
    ///
    /// Fails loudly if `caller` is not a thread of one of the system's
    /// processes, or is already asleep in a syscall.
    let recvmsg<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (message : UserBuffer<'Address>)
        (flags : int)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : CallProgress<
              PausedRecvMsgHeader<'Thread, 'Handler, 'Address>,
              RecvMsgOutcome<'Address> * UnixSystem<'Thread, 'Handler, 'Address>
           >
        =
        tryRecvMsg caller fd message flags system
        |> Refusal.orRaise "UnixReadWrite.recvmsg" ReceiveRefusal.kind ReceiveRefusal.describe

    /// `tryRecvMsgWithHeader` before `Entry.resume` hands back the system it
    /// answers in.
    let private tryRecvMsgWithHeaderIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (header : MessageHeader<'Address>)
        (paused : PausedRecvMsgHeader<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  RecvMsgCopy<'Thread, 'Handler, 'Address>,
                  RecvMsgOutcome<'Address> * ProcessView<'Thread, 'Handler, 'Address>
               >,
              ReceiveRefusal
           >
        =
        CallProgress.requirePaused "UnixReadWrite.recvmsgWithHeader" "UnixReadWrite.recvmsg" paused

        let system = paused.System
        let count = header.MessageVectorCount

        let failed (error : UnixError) =
            Ok (CallProgress.Answered (RecvMsgOutcome.Answered (RecvMsgAnswer.Failed error), system))

        let copyVectors () =
            match header.MessageVectors with
            | UserBuffer.Unmapped _ -> failed UnixError.EFAULT
            | UserBuffer.Opaque -> Error (ReceiveRefusal.VectorArrayBuffer BufferRefusal.OpaqueAtTransfer)
            | UserBuffer.Addressless -> Error (ReceiveRefusal.VectorArrayBuffer BufferRefusal.AddresslessAtTransfer)
            | UserBuffer.Mapped _ ->
                RecvMsgCopy.Vectors
                    {
                        Paused = paused
                        Header = header
                        Count = int count
                    }
                |> CallProgress.NeedsCopyIn
                |> Ok

        match SimulatedUnixPlatform.flavour system.Machine.UnixPlatform with
        | SimulatedUnixFlavour.Linux ->
            // Measured (`docs/probes/tcp-recvmsg` R1): the length of a NULL name
            // is not looked at.
            let nameLengthNegative = int32 header.MessageNameLength < 0

            if nameLengthNegative && header.MessageName = UserBuffer.Addressless then
                Error (ReceiveRefusal.HeaderBuffer BufferRefusal.AddresslessAtScreen)
            elif nameLengthNegative && header.MessageName <> UserBuffer.Unmapped 0UL then
                failed UnixError.EINVAL
            elif count > 1024UL then
                failed UnixError.EMSGSIZE
            elif count = 0UL then
                receiveMessage
                    paused.Thread
                    paused.Fd
                    {
                        Message = paused.Message
                        Header = header
                        Flags = paused.Flags
                    }
                    ImmutableArray.Empty
                    None
                    system
                |> Result.map (fun progress ->
                    match progress with
                    | CallProgress.Answered answer -> CallProgress.Answered answer
                    | CallProgress.NeedsCopyIn paused -> CallProgress.NeedsCopyIn (RecvMsgCopy.NameLength paused)
                )
            else
                copyVectors ()
        | SimulatedUnixFlavour.Darwin ->
            let narrow =
                [
                    "msg_iovlen", header.MessageVectorCount
                    "msg_controllen", header.MessageControlLength
                ]
                |> List.tryFind (fun (_, value) -> value > uint64 System.UInt32.MaxValue)

            match narrow with
            | Some (field, value) -> Error (ReceiveRefusal.HeaderFieldWidth (field, value))
            | None ->

            let count = int32 (uint32 count)

            if count <= 0 || count > 1024 then
                failed UnixError.EMSGSIZE
            else
                copyVectors ()

    /// `recvmsgWithHeader`, with a refusal answered as the `Error` rather than
    /// raised.
    let internal tryRecvMsgWithHeader<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (header : MessageHeader<'Address>)
        (paused : PausedRecvMsgHeader<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  RecvMsgCopy<'Thread, 'Handler, 'Address>,
                  RecvMsgOutcome<'Address> * UnixSystem<'Thread, 'Handler, 'Address>
               >,
              ReceiveRefusal
           >
        =
        Entry.resume (Shape.result (Shape.progress Shape.withSystem)) (tryRecvMsgWithHeaderIn header paused)

    /// The rest of the `recvmsg` `paused` stopped: `header` is the
    /// `struct msghdr` the caller's memory held. The call answers, or stops at
    /// its next copy. See `recvmsg`.
    ///
    /// Fails with `ArgumentOutOfRangeException` if, under Darwin, `header`'s `MessageVectorCount` or `MessageControlLength` is wider than the field's 32 bits.
    let recvmsgWithHeader<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (header : MessageHeader<'Address>)
        (paused : PausedRecvMsgHeader<'Thread, 'Handler, 'Address>)
        : CallProgress<
              RecvMsgCopy<'Thread, 'Handler, 'Address>,
              RecvMsgOutcome<'Address> * UnixSystem<'Thread, 'Handler, 'Address>
           >
        =
        tryRecvMsgWithHeader header paused
        |> Refusal.orRaise "UnixReadWrite.recvmsgWithHeader" ReceiveRefusal.kind ReceiveRefusal.describe

    /// `tryRecvMsgWithVectors` before `Entry.resume` hands back the system it
    /// answers in.
    let private tryRecvMsgWithVectorsIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (vectors : ImmutableArray<IoVector<'Address>>)
        (paused : PausedRecvMsgVectors<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedRecvMsgNameLength<'Thread, 'Handler, 'Address>,
                  RecvMsgOutcome<'Address> * ProcessView<'Thread, 'Handler, 'Address>
               >,
              ReceiveRefusal
           >
        =
        CallProgress.requirePaused "UnixReadWrite.recvmsgWithVectors" "UnixReadWrite.recvmsgWithHeader" paused
        requireVectors "UnixReadWrite.recvmsgWithVectors" "PausedRecvMsgVectors.count" paused.Count vectors

        receiveMessage
            paused.Paused.Thread
            paused.Paused.Fd
            {
                Message = paused.Paused.Message
                Header = paused.Header
                Flags = paused.Paused.Flags
            }
            vectors
            None
            paused.Paused.System

    /// `recvmsgWithVectors`, with a refusal answered as the `Error` rather than
    /// raised.
    let internal tryRecvMsgWithVectors<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (vectors : ImmutableArray<IoVector<'Address>>)
        (paused : PausedRecvMsgVectors<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedRecvMsgNameLength<'Thread, 'Handler, 'Address>,
                  RecvMsgOutcome<'Address> * UnixSystem<'Thread, 'Handler, 'Address>
               >,
              ReceiveRefusal
           >
        =
        Entry.resume (Shape.result (Shape.progress Shape.withSystem)) (tryRecvMsgWithVectorsIn vectors paused)

    /// The rest of the `recvmsg` `paused` stopped: `vectors`, exactly as many as
    /// `PausedRecvMsgVectors.count` names, are the iovec array's first iovecs.
    /// The call answers, or, on Linux, stops for its name's length. See
    /// `recvmsg`.
    ///
    /// Fails with `InvalidOperationException` if `vectors` does not hold exactly `PausedRecvMsgVectors.count` iovecs.
    let recvmsgWithVectors<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (vectors : ImmutableArray<IoVector<'Address>>)
        (paused : PausedRecvMsgVectors<'Thread, 'Handler, 'Address>)
        : CallProgress<
              PausedRecvMsgNameLength<'Thread, 'Handler, 'Address>,
              RecvMsgOutcome<'Address> * UnixSystem<'Thread, 'Handler, 'Address>
           >
        =
        tryRecvMsgWithVectors vectors paused
        |> Refusal.orRaise "UnixReadWrite.recvmsgWithVectors" ReceiveRefusal.kind ReceiveRefusal.describe

    /// `tryFinishRecvMsgWith`, before the call's hold on the socket is let go of.
    let private finishRecvMsgHolding<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (lengthRead : uint32 option)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedRecvMsgNameLength<'Thread, 'Handler, 'Address>,
                  RecvMsgOutcome<'Address> * ProcessView<'Thread, 'Handler, 'Address>
               >,
              ReceiveRefusal
           >
        =
        let platform = system.Machine.UnixPlatform

        let vectorsOf (buffer : TransferBuffer<'Address>) : IoVector<'Address> list =
            match buffer with
            | TransferBuffer.Vectors vectors -> vectors
            | TransferBuffer.Single _ ->
                failwith
                    $"UnixReadWrite.finishRecvMsg: thread %O{thread} is asleep in a recvmsg holding one buffer rather than iovecs (this is a bug in this library, or in a caller that assembled the state by hand)."

        let answered (outcome : RecvMsgOutcome<'Address>) (after : ProcessView<'Thread, 'Handler, 'Address>) =
            Ok (CallProgress.Answered (outcome, after))

        let finishConnection (parked : ParkedConnectionRead<'Address>) (message : ParkedReceiveMessage<'Address>) =
            let vectors = vectorsOf parked.Buffer

            finishConnectionRead thread parked system
            |> Result.mapError (fun refusal ->
                match refusal with
                | ReadRefusal.Buffer refusal -> ReceiveRefusal.Buffer refusal
                | ReadRefusal.ConnectionFault socket -> ReceiveRefusal.ConnectionFault socket
                | ReadRefusal.ConnectionBecameNonBlocking socket -> ReceiveRefusal.ConnectionBecameNonBlocking socket
                | ReadRefusal.Interruption refusal -> ReceiveRefusal.Interruption refusal
                | other ->
                    failwith
                        $"UnixReadWrite.finishRecvMsg: a connection's read was refused as %A{other}, which none is (this is a bug in this library)."
            )
            |> Result.bind (fun (outcome, after) ->
                match outcome with
                | ReadOutcome.Answered answer ->
                    completeConnectionMessage platform message vectors lengthRead answer
                    |> Result.map (messageProgress thread PausedRecvMsgCall.Finish message vectors system after)
                | ReadOutcome.WouldBlock condition -> answered (RecvMsgOutcome.WouldBlock condition) after
                | ReadOutcome.Interrupted -> answered RecvMsgOutcome.Interrupted after
            )

        let finishDatagram
            (parked : ParkedDatagramReceive<'Address>)
            (peek : bool)
            (truncate : bool)
            (message : ParkedReceiveMessage<'Address>)
            =
            let finished = UnixParkState.unpark thread system
            let vectors = vectorsOf parked.Buffer

            match wokenDatagramReceive "finishRecvMsg" thread parked system with
            | Error refusal -> Error (ReceiveRefusal.Interruption refusal)
            | Ok (WokenDatagramReceive.Fails error) ->
                answered (RecvMsgOutcome.Answered (RecvMsgAnswer.Failed error)) finished
            | Ok (WokenDatagramReceive.Interrupted interruption) ->
                answered RecvMsgOutcome.Interrupted (OwedReturns.interrupt thread interruption finished)
            | Ok (WokenDatagramReceive.SleepsAgain parkedAgain) ->
                match parked.Socket with
                | SleepTarget.Waiting (reader, _) when nonBlockingNow reader system ->
                    parkedDatagramSocket "finishRecvMsg" thread reader system
                    |> ReceiveRefusal.DatagramBecameNonBlocking
                    |> Error
                | _ ->
                    answered
                        (RecvMsgOutcome.WouldBlock (WakeCondition.ofPark parkedAgain))
                        (Parking.parkWaiting thread parkedAgain system)
            | Ok (WokenDatagramReceive.Completes (_, _, socketId)) ->
                takeDatagram
                    (DatagramReceiveCall.Receive (peek, truncate))
                    parked.Count
                    false
                    parked.Buffer
                    socketId
                    finished
                |> Result.mapError (messageRefusal socketId)
                |> Result.bind (fun (taken, after) ->
                    completeDatagramMessage platform message vectors parked.Count socketId finished lengthRead taken
                    |> Result.map (fun completion ->
                        match completion with
                        | Some completion ->
                            messageProgress thread PausedRecvMsgCall.Finish message vectors system after completion
                        | None ->
                            failwith
                                $"UnixReadWrite.finishRecvMsg: socket %O{socketId} has a datagram or an error for a receive, and the receive would sleep (this is a bug in this library)."
                    )
                )

        UnixThreadTable.expectParked
            "UnixReadWrite.finishRecvMsg"
            (fun parked ->
                match parked with
                | ParkedSyscall.ConnectionRead ({
                                                    Message = Some message
                                                } as parked) -> Some (finishConnection parked message)
                | ParkedSyscall.DatagramReceive ({
                                                     Call = ParkedDatagramReceiveCall.ReceiveMessage (peek,
                                                                                                      truncate,
                                                                                                      message)
                                                 } as parked) -> Some (finishDatagram parked peek truncate message)
                | _ -> None
            )
            thread
            system.Threads

    /// `tryFinishRecvMsg` once `Entry` has admitted its caller, given the name's
    /// length if the finishing call has read it.
    let private tryFinishRecvMsgWith<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (lengthRead : uint32 option)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedRecvMsgNameLength<'Thread, 'Handler, 'Address>,
                  RecvMsgOutcome<'Address> * ProcessView<'Thread, 'Handler, 'Address>
               >,
              ReceiveRefusal
           >
        =
        // A call stopped for its name's length is still parked.
        let returnedIn
            (release : ProcessView<'Thread, 'Handler, 'Address> -> ProcessView<'Thread, 'Handler, 'Address>)
            (progress :
                CallProgress<
                    PausedRecvMsgNameLength<'Thread, 'Handler, 'Address>,
                    RecvMsgOutcome<'Address> * ProcessView<'Thread, 'Handler, 'Address>
                 >)
            : CallProgress<
                  PausedRecvMsgNameLength<'Thread, 'Handler, 'Address>,
                  RecvMsgOutcome<'Address> * ProcessView<'Thread, 'Handler, 'Address>
               >
            =
            progress
            |> CallProgress.mapAnswered (fun (outcome, after) -> outcome, release after)

        ObjectLifetime.finishReleasingParkWith
            "UnixReadWrite.finishRecvMsg"
            thread
            returnedIn
            (finishRecvMsgHolding thread lengthRead)
            system

    /// `tryFinishRecvMsg` once `Entry` has admitted its caller.
    let internal tryFinishRecvMsgIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedRecvMsgNameLength<'Thread, 'Handler, 'Address>,
                  RecvMsgOutcome<'Address> * ProcessView<'Thread, 'Handler, 'Address>
               >,
              ReceiveRefusal
           >
        =
        tryFinishRecvMsgWith thread None system

    /// `finishRecvMsg`, with a refusal answered as the `Error` rather than
    /// raised.
    let internal tryFinishRecvMsg<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedRecvMsgNameLength<'Thread, 'Handler, 'Address>,
                  RecvMsgOutcome<'Address> * UnixSystem<'Thread, 'Handler, 'Address>
               >,
              ReceiveRefusal
           >
        =
        Entry.call
            "UnixReadWrite.finishRecvMsg"
            CallerRequirement.Woken
            caller
            (Shape.result (Shape.progress Shape.withSystem))
            (tryFinishRecvMsgIn (Caller.thread caller))
            system

    /// Finish the `recvmsg` `caller` is asleep in, once `UnixWait.wake` has
    /// woken it. It wakes, sleeps again, and is interrupted or ended by a close
    /// or its deadline as a `recv` of the same socket is (`finishRead`), and answers as `recvmsg`
    /// would with what it finds, into the iovecs, and by the header, that it held
    /// while it slept. A Linux call may stop for its name's length, as `recvmsg`
    /// does.
    ///
    /// Throws `InvalidOperationException` unless `caller` is a thread of one
    /// of the system's processes, parked in a `recvmsg` and woken.
    let finishRecvMsg<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : CallProgress<
              PausedRecvMsgNameLength<'Thread, 'Handler, 'Address>,
              RecvMsgOutcome<'Address> * UnixSystem<'Thread, 'Handler, 'Address>
           >
        =
        tryFinishRecvMsg caller system
        |> Refusal.orRaise "UnixReadWrite.finishRecvMsg" ReceiveRefusal.kind ReceiveRefusal.describe

    /// `tryRecvMsgWithNameLength` before `Entry.resume` hands back the system it
    /// answers in.
    let private tryRecvMsgWithNameLengthIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (length : uint32)
        (paused : PausedRecvMsgNameLength<'Thread, 'Handler, 'Address>)
        : Result<RecvMsgOutcome<'Address> * ProcessView<'Thread, 'Handler, 'Address>, ReceiveRefusal>
        =
        CallProgress.requirePaused "UnixReadWrite.recvmsgWithNameLength" "UnixReadWrite.recvmsgWithVectors" paused

        match paused.Call with
        | PausedRecvMsgCall.Call (fd, message, flags, header, vectors) ->
            receiveMessage
                paused.Thread
                fd
                {
                    Message = message
                    Header = header
                    Flags = flags
                }
                vectors
                (Some length)
                paused.System
        | PausedRecvMsgCall.Finish -> tryFinishRecvMsgWith paused.Thread (Some length) paused.System
        |> Result.map (fun progress ->
            match progress with
            | CallProgress.Answered answer -> answer
            | CallProgress.NeedsCopyIn _ ->
                failwith
                    "UnixReadWrite.recvmsgWithNameLength: the call stopped for its name's length again, given what it is (this is a bug in this library)."
        )

    /// `recvmsgWithNameLength`, with a refusal answered as the `Error` rather
    /// than raised.
    let internal tryRecvMsgWithNameLength<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (length : uint32)
        (paused : PausedRecvMsgNameLength<'Thread, 'Handler, 'Address>)
        : Result<RecvMsgOutcome<'Address> * UnixSystem<'Thread, 'Handler, 'Address>, ReceiveRefusal>
        =
        Entry.resume (Shape.result Shape.withSystem) (tryRecvMsgWithNameLengthIn length paused)

    /// The rest of the `recvmsg` `paused` stopped: `length` is the `msg_namelen`
    /// that the header at `PausedRecvMsgNameLength.message` holds, once the
    /// client has stored `PausedRecvMsgNameLength.received`. See `recvmsg`.
    let recvmsgWithNameLength<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (length : uint32)
        (paused : PausedRecvMsgNameLength<'Thread, 'Handler, 'Address>)
        : RecvMsgOutcome<'Address> * UnixSystem<'Thread, 'Handler, 'Address>
        =
        tryRecvMsgWithNameLength length paused
        |> Refusal.orRaise "UnixReadWrite.recvmsgWithNameLength" ReceiveRefusal.kind ReceiveRefusal.describe

    /// The `pwrite` or `pwritev` through `fd` at `offset` that `admission`, made
    /// against `system`, admitted: its answer, or the call stopped at its copy.
    let private pwriteProgress<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (fd : int)
        (offset : int64)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        (admission : PWriteAdmission)
        : Result<
              CallProgress<
                  PausedPWrite<'Thread, 'Handler, 'Address>,
                  WriteAnswer * ProcessView<'Thread, 'Handler, 'Address>
               >,
              PWriteRefusal
           >
        =
        match admission with
        | PWriteAdmission.Answered answer -> Ok (CallProgress.Answered (answer, system))
        | PWriteAdmission.DeviceAnswered (answer, inode, through) ->
            Ok (CallProgress.Answered (applyPWriteDeviceAnswer answer inode through system))
        | PWriteAdmission.Faults (count, inode, through) ->
            tryApplyPWriteFault offset count inode through system
            |> Result.map CallProgress.Answered
        | PWriteAdmission.Transfer (count, into) ->
            CallProgress.NeedsCopyIn
                {
                    Thread = thread
                    Fd = fd
                    FileOffset = offset
                    Into = into
                    Range = CopyRange.fromStart count
                    System = system
                }
            |> Ok

    /// `tryPwrite` once `Entry` has admitted its caller.
    let private tryPwriteIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (fd : int)
        (buffer : UserBuffer<'Address>)
        (count : uint64)
        (offset : int64)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedPWrite<'Thread, 'Handler, 'Address>,
                  WriteAnswer * ProcessView<'Thread, 'Handler, 'Address>
               >,
              PWriteRefusal
           >
        =
        tryAdmitPWrite fd buffer count offset system
        |> Result.bind (pwriteProgress thread fd offset system)

    /// `pwrite`, with a refusal answered as the `Error` rather than raised.
    let internal tryPwrite<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (buffer : UserBuffer<'Address>)
        (count : uint64)
        (offset : int64)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedPWrite<'Thread, 'Handler, 'Address>,
                  WriteAnswer * UnixSystem<'Thread, 'Handler, 'Address>
               >,
              PWriteRefusal
           >
        =
        Entry.call
            "UnixReadWrite.pwrite"
            CallerRequirement.Running
            caller
            (Shape.result (Shape.progress Shape.withSystem))
            (tryPwriteIn (Caller.thread caller) fd buffer count offset)
            system

    /// <summary>
    /// `pwrite(2)` by `caller`: write `count` bytes of `buffer` at `offset` in
    /// the file `fd` names, without consulting or moving the description's own
    /// file offset.
    /// </summary>
    /// <remarks>
    /// Every answer that the call gives without reading the buffer comes first,
    /// as `CallProgress.Answered`, and all but one of them leave the system
    /// unchanged. Otherwise the call stops at the copy, and `pwriteWithBytes`
    /// takes the bytes that `PausedPWrite.copyRange` names.
    ///
    /// The one answer that changes the system is `EFAULT` from a regular file
    /// through an unmapped buffer which the address check let through. The
    /// file's write has already run by then, so the file's set-ID bits, its
    /// length and its timestamps can have moved, as they do for `write`.
    ///
    /// The limit on a file's length (`VirtualFileSystem.maxFileLength`) is not
    /// checked before the copy. `pwriteWithBytes` checks it, so the client can
    /// be asked for bytes for a write that is then refused because the file
    /// would be too long. The refused write has changed nothing, so the only
    /// cost is the client's work; `write` behaves the same way.
    ///
    /// Short only when `count` is more than one call moves, as the platform's
    /// `TransferCountLimit` says, and never `EINTR`: this kernel has nothing
    /// that could push back on a write, and its filesystem cannot run out of
    /// space.
    ///
    /// `caller` is the thread making the call. It must be a thread of one of
    /// the system's processes, and must not be asleep in another call.
    /// </remarks>
    let pwrite<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (buffer : UserBuffer<'Address>)
        (count : uint64)
        (offset : int64)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : CallProgress<PausedPWrite<'Thread, 'Handler, 'Address>, WriteAnswer * UnixSystem<'Thread, 'Handler, 'Address>>
        =
        tryPwrite caller fd buffer count offset system
        |> Refusal.orRaise "UnixReadWrite.pwrite" PWriteRefusal.kind PWriteRefusal.describe

    /// `tryPwriteWithBytes` before `Entry.resume` hands back the system it
    /// answers in.
    let private tryPwriteWithBytesIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (bytes : ImmutableArray<byte>)
        (paused : PausedPWrite<'Thread, 'Handler, 'Address>)
        : Result<WriteAnswer * ProcessView<'Thread, 'Handler, 'Address>, PWriteRefusal>
        =
        CallProgress.requirePaused "UnixReadWrite.pwriteWithBytes" "UnixReadWrite.pwrite" paused
        CopyRange.require "UnixReadWrite.pwriteWithBytes" paused.Range bytes
        tryApplyPWrite paused.Fd paused.FileOffset paused.Into bytes paused.System

    /// `pwriteWithBytes`, with a refusal answered as the `Error` rather than raised.
    let internal tryPwriteWithBytes<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (bytes : ImmutableArray<byte>)
        (paused : PausedPWrite<'Thread, 'Handler, 'Address>)
        : Result<WriteAnswer * UnixSystem<'Thread, 'Handler, 'Address>, PWriteRefusal>
        =
        Entry.resume (Shape.result Shape.withSystem) (tryPwriteWithBytesIn bytes paused)

    /// <summary>
    /// The rest of the `pwrite` `paused` stopped: `bytes`, exactly the ones
    /// `PausedPWrite.copyRange` names, go into the file at the call's offset.
    /// </summary>
    /// <remarks>
    /// A system comes back, unlike `pread`'s: the description's offset does not
    /// move, but the file's contents and timestamps do.
    /// </remarks>
    /// <exception cref="T:System.InvalidOperationException">`bytes` is not exactly `PausedPWrite.copyRange`'s count long.</exception>
    let pwriteWithBytes<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (bytes : ImmutableArray<byte>)
        (paused : PausedPWrite<'Thread, 'Handler, 'Address>)
        : WriteAnswer * UnixSystem<'Thread, 'Handler, 'Address>
        =
        tryPwriteWithBytes bytes paused
        |> Refusal.orRaise "UnixReadWrite.pwriteWithBytes" PWriteRefusal.kind PWriteRefusal.describe

    /// Whether a write to a file of all `total` bytes of `buffer` at `offset`
    /// would put some byte past the longest file this kernel can represent. A
    /// `write` or `pwrite` finds this out only once it holds the bytes, but a
    /// total within `INT_MAX` can be more of them than one array holds. A write
    /// that faults at its first byte writes none, and has a limit of its own
    /// (`FaultedWriteRefusal`).
    let private writesPastLongestFile (offset : int64) (total : int) (buffer : TransferBuffer<'Address>) : bool =
        total > 0
        && offset > VirtualFileSystem.maxFileLength - int64 total
        && (
            match TransferBuffer.copy 0 total buffer with
            | TransferCopy.Whole
            | TransferCopy.FaultsPartWay -> true
            | TransferCopy.Faults
            | TransferCopy.Refused _ -> false
        )

    /// What a `readv`, `writev`, `preadv` or
    /// `pwritev` answers of its iovec count, at the point it
    /// looks at the array: an errno, that there is no iovec to copy, or how many
    /// to copy from `vectors`.
    ///
    /// Measured (`docs/probes/preadv-pwritev`): both allow 1024, and Linux
    /// allows none, which moves nothing and answers 0 whatever the array.
    let private vectorCount
        (flavour : SimulatedUnixFlavour)
        (vectors : UserBuffer<'Address>)
        (count : int)
        : Result<Result<int, UnixError>, BufferRefusal>
        =
        let fewest =
            match flavour with
            | SimulatedUnixFlavour.Linux -> 0
            | SimulatedUnixFlavour.Darwin -> 1

        if count < fewest || count > 1024 then
            Ok (Error UnixError.EINVAL)
        elif count = 0 then
            Ok (Ok 0)
        else

        match vectors with
        | UserBuffer.Unmapped _ -> Ok (Error UnixError.EFAULT)
        | UserBuffer.Opaque -> Error BufferRefusal.OpaqueAtTransfer
        | UserBuffer.Addressless -> Error BufferRefusal.AddresslessAtTransfer
        | UserBuffer.Mapped _ -> Ok (Ok count)

    /// `tryPreadv` once `Entry` has admitted its caller.
    let private tryPreadvIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (fd : int)
        (vectors : UserBuffer<'Address>)
        (count : int)
        (offset : int64)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedPReadV<'Thread, 'Handler, 'Address>,
                  ReadAnswer * ProcessView<'Thread, 'Handler, 'Address>
               >,
              PReadVRefusal
           >
        =
        let flavour = SimulatedUnixPlatform.flavour system.Machine.UnixPlatform

        // Linux settles the offset and the descriptor before it looks at the
        // iovecs, and Darwin only once it holds them.
        let answeredFirst =
            match flavour with
            | SimulatedUnixFlavour.Darwin -> None
            | SimulatedUnixFlavour.Linux ->
                match preadTarget fd offset system with
                | Error error -> Some error
                | Ok _ -> None

        match answeredFirst with
        | Some error -> Ok (CallProgress.Answered (ReadAnswer.Failed error, system))
        | None ->

        match vectorCount flavour vectors count with
        | Error refusal -> Error (PReadVRefusal.VectorArray refusal)
        | Ok (Error error) -> Ok (CallProgress.Answered (ReadAnswer.Failed error, system))
        | Ok (Ok 0) -> Ok (CallProgress.Answered (ReadAnswer.Completed CopyOutBytes.empty, system))
        | Ok (Ok count) ->
            CallProgress.NeedsCopyIn
                {
                    Fd = fd
                    FileOffset = offset
                    Count = count
                    System = system
                }
            |> Ok

    /// `preadv`, with a refusal answered as the `Error` rather than raised.
    let internal tryPreadv<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (vectors : UserBuffer<'Address>)
        (count : int)
        (offset : int64)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedPReadV<'Thread, 'Handler, 'Address>,
                  ReadAnswer * UnixSystem<'Thread, 'Handler, 'Address>
               >,
              PReadVRefusal
           >
        =
        Entry.call
            "UnixReadWrite.preadv"
            CallerRequirement.Running
            caller
            (Shape.result (Shape.progress Shape.withSystem))
            (tryPreadvIn fd vectors count offset)
            system

    /// `preadv(2)`: `pread` into several buffers, which the `count` iovecs at
    /// `vectors` name. It is one read, filling each iovec before it goes on to
    /// the next.
    ///
    /// The call answers, or stops to copy in the iovec array, and
    /// `preadvWithVectors` takes the iovecs that `PausedPReadV.count` names.
    /// `count` is the `int` that the process passed: Linux takes from 0 to 1024
    /// iovecs and Darwin from 1, and any other count is `EINVAL`.
    ///
    /// `caller` is the thread making the call. It must be a thread of one of
    /// the system's processes, and must not be asleep in another call.
    let preadv<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (vectors : UserBuffer<'Address>)
        (count : int)
        (offset : int64)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : CallProgress<PausedPReadV<'Thread, 'Handler, 'Address>, ReadAnswer * UnixSystem<'Thread, 'Handler, 'Address>>
        =
        tryPreadv caller fd vectors count offset system
        |> Refusal.orRaise "UnixReadWrite.preadv" PReadVRefusal.kind PReadVRefusal.describe

    /// `tryPreadvWithVectors` before `Entry.resume` hands back the system it
    /// answers in.
    let private tryPreadvWithVectorsIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (vectors : ImmutableArray<IoVector<'Address>>)
        (paused : PausedPReadV<'Thread, 'Handler, 'Address>)
        : Result<ReadAnswer * ProcessView<'Thread, 'Handler, 'Address>, PReadVRefusal>
        =
        CallProgress.requirePaused "UnixReadWrite.preadvWithVectors" "UnixReadWrite.preadv" paused
        requireVectors "UnixReadWrite.preadvWithVectors" "PausedPReadV.count" paused.Count vectors

        let system = paused.System

        match preadTarget paused.Fd paused.FileOffset system with
        | Error error -> Ok (ReadAnswer.Failed error, system)
        // devfs holds no regular file, so this is one of its directories.
        | Ok (PReadTarget.File inode) when VirtualFileSystem.isOnDevfs inode system.Machine.FileSystem ->
            Error (PReadVRefusal.PRead (PReadRefusal.DevfsDirectory inode))
        | Ok target ->

        match vectorTotal vectors system with
        | Error refusal -> Error (PReadVRefusal.PRead (PReadRefusal.Buffer refusal))
        | Ok (Error error) -> Ok (ReadAnswer.Failed error, system)
        | Ok (Ok total) ->

        match SimulatedUnixPlatform.flavour system.Machine.UnixPlatform with
        // Ahead of the object: a directory answers 0 too, where `pread` of no
        // bytes is EISDIR.
        | SimulatedUnixFlavour.Linux when total = 0 -> Ok (ReadAnswer.Completed CopyOutBytes.empty, system)
        | SimulatedUnixFlavour.Linux
        | SimulatedUnixFlavour.Darwin ->

        let buffer = TransferBuffer.Vectors (cutVectors total vectors)

        readAt paused.Fd target buffer (uint64 total) paused.FileOffset system
        |> Result.mapError PReadVRefusal.PRead

    /// `preadvWithVectors`, with a refusal answered as the `Error` rather than
    /// raised.
    let internal tryPreadvWithVectors<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (vectors : ImmutableArray<IoVector<'Address>>)
        (paused : PausedPReadV<'Thread, 'Handler, 'Address>)
        : Result<ReadAnswer * UnixSystem<'Thread, 'Handler, 'Address>, PReadVRefusal>
        =
        Entry.resume (Shape.result Shape.withSystem) (tryPreadvWithVectorsIn vectors paused)

    /// The rest of the `preadv` `paused` stopped: `vectors`, exactly as many as
    /// `PausedPReadV.count` names, are the iovec array's first iovecs.
    ///
    /// The answer carries the bytes read. The client stores them in the iovecs
    /// in order, filling each one before it goes on to the next; the last that
    /// takes any may be left part full. The answer is otherwise `pread`'s, for a
    /// count of the iovecs' total length, but for these:
    ///
    /// - Darwin answers `EINVAL` for a total above `INT_MAX`, and Linux for any
    ///   length above `SSIZE_MAX`; Linux cuts a total above one call's worth.
    /// - Linux answers 0 for iovecs of no bytes, whatever the offset and even of
    ///   a directory.
    /// - A read that would fill some iovecs and then reach an unmapped one is
    ///   refused.
    ///
    /// Fails with `InvalidOperationException` if `vectors` does not hold exactly `PausedPReadV.count` iovecs.
    let preadvWithVectors<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (vectors : ImmutableArray<IoVector<'Address>>)
        (paused : PausedPReadV<'Thread, 'Handler, 'Address>)
        : ReadAnswer * UnixSystem<'Thread, 'Handler, 'Address>
        =
        tryPreadvWithVectors vectors paused
        |> Refusal.orRaise "UnixReadWrite.preadvWithVectors" PReadVRefusal.kind PReadVRefusal.describe

    /// `tryPwritev` once `Entry` has admitted its caller.
    let private tryPwritevIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (fd : int)
        (vectors : UserBuffer<'Address>)
        (count : int)
        (offset : int64)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedPWriteV<'Thread, 'Handler, 'Address>,
                  WriteAnswer * ProcessView<'Thread, 'Handler, 'Address>
               >,
              PWriteVRefusal
           >
        =
        let flavour = SimulatedUnixPlatform.flavour system.Machine.UnixPlatform

        // Linux settles the offset and the descriptor before it looks at the
        // iovecs. Darwin settles only the offset there, unlike `preadv`'s, and
        // the descriptor once it holds them.
        let answeredFirst =
            match flavour with
            | SimulatedUnixFlavour.Darwin -> if offset < 0L then Some UnixError.EINVAL else None
            | SimulatedUnixFlavour.Linux ->
                match pwriteTarget fd offset system with
                | Error error -> Some error
                | Ok _ -> None

        match answeredFirst with
        | Some error -> Ok (CallProgress.Answered (WriteAnswer.Failed error, system))
        | None ->

        match vectorCount flavour vectors count with
        | Error refusal -> Error (PWriteVRefusal.VectorArray refusal)
        | Ok (Error error) -> Ok (CallProgress.Answered (WriteAnswer.Failed error, system))
        | Ok (Ok 0) -> Ok (CallProgress.Answered (WriteAnswer.Completed 0L, system))
        | Ok (Ok count) ->
            CallProgress.NeedsCopyIn
                {
                    Thread = thread
                    Fd = fd
                    FileOffset = offset
                    Count = count
                    System = system
                }
            |> Ok

    /// `pwritev`, with a refusal answered as the `Error` rather than raised.
    let internal tryPwritev<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (vectors : UserBuffer<'Address>)
        (count : int)
        (offset : int64)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedPWriteV<'Thread, 'Handler, 'Address>,
                  WriteAnswer * UnixSystem<'Thread, 'Handler, 'Address>
               >,
              PWriteVRefusal
           >
        =
        Entry.call
            "UnixReadWrite.pwritev"
            CallerRequirement.Running
            caller
            (Shape.result (Shape.progress Shape.withSystem))
            (tryPwritevIn (Caller.thread caller) fd vectors count offset)
            system

    /// `pwritev(2)`: `pwrite` of the bytes of several buffers, which the
    /// `count` iovecs at `vectors` name, gathered in order. It is one write.
    ///
    /// The call answers, or stops to copy in the iovec array, and
    /// `pwritevWithVectors` takes the iovecs that `PausedPWriteV.count` names.
    /// `count` is the `int` that the process passed: Linux takes from 0 to 1024
    /// iovecs and Darwin from 1, and any other count is `EINVAL`.
    ///
    /// `caller` is the thread making the call. It must be a thread of one of
    /// the system's processes, and must not be asleep in another call.
    let pwritev<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (vectors : UserBuffer<'Address>)
        (count : int)
        (offset : int64)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : CallProgress<PausedPWriteV<'Thread, 'Handler, 'Address>, WriteAnswer * UnixSystem<'Thread, 'Handler, 'Address>>
        =
        tryPwritev caller fd vectors count offset system
        |> Refusal.orRaise "UnixReadWrite.pwritev" PWriteVRefusal.kind PWriteVRefusal.describe

    /// `tryPwritevWithVectors` before `Entry.resume` hands back the system it
    /// answers in.
    let private tryPwritevWithVectorsIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (vectors : ImmutableArray<IoVector<'Address>>)
        (paused : PausedPWriteV<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedPWriteVBytes<'Thread, 'Handler, 'Address>,
                  WriteAnswer * ProcessView<'Thread, 'Handler, 'Address>
               >,
              PWriteVRefusal
           >
        =
        CallProgress.requirePaused "UnixReadWrite.pwritevWithVectors" "UnixReadWrite.pwritev" paused
        requireVectors "UnixReadWrite.pwritevWithVectors" "PausedPWriteV.count" paused.Count vectors

        let system = paused.System

        let answered (answer : WriteAnswer) =
            Ok (CallProgress.Answered (answer, system))

        match pwriteTarget paused.Fd paused.FileOffset system with
        | Error error -> answered (WriteAnswer.Failed error)
        | Ok target ->

        match vectorTotal vectors system with
        | Error refusal -> Error (PWriteVRefusal.PWrite (PWriteRefusal.Buffer refusal))
        | Ok (Error error) -> answered (WriteAnswer.Failed error)
        | Ok (Ok total) ->

        // Ahead of the storage: a write its position fails reaches no iovec.
        match writeFailedByPosition (positionCheck system.Machine.UnixPlatform paused.FileOffset (uint64 total)) with
        | Some error -> answered (WriteAnswer.Failed error)
        | None ->

        let cut = cutVectors total vectors
        let buffer = TransferBuffer.Vectors cut

        let writesTooFar =
            match target with
            | PWriteTarget.CharacterDevice _ -> None
            | PWriteTarget.File (inode, _) ->
                if writesPastLongestFile paused.FileOffset total buffer then
                    Some inode
                else
                    None

        match writesTooFar with
        | Some inode ->
            PWriteRefusal.ExceedsRepresentableLength (inode, paused.FileOffset, total)
            |> PWriteVRefusal.PWrite
            |> Error
        | None ->

        admitWriteAt target buffer (uint64 total) paused.FileOffset system
        |> Result.bind (pwriteProgress paused.Thread paused.Fd paused.FileOffset system)
        |> Result.map (fun progress ->
            match progress with
            | CallProgress.Answered answer -> CallProgress.Answered answer
            | CallProgress.NeedsCopyIn gathered ->
                let paused : PausedPWriteVBytes<'Thread, 'Handler, 'Address> =
                    {
                        Gathered = gathered
                        Ranges = vectorRanges cut gathered.Range
                    }

                CallProgress.NeedsCopyIn paused
        )
        |> Result.mapError PWriteVRefusal.PWrite

    /// `pwritevWithVectors`, with a refusal answered as the `Error` rather than
    /// raised.
    let internal tryPwritevWithVectors<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (vectors : ImmutableArray<IoVector<'Address>>)
        (paused : PausedPWriteV<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedPWriteVBytes<'Thread, 'Handler, 'Address>,
                  WriteAnswer * UnixSystem<'Thread, 'Handler, 'Address>
               >,
              PWriteVRefusal
           >
        =
        Entry.resume (Shape.result (Shape.progress Shape.withSystem)) (tryPwritevWithVectorsIn vectors paused)

    /// The rest of the `pwritev` `paused` stopped: `vectors`, exactly as many as
    /// `PausedPWriteV.count` names, are the iovec array's first iovecs. The call
    /// answers, or stops to copy the bytes, and `pwritevWithBytes` takes the
    /// ones that `PausedPWriteVBytes.copyRanges` names.
    ///
    /// What it answers is `pwrite`'s, for a count of the iovecs' total length,
    /// but for these:
    ///
    /// - Darwin answers `EINVAL` for a total above `INT_MAX`, and Linux for any
    ///   length above `SSIZE_MAX`; Linux cuts a total above one call's worth.
    /// - A write that would take the bytes of some iovecs and then reach an
    ///   unmapped one is refused.
    ///
    /// Fails with `InvalidOperationException` if `vectors` does not hold exactly `PausedPWriteV.count` iovecs.
    let pwritevWithVectors<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (vectors : ImmutableArray<IoVector<'Address>>)
        (paused : PausedPWriteV<'Thread, 'Handler, 'Address>)
        : CallProgress<
              PausedPWriteVBytes<'Thread, 'Handler, 'Address>,
              WriteAnswer * UnixSystem<'Thread, 'Handler, 'Address>
           >
        =
        tryPwritevWithVectors vectors paused
        |> Refusal.orRaise "UnixReadWrite.pwritevWithVectors" PWriteVRefusal.kind PWriteVRefusal.describe

    /// `tryPwritevWithBytes` before `Entry.resume` hands back the system it
    /// answers in.
    let private tryPwritevWithBytesIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (bytes : ImmutableArray<ImmutableArray<byte>>)
        (paused : PausedPWriteVBytes<'Thread, 'Handler, 'Address>)
        : Result<WriteAnswer * ProcessView<'Thread, 'Handler, 'Address>, PWriteVRefusal>
        =
        CallProgress.requirePaused "UnixReadWrite.pwritevWithBytes" "UnixReadWrite.pwritevWithVectors" paused

        requireRanges "UnixReadWrite.pwritevWithBytes" "PausedPWriteVBytes.copyRanges" paused.Ranges bytes

        let gathered = paused.Gathered

        match gathered.Into with
        // Without gathering them: the iovecs may name one buffer many times, and
        // a device keeps none of the bytes.
        | PWriteInto.Device (inode, through) ->
            let count = gathered.Range.ByteCount

            takenByDevice inode through count gathered.System
            |> pwriteMoved gathered.Fd count
            |> Ok
        | PWriteInto.File _ ->
            tryPwriteWithBytesIn (ImmutableArray.CreateRange (Seq.concat bytes)) gathered
            |> Result.mapError PWriteVRefusal.PWrite

    /// `pwritevWithBytes`, with a refusal answered as the `Error` rather than
    /// raised.
    let internal tryPwritevWithBytes<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (bytes : ImmutableArray<ImmutableArray<byte>>)
        (paused : PausedPWriteVBytes<'Thread, 'Handler, 'Address>)
        : Result<WriteAnswer * UnixSystem<'Thread, 'Handler, 'Address>, PWriteVRefusal>
        =
        Entry.resume (Shape.result Shape.withSystem) (tryPwritevWithBytesIn bytes paused)

    /// The rest of the `pwritev` `paused` stopped: `bytes` holds, for each range
    /// `PausedPWriteVBytes.copyRanges` names, exactly those bytes of its iovec,
    /// in order. They go into the file one after another from the call's offset,
    /// as one write.
    ///
    /// Fails with `InvalidOperationException` if `bytes` does not hold one array for each range, or an array is not exactly its range's count long.
    let pwritevWithBytes<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (bytes : ImmutableArray<ImmutableArray<byte>>)
        (paused : PausedPWriteVBytes<'Thread, 'Handler, 'Address>)
        : WriteAnswer * UnixSystem<'Thread, 'Handler, 'Address>
        =
        tryPwritevWithBytes bytes paused
        |> Refusal.orRaise "UnixReadWrite.pwritevWithBytes" PWriteVRefusal.kind PWriteVRefusal.describe

    /// `tryReadv` once `Entry` has admitted its caller.
    let private tryReadvIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (fd : int)
        (vectors : UserBuffer<'Address>)
        (count : int)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedReadV<'Thread, 'Handler, 'Address>,
                  ReadOutcome * ProcessView<'Thread, 'Handler, 'Address>
               >,
              ReadVRefusal
           >
        =
        let flavour = SimulatedUnixPlatform.flavour system.Machine.UnixPlatform

        let answered (answer : ReadAnswer) =
            Ok (CallProgress.Answered (ReadOutcome.Answered answer, system))

        // As for `preadv`: Linux settles the descriptor before it looks at the
        // iovecs, and Darwin only once it holds them. Measured
        // (`docs/probes/readv-writev`, section P).
        let answeredFirst =
            match flavour with
            | SimulatedUnixFlavour.Darwin -> None
            | SimulatedUnixFlavour.Linux ->
                match readTarget fd system with
                | Error error -> Some error
                | Ok _ -> None

        match answeredFirst with
        | Some error -> answered (ReadAnswer.Failed error)
        | None ->

        match vectorCount flavour vectors count with
        | Error refusal -> Error (ReadVRefusal.VectorArray refusal)
        | Ok (Error error) -> answered (ReadAnswer.Failed error)
        | Ok (Ok 0) -> answered (ReadAnswer.Completed CopyOutBytes.empty)
        | Ok (Ok count) ->
            let paused : PausedReadV<'Thread, 'Handler, 'Address> =
                {
                    Thread = thread
                    Fd = fd
                    Count = count
                    System = system
                }

            Ok (CallProgress.NeedsCopyIn paused)

    /// `readv`, with a refusal answered as the `Error` rather than raised.
    let internal tryReadv<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (vectors : UserBuffer<'Address>)
        (count : int)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedReadV<'Thread, 'Handler, 'Address>,
                  ReadOutcome * UnixSystem<'Thread, 'Handler, 'Address>
               >,
              ReadVRefusal
           >
        =
        Entry.call
            "UnixReadWrite.readv"
            CallerRequirement.Running
            caller
            (Shape.result (Shape.progress Shape.withSystem))
            (tryReadvIn (Caller.thread caller) fd vectors count)
            system

    /// `readv(2)`: `read` into several buffers, which the `count` iovecs at
    /// `vectors` name. It is one read, filling each iovec before it goes on to
    /// the next.
    ///
    /// The call answers, or stops to copy in the iovec array, and
    /// `readvWithVectors` takes the iovecs that `PausedReadV.count` names.
    /// `count` is the `int` that the process passed: Linux takes from 0 to 1024
    /// iovecs and Darwin from 1, and any other count is `EINVAL`.
    ///
    /// `caller` is the thread making the call. It must be a thread of one of
    /// the system's processes, and must not be asleep in another call.
    let readv<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (vectors : UserBuffer<'Address>)
        (count : int)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : CallProgress<PausedReadV<'Thread, 'Handler, 'Address>, ReadOutcome * UnixSystem<'Thread, 'Handler, 'Address>>
        =
        tryReadv caller fd vectors count system
        |> Refusal.orRaise "UnixReadWrite.readv" ReadVRefusal.kind ReadVRefusal.describe

    /// `tryReadvWithVectors` before `Entry.resume` hands back the system it
    /// answers in.
    let private tryReadvWithVectorsIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (vectors : ImmutableArray<IoVector<'Address>>)
        (paused : PausedReadV<'Thread, 'Handler, 'Address>)
        : Result<ReadOutcome * ProcessView<'Thread, 'Handler, 'Address>, ReadVRefusal>
        =
        CallProgress.requirePaused "UnixReadWrite.readvWithVectors" "UnixReadWrite.readv" paused
        requireVectors "UnixReadWrite.readvWithVectors" "PausedReadV.count" paused.Count vectors

        let system = paused.System
        let platform = system.Machine.UnixPlatform

        let answered (answer : ReadAnswer) =
            Ok (ReadOutcome.Answered answer, system)

        // Measured on Darwin (section P): a closed descriptor, or one not open for
        // this, comes ahead of the iovecs' total, and a kqueue's ENXIO after it.
        // On Linux `tryReadvIn` has answered every one of them already.
        match readTarget paused.Fd system with
        | Error UnixError.EBADF -> answered (ReadAnswer.Failed UnixError.EBADF)
        | target ->

        match vectorTotal vectors system with
        | Error refusal -> Error (ReadVRefusal.Read (ReadRefusal.Buffer refusal))
        | Ok (Error error) -> answered (ReadAnswer.Failed error)
        | Ok (Ok total) ->

        match target with
        | Error error -> answered (ReadAnswer.Failed error)
        | Ok target ->

        match SimulatedUnixPlatform.flavour platform with
        // Ahead of the object: a directory and an unconnected socket answer 0
        // too, where `read` of no bytes does not.
        | SimulatedUnixFlavour.Linux when total = 0 -> answered (ReadAnswer.Completed CopyOutBytes.empty)
        | SimulatedUnixFlavour.Linux
        | SimulatedUnixFlavour.Darwin ->

        match target with
        // Linux's inotify instance has no `read_iter`, so `vfs_readv` calls its
        // `read` for each iovec.
        | ReadTarget.Inotify _ -> Error ReadVRefusal.Inotify
        | ReadTarget.File _
        | ReadTarget.Directory _
        | ReadTarget.CharacterDevice _
        | ReadTarget.Pipe _
        | ReadTarget.Connection _
        | ReadTarget.Socket _ ->

        readFrom
            paused.Thread
            paused.Fd
            target
            (TransferBuffer.Vectors (cutVectors total vectors))
            (uint64 total)
            system
        |> Result.mapError ReadVRefusal.Read

    /// `readvWithVectors`, with a refusal answered as the `Error` rather than
    /// raised.
    let internal tryReadvWithVectors<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (vectors : ImmutableArray<IoVector<'Address>>)
        (paused : PausedReadV<'Thread, 'Handler, 'Address>)
        : Result<ReadOutcome * UnixSystem<'Thread, 'Handler, 'Address>, ReadVRefusal>
        =
        Entry.resume (Shape.result Shape.withSystem) (tryReadvWithVectorsIn vectors paused)

    /// The rest of the `readv` `paused` stopped: `vectors`, exactly as many as
    /// `PausedReadV.count` names, are the iovec array's first iovecs.
    ///
    /// An answer carries the bytes read. The client stores them in the iovecs in
    /// order, filling each one before it goes on to the next; the last that
    /// takes any may be left part full. The outcome is otherwise `read`'s, for a
    /// count of the iovecs' total length, but for these:
    ///
    /// - Darwin answers `EINVAL` for a total above `INT_MAX`, and Linux for any
    ///   length above `SSIZE_MAX`; Linux cuts a total above one call's worth.
    /// - Linux answers 0 for iovecs of no bytes, whatever the descriptor names.
    /// - A read that could fill some iovecs and then reach an unmapped one is
    ///   refused, and so is one of an inotify instance.
    ///
    /// One that sleeps is asleep as a `read` is, holding its iovecs
    /// (`TransferBuffer.Vectors`), and `finishRead` finishes it: the client
    /// stores what that answers in the iovecs the park held, whatever the iovec
    /// array holds by then.
    ///
    /// Fails with `InvalidOperationException` if `vectors` does not hold exactly `PausedReadV.count` iovecs.
    let readvWithVectors<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (vectors : ImmutableArray<IoVector<'Address>>)
        (paused : PausedReadV<'Thread, 'Handler, 'Address>)
        : ReadOutcome * UnixSystem<'Thread, 'Handler, 'Address>
        =
        tryReadvWithVectors vectors paused
        |> Refusal.orRaise "UnixReadWrite.readvWithVectors" ReadVRefusal.kind ReadVRefusal.describe

    /// `tryWritev` once `Entry` has admitted its caller.
    let private tryWritevIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (fd : int)
        (vectors : UserBuffer<'Address>)
        (count : int)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedWriteV<'Thread, 'Handler, 'Address>,
                  ViewFate<WriteOutcome<'Thread>, ProcessView<'Thread, 'Handler, 'Address>>
               >,
              WriteVRefusal
           >
        =
        let flavour = SimulatedUnixPlatform.flavour system.Machine.UnixPlatform

        let answered (answer : WriteAnswer) =
            Ok (CallProgress.Answered (ViewFate.Continues (WriteOutcome.Returns answer, system)))

        // As for `readv` (`docs/probes/readv-writev`, section W).
        let answeredFirst =
            match flavour with
            | SimulatedUnixFlavour.Darwin -> None
            | SimulatedUnixFlavour.Linux ->
                match writeTarget fd system with
                | Error error -> Some error
                | Ok _ -> None

        match answeredFirst with
        | Some error -> answered (WriteAnswer.Failed error)
        | None ->

        match vectorCount flavour vectors count with
        | Error refusal -> Error (WriteVRefusal.VectorArray refusal)
        | Ok (Error error) -> answered (WriteAnswer.Failed error)
        | Ok (Ok 0) -> answered (WriteAnswer.Completed 0L)
        | Ok (Ok count) ->
            let paused : PausedWriteV<'Thread, 'Handler, 'Address> =
                {
                    Thread = thread
                    Fd = fd
                    Count = count
                    System = system
                }

            Ok (CallProgress.NeedsCopyIn paused)

    /// `writev`, with a refusal answered as the `Error` rather than raised.
    let internal tryWritev<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (vectors : UserBuffer<'Address>)
        (count : int)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedWriteV<'Thread, 'Handler, 'Address>,
                  ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, 'Address>
               >,
              WriteVRefusal
           >
        =
        Entry.call
            "UnixReadWrite.writev"
            CallerRequirement.Running
            caller
            (Shape.result (Shape.progress Shape.fate))
            (tryWritevIn (Caller.thread caller) fd vectors count)
            system

    /// `writev(2)`: `write` of the bytes of several buffers, which the `count`
    /// iovecs at `vectors` name. It is one write of all of them, end to end.
    ///
    /// The call answers, or stops to copy in the iovec array, and
    /// `writevWithVectors` takes the iovecs that `PausedWriteV.count` names.
    /// `count` is the `int` that the process passed: Linux takes from 0 to 1024
    /// iovecs and Darwin from 1, and any other count is `EINVAL`.
    ///
    /// `caller` is the thread making the call. It must be a thread of one of
    /// the system's processes, and must not be asleep in another call.
    let writev<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (vectors : UserBuffer<'Address>)
        (count : int)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : CallProgress<
              PausedWriteV<'Thread, 'Handler, 'Address>,
              ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, 'Address>
           >
        =
        tryWritev caller fd vectors count system
        |> Refusal.orRaise "UnixReadWrite.writev" WriteVRefusal.kind WriteVRefusal.describe

    /// The `writev` of `vectors` that `gathered`, the `write` it is, stopped.
    let private vectoredWrite<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (vectors : IoVector<'Address> list)
        (gathered : PausedWrite<'Thread, 'Handler, 'Address>)
        : PausedWriteVBytes<'Thread, 'Handler, 'Address>
        =
        {
            Gathered = gathered
            Ranges = vectorRanges vectors gathered.Range
        }

    /// `tryWritevWithVectors` before `Entry.resume` hands back the system it
    /// answers in.
    let private tryWritevWithVectorsIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (vectors : ImmutableArray<IoVector<'Address>>)
        (paused : PausedWriteV<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedWriteVBytes<'Thread, 'Handler, 'Address>,
                  ViewFate<WriteOutcome<'Thread>, ProcessView<'Thread, 'Handler, 'Address>>
               >,
              WriteVRefusal
           >
        =
        CallProgress.requirePaused "UnixReadWrite.writevWithVectors" "UnixReadWrite.writev" paused
        requireVectors "UnixReadWrite.writevWithVectors" "PausedWriteV.count" paused.Count vectors

        let system = paused.System
        let platform = system.Machine.UnixPlatform

        let answered (answer : WriteAnswer) =
            Ok (CallProgress.Answered (ViewFate.Continues (WriteOutcome.Returns answer, system)))

        // Measured on Darwin (section W): a closed descriptor, or one not open for
        // this, comes ahead of the iovecs' total, and a kqueue's ENXIO after it.
        // On Linux `tryWritevIn` has answered every one of them already.
        match writeTarget paused.Fd system with
        | Error UnixError.EBADF -> answered (WriteAnswer.Failed UnixError.EBADF)
        | target ->

        match vectorTotal vectors system with
        | Error refusal -> Error (WriteVRefusal.Write (WriteRefusal.Buffer refusal))
        | Ok (Error error) -> answered (WriteAnswer.Failed error)
        | Ok (Ok total) ->

        match target with
        | Error error -> answered (WriteAnswer.Failed error)
        | Ok target ->

        match SimulatedUnixPlatform.flavour platform with
        // Ahead of the object: a socket with no peer answers 0 too, where
        // `write` of no bytes does not.
        | SimulatedUnixFlavour.Linux when total = 0 -> answered (WriteAnswer.Completed 0L)
        | SimulatedUnixFlavour.Linux
        | SimulatedUnixFlavour.Darwin ->

        let cut = cutVectors total vectors
        let buffer = TransferBuffer.Vectors cut

        let writesTooFar =
            match target with
            | WriteTarget.File (inode, offset, _) ->
                match writeFailedByPosition (positionCheck platform offset (uint64 total)) with
                | None when writesPastLongestFile offset total buffer ->
                    Some (WriteRefusal.ExceedsRepresentableLength (inode, offset, total))
                | None
                | Some _ -> None
            | WriteTarget.CharacterDevice _
            | WriteTarget.Pipe _
            | WriteTarget.Connection _
            | WriteTarget.Socket _ -> None

        match writesTooFar with
        | Some refusal -> Error (WriteVRefusal.Write refusal)
        | None ->

        match admitWriteTo paused.Thread paused.Fd target buffer (uint64 total) system with
        | Error refusal -> Error (WriteVRefusal.Write refusal)
        | Ok step ->

        match writeProgress paused.Thread paused.Fd buffer step with
        | CallProgress.Answered answer -> Ok (CallProgress.Answered answer)
        | CallProgress.NeedsCopyIn gathered when gathered.Range.ByteCount > System.Array.MaxLength ->
            Error (WriteVRefusal.TooLong gathered.Range.ByteCount)
        | CallProgress.NeedsCopyIn gathered -> Ok (CallProgress.NeedsCopyIn (vectoredWrite cut gathered))

    /// `writevWithVectors`, with a refusal answered as the `Error` rather than
    /// raised.
    let internal tryWritevWithVectors<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (vectors : ImmutableArray<IoVector<'Address>>)
        (paused : PausedWriteV<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedWriteVBytes<'Thread, 'Handler, 'Address>,
                  ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, 'Address>
               >,
              WriteVRefusal
           >
        =
        Entry.resume (Shape.result (Shape.progress Shape.fate)) (tryWritevWithVectorsIn vectors paused)

    /// The rest of the `writev` `paused` stopped: `vectors`, exactly as many as
    /// `PausedWriteV.count` names, are the iovec array's first iovecs.
    ///
    /// From here the call is a `write` of the iovecs' bytes laid end to end. It
    /// answers, or stops to copy them, and `writevWithBytes` takes the ones that
    /// `PausedWriteVBytes.copyRanges` names. One that sleeps holds its iovecs
    /// (`TransferBuffer.Vectors`), and `finishWriteV` finishes it.
    ///
    /// It differs from that `write` in these:
    ///
    /// - Darwin answers `EINVAL` for a total above `INT_MAX`, and Linux for any
    ///   length above `SSIZE_MAX`; Linux cuts a total above one call's worth.
    /// - Linux answers 0 for iovecs of no bytes, whatever the descriptor names.
    /// - A write that would take the bytes of some iovecs and then reach an
    ///   unmapped one is refused. One whose object takes only the bytes before
    ///   that iovec never reaches it.
    ///
    /// Fails with `InvalidOperationException` if `vectors` does not hold exactly `PausedWriteV.count` iovecs.
    let writevWithVectors<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (vectors : ImmutableArray<IoVector<'Address>>)
        (paused : PausedWriteV<'Thread, 'Handler, 'Address>)
        : CallProgress<
              PausedWriteVBytes<'Thread, 'Handler, 'Address>,
              ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, 'Address>
           >
        =
        tryWritevWithVectors vectors paused
        |> Refusal.orRaise "UnixReadWrite.writevWithVectors" WriteVRefusal.kind WriteVRefusal.describe

    /// `tryWritevWithBytes` before `Entry.resume` hands back the system it
    /// answers in.
    let private tryWritevWithBytesIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (bytes : ImmutableArray<ImmutableArray<byte>>)
        (paused : PausedWriteVBytes<'Thread, 'Handler, 'Address>)
        : Result<
              ViewFate<WriteOutcome<'Thread>, ProcessView<'Thread, 'Handler, 'Address>> * Delivery option,
              WriteRefusal
           >
        =
        CallProgress.requirePaused
            "UnixReadWrite.writevWithBytes"
            "UnixReadWrite.writevWithVectors or finishWriteV"
            paused

        requireRanges "UnixReadWrite.writevWithBytes" "PausedWriteVBytes.copyRanges" paused.Ranges bytes

        let gathered = paused.Gathered

        match gathered.Call with
        // Without gathering them: the iovecs may name one buffer many times, and
        // a device keeps none of the bytes.
        | PausedWriteCall.Write (fd, WriteInto.Device (inode, through)) ->
            let answer = WriteAnswer.Completed (int64 gathered.Range.ByteCount)

            let step =
                WriteStep.Returns (answer, deviceWritten inode through answer gathered.System)
                |> markedThrough fd gathered.System

            Ok (fateOf step, None)
        | PausedWriteCall.Write _
        | PausedWriteCall.WriteThenSleep _
        | PausedWriteCall.Finish _ -> tryWriteWithBytesIn (ImmutableArray.CreateRange (Seq.concat bytes)) gathered

    /// `writevWithBytes`, with a refusal answered as the `Error` rather than
    /// raised.
    let internal tryWritevWithBytes<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (bytes : ImmutableArray<ImmutableArray<byte>>)
        (paused : PausedWriteVBytes<'Thread, 'Handler, 'Address>)
        : Result<ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, 'Address> * Delivery option, WriteRefusal>
        =
        Entry.resume (Shape.result (Shape.beside Shape.fate)) (tryWritevWithBytesIn bytes paused)

    /// The rest of the `writev` `paused` stopped: `bytes` holds, for each range
    /// `PausedWriteVBytes.copyRanges` names, exactly those bytes of its iovec,
    /// in order. The call is then `writeWithBytes` of them gathered: it returns,
    /// or sleeps for the rest, and beside its fate is the `Delivery` it made, if
    /// it went into a pipe that a client drains.
    ///
    /// Fails with `InvalidOperationException` if `bytes` does not hold one array for each range, or an array is not exactly its range's count long.
    let writevWithBytes<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (bytes : ImmutableArray<ImmutableArray<byte>>)
        (paused : PausedWriteVBytes<'Thread, 'Handler, 'Address>)
        : ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, 'Address> * Delivery option
        =
        tryWritevWithBytes bytes paused
        |> Refusal.orRaise "UnixReadWrite.writevWithBytes" WriteRefusal.kind WriteRefusal.describe

    /// `tryFinishWriteV` once `Entry` has admitted its caller.
    let internal tryFinishWriteVIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedWriteVBytes<'Thread, 'Handler, 'Address>,
                  ViewFate<WriteOutcome<'Thread>, ProcessView<'Thread, 'Handler, 'Address>>
               >,
              WriteRefusal
           >
        =
        let vectors =
            match UnixThreadTable.parkedFor thread system.Threads with
            | Some (ParkedSyscall.PipeWrite {
                                                Buffer = TransferBuffer.Vectors vectors
                                            })
            | Some (ParkedSyscall.ConnectionWrite {
                                                      Call = TcpSendCall.Write
                                                      Buffer = TransferBuffer.Vectors vectors
                                                  }) -> vectors
            | parked ->
                invalidOp
                    $"UnixReadWrite.finishWriteV: the thread is asleep in %A{parked}, not in a writev; finish a write or a send with finishWrite, and a sendmsg with finishSendMsg (this is a bug in the caller)."

        finishWriting thread system
        |> Result.map (fun progress ->
            match progress with
            | CallProgress.Answered answer -> CallProgress.Answered answer
            | CallProgress.NeedsCopyIn gathered -> CallProgress.NeedsCopyIn (vectoredWrite vectors gathered)
        )

    /// `finishWriteV`, with a refusal answered as the `Error` rather than
    /// raised.
    let internal tryFinishWriteV<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedWriteVBytes<'Thread, 'Handler, 'Address>,
                  ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, 'Address>
               >,
              WriteRefusal
           >
        =
        Entry.call
            "UnixReadWrite.finishWriteV"
            CallerRequirement.Woken
            caller
            (Shape.result (Shape.progress Shape.fate))
            (tryFinishWriteVIn (Caller.thread caller))
            system

    /// The `writev` `caller` is asleep in, woken: every answer it gives without
    /// reading more of its iovecs' bytes, as `CallProgress.Answered`, or the call
    /// stopped where it copies the next of them, which `writevWithBytes` takes.
    ///
    /// It answers as `finishWrite` does for a `write` of the iovecs' bytes
    /// gathered, and copies from each iovec's base as the call found it when it
    /// was made, whatever the iovec array holds now. One that has room for bytes
    /// of an iovec that is not mapped answers as that `write` does if it had
    /// written nothing and that is the next byte, and is refused otherwise.
    ///
    /// `caller` must be parked in a `writev`, and woken (`UnixWait.wake`). Fails
    /// with `InvalidOperationException` for any other write, which `finishWrite`
    /// or `finishSendMsg` finishes.
    let finishWriteV<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : CallProgress<
              PausedWriteVBytes<'Thread, 'Handler, 'Address>,
              ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, 'Address>
           >
        =
        tryFinishWriteV caller system
        |> Refusal.orRaise "UnixReadWrite.finishWriteV" WriteRefusal.kind WriteRefusal.describe

    /// `tryCopyFileRange` once `Entry` has admitted its caller.
    let private tryCopyFileRangeIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (inFd : int)
        (outFd : int)
        (length : uint64)
        (flags : int)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<SyscallAnswer * ProcessView<'Thread, 'Handler, 'Address>, CopyFileRangeRefusal>
        =
        // Measured on Linux 6.18.5 (`copy-file-syscalls.c`, tmpfs and ext4
        // alike) over every pair of a file opened read-only, write-only and
        // read-write, a directory, each end of a pipe, a socket, an epoll
        // instance, a closed descriptor and 9999, at lengths 5 and 0 and with
        // flags 1: the order of the refusals is the one stated above, and a
        // length of 0 is answered only after all of them. Every flag bit alone
        // is EINVAL. A 0-to-0 copy on one description, 0-to-3 and 2-to-0 of 5
        // on two descriptions of one file, and a 0-to-0 copy between two hard
        // links are EINVAL; 0-to-5 of 5 is not, nor is 8-to-0 of 5 from a
        // 10-byte file, which copies 2. The overlap is judged on the count
        // shortened to the source's end: 0-to-12 of 20 from a 10-byte file
        // copies 10. From offset 0, lengths SSIZE_MAX and SIZE_MAX copy what
        // remains; a copy from past the source's end is 0 and moves nothing,
        // timestamps included; a copy into an offset past the destination's
        // end leaves a hole of zeroes. A copy moves the destination's mtime and ctime and
        // nothing else of it, and strips the set-ID bits exactly as a write by
        // the same caller does (uid 1000: 06755 to 0755, 06745 to 02745,
        // 02644 kept; root keeps every bit). A destination at offset
        // INT64_MAX is EFBIG on tmpfs for lengths 0, 1 and 5 from sources of 0,
        // 1 and 5 bytes, the source's offset unmoved
        // (`copy-file-range-max-offset.c`). One call moves a whole 3 MiB file;
        // `copy-file-range-cap.c` shows a call moving at most 0x7ffff000 bytes.
        // A device on either side is EINVAL, as it is not a regular file
        // (`devices-l2.c`, COPY_FILE_RANGE rows).
        match SimulatedUnixPlatform.flavour system.Machine.UnixPlatform with
        | SimulatedUnixFlavour.Darwin -> Error (CopyFileRangeRefusal.UnmodelledFlavour SimulatedUnixFlavour.Darwin)
        | SimulatedUnixFlavour.Linux ->

        let registry = UnixSystemState.fileDescriptors system

        match FileDescriptorRegistry.tryFind inFd registry, FileDescriptorRegistry.tryFindReached outFd registry with
        | None, _
        | _, None -> Ok (SyscallAnswer.Failed UnixError.EBADF, system)
        | Some source, Some destinationReached ->

        let destination = destinationReached.Description

        let failed (error : UnixError) = Ok (SyscallAnswer.Failed error, system)

        let isDirectory (description : OpenFileDescription) : bool =
            match description.Target with
            | OpenFileTarget.Directory _ -> true
            | OpenFileTarget.File _
            | OpenFileTarget.CharacterDevice _
            | OpenFileTarget.Fifo _
            | OpenFileTarget.Inotify _
            | OpenFileTarget.Pipe _
            | OpenFileTarget.Socket _
            | OpenFileTarget.Kqueue _
            | OpenFileTarget.Epoll _ -> false

        if flags <> 0 then
            failed UnixError.EINVAL
        elif isDirectory source || isDirectory destination then
            failed UnixError.EISDIR
        else

        match source.Target, destination.Target with
        | OpenFileTarget.File (sourceInode, sourceOffset), OpenFileTarget.File (destinationInode, destinationOffset) ->
            if
                not (FileAccessMode.permitsRead source.AccessMode)
                || not (FileAccessMode.permitsWrite destination.AccessMode)
            then
                failed UnixError.EBADF
            else

            match EmulatedMount.fileSystemType system.Machine.Mount with
            | EmulatedFileSystemType.Apfs
            | EmulatedFileSystemType.Nfs as fileSystem -> Error (CopyFileRangeRefusal.UnmeasuredFileSystem fileSystem)
            | EmulatedFileSystemType.Tmpfs ->

            // Either offset plus the length asked for passing 2^64 - 1 is
            // EOVERFLOW, judged before the length is shortened to the
            // source's end, and so before EFBIG, the overlap and the answer
            // 0 (`copy-file-range-overflow.c`, every offset pair and length
            // its GRID rows try, and its ORDER rows). The offsets are never
            // negative, so each sum is an unsigned one.
            let wraps (offset : int64) : bool =
                length > System.UInt64.MaxValue - uint64 offset

            if wraps sourceOffset || wraps destinationOffset then
                failed UnixError.EOVERFLOW
            // A destination already at tmpfs's largest file size, INT64_MAX,
            // takes nothing: EFBIG, ahead of the length and of the source's
            // end, so even a copy of nothing from an empty file is refused.
            elif destinationOffset = System.Int64.MaxValue then
                failed UnixError.EFBIG
            else

            let contents =
                match VirtualFileSystem.tryGetContent sourceInode system.Machine.FileSystem with
                | Some (InodeContent.RegularFile (contents, _)) -> contents
                | other ->
                    failwith
                        $"UnixReadWrite.copyFileRange: fd %d{inFd} is a file description naming inode %O{sourceInode}, which holds %A{other} rather than a regular file (this is a bug in this library)."

            let remaining =
                if sourceOffset >= FileContents.length contents then
                    0UL
                else
                    uint64 (FileContents.length contents - sourceOffset)

            let count = min length remaining

            // [sourceOffset, +count) against [destinationOffset, +count),
            // written so that nothing can overflow: the source's range ends
            // inside the file, while the destination's offset can be anything
            // up to INT64_MAX.
            let overlaps =
                sourceInode = destinationInode
                && count > 0UL
                && destinationOffset < sourceOffset + int64 count
                && destinationOffset > sourceOffset - int64 count

            if overlaps then
                failed UnixError.EINVAL
            elif count = 0UL then
                Ok (SyscallAnswer.Completed 0L, system)
            else

            let count = oneCallsWorth system.Machine.UnixPlatform count
            let bytes = FileContents.read sourceOffset count contents
            let now = UnixMachineState.realtime system.Scheduling system.Machine
            let rule = SimulatedUnixPlatform.setGroupIdOnWrite system.Machine.UnixPlatform

            match
                VirtualFileSystem.writeFile
                    destinationInode
                    destinationOffset
                    bytes
                    rule
                    system.Process.Credentials
                    now
                    system.Machine.FileSystem
            with
            | Error (FileWriteRefusal.WouldExceedMaxLength (offset, count)) ->
                Error (CopyFileRangeRefusal.ExceedsRepresentableLength (destinationInode, offset, count))
            | Ok mutation ->

            let through =
                ReachedDescription.through "UnixReadWrite.copyFileRange" destinationReached

            // The offsets are set on the committed system's descriptions,
            // which hold the records the commit queued.
            let committed =
                { system with
                    Machine = UnixMachineState.commitFileSystem (ChangeNotice.Written through) mutation system.Machine
                }

            let registry =
                UnixSystemState.fileDescriptors committed
                |> FileDescriptorRegistry.setOffset inFd (sourceOffset + int64 count)
                |> FileDescriptorRegistry.setOffset outFd (destinationOffset + int64 count)

            Ok (SyscallAnswer.Completed (int64 count), UnixSystemState.withFileDescriptors registry committed)
        | _ -> failed UnixError.EINVAL

    /// `copyFileRange`, with a refusal answered as the `Error` rather than raised.
    let internal tryCopyFileRange<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (inFd : int)
        (outFd : int)
        (length : uint64)
        (flags : int)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<SyscallAnswer * UnixSystem<'Thread, 'Handler, 'Address>, CopyFileRangeRefusal>
        =
        Entry.call
            "UnixReadWrite.copyFileRange"
            CallerRequirement.Running
            caller
            (Shape.result Shape.withSystem)
            (tryCopyFileRangeIn inFd outFd length flags)
            system

    /// <summary>
    /// `copy_file_range(inFd, NULL, outFd, NULL, length, flags)`: copy up to
    /// `length` bytes from `inFd`'s offset to `outFd`'s, inside the kernel,
    /// and advance both offsets by what moved.
    ///
    /// Only the form that copies at the descriptions' own offsets is
    /// expressible. `length` is the `size_t` the caller asked for; it is
    /// shortened to what remains of the source, and then to what one call
    /// moves (see `TransferCountLimit`). The answer is the count copied, 0 at
    /// the source's end.
    ///
    /// EBADF for a descriptor the process does not hold, then EINVAL for any
    /// `flags`, EISDIR if either names a directory, EINVAL if either is not a
    /// regular file, EBADF for a source not open for reading or a destination
    /// not open for writing, EOVERFLOW if either offset plus `length` passes
    /// 2^64 - 1 (even where the source holds nothing to copy), EFBIG for a
    /// destination at offset `INT64_MAX`, and EINVAL for a copy within one
    /// file whose two ranges overlap. A copy writes as `write(2)` does: the destination's
    /// modification and status-change times move and its set-ID bits are
    /// stripped as a write strips them. A copy of nothing changes nothing.
    /// </summary>
    /// <exception cref="T:System.PlatformNotSupportedException">This kernel is not Linux-flavoured, and only Linux has `copy_file_range`.</exception>
    let copyFileRange<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (inFd : int)
        (outFd : int)
        (length : uint64)
        (flags : int)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : SyscallAnswer * UnixSystem<'Thread, 'Handler, 'Address>
        =
        tryCopyFileRange caller inFd outFd length flags system
        |> Refusal.orRaise "UnixReadWrite.copyFileRange" CopyFileRangeRefusal.kind CopyFileRangeRefusal.describe

    /// The two ends of a Linux `sendfile` of `count` bytes from `offset`, or
    /// the error the descriptors, the offset or the count give it.
    let private linuxSendFileEnds<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (outFd : int)
        (inFd : int)
        (offset : int64)
        (count : int64)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<Result<SendFileEnds, UnixError>, SendFileRefusal>
        =
        // Measured on Linux 6.18.5 (`docs/probes/sendfile`, the G rows), over
        // every pair of descriptors there: the input is looked up, and its
        // access mode and then its seekability checked, then the offset and the
        // count, and only then the output.
        let registry = UnixSystemState.fileDescriptors system

        match FileDescriptorRegistry.tryFindWithId inFd registry with
        | None -> Ok (Error UnixError.EBADF)
        | Some (_, source) when not (FileAccessMode.permitsRead source.AccessMode) -> Ok (Error UnixError.EBADF)
        | Some (sourceId, source) ->

        match source.Target with
        | OpenFileTarget.Fifo (inode, _) -> ReservedFifo.fail "UnixReadWrite.sendfile" inode
        | OpenFileTarget.Pipe _
        | OpenFileTarget.Socket _
        | OpenFileTarget.Epoll _
        | OpenFileTarget.Kqueue _
        | OpenFileTarget.Inotify _ -> Ok (Error UnixError.ESPIPE)
        | OpenFileTarget.File (inode, _)
        | OpenFileTarget.Directory (inode, _)
        | OpenFileTarget.CharacterDevice (inode, _, _) ->

        if
            offset < 0L
            || count < 0L
            || positionCheck system.Machine.UnixPlatform offset (uint64 count) = PositionCheck.Overflows
        then
            Ok (Error UnixError.EINVAL)
        else

        match FileDescriptorRegistry.tryFindWithId outFd registry with
        | None -> Ok (Error UnixError.EBADF)
        | Some (_, output) when not (FileAccessMode.permitsWrite output.AccessMode) -> Ok (Error UnixError.EBADF)
        | Some (outputId, output) ->

        let reached (output : SendFileOutput) : Result<Result<SendFileEnds, UnixError>, SendFileRefusal> =
            Ok (
                Ok
                    {
                        Source = sourceId
                        Inode = inode
                        Output = output
                    }
            )

        match source.Target, output.Target with
        // `/dev/null` alone has nothing to send, which is EINVAL.
        | OpenFileTarget.CharacterDevice (_, device, _), _ when device <> CharacterDevice.Null && count <> 0L ->
            Error (SendFileRefusal.UnmodelledInput (inFd, device))
        | _, target ->

        match target with
        | OpenFileTarget.Epoll _ -> reached SendFileOutput.Epoll
        | OpenFileTarget.Socket socketId ->
            let socket = UnixMachineState.socket socketId system.Machine

            match socket.Kind, socket.Domain, socket.Phase with
            | SocketKind.Stream, (SocketDomain.Inet | SocketDomain.Inet6), (SocketPhase.Idle | SocketPhase.Listening _) ->
                reached (SendFileOutput.Unconnected socketId)
            | SocketKind.Stream, (SocketDomain.Inet | SocketDomain.Inet6), phase ->
                match SocketPhase.connectionEnd phase with
                | Some (connectionId, connectionEnd) ->
                    reached (
                        SendFileOutput.Connection (socketId, connectionId, connectionEnd, outputId, output.NonBlocking)
                    )
                | None -> Error (SendFileRefusal.UnmodelledSocket (socketId, socket.Domain, socket.Kind, socket.Phase))
            | _ -> Error (SendFileRefusal.UnmodelledSocket (socketId, socket.Domain, socket.Kind, socket.Phase))
        | OpenFileTarget.Pipe _
        | OpenFileTarget.Fifo _
        | OpenFileTarget.File _
        | OpenFileTarget.Directory _
        | OpenFileTarget.CharacterDevice _
        | OpenFileTarget.Kqueue _
        | OpenFileTarget.Inotify _ -> Error (SendFileRefusal.UnmodelledOutput outFd)

    /// The two ends of a Darwin `sendfile` from `offset`, or the error the
    /// descriptors, the socket's state or the offset give it.
    let private darwinSendFileEnds<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (outFd : int)
        (inFd : int)
        (offset : int64)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<Result<SendFileEnds, UnixError>, SendFileRefusal>
        =
        // Measured on Darwin 27.3.0 (`docs/probes/sendfile`, the G rows), over
        // every pair of descriptors there: the input is looked up, then what
        // names no vnode is ENOTSUP, then the access mode is checked, then what
        // is no regular file is ENOTSUP; then the output is looked up, and its
        // kind and its connection checked; and only then the offset.
        let registry = UnixSystemState.fileDescriptors system

        match FileDescriptorRegistry.tryFindWithId inFd registry with
        | None -> Ok (Error UnixError.EBADF)
        | Some (sourceId, source) ->

        let readable = FileAccessMode.permitsRead source.AccessMode

        match source.Target with
        | OpenFileTarget.Fifo (inode, _) -> ReservedFifo.fail "UnixReadWrite.sendfile" inode
        | OpenFileTarget.Pipe _
        | OpenFileTarget.Socket _
        | OpenFileTarget.Epoll _
        | OpenFileTarget.Kqueue _
        | OpenFileTarget.Inotify _ -> Ok (Error UnixError.ENOTSUP)
        | OpenFileTarget.Directory _
        | OpenFileTarget.CharacterDevice _ -> Ok (Error (if readable then UnixError.ENOTSUP else UnixError.EBADF))
        | OpenFileTarget.File _ when not readable -> Ok (Error UnixError.EBADF)
        | OpenFileTarget.File (inode, _) ->

        match FileDescriptorRegistry.tryFindWithId outFd registry with
        | None -> Ok (Error UnixError.EBADF)
        | Some (outputId, output) ->

        match output.Target with
        | OpenFileTarget.Pipe _
        | OpenFileTarget.Fifo _
        | OpenFileTarget.File _
        | OpenFileTarget.Directory _
        | OpenFileTarget.CharacterDevice _
        | OpenFileTarget.Epoll _
        | OpenFileTarget.Kqueue _
        | OpenFileTarget.Inotify _ -> Ok (Error UnixError.ENOTSOCK)
        | OpenFileTarget.Socket socketId ->

        let socket = UnixMachineState.socket socketId system.Machine

        let unmodelled =
            Error (SendFileRefusal.UnmodelledSocket (socketId, socket.Domain, socket.Kind, socket.Phase))

        match socket.Kind, socket.Domain with
        | SocketKind.Datagram, (SocketDomain.Inet | SocketDomain.Inet6) -> Ok (Error UnixError.EINVAL)
        | SocketKind.Datagram, SocketDomain.Unix
        | SocketKind.SeqPacket, _
        | SocketKind.Stream, SocketDomain.Unix -> unmodelled
        | SocketKind.Stream, (SocketDomain.Inet | SocketDomain.Inet6) ->

        match socket.Phase with
        | SocketPhase.Idle
        | SocketPhase.Listening _ -> Ok (Error UnixError.ENOTCONN)
        | phase ->

        match SocketPhase.connectionEnd phase with
        | None -> unmodelled
        | Some (connectionId, connectionEnd) ->

        let transfer = (UnixMachineState.connection connectionId system.Machine).Transfer

        // Measured (the C rows): ENOTCONN once a reset has arrived, or both
        // ends' FINs have, and the error a reset left stays pending.
        if
            TcpTransfer.hasBeenReset connectionEnd transfer
            || TcpTransfer.exchangeComplete transfer
        then
            Ok (Error UnixError.ENOTCONN)
        elif offset < 0L then
            Ok (Error UnixError.EINVAL)
        else
            Ok (
                Ok
                    {
                        Source = sourceId
                        Inode = inode
                        Output =
                            SendFileOutput.Connection (
                                socketId,
                                connectionId,
                                connectionEnd,
                                outputId,
                                output.NonBlocking
                            )
                    }
            )

    /// How many bytes a `sendfile` given the count `asked` sends of a file
    /// `length` bytes long, from `offset`. A Darwin count of 0 asks for every
    /// byte to the file's end, and a negative one for none; a Linux count is
    /// never negative here.
    let private sendFileCount (platform : SimulatedUnixPlatform) (asked : int64) (offset : int64) (length : int64) =
        let remaining = max 0L (length - offset)

        match SimulatedUnixPlatform.flavour platform with
        | SimulatedUnixFlavour.Linux -> min remaining (int64 (oneCallsWorth platform (uint64 asked)))
        | SimulatedUnixFlavour.Darwin ->
            if asked = 0L then
                remaining
            else
                max 0L (min remaining asked)

    /// The file a `sendfile` reads, which its descriptor named as a regular
    /// file.
    let private sendFileContents<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (inode : InodeNumber)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : FileContents
        =
        match (VirtualFileSystem.get "UnixReadWrite.sendfile" inode system.Machine.FileSystem).Content with
        | InodeContent.RegularFile (contents, _) -> contents
        | other ->
            failwith
                $"UnixReadWrite.sendfile: a description of a regular file names inode %O{inode}, which holds %A{other} (this is a bug in this library)."

    /// `system` after a `sendfile` has read `inode`.
    let private sendFileRead<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (inode : InodeNumber)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : ProcessView<'Thread, 'Handler, 'Address>
        =
        { system with
            Machine =
                UnixMachineState.afterRead
                    inode
                    (UnixMachineState.realtime system.Scheduling system.Machine)
                    system.Machine
        }

    /// A `sendfile` by `thread` to `connectionEnd` of `connectionId`, which
    /// `socketId` is, through the description `writer`: `send` holds what it
    /// has still to send. The connection takes what a `write(2)` of those bytes
    /// would have it take, and the call returns, or sleeps for the rest.
    ///
    /// `nonBlocking` is the description's as the call was made, and
    /// `returning` is applied to the system the call returns in, but not to one
    /// it sleeps in.
    let rec private sendFileOn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (socketId : SocketId)
        (connectionId : ConnectionId)
        (connectionEnd : ConnectionEnd)
        (writer : OpenFileDescriptionId)
        (inode : InodeNumber)
        (nonBlocking : bool)
        (returning : ProcessView<'Thread, 'Handler, 'Address> -> ProcessView<'Thread, 'Handler, 'Address>)
        (send : ParkedSendFile)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<WriteStep<SendFileAnswer, ProcessView<'Thread, 'Handler, 'Address>, 'Thread>, SendFileRefusal>
        =
        let flavour = SimulatedUnixPlatform.flavour system.Machine.UnixPlatform

        let withTransfer (transfer : TcpTransfer) : ProcessView<'Thread, 'Handler, 'Address> =
            { system with
                Machine =
                    UnixMachineState.withTransfer
                        system.Scheduling.NanosecondsSinceBoot
                        connectionId
                        transfer
                        system.Machine
            }

        // Measured (`docs/probes/sendfile`): a call that can go no further
        // having sent some answers their count under Linux, and the error with
        // their count beside it under Darwin.
        let endedBy (error : UnixError) (sent : int) : SendFileAnswer =
            match flavour with
            | SimulatedUnixFlavour.Linux when sent > 0 -> SendFileAnswer.Completed (int64 sent)
            | SimulatedUnixFlavour.Linux
            | SimulatedUnixFlavour.Darwin -> SendFileAnswer.Failed (error, int64 sent)

        let returns (answer : SendFileAnswer) (system : ProcessView<'Thread, 'Handler, 'Address>) =
            Ok (WriteStep.Returns (answer, returning system))

        let sleeps (send : ParkedSendFile) (system : ProcessView<'Thread, 'Handler, 'Address>) =
            if socketDrainedThrough writer system then
                // As a write that would sleep on a drained socket answers.
                returns (endedBy UnixError.EBADF send.Sent) system
            elif nonBlockingNow writer system then
                Error (SendFileRefusal.Socket (WriteRefusal.ConnectionBecameNonBlocking socketId))
            else

            // Asked at every sleep: a piece of the file sent after the option
            // changed has the new timeout under either flavour.
            let deadline = sleepDeadline _.SendTimeout socketId system

            match flavour, deadline with
            | SimulatedUnixFlavour.Linux, (SocketDeadline.At _ | SocketDeadline.BeyondClock) ->
                Error (SendFileRefusal.LinuxSendTimeout socketId)
            | SimulatedUnixFlavour.Linux, SocketDeadline.Never
            | SimulatedUnixFlavour.Darwin, _ ->
                let parked =
                    ParkedSyscall.SendFile
                        { send with
                            Deadline = deadline
                        }

                Ok (parkSending thread parked connectionId connectionEnd system)

        let transfer = (UnixMachineState.connection connectionId system.Machine).Transfer

        match connectionWriteStep connectionEnd nonBlocking (send.ToSend - send.Sent) transfer with
        | ConnectionWriteStep.Takes (taken, after)
        | ConnectionWriteStep.TakesThenSleeps (taken, after) ->
            let contents = sendFileContents inode system
            let now = FileContents.length contents

            let countNow =
                sendFileCount system.Machine.UnixPlatform send.Asked send.SourceOffset now

            if countNow <> int64 send.ToSend then
                Error (SendFileRefusal.SourceResized (inode, int64 send.ToSend, countNow))
            else

            let bytes = FileContents.read (send.SourceOffset + int64 send.Sent) taken contents

            let system =
                withTransfer after
                |> intoConnection connectionId connectionEnd bytes after
                |> sendFileRead inode

            let send =
                { send with
                    Sent = send.Sent + taken
                }

            if send.Sent = send.ToSend then
                returns (SendFileAnswer.Completed (int64 send.ToSend)) system
            elif returnsOnOwnReset connectionId connectionEnd system then
                // Linux's call sends its bytes in pieces, and the piece after
                // the one that reset the connection finds what that left: it
                // answers its count, having raised SIGPIPE and left no error
                // pending (measured, the R rows).
                sendFileOn thread socketId connectionId connectionEnd writer inode nonBlocking returning send system
            elif nonBlocking then
                returns (endedBy UnixError.EAGAIN send.Sent) system
            else
                sleeps send system
        | ConnectionWriteStep.Answered (WriteAnswer.Failed error, after) ->
            returns (endedBy error send.Sent) (withTransfer after)
        | ConnectionWriteStep.Answered (WriteAnswer.Completed _ as answer, _) ->
            failwith
                $"UnixReadWrite.sendfile: a write of %d{send.ToSend - send.Sent} bytes to socket %O{socketId} answers %A{answer} without taking them (this is a bug in this library)."
        | ConnectionWriteStep.Broken after ->
            let answer = endedBy UnixError.EPIPE send.Sent

            match flavour with
            // Measured (the C and A rows): no signal, and the error a reset
            // left stays pending.
            | SimulatedUnixFlavour.Darwin -> returns answer (sendFileRead inode (withTransfer after))
            | SimulatedUnixFlavour.Linux ->
                broken answer thread (BrokenWriteTarget.Connection socketId) (returning (withTransfer after))
                |> Result.mapError SendFileRefusal.Socket
        | ConnectionWriteStep.Sleeps after -> sleeps send (withTransfer after)

    /// A `sendfile`'s last step, as the call answers it, of a call that had
    /// sent `sent` bytes when it was last asleep.
    let private sendFileFate<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (sent : int)
        (step : WriteStep<SendFileAnswer, ProcessView<'Thread, 'Handler, 'Address>, 'Thread>)
        : ViewFate<SendFileOutcome<'Thread>, ProcessView<'Thread, 'Handler, 'Address>>
        =
        match step with
        | WriteStep.Returns (answer, system) -> ViewFate.Continues (SendFileOutcome.Returns answer, system)
        | WriteStep.ReturnsRaising (answer, signal, system) ->
            ViewFate.Continues (SendFileOutcome.ReturnsRaising (answer, signal), system)
        | WriteStep.ProcessEnded (ended, dead) -> ViewFate.ProcessEnded (ended, dead)
        | WriteStep.WouldBlock (condition, system) -> ViewFate.Continues (SendFileOutcome.WouldBlock condition, system)
        | WriteStep.Interrupted system -> ViewFate.Continues (SendFileOutcome.Interrupted (int64 sent), system)

    /// `trySendFile` once `Entry` has admitted its caller.
    let private trySendFileIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (outFd : int)
        (inFd : int)
        (offset : int64)
        (count : int64)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<ViewFate<SendFileOutcome<'Thread>, ProcessView<'Thread, 'Handler, 'Address>>, SendFileRefusal>
        =
        let platform = system.Machine.UnixPlatform
        let flavour = SimulatedUnixPlatform.flavour platform

        let ends =
            match flavour with
            | SimulatedUnixFlavour.Linux -> linuxSendFileEnds outFd inFd offset count system
            | SimulatedUnixFlavour.Darwin -> darwinSendFileEnds outFd inFd offset system

        match ends with
        | Error refusal -> Error refusal
        | Ok (Error error) ->
            Ok (ViewFate.Continues (SendFileOutcome.Returns (SendFileAnswer.Failed (error, 0L)), system))
        | Ok (Ok ends) ->

        // Measured (the T rows): past its checks, a Linux call moves its
        // input's access time whatever it answers.
        let system =
            match flavour with
            | SimulatedUnixFlavour.Linux -> sendFileRead ends.Inode system
            | SimulatedUnixFlavour.Darwin -> system

        let returns (answer : SendFileAnswer) =
            Ok (ViewFate.Continues (SendFileOutcome.Returns answer, system))

        // Measured (the F rows): a non-blocking Darwin call to a socket with no
        // room at all answers so before it looks at the file, even where it has
        // no byte to send.
        let answeredBySocket =
            match flavour, ends.Output with
            | SimulatedUnixFlavour.Darwin, SendFileOutput.Connection (_, connectionId, connectionEnd, _, true) ->
                let transfer = (UnixMachineState.connection connectionId system.Machine).Transfer

                if not (TcpTransfer.sendFull connectionEnd transfer) then
                    None
                elif TcpTransfer.sendShut connectionEnd transfer then
                    Some UnixError.EPIPE
                else
                    Some UnixError.EAGAIN
            | _ -> None

        match answeredBySocket with
        | Some error -> returns (SendFileAnswer.Failed (error, 0L))
        | None ->

        // `None` for what is no regular file, which only Linux gets here.
        let toSend =
            match (VirtualFileSystem.get "UnixReadWrite.sendfile" ends.Inode system.Machine.FileSystem).Content with
            | InodeContent.RegularFile (contents, _) ->
                Some (sendFileCount platform count offset (FileContents.length contents))
            | InodeContent.Directory _
            | InodeContent.CharacterDevice _
            | InodeContent.Symlink _
            | InodeContent.Socket _
            | InodeContent.Fifo _ -> None

        match toSend with
        | None when count = 0L -> returns (SendFileAnswer.Completed 0L)
        | None -> returns (SendFileAnswer.Failed (UnixError.EINVAL, 0L))
        | Some 0L -> returns (SendFileAnswer.Completed 0L)
        | Some toSend when toSend > int64 System.Int32.MaxValue -> Error (SendFileRefusal.TooLong toSend)
        | Some toSend ->

        match ends.Output with
        | SendFileOutput.Epoll -> returns (SendFileAnswer.Failed (UnixError.EINVAL, 0L))
        | SendFileOutput.Unconnected socketId ->
            broken (SendFileAnswer.Failed (UnixError.EPIPE, 0L)) thread (BrokenWriteTarget.Socket socketId) system
            |> Result.mapError SendFileRefusal.Socket
            |> Result.map (sendFileFate 0)
        | SendFileOutput.Connection (socketId, connectionId, connectionEnd, writer, nonBlocking) ->
            // Measured (the T, F and A rows): a Darwin call with a byte to send
            // moves the time even where it goes to sleep having sent none, but
            // not where it answers EAGAIN having sent none.
            let system =
                if nonBlocking then
                    system
                else
                    sendFileRead ends.Inode system

            sendFileOn
                thread
                socketId
                connectionId
                connectionEnd
                writer
                ends.Inode
                nonBlocking
                id
                {
                    Output = SleepTarget.Waiting (writer, outFd)
                    Source = ends.Source
                    SourceDescriptor = inFd
                    SourceOffset = offset
                    Asked = count
                    ToSend = int toSend
                    Sent = 0
                    Deadline = SocketDeadline.Never
                }
                system
            |> Result.map (sendFileFate 0)

    /// `sendfile`, with a refusal answered as the `Error` rather than raised.
    let internal trySendFile<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (outFd : int)
        (inFd : int)
        (offset : int64)
        (count : int64)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<ProcessFate<SendFileOutcome<'Thread>, 'Thread, 'Handler, 'Address>, SendFileRefusal>
        =
        Entry.call
            "UnixReadWrite.sendfile"
            CallerRequirement.Running
            caller
            (Shape.result Shape.fate)
            (trySendFileIn (Caller.thread caller) outFd inFd offset count)
            system

    /// `sendfile(2)`: send up to `count` bytes of the file `inFd` names, from
    /// `offset`, to the TCP socket `outFd` names, without passing them through
    /// the caller's memory. The file's own offset is neither read nor moved.
    ///
    /// Under Linux this is `sendfile(outFd, inFd, &offset, count)`, whose
    /// pointer is not null: `count` is the `size_t` given, as a signed number,
    /// and a call that succeeds adds the count it answers to the caller's
    /// `offset`, which the client stores. Under Darwin it is
    /// `sendfile(inFd, outFd, offset, &count, NULL, 0)`: `count` is what the
    /// caller's cell held, 0 asking for every byte to the file's end, and
    /// whatever the call returns, or before it restarts, the client stores the
    /// `sent` of its answer there.
    ///
    /// The call sends no more than the file holds past `offset`, and none at or
    /// past its end. How many bytes a nearly full socket takes varies on a real
    /// kernel of either flavour: here it is as many as a `write(2)` of the same
    /// bytes takes. A non-blocking call with room for only some answers their
    /// count under Linux, and `EAGAIN` with their count under Darwin; a blocking
    /// one takes what fits and sleeps for the rest, holding both files open. A
    /// non-blocking Darwin call to a socket with no room at all answers `EAGAIN`,
    /// or `EPIPE` if its send side is shut, even with no byte to send.
    ///
    /// The connection takes each byte as the file holds it at that instant, so a
    /// later write to the file changes nothing already sent. (A real Linux's
    /// socket keeps the file's own pages, so its peer can see such a write: a
    /// caller must leave the bytes alone until the peer has read them.)
    ///
    /// A connection that can take no more answers `EPIPE`, raising `SIGPIPE`
    /// under Linux only, or a reset's `ECONNRESET` under Linux; and a Linux call
    /// that had sent some answers their count instead, though it takes the error
    /// or raises the signal all the same.
    ///
    /// The socket's `SO_SNDTIMEO` bounds each sleep of a Darwin call, which then
    /// fails with `EAGAIN`, its count beside it.
    ///
    /// Fails with `UnmodelledException` for an output that is no TCP socket, but
    /// for those either flavour's descriptor checks turn away, for a Linux
    /// call for the bytes of a device other than `/dev/null`, and for a Linux
    /// call that would sleep on a socket with an `SO_SNDTIMEO`.
    let sendfile<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (outFd : int)
        (inFd : int)
        (offset : int64)
        (count : int64)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : ProcessFate<SendFileOutcome<'Thread>, 'Thread, 'Handler, 'Address>
        =
        trySendFile caller outFd inFd offset count system
        |> Refusal.orRaise "UnixReadWrite.sendfile" SendFileRefusal.kind SendFileRefusal.describe

    /// `tryFinishSendFileIn` without letting go of what the park holds.
    let private finishSendFileHolding<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (send : ParkedSendFile)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<WriteStep<SendFileAnswer, ProcessView<'Thread, 'Handler, 'Address>, 'Thread>, SendFileRefusal>
        =
        let interruption (refusal : SyscallInterruptionRefusal) : SendFileRefusal =
            SendFileRefusal.Socket (WriteRefusal.Interruption refusal)

        match send.Output with
        | SleepTarget.EndedByClose _ ->
            Ok (
                WriteStep.Returns (
                    SendFileAnswer.Failed (UnixError.EBADF, int64 send.Sent),
                    UnixParkState.unpark thread system
                )
            )
        | SleepTarget.Waiting (writer, _) ->

        let socketId, connectionId, connectionEnd =
            parkedConnection "finishSendFile" thread writer system

        let inode =
            match (OpenFileTable.get "UnixReadWrite.finishSendFile" send.Source system.Machine.OpenFiles).Target with
            | OpenFileTarget.File (inode, _) -> inode
            | target ->
                failwith
                    $"UnixReadWrite.finishSendFile: thread %O{thread} sends from open file description %O{send.Source}, which names %A{target} rather than a file (this is a bug in the caller that recorded the park)."

        let returning = UnixParkState.unpark thread

        let resumed () =
            sendFileOn thread socketId connectionId connectionEnd writer inode false returning send system

        let interrupted (interruption : Interruption) =
            Ok (WriteStep.Interrupted (OwedReturns.interrupt thread interruption (returning system)))

        // Only a Darwin call has a deadline (measured,
        // `docs/probes/socket-timeout` sections W and T, and
        // `docs/probes/first-wake`, the sendfile-timed rows): EAGAIN, with the
        // count it has sent beside it.
        match wokenByDeadline thread send.Deadline system with
        | Error refusal -> Error (interruption refusal)
        | Ok true ->
            Ok (WriteStep.Returns (SendFileAnswer.Failed (UnixError.EAGAIN, int64 send.Sent), returning system))
        | Ok false ->

        let transfer = (UnixMachineState.connection connectionId system.Machine).Transfer

        let cannotSend =
            TcpTransfer.hasBeenReset connectionEnd transfer
            || TcpTransfer.sendShut connectionEnd transfer

        // Measured on Linux 6.18.5 and Darwin 27.3.0 (`docs/probes/first-wake`,
        // the sendfile rows), a call given room, reset or shut down, and
        // signalled, in either order, before it ran again. A signal ended every
        // Darwin call. It ended a Linux call that had sent some with their
        // count, which took none of the room and left a reset's error pending,
        // raising no SIGPIPE; and one that had sent none, but for a reset's or a
        // shutdown's error, which came first.
        match SyscallInterruption.interrupts thread system with
        | Error refusal -> Error (interruption refusal)
        | Ok signalled ->

        match SimulatedUnixPlatform.flavour system.Machine.UnixPlatform with
        | SimulatedUnixFlavour.Linux when signalled && send.Sent > 0 ->
            Ok (WriteStep.Returns (SendFileAnswer.Completed (int64 send.Sent), returning system))
        | SimulatedUnixFlavour.Linux when signalled && cannotSend -> resumed ()
        | SimulatedUnixFlavour.Linux
        | SimulatedUnixFlavour.Darwin ->

        // A signal that woke the call and has gone since is refused, whatever
        // else has happened, as what a real call then does is unmeasured.
        match SyscallInterruption.ofPark thread system with
        | Error refusal -> Error (interruption refusal)
        | Ok (Some found) -> interrupted found
        | Ok None -> resumed ()

    /// `tryFinishSendFile` once `Entry` has admitted its caller.
    let internal tryFinishSendFileIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<ViewFate<SendFileOutcome<'Thread>, ProcessView<'Thread, 'Handler, 'Address>>, SendFileRefusal>
        =
        let send =
            match UnixThreadTable.parkedFor thread system.Threads with
            | Some (ParkedSyscall.SendFile send) -> send
            | parked ->
                invalidOp
                    $"UnixReadWrite.finishSendFile: the thread is asleep in %A{parked}, not in a sendfile (this is a bug in the caller)."

        ObjectLifetime.finishReleasingParkWith
            "UnixReadWrite.finishSendFile"
            thread
            returnedInWrite
            (finishSendFileHolding thread send)
            system
        |> Result.map (sendFileFate send.Sent)

    /// `finishSendFile`, with a refusal answered as the `Error` rather than
    /// raised.
    let internal tryFinishSendFile<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<ProcessFate<SendFileOutcome<'Thread>, 'Thread, 'Handler, 'Address>, SendFileRefusal>
        =
        Entry.call
            "UnixReadWrite.finishSendFile"
            CallerRequirement.Woken
            caller
            (Shape.result Shape.fate)
            (tryFinishSendFileIn (Caller.thread caller))
            system

    /// The `sendfile` `caller` is asleep in, woken: it sends what the socket now
    /// has room for, and returns, or sleeps again for the rest.
    ///
    /// A reset, or the shutdown of the socket's send side, ends it as `sendfile`
    /// describes. A signal ends a Linux call that has sent some with their
    /// count, and any other with `SendFileOutcome.Interrupted`. A Darwin close of
    /// the descriptor it was made through ends it with `EBADF`. A Darwin call that
    /// its deadline alone woke (`ParkedSendFile.Deadline`) fails with `EAGAIN`,
    /// its count beside it, whatever has come since; one that something else
    /// woke is as one with no timeout, and if it sleeps again has a new deadline
    /// from the socket's `SO_SNDTIMEO` as it then is.
    ///
    /// Fails with `UnmodelledException` if the file's length has changed how
    /// many bytes the call sends since it was made; if one wake found both a
    /// Darwin call's deadline and something else for it, since Darwin answers
    /// whichever came first; and if a Linux call would sleep again on a socket
    /// given an `SO_SNDTIMEO` since it was made (see `sendfile`).
    ///
    /// `caller` must be parked in a `sendfile`, and woken (`UnixWait.wake`);
    /// this fails with `InvalidOperationException` for any other call.
    let finishSendFile<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : ProcessFate<SendFileOutcome<'Thread>, 'Thread, 'Handler, 'Address>
        =
        tryFinishSendFile caller system
        |> Refusal.orRaise "UnixReadWrite.finishSendFile" SendFileRefusal.kind SendFileRefusal.describe
