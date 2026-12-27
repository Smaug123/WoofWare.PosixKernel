namespace WoofWare.PosixKernel

open System.Collections.Immutable

/// An argument that the process's call reads from the process's memory, as a
/// `Syscall` case holds it. The client reads that memory before it builds the
/// case, and gives either what it found there or, where it found nothing to
/// read, the reason, with the same meanings as `UserBuffer`'s cases.
[<RequireQualifiedAccess>]
type CopiedArgument<'Address, 'T> =
    /// The pointer names real storage, `address` is the client's name for it
    /// (as `UserBuffer.Mapped` holds it), and `contents` is what it held.
    ///
    /// For a buffer of bytes, `contents` starts at the pointer the process
    /// passed, never partway into the buffer, and holds at least as many bytes
    /// as the call copies. The whole `count` of a `write` or `send`, or the
    /// whole declared length of a `sockaddr` or a socket option, is always
    /// enough, but a call may copy far less than that, and reading that much
    /// may touch memory that the process's call never reads; a client that
    /// cannot read that far uses the call's own function, whose paused call
    /// names exactly the bytes it copies (`copyRange`). This library ignores
    /// any bytes past those it copies. Contents that end before the bytes the
    /// call copies make `UnixSystem.step` throw `InvalidOperationException`.
    | Readable of address : 'Address * contents : 'T
    /// As `UserBuffer.Unmapped`: an address naming no storage. A NULL pointer
    /// is `Unmapped 0UL`.
    | Unmapped of address : uint64
    /// As `UserBuffer.Opaque`: real memory whose contents the client cannot
    /// produce.
    | Opaque
    /// As `UserBuffer.Addressless`: not an address at all.
    | Addressless

/// Making a call that copies in from the caller's memory with what that memory
/// held already to hand, as `UnixSystem.step` makes it.
[<RequireQualifiedAccess>]
module internal CopiedArgument =

    /// The `UserBuffer` a call's own function takes for `argument`: where the
    /// caller's memory is, without what it held.
    let userBuffer<'Address, 'T> (argument : CopiedArgument<'Address, 'T>) : UserBuffer<'Address> =
        match argument with
        | CopiedArgument.Readable (address, _) -> UserBuffer.Mapped address
        | CopiedArgument.Unmapped address -> UserBuffer.Unmapped address
        | CopiedArgument.Opaque -> UserBuffer.Opaque
        | CopiedArgument.Addressless -> UserBuffer.Addressless

    /// The bytes of `contents` that `range` names. Fails with
    /// `InvalidOperationException` if `contents` is the default
    /// `ImmutableArray` or ends before `range` does: `operation` names the
    /// function the client called.
    let slice (operation : string) (range : CopyRange) (contents : ImmutableArray<byte>) : ImmutableArray<byte> =
        if contents.IsDefault then
            invalidOp
                $"%s{operation}: the buffer's contents are the default ImmutableArray, whose underlying array is null. That is not an empty buffer; pass ImmutableArray<byte>.Empty."

        if int64 range.FirstByte + int64 range.ByteCount > int64 contents.Length then
            invalidOp
                $"%s{operation}: the call copies %d{range.ByteCount} bytes, starting %d{range.FirstByte} bytes into the caller's buffer, but the buffer's contents (CopiedArgument.Readable) hold only %d{contents.Length}. A readable buffer holds every byte the call copies (this is a bug in the caller)."

        ImmutableArray.Create (contents, range.FirstByte, range.ByteCount)

    /// `call` made with the `UserBuffer` `argument` is, and, if it stops at
    /// its copy, `resume` of what `read` takes of the contents for the paused
    /// call. A call stops at its copy only from storage it was told is
    /// readable, so one that stops for any other argument is a bug in this
    /// library.
    let private through<'T, 'Copied, 'Paused, 'Answer, 'Refusal, 'Address>
        (operation : string)
        (read : 'Paused -> 'T -> 'Copied)
        (resume : 'Copied -> 'Paused -> Result<'Answer, 'Refusal>)
        (argument : CopiedArgument<'Address, 'T>)
        (call : UserBuffer<'Address> -> Result<CallProgress<'Paused, 'Answer>, 'Refusal>)
        : Result<'Answer, 'Refusal>
        =
        call (userBuffer argument)
        |> CallProgress.resumeWith (fun paused ->
            match argument with
            | CopiedArgument.Readable (_, contents) -> resume (read paused contents) paused
            | CopiedArgument.Unmapped _
            | CopiedArgument.Opaque
            | CopiedArgument.Addressless ->
                failwith
                    $"%s{operation}: the call stopped to copy from the caller's memory, which it was given as %A{userBuffer argument} rather than as readable storage (this is a bug in this library)."
        )

    /// A call that copies bytes in from the buffer `argument`: `call` made
    /// with the `UserBuffer` `argument` is, and, if it stops at its copy,
    /// `resume` of the bytes of the contents the paused call's `copyRange`
    /// names.
    ///
    /// Fails with `InvalidOperationException` if the contents end before that
    /// range does: `operation` names the function the client called.
    let copyBytes<'Paused, 'Answer, 'Refusal, 'Address>
        (operation : string)
        (copyRange : 'Paused -> CopyRange)
        (resume : ImmutableArray<byte> -> 'Paused -> Result<'Answer, 'Refusal>)
        (argument : CopiedArgument<'Address, ImmutableArray<byte>>)
        (call : UserBuffer<'Address> -> Result<CallProgress<'Paused, 'Answer>, 'Refusal>)
        : Result<'Answer, 'Refusal>
        =
        through operation (fun paused contents -> slice operation (copyRange paused) contents) resume argument call

    /// A call that reads one value in from the cell `argument`, such as
    /// `getsockopt`'s `socklen_t`: `call` made with the `UserBuffer` `argument`
    /// is, and, if it stops at the read, `resume` of the value the cell held.
    let copyValue<'T, 'Paused, 'Answer, 'Refusal, 'Address>
        (operation : string)
        (resume : 'T -> 'Paused -> Result<'Answer, 'Refusal>)
        (argument : CopiedArgument<'Address, 'T>)
        (call : UserBuffer<'Address> -> Result<CallProgress<'Paused, 'Answer>, 'Refusal>)
        : Result<'Answer, 'Refusal>
        =
        through operation (fun _ value -> value) resume argument call

/// The arguments of a `nanosleep(2)`: what `Syscall.Nanosleep` holds.
///
/// Its representation is internal, so a later version may change what it
/// holds without breaking a client; a client builds none. Nothing in this
/// version makes one: see `Syscall.Nanosleep`.
[<NoComparison>]
type NanosleepArguments =
    // What it holds is the design of the sleep (`docs/design/nanosleep-options.md`).
    internal | NanosleepArguments

/// The arguments of a `clock_nanosleep(2)`: what `Syscall.ClockNanosleep`
/// holds.
///
/// Its representation is internal, so a later version may change what it
/// holds without breaking a client; a client builds none. Nothing in this
/// version makes one: see `Syscall.ClockNanosleep`.
[<NoComparison>]
type ClockNanosleepArguments =
    // What it holds is the design of the sleep (`docs/design/nanosleep-options.md`).
    internal | ClockNanosleepArguments

/// The arguments of a `select(2)`: what `Syscall.Select` holds.
///
/// Its representation is internal, so a later version may change what it
/// holds without breaking a client; a client builds none. Nothing in this
/// version makes one: see `Syscall.Select`. `UnixSelect.select` makes Darwin's
/// call.
[<NoComparison>]
type SelectArguments =
    // What it holds is the design of the select (`docs/design/select-park-options.md`).
    internal | SelectArguments

/// The arguments of a `pselect(2)`: what `Syscall.PSelect` holds.
///
/// Its representation is internal, so a later version may change what it
/// holds without breaking a client; a client builds none. Nothing in this
/// version makes one: see `Syscall.PSelect`.
[<NoComparison>]
type PSelectArguments =
    // What it holds is the design of the select (`docs/design/select-park-options.md`).
    internal | PSelectArguments

/// The arguments of a `sigwait(3)`: what `Syscall.SigWait` holds.
///
/// Its representation is internal, so a later version may change what it
/// holds without breaking a client; a client builds none. Nothing in this
/// version makes one: see `Syscall.SigWait`.
[<NoComparison>]
type SigWaitArguments =
    // What it holds is the design of the signal wait (`docs/design/sigwait-options.md`).
    internal | SigWaitArguments

/// The arguments of a `sigwaitinfo(2)`: what `Syscall.SigWaitInfo` holds.
///
/// Its representation is internal, so a later version may change what it
/// holds without breaking a client; a client builds none. Nothing in this
/// version makes one: see `Syscall.SigWaitInfo`.
[<NoComparison>]
type SigWaitInfoArguments =
    // What it holds is the design of the signal wait (`docs/design/sigwait-options.md`).
    internal | SigWaitInfoArguments

/// The arguments of a `sigtimedwait(2)`: what `Syscall.SigTimedWait` holds.
///
/// Its representation is internal, so a later version may change what it
/// holds without breaking a client; a client builds none. Nothing in this
/// version makes one: see `Syscall.SigTimedWait`.
[<NoComparison>]
type SigTimedWaitArguments =
    // What it holds is the design of the signal wait (`docs/design/sigwait-options.md`).
    internal | SigTimedWaitArguments

/// The arguments of a `recvmsg(2)`: what `Syscall.RecvMsg` holds.
///
/// Its representation is internal, so a later version may change what it
/// holds without breaking a client; a client builds none. Nothing in this
/// version makes one: see `Syscall.RecvMsg`.
[<NoComparison>]
type RecvMsgArguments =
    // What it holds is the design of the datagram data path
    // (`docs/design/datagram-park-options.md`).
    internal | RecvMsgArguments

/// A `struct iovec` a `sendmsg(2)`, `writev(2)`, `pwritev(2)` or `connectx(2)` takes
/// bytes from, with the bytes its storage held: what `SentMessage.SentVectors`,
/// `Syscall.WriteV`, `Syscall.PWriteV` and `Syscall.Connectx` hold.
[<NoComparison>]
type SentVector<'Address> =
    {
        /// `iov_base`, and the bytes there: of real storage, at least
        /// `SentLength` of them, or as many as the call copies.
        SentBase : CopiedArgument<'Address, ImmutableArray<byte>>
        /// `iov_len`, a `size_t`.
        SentLength : uint64
    }

/// A `struct msghdr` a `sendmsg(2)` sends, with what the storage each of its
/// pointers names held: what `Syscall.SendMsg` holds. Each count is as
/// `MessageHeader` holds it, the raw bits of the flavour's field.
[<NoComparison>]
type SentMessage<'Address> =
    {
        /// `msg_name`, and the bytes of the name there. A NULL one is
        /// `CopiedArgument.Unmapped 0UL`.
        SentName : CopiedArgument<'Address, ImmutableArray<byte>>
        /// `msg_namelen`, a `socklen_t`.
        SentNameLength : uint32
        /// `msg_iov`, and the iovecs there: of real storage, at least as many
        /// as the call copies, which is `SentVectorCount` where it copies any.
        SentVectors : CopiedArgument<'Address, ImmutableArray<SentVector<'Address>>>
        /// `msg_iovlen`, as `MessageHeader.MessageVectorCount` holds it.
        SentVectorCount : uint64
        /// `msg_control`, and the bytes there. A NULL one is
        /// `CopiedArgument.Unmapped 0UL`.
        SentControl : CopiedArgument<'Address, ImmutableArray<byte>>
        /// `msg_controllen`, as `MessageHeader.MessageControlLength` holds it.
        SentControlLength : uint64
    }

[<RequireQualifiedAccess>]
module internal SentMessage =
    /// The header `message` is, as `UnixReadWrite.sendmsgWithHeader` takes
    /// it: where each pointer goes, without what it held.
    let header (message : SentMessage<'Address>) : MessageHeader<'Address> =
        {
            MessageName = CopiedArgument.userBuffer message.SentName
            MessageNameLength = message.SentNameLength
            MessageVectors = CopiedArgument.userBuffer message.SentVectors
            MessageVectorCount = message.SentVectorCount
            MessageControl = CopiedArgument.userBuffer message.SentControl
            MessageControlLength = message.SentControlLength
        }

    /// The first `count` iovecs of `vectors`, a readable iovec array's contents,
    /// each made what a resuming function takes by `ofContents`. Fails with
    /// `InvalidOperationException` if `vectors` is the default `ImmutableArray`
    /// or holds fewer: `operation` names the function the client called.
    let private firstVectors
        (operation : string)
        (ofContents : 'Held -> IoVector<'Address>)
        (count : int)
        (vectors : ImmutableArray<'Held>)
        : ImmutableArray<IoVector<'Address>>
        =
        if vectors.IsDefault then
            invalidOp
                $"%s{operation}: the iovec array's contents (CopiedArgument.Readable) are the default ImmutableArray, whose underlying array is null. That is not an empty iovec array; pass ImmutableArray.Empty (this is a bug in the caller)."

        if vectors.Length < count then
            invalidOp
                $"%s{operation}: the call copies %d{count} iovecs, but the iovec array's contents (CopiedArgument.Readable) hold only %d{vectors.Length}. A readable iovec array holds every iovec the call copies (this is a bug in the caller)."

        vectors |> Seq.take count |> Seq.map ofContents |> ImmutableArray.CreateRange

    /// The first `count` iovecs of the array a `preadv` was given, as
    /// `UnixReadWrite.preadvWithVectors` takes them. Fails as `vectors` does.
    let filledVectors
        (operation : string)
        (count : int)
        (vectors : ImmutableArray<IoVector<'Address>>)
        : ImmutableArray<IoVector<'Address>>
        =
        firstVectors operation id count vectors

    /// The first `count` iovecs of the array a `sendmsg` or `pwritev` was given,
    /// as `UnixReadWrite.sendmsgWithVectors` and `pwritevWithVectors` take them.
    /// Fails with `InvalidOperationException` if `vectors` is the default
    /// `ImmutableArray` or holds fewer: `operation` names the function the client
    /// called.
    let vectors
        (operation : string)
        (count : int)
        (vectors : ImmutableArray<SentVector<'Address>>)
        : ImmutableArray<IoVector<'Address>>
        =
        vectors
        |> firstVectors
            operation
            (fun vector ->
                {
                    VectorBase = CopiedArgument.userBuffer vector.SentBase
                    VectorLength = vector.SentLength
                }
            )
            count

    /// The bytes each of `ranges` names of the iovec of `vectors` in the same
    /// place, as `UnixReadWrite.sendmsgWithBytes`, `writevWithBytes` and
    /// `pwritevWithBytes` take them; or the storage of the first iovec that has bytes to copy but is not given as readable.
    /// Fails with `InvalidOperationException` if `vectors` is the default
    /// `ImmutableArray` or holds fewer iovecs than `ranges` names, or an iovec's contents end before its range does:
    /// `operation` names the function the client called.
    let bytesOf
        (operation : string)
        (ranges : ImmutableArray<CopyRange>)
        (vectors : ImmutableArray<SentVector<'Address>>)
        : Result<ImmutableArray<ImmutableArray<byte>>, CopiedArgument<'Address, ImmutableArray<byte>>>
        =
        if vectors.IsDefault then
            invalidOp
                $"%s{operation}: the iovec array's contents (CopiedArgument.Readable) are the default ImmutableArray, whose underlying array is null. That is not an empty iovec array; pass ImmutableArray<SentVector<_>>.Empty (this is a bug in the caller)."

        if vectors.Length < ranges.Length then
            invalidOp
                $"%s{operation}: the call copies from %d{ranges.Length} iovecs, but the iovec array's contents (CopiedArgument.Readable) hold only %d{vectors.Length}. A readable iovec array holds every iovec the call copies (this is a bug in the caller)."

        let rec sliced (index : int) (taken : ImmutableArray<byte> list) =
            if index = ranges.Length then
                Ok (ImmutableArray.CreateRange (List.rev taken))
            else

            let range = ranges.[index]

            if range.ByteCount = 0 then
                sliced (index + 1) (ImmutableArray.Empty :: taken)
            else

            match vectors.[index].SentBase with
            | CopiedArgument.Readable (_, contents) ->
                sliced (index + 1) (CopiedArgument.slice operation range contents :: taken)
            | unreadable -> Error unreadable

        sliced 0 []

/// A call that a thread makes, as a value. There is one case for each call,
/// named after it and holding its arguments, for a client that wants to log,
/// replay or generate calls through a single function. `UnixSystem.step`
/// takes a case, makes the call through this library's function for it, and
/// answers the `SteppedCall` case of the same name.
///
/// Each argument has the form that this library's function for the call takes.
/// The arguments come in the order of the call's C prototype, which is not
/// always the function's order. An argument is raw where the kernel validates
/// it, in the flavour's own numbering, and classified where only the client
/// can classify it.
///
/// An argument that the call reads from the process's memory holds what the
/// client found there, so that `step` never stops partway to ask for it: a
/// pathname is its bytes (`PathArgumentBytes`), and a buffer of bytes, a
/// `sockaddr` or a length cell is a `CopiedArgument`. A buffer that the call
/// writes to stays a `UserBuffer`, because what the call writes is in its
/// answer, and the client stores it (see "What every client does" in the
/// README).
///
/// A call that sleeps is finished later by `UnixWait.finish`, from what its
/// park holds, without the `Syscall` again. A woken call that copies from the
/// process's memory names the storage it copies from by the address it was
/// given, and `finish` stops it there (`PausedWrite`, `ConnectionWriteCopy`,
/// `PausedRecvFrom`).
///
/// `Nanosleep`, `ClockNanosleep`, `Select`, `PSelect`, `SigWait`,
/// `SigWaitInfo`, `SigTimedWait` and `RecvMsg` are reserved: this kernel does not model those calls yet, their
/// arguments' types have internal representations, and nothing in this
/// version makes one.
[<RequireQualifiedAccess ; NoComparison>]
type Syscall<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality> =
    /// `dup(2)`, as `UnixDescriptor.dup` makes it.
    | Dup of fd : int
    /// `dup2(2)`, as `UnixDescriptor.dup2` makes it.
    | Dup2 of oldFd : int * newFd : int
    /// `dup3(2)`, as `UnixDescriptor.dup3` makes it. `flags` is raw, in
    /// Linux's numbering.
    | Dup3 of oldFd : int * newFd : int * flags : int
    /// `fcntl(2)`, as `UnixDescriptor.fcntl` makes it. `command` and
    /// `argument` are raw, in the flavour's `fcntl.h` numbering.
    | Fcntl of fd : int * command : int * argument : int
    /// `lseek(2)`, as `UnixDescriptor.lseek` makes it.
    | LSeek of fd : int * offset : int64 * whence : int
    /// `flock(2)`, as `UnixDescriptor.flock` makes it. `operation` is raw:
    /// which combinations of LOCK_SH/LOCK_EX/LOCK_UN/LOCK_NB are legal, and
    /// what an illegal one earns, is behaviour this kernel models and models
    /// per flavour.
    | FLock of fd : int * operation : int
    /// `ftruncate(2)`, as `UnixDescriptor.ftruncate` makes it.
    | FTruncate of fd : int * length : int64
    /// `posix_fadvise(3)`, as `UnixDescriptor.posixFadvise` makes it.
    | PosixFAdvise of fd : int * offset : int64 * length : int64 * advice : int
    /// `close(2)`, as `UnixDescriptor.close` makes it.
    | Close of fd : int
    /// `ioctl(fd, FIONREAD, destination)`, as `UnixDescriptor.bytesAvailable`
    /// makes it.
    | BytesAvailable of fd : int * destination : UserBuffer<'Address>
    /// `ioctl(destination, FICLONE, source)`, as `UnixDescriptor.fileClone`
    /// makes it.
    | FileClone of destination : int * source : int
    /// `tcgetattr(3)`, as `UnixDescriptor.terminalAttributes` makes it.
    | TerminalAttributes of fd : int
    /// `geteuid(2)`, as `UnixCredentials.geteuid` makes it.
    | GetEffectiveUserId
    /// `getegid(2)`, as `UnixCredentials.getegid` makes it.
    | GetEffectiveGroupId
    /// `getgroups(2)`, as `UnixCredentials.getgroups` makes it.
    | GetGroups of size : int * destination : UserBuffer<'Address>
    /// `stat(2)` or `lstat(2)`, as `UnixPathResolution.stat` makes it:
    /// `policy` says which.
    | Stat of policy : SymlinkPolicy * path : PathArgumentBytes * destination : UserBuffer<'Address>
    /// `fstat(2)`, as `UnixPathResolution.fstat` makes it.
    | FStat of fd : int * destination : UserBuffer<'Address>
    /// `fstatat(2)`, as `UnixPathResolution.fstatat` makes it.
    | FStatAt of dirfd : int * path : PathArgumentBytes * destination : UserBuffer<'Address> * flags : int
    /// `chmod(2)`, as `UnixPathResolution.chmod` makes it.
    | ChMod of path : PathArgumentBytes * mode : int
    /// `fchmod(2)`, as `UnixPathResolution.fchmod` makes it. `mode` is raw.
    | FChMod of fd : int * mode : int
    /// `fchmodat(2)`, as `UnixPathResolution.fchmodat` makes it. `dirfd`,
    /// `mode` and `flags` are raw: each flavour numbers `AT_FDCWD` and the
    /// flags its own way, and which bits of `mode` the inode gets is behaviour
    /// this kernel models.
    | FChModAt of dirfd : int * path : PathArgumentBytes * mode : int * flags : int
    /// `chown(2)`, as `UnixPathResolution.chown` makes it. `None` is
    /// `(uid_t)-1` or `(gid_t)-1`: leave that ID as it is.
    | ChOwn of path : PathArgumentBytes * user : UserId option * group : GroupId option
    /// `lchown(2)`, as `UnixPathResolution.lchown` makes it, with `None` as
    /// for `ChOwn`.
    | LChOwn of path : PathArgumentBytes * user : UserId option * group : GroupId option
    /// `fchown(2)`, as `UnixPathResolution.fchown` makes it, with `None` as
    /// for `ChOwn`.
    | FChOwn of fd : int * user : UserId option * group : GroupId option
    /// `fchownat(2)`, as `UnixPathResolution.fchownat` makes it, with `None`
    /// as for `ChOwn`. `dirfd` and `flags` are raw.
    | FChOwnAt of dirfd : int * path : PathArgumentBytes * user : UserId option * group : GroupId option * flags : int
    /// `utimensat(2)`, as `UnixPathResolution.utimensat` makes it. `dirfd` and
    /// `flags` are raw, and `times` holds the fields the caller stored, which
    /// each flavour reads its own way. A null `path` means something of its
    /// own on Linux: `futimens(3)` is, on Linux, this with `fd` as `dirfd`, a
    /// null `path` and no flags.
    | UTimensAt of dirfd : int * path : NullablePathArgument * times : TimesArgument * flags : int
    /// `statfs(2)`, as `UnixPathResolution.statfs` makes it.
    | StatFs of path : PathArgumentBytes * destination : UserBuffer<'Address>
    /// `fstatfs(2)`, as `UnixPathResolution.fstatfs` makes it.
    | FStatFs of fd : int * destination : UserBuffer<'Address>
    /// `getcwd(3)`, as `UnixPathResolution.getcwd` makes it.
    | GetCwd of destination : UserBuffer<'Address> * capacity : uint64
    /// `chdir(2)`, as `UnixPathResolution.chdir` makes it.
    | ChDir of path : PathArgumentBytes
    /// `access(2)`, as `UnixPathResolution.access` makes it, then
    /// `UnixPathResolution.accessWithPath` of `path`.
    | Access of path : PathArgumentBytes * mode : int
    /// `faccessat(2)`, as `UnixPathResolution.faccessat` makes it, then
    /// `UnixPathResolution.accessWithPath` of `path`. `dirfd`, `mode` and
    /// `flags` are raw: each flavour numbers `AT_FDCWD` and the flags its own
    /// way, and which bits of `mode` are rejected is behaviour this kernel
    /// models per flavour.
    | FAccessAt of dirfd : int * path : PathArgumentBytes * mode : int * flags : int
    /// `open(2)`, as `UnixNamespace.openPath` makes it.
    | Open of path : PathArgumentBytes * flags : int * mode : int
    /// `openat(2)`, as `UnixNamespace.openat` makes it.
    | OpenAt of dirfd : int * path : PathArgumentBytes * flags : int * mode : int
    /// `readlink(2)`, as `UnixNamespace.readlink` makes it.
    | ReadLink of path : PathArgumentBytes * destination : UserBuffer<'Address> * capacity : int
    /// `readlinkat(2)`, as `UnixNamespace.readlinkat` makes it.
    | ReadLinkAt of dirfd : int * path : PathArgumentBytes * destination : UserBuffer<'Address> * capacity : int
    /// One entry of `getdents(2)` or `getdirentries(2)`, as
    /// `UnixNamespace.readDirectoryEntry` makes it.
    | ReadDirectoryEntry of fd : int
    /// `mkdir(2)`, as `UnixNamespace.mkdir` makes it.
    | MkDir of path : PathArgumentBytes * mode : int
    /// `mkdirat(2)`, as `UnixNamespace.mkdirat` makes it. `dirfd` and `mode`
    /// are raw: how `mode` combines with the umask and with the parent's
    /// set-group-ID bit is behaviour this kernel models, and models per
    /// flavour.
    | MkDirAt of dirfd : int * path : PathArgumentBytes * mode : int
    /// `mknod(2)`, as `UnixNamespace.mknod` makes it.
    | MkNod of path : PathArgumentBytes * mode : int * dev : uint32
    /// `mknodat(2)`, as `UnixNamespace.mknodat` makes it.
    | MkNodAt of dirfd : int * path : PathArgumentBytes * mode : int * dev : uint32
    /// `unlink(2)`, as `UnixNamespace.unlink` makes it.
    | Unlink of path : PathArgumentBytes
    /// `rmdir(2)`, as `UnixNamespace.rmdir` makes it.
    | RmDir of path : PathArgumentBytes
    /// `unlinkat(2)`, as `UnixNamespace.unlinkat` makes it. `dirfd` and
    /// `flags` are raw: each flavour numbers `AT_FDCWD` and `AT_REMOVEDIR` its
    /// own way, and which other bits it rejects is behaviour this kernel
    /// models per flavour.
    | UnlinkAt of dirfd : int * path : PathArgumentBytes * flags : int
    /// `rename(2)`, as `UnixNamespace.rename` makes it, then
    /// `UnixNamespace.renameWithDestination` of `destination`.
    | Rename of source : PathArgumentBytes * destination : PathArgumentBytes
    /// `renameat(2)`, as `UnixNamespace.renameat` makes it, then
    /// `UnixNamespace.renameWithDestination` of `newpath`.
    | RenameAt of olddirfd : int * oldpath : PathArgumentBytes * newdirfd : int * newpath : PathArgumentBytes
    /// Darwin's `clonefile(2)`, as `UnixNamespace.cloneFile` makes it, then
    /// `UnixNamespace.cloneFileWithSource` of `source` and
    /// `UnixNamespace.cloneFileWithDestination` of `destination`. `flags` is
    /// raw.
    | CloneFile of source : PathArgumentBytes * destination : PathArgumentBytes * flags : int
    /// `symlink(2)`, as `UnixNamespace.symlink` makes it, then
    /// `UnixNamespace.symlinkWithPath` of `path`.
    | Symlink of target : PathArgumentBytes * path : PathArgumentBytes
    /// `symlinkat(2)`, as `UnixNamespace.symlinkat` makes it, then
    /// `UnixNamespace.symlinkWithPath` of `path`. `dirfd` is raw.
    | SymlinkAt of target : PathArgumentBytes * dirfd : int * path : PathArgumentBytes
    /// `link(2)`, as `UnixNamespace.link` makes it, then
    /// `UnixNamespace.linkWithDestination` of `newpath`.
    | Link of oldpath : PathArgumentBytes * newpath : PathArgumentBytes
    /// `linkat(2)`, as `UnixNamespace.linkat` makes it, then
    /// `UnixNamespace.linkWithDestination` of `newpath`. `olddirfd`,
    /// `newdirfd` and `flags` are raw.
    | LinkAt of
        olddirfd : int *
        oldpath : PathArgumentBytes *
        newdirfd : int *
        newpath : PathArgumentBytes *
        flags : int
    /// `read(2)`, as `UnixReadWrite.read` makes it.
    | Read of fd : int * buffer : UserBuffer<'Address> * count : uint64
    /// `recv(2)`, as `UnixReadWrite.recv` makes it.
    | Recv of fd : int * buffer : UserBuffer<'Address> * count : uint64 * flags : int
    /// `recvfrom(2)`, as `UnixReadWrite.recvfrom` makes it, then
    /// `UnixReadWrite.recvfromWithLength` of `sourceLength`, the `socklen_t`
    /// in the length cell, if the call reads the cell. A NULL `source` is
    /// `UserBuffer.Unmapped 0UL`, and a NULL `sourceLength` is
    /// `CopiedArgument.Unmapped 0UL`.
    ///
    /// The client reads `sourceLength` before it makes the case, but a Linux
    /// call reads the cell only after it has put the datagram's bytes in
    /// `buffer`. So a Linux call whose length cell lies inside `buffer` cannot
    /// be made correctly through this case by `UnixSystem.step`. The client
    /// makes it through `UnixReadWrite.recvfrom` instead. Whenever that call
    /// answers `CallProgress.NeedsCopyIn`, as `UnixWait.finish` may once it
    /// has slept, the client stores `PausedRecvFrom.received`, then reads the
    /// cell, and passes its value to `UnixReadWrite.recvfromWithLength`.
    /// `UnixWait.finish` takes no `Syscall`, so a call that slept is finished
    /// correctly however it was made.
    | RecvFrom of
        fd : int *
        buffer : UserBuffer<'Address> *
        count : uint64 *
        flags : int *
        source : UserBuffer<'Address> *
        sourceLength : CopiedArgument<'Address, uint32>
    /// `recvmsg(2)`. Reserved: see `RecvMsgArguments`.
    | RecvMsg of arguments : RecvMsgArguments
    /// `pread(2)`, as `UnixReadWrite.pread` makes it.
    | PRead of fd : int * buffer : UserBuffer<'Address> * count : uint64 * offset : int64
    /// `write(2)`, as `UnixReadWrite.write` makes it, then
    /// `UnixReadWrite.writeWithBytes` of the bytes of `buffer` it copies.
    | Write of fd : int * buffer : CopiedArgument<'Address, ImmutableArray<byte>> * count : uint64
    /// `send(2)`, as `UnixReadWrite.send` makes it, then
    /// `UnixReadWrite.sendWithBytes` of the bytes of `buffer` it copies.
    | Send of fd : int * buffer : CopiedArgument<'Address, ImmutableArray<byte>> * count : uint64 * flags : int
    /// `sendto(2)`, as `UnixReadWrite.sendto` makes it, then
    /// `UnixReadWrite.sendtoWithAddress` of the bytes of `destination` it
    /// copies and `UnixReadWrite.sendWithBytes` of the bytes of `buffer`. A
    /// NULL `destination` is `CopiedArgument.Unmapped 0UL`.
    | SendTo of
        fd : int *
        buffer : CopiedArgument<'Address, ImmutableArray<byte>> *
        count : uint64 *
        flags : int *
        destination : CopiedArgument<'Address, ImmutableArray<byte>> *
        declaredLength : uint32
    /// `sendmsg(2)`, as `UnixReadWrite.sendmsg` makes it, then each of
    /// `UnixReadWrite.sendmsgWithHeader`, `sendmsgWithName`,
    /// `sendmsgWithVectors` and `sendmsgWithBytes` of what `message` says the
    /// caller's memory held, where the call copies it. A NULL `message` is
    /// `CopiedArgument.Unmapped 0UL`.
    | SendMsg of fd : int * message : CopiedArgument<'Address, SentMessage<'Address>> * flags : int
    /// `pwrite(2)`, as `UnixReadWrite.pwrite` makes it, then
    /// `UnixReadWrite.pwriteWithBytes` of the bytes of `buffer` it copies.
    | PWrite of fd : int * buffer : CopiedArgument<'Address, ImmutableArray<byte>> * count : uint64 * offset : int64
    /// `copy_file_range(2)` at both descriptions' own offsets, as
    /// `UnixReadWrite.copyFileRange` makes it. `length` is the `size_t` asked
    /// for and `flags` is raw, since any flag is refused.
    | CopyFileRange of inFd : int * outFd : int * length : uint64 * flags : int
    /// `pipe2(2)`, and `pipe(2)` as `pipe2` with no flags, as
    /// `UnixPipe.pipe2` makes it.
    | Pipe2 of destination : UserBuffer<'Address> * flags : int
    /// `socket(2)`, as `UnixSocket.socket` makes it.
    | Socket of domain : int * socketType : int * protocol : int
    /// `bind(2)`, as `UnixSocket.bind` makes it, then
    /// `UnixSocket.bindWithAddress` of the bytes of `address` it copies.
    | Bind of fd : int * address : CopiedArgument<'Address, ImmutableArray<byte>> * declaredLength : uint32
    /// `connect(2)`, as `UnixConnection.connect` makes it, then
    /// `UnixConnection.connectWithAddress` of the bytes of `address` it
    /// copies.
    | Connect of fd : int * address : CopiedArgument<'Address, ImmutableArray<byte>> * declaredLength : uint32
    /// `listen(2)`, as `UnixSocket.listen` makes it.
    | Listen of fd : int * backlog : int
    /// `accept(2)`, as `UnixConnection.accept` makes it.
    | Accept of fd : int * destination : UserBuffer<'Address> * declaredLength : uint32 option * flags : int
    /// `shutdown(2)`, as `UnixConnection.shutdown` makes it.
    | Shutdown of fd : int * how : int
    /// `getsockname(2)`, as `UnixSocket.getsockname` makes it.
    | GetSockName of fd : int * destination : UserBuffer<'Address> * declaredLength : uint32
    /// `getpeername(2)`, as `UnixSocket.getpeername` makes it.
    | GetPeerName of fd : int * destination : UserBuffer<'Address> * declaredLength : uint32
    /// `setsockopt(2)`, as `UnixSocket.setsockopt` makes it, then
    /// `UnixSocket.setsockoptWithValue` of the bytes of `value` it copies.
    | SetSockOpt of
        fd : int *
        level : int *
        optionName : int *
        value : CopiedArgument<'Address, ImmutableArray<byte>> *
        optionLength : uint32
    /// `getsockopt(2)`, as `UnixSocket.getsockopt` makes it, then
    /// `UnixSocket.getsockoptWithLength` of the `socklen_t` the length cell
    /// holds.
    | GetSockOpt of
        fd : int *
        level : int *
        optionName : int *
        value : UserBuffer<'Address> *
        length : CopiedArgument<'Address, uint32>
    /// `poll(2)`, as `UnixPoll.poll` makes it, then `UnixPoll.pollWithEntries`
    /// of the first `nfds` entries the array holds.
    | Poll of fds : CopiedArgument<'Address, PollEntry list> * nfds : uint32 * milliseconds : int
    /// `select(2)`. Reserved: see `SelectArguments`. `UnixSelect.select` makes
    /// Darwin's call.
    | Select of arguments : SelectArguments
    /// `pselect(2)`. Reserved: see `PSelectArguments`.
    | PSelect of arguments : PSelectArguments
    /// `epoll_create1(2)`, as `UnixPoll.epollCreate1` makes it.
    | EpollCreate1 of flags : int
    /// `epoll_ctl(2)`, as `UnixPoll.epollCtl` makes it.
    | EpollCtl of epfd : int * op : int * fd : int * event : EpollEventArgument
    /// `epoll_wait(2)`, as `UnixPoll.epollWait` makes it.
    | EpollWait of epfd : int * buffer : UserBuffer<'Address> * maxEvents : int * milliseconds : int
    /// Darwin's `kqueue(2)`, as `UnixKqueue.kqueue` makes it.
    | Kqueue
    /// Darwin's `kevent(2)`, as `UnixKqueue.kevent` makes it.
    | Kevent of
        kq : int *
        changes : Kevent list *
        nchanges : int *
        eventlist : UserBuffer<'Address> *
        nevents : int *
        timeout : TimespecArgument
    /// `inotify_init1(2)`, as `UnixInotify.inotifyInit1` makes it. `flags` is
    /// raw, in Linux's numbering.
    | InotifyInit1 of flags : int
    /// `inotify_add_watch(2)`, as `UnixInotify.inotifyAddWatch` makes it, then
    /// `UnixInotify.inotifyAddWatchWithPath` of `path`.
    | InotifyAddWatch of fd : int * path : PathArgumentBytes * mask : uint32
    /// `inotify_rm_watch(2)` of the watch descriptor `wd`, as
    /// `UnixInotify.inotifyRmWatch` makes it.
    | InotifyRmWatch of fd : int * wd : int
    /// `kill(2)`, as `UnixSignal.kill` makes it.
    | Kill of pid : int * signo : int
    /// `pthread_kill(3)` and `raise(3)`, as `UnixSignal.pthreadKill` makes it.
    | PthreadKill of target : 'Thread * signo : int
    /// `sigaction(3)`, as `UnixSignal.sigaction` makes it.
    | SigAction of signo : int * newAction : SignalDisposition<'Handler> option
    /// `sigaction(2)`, Linux's `rt_sigaction`, as
    /// `UnixSignal.sigactionSyscall` makes it.
    | SigActionSyscall of signo : int * newAction : SignalDisposition<'Handler> option
    /// `pthread_sigmask(3)`, as `UnixSignal.pthreadSigmask` makes it.
    | PthreadSigMask of how : int * set : SignalMask option
    /// `sigprocmask(3)` on Linux and `sigprocmask(2)` on Darwin, as
    /// `UnixSignal.sigprocmask` makes it.
    | SigProcMask of how : int * set : SignalMask option
    /// Linux's `rt_sigprocmask(2)`, as `UnixSignal.rtSigprocmask` makes it.
    | RtSigProcMask of how : int * set : SignalMask option * sigsetSize : uint64
    /// `sigpending(2)`, as `UnixSignal.sigpending` makes it.
    | SigPending
    /// `sigsuspend(2)`, as `UnixSignal.sigsuspend` makes it.
    | SigSuspend of mask : SignalMask
    /// Linux's `rt_sigsuspend(2)`, as `UnixSignal.rtSigsuspend` makes it.
    | RtSigSuspend of mask : SignalMask * sigsetSize : uint64
    /// `pause(2)`, as `UnixSignal.pause` makes it.
    | Pause
    /// `sigreturn(2)`, as `UnixSignal.sigreturn` makes it.
    | SigReturn of frame : HandlerFrameId
    /// `sigwait(3)`. Reserved: see `SigWaitArguments`.
    | SigWait of arguments : SigWaitArguments
    /// `sigwaitinfo(2)`. Reserved: see `SigWaitInfoArguments`.
    | SigWaitInfo of arguments : SigWaitInfoArguments
    /// `sigtimedwait(2)`. Reserved: see `SigTimedWaitArguments`.
    | SigTimedWait of arguments : SigTimedWaitArguments
    /// `clock_gettime(2)`, as `UnixClock.clockGettime` makes it.
    | ClockGetTime of clockId : int
    /// `gettimeofday(2)`, as `UnixClock.gettimeofday` makes it.
    | GetTimeOfDay
    /// `nanosleep(2)`. Reserved: see `NanosleepArguments`.
    | Nanosleep of arguments : NanosleepArguments
    /// `clock_nanosleep(2)`. Reserved: see `ClockNanosleepArguments`.
    | ClockNanosleep of arguments : ClockNanosleepArguments
    /// Linux's `getrandom(2)`, as `UnixEntropy.getRandom` makes it.
    | GetRandom of buffer : UserBuffer<'Address> * count : uint64 * flags : uint32
    /// Darwin's `getentropy(2)`, as `UnixEntropy.getEntropy` makes it.
    | GetEntropy of buffer : UserBuffer<'Address> * length : uint64
    /// `getpid(2)`, as `UnixSystem.processId` makes it.
    | GetProcessId
    /// `umask(2)`, as `UnixSystem.umask` makes it. `mask` is raw: which of its
    /// bits the process keeps is behaviour this kernel models, and models per
    /// flavour.
    | UMask of mask : int
    /// `getresuid(2)`, as `UnixCredentials.getresuid` makes it.
    | GetResUid of real : UserBuffer<'Address> * effective : UserBuffer<'Address> * saved : UserBuffer<'Address>
    /// `getresgid(2)`, as `UnixCredentials.getresgid` makes it.
    | GetResGid of real : UserBuffer<'Address> * effective : UserBuffer<'Address> * saved : UserBuffer<'Address>
    /// `setresuid(3)`, as `UnixCredentials.setresuid` makes it. `None` is
    /// `(uid_t)-1`: leave that ID as it is.
    | SetResUid of real : UserId option * effective : UserId option * saved : UserId option
    /// `setresgid(3)`, as `UnixCredentials.setresgid` makes it. `None` is
    /// `(gid_t)-1`: leave that ID as it is.
    | SetResGid of real : GroupId option * effective : GroupId option * saved : GroupId option
    /// `setgroups(3)` of a list of `size` groups, whose words are as the caller
    /// read them, as `UnixCredentials.setgroups` makes it.
    | SetGroups of size : int * words : GroupListWords
    /// `clone(2)` with `CLONE_THREAD`, as `pthread_create(3)` makes it and
    /// `UnixThreadLifecycle.spawn` makes it here.
    | Spawn of child : 'Thread * cpu : CpuId
    /// Linux's thread `exit(2)`, as `pthread_exit(3)` makes it and
    /// `UnixThreadLifecycle.exitThread` makes it here.
    | ExitThread of status : int
    /// `exit_group(2)`, as `exit(3)` and `_exit(2)` make it and
    /// `UnixThreadLifecycle.exitGroup` makes it here.
    | ExitGroup of status : int
    /// Linux's `getcpu(2)`, as `UnixScheduling.getcpu` makes it.
    | GetCpu
    /// Linux's `futex(2)` on the word at `address`, as `UnixFutex.futex` makes
    /// it, with `word` what the caller's memory at `address` held as the call
    /// was made, and `val3` the call's sixth argument. A wake reads neither
    /// `word` nor `timeout`, and a plain wait or wake does not read `val3`.
    | Futex of
        address : uint64 *
        op : int *
        value : int *
        word : CopiedArgument<'Address, uint32> *
        timeout : TimespecArgument *
        val3 : uint32
    /// `gethostname(3)` into a buffer of `capacity` bytes, as
    /// `UnixHostName.getHostName` makes it.
    | GetHostName of destination : UserBuffer<'Address> * capacity : uint64
    /// Darwin's `futimens(3)`, as `UnixPathResolution.futimens` makes it.
    /// `times` holds the fields the caller stored. On Linux `futimens` is a
    /// `UTimensAt`.
    | FUTimens of fd : int * times : TimesArgument
    /// Darwin's `lchflags(2)`, as `UnixPathResolution.lchflags` makes it.
    /// `flags` is raw.
    | LChFlags of path : PathArgumentBytes * flags : uint32
    /// Darwin's `fchflags(2)`, as `UnixPathResolution.fchflags` makes it.
    /// `flags` is raw.
    | FChFlags of fd : int * flags : uint32
    /// `preadv(2)`, as `UnixReadWrite.preadv` makes it, then
    /// `UnixReadWrite.preadvWithVectors` of the iovecs it copies: of real
    /// storage, at least as many as the call copies, which is `count` where it
    /// copies any.
    | PReadV of
        fd : int *
        vectors : CopiedArgument<'Address, ImmutableArray<IoVector<'Address>>> *
        count : int *
        offset : int64
    /// `pwritev(2)`, as `UnixReadWrite.pwritev` makes it, then
    /// `UnixReadWrite.pwritevWithVectors` of the iovecs it copies, and
    /// `UnixReadWrite.pwritevWithBytes` of their bytes: of real storage, at
    /// least as many iovecs as the call copies, which is `count` where it copies
    /// any.
    | PWriteV of
        fd : int *
        vectors : CopiedArgument<'Address, ImmutableArray<SentVector<'Address>>> *
        count : int *
        offset : int64
    /// Darwin's `proc_pidfdinfo(PROC_PIDFDSOCKETINFO)`, as
    /// `UnixSocket.procPidFdSocketInfo` makes it.
    | ProcPidFdSocketInfo of fd : int
    /// `seteuid(3)`, as `UnixCredentials.seteuid` makes it. `effective` is raw:
    /// what `(uid_t)-1` does is behaviour this kernel models per flavour.
    | SetEUid of effective : uint32
    /// `fsync(2)`.
    | FSync of fd : int
    /// `fcntl(2)` with `F_SETLK`.
    | SetRecordLock of fd : int * lock : RecordLockPointer
    /// Linux's `fallocate(2)`.
    | FAllocate of fd : int * mode : int * offset : int64 * length : int64
    /// Darwin's `fcntl(2)` with `F_PREALLOCATE`, as
    /// `UnixDescriptor.preallocate` makes it.
    | Preallocate of fd : int * length : int64
    /// `sendfile(2)`, as `UnixReadWrite.sendfile` makes it, in the order of
    /// Linux's prototype. `count` is Linux's `size_t`, as a signed number, or
    /// what a Darwin caller's count cell held.
    | SendFile of outFd : int * inFd : int * offset : int64 * count : int64
    /// `readv(2)`, as `UnixReadWrite.readv` makes it, then
    /// `UnixReadWrite.readvWithVectors` of the iovecs it copies: of real
    /// storage, at least as many as the call copies, which is `count` where it
    /// copies any.
    | ReadV of fd : int * vectors : CopiedArgument<'Address, ImmutableArray<IoVector<'Address>>> * count : int
    /// `writev(2)`, as `UnixReadWrite.writev` makes it, then
    /// `UnixReadWrite.writevWithVectors` of the iovecs it copies, and
    /// `UnixReadWrite.writevWithBytes` of their bytes: of real storage, at least
    /// as many iovecs as the call copies, which is `count` where it copies any.
    | WriteV of fd : int * vectors : CopiedArgument<'Address, ImmutableArray<SentVector<'Address>>> * count : int
    /// `ioctl(fd, SIOCATMARK, destination)`, as `UnixDescriptor.outOfBandMark`
    /// makes it.
    | OutOfBandMark of fd : int * destination : UserBuffer<'Address>
    /// Darwin's `connectx(2)`, as `UnixConnectx.connectx` makes it, then
    /// `UnixConnectx.connectxWithArguments` of the bytes of `address` and the iovecs
    /// it copies, and `UnixConnectx.connectxWithBytes` of the iovecs' bytes. A NULL
    /// iovec array is `CopiedArgument.Unmapped 0UL`.
    | Connectx of
        fd : int *
        address : CopiedArgument<'Address, ImmutableArray<byte>> *
        addressLength : uint32 *
        flags : uint32 *
        vectors : CopiedArgument<'Address, ImmutableArray<SentVector<'Address>>> *
        vectorCount : uint32 *
        length : UserBuffer<'Address>

/// What `UnixSystem.step` answers for a `Syscall.Nanosleep`: what
/// `SteppedCall.Nanosleep` holds.
///
/// Its representation is internal, so a later version may change what it
/// holds without breaking a client; a client builds none. Nothing in this
/// version makes one: see `Syscall.Nanosleep`.
[<NoEquality ; NoComparison>]
type SteppedNanosleep<'Thread, 'Handler, 'Address
    when 'Thread : comparison and 'Handler : equality and 'Address : equality> =
    // What it holds is the design of the sleep (`docs/design/nanosleep-options.md`).
    internal | SteppedNanosleep

/// What `UnixSystem.step` answers for a `Syscall.ClockNanosleep`: what
/// `SteppedCall.ClockNanosleep` holds.
///
/// Its representation is internal, so a later version may change what it
/// holds without breaking a client; a client builds none. Nothing in this
/// version makes one: see `Syscall.ClockNanosleep`.
[<NoEquality ; NoComparison>]
type SteppedClockNanosleep<'Thread, 'Handler, 'Address
    when 'Thread : comparison and 'Handler : equality and 'Address : equality> =
    // What it holds is the design of the sleep (`docs/design/nanosleep-options.md`).
    internal | SteppedClockNanosleep

/// What `UnixSystem.step` answers for a `Syscall.Select`: what
/// `SteppedCall.Select` holds.
///
/// Its representation is internal, so a later version may change what it
/// holds without breaking a client; a client builds none. Nothing in this
/// version makes one: see `Syscall.Select`.
[<NoEquality ; NoComparison>]
type SteppedSelect<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
    =
    // What it holds is the design of the select (`docs/design/select-park-options.md`).
    internal | SteppedSelect

/// What `UnixSystem.step` answers for a `Syscall.PSelect`: what
/// `SteppedCall.PSelect` holds.
///
/// Its representation is internal, so a later version may change what it
/// holds without breaking a client; a client builds none. Nothing in this
/// version makes one: see `Syscall.PSelect`.
[<NoEquality ; NoComparison>]
type SteppedPSelect<'Thread, 'Handler, 'Address
    when 'Thread : comparison and 'Handler : equality and 'Address : equality> =
    // What it holds is the design of the select (`docs/design/select-park-options.md`).
    internal | SteppedPSelect

/// What `UnixSystem.step` answers for a `Syscall.SigWait`: what
/// `SteppedCall.SigWait` holds.
///
/// Its representation is internal, so a later version may change what it
/// holds without breaking a client; a client builds none. Nothing in this
/// version makes one: see `Syscall.SigWait`.
[<NoEquality ; NoComparison>]
type SteppedSigWait<'Thread, 'Handler, 'Address
    when 'Thread : comparison and 'Handler : equality and 'Address : equality> =
    // What it holds is the design of the signal wait (`docs/design/sigwait-options.md`).
    internal | SteppedSigWait

/// What `UnixSystem.step` answers for a `Syscall.SigWaitInfo`: what
/// `SteppedCall.SigWaitInfo` holds.
///
/// Its representation is internal, so a later version may change what it
/// holds without breaking a client; a client builds none. Nothing in this
/// version makes one: see `Syscall.SigWaitInfo`.
[<NoEquality ; NoComparison>]
type SteppedSigWaitInfo<'Thread, 'Handler, 'Address
    when 'Thread : comparison and 'Handler : equality and 'Address : equality> =
    // What it holds is the design of the signal wait (`docs/design/sigwait-options.md`).
    internal | SteppedSigWaitInfo

/// What `UnixSystem.step` answers for a `Syscall.SigTimedWait`: what
/// `SteppedCall.SigTimedWait` holds.
///
/// Its representation is internal, so a later version may change what it
/// holds without breaking a client; a client builds none. Nothing in this
/// version makes one: see `Syscall.SigTimedWait`.
[<NoEquality ; NoComparison>]
type SteppedSigTimedWait<'Thread, 'Handler, 'Address
    when 'Thread : comparison and 'Handler : equality and 'Address : equality> =
    // What it holds is the design of the signal wait (`docs/design/sigwait-options.md`).
    internal | SteppedSigTimedWait

/// What `UnixSystem.step` answers for a `Syscall.RecvMsg`: what
/// `SteppedCall.RecvMsg` holds.
///
/// Its representation is internal, so a later version may change what it
/// holds without breaking a client; a client builds none. Nothing in this
/// version makes one: see `Syscall.RecvMsg`.
[<NoEquality ; NoComparison>]
type SteppedRecvMsg<'Thread, 'Handler, 'Address
    when 'Thread : comparison and 'Handler : equality and 'Address : equality> =
    // What it holds is the design of the datagram data path
    // (`docs/design/datagram-park-options.md`).
    internal | SteppedRecvMsg

/// What `UnixSystem.step` answered. There is one case for each case of
/// `Syscall`, with the same name and in the same order, and each holds exactly
/// what this library's function for the call answers. Where that function
/// stops partway to copy from the process's memory, the case holds what its
/// resumption answers, given what the `Syscall` case holds, because `step`
/// never stops partway.
///
/// A case holds a system wherever the function answers one. Where the call
/// cannot change anything (`GetEffectiveUserId`, `FStat`), the function
/// answers no system, and the system is still the one in which the call was
/// made. Like the functions' answers, a case may say that the calling thread
/// is asleep in the call, or that a signal interrupted the call
/// (`SyscallOutcome.Interrupted`). The client finishes a sleeping call with
/// `UnixWait.finish` once `UnixWait.wake` has woken its thread, and after an
/// interrupted call, the return to user mode says how the call ends (see
/// "What every client does" in the README).
///
/// The cases of the reserved calls hold types whose representations are
/// internal, and nothing in this version makes one.
[<RequireQualifiedAccess>]
[<NoEquality ; NoComparison>]
type SteppedCall<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
    =
    /// What `UnixDescriptor.dup` answers.
    | Dup of answer : DescriptorAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixDescriptor.dup2` answers.
    | Dup2 of answer : DescriptorAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixDescriptor.dup3` answers.
    | Dup3 of answer : DescriptorAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixDescriptor.fcntl` answers.
    | Fcntl of answer : SyscallAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixDescriptor.lseek` answers.
    | LSeek of answer : SyscallAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixDescriptor.flock` answers.
    | FLock of outcome : SyscallOutcome * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixDescriptor.ftruncate` answers.
    | FTruncate of answer : SyscallAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixDescriptor.posixFadvise` answers.
    | PosixFAdvise of answer : FileAdviceAnswer
    /// What `UnixDescriptor.close` answers.
    | Close of answer : SyscallAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixDescriptor.bytesAvailable` answers.
    | BytesAvailable of answer : BytesAvailableAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixDescriptor.fileClone` answers.
    | FileClone of answer : SyscallAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixDescriptor.terminalAttributes` answers.
    | TerminalAttributes of answer : TerminalAttributesAnswer
    /// What `UnixCredentials.geteuid` answers.
    | GetEffectiveUserId of user : UserId
    /// What `UnixCredentials.getegid` answers.
    | GetEffectiveGroupId of group : GroupId
    /// What `UnixCredentials.getgroups` answers.
    | GetGroups of answer : GetGroupsAnswer
    /// What `UnixPathResolution.stat` answers.
    | Stat of answer : FileStatusAnswer
    /// What `UnixPathResolution.fstat` answers.
    | FStat of answer : FileStatusAnswer
    /// What `UnixPathResolution.fstatat` answers.
    | FStatAt of answer : FileStatusAnswer
    /// What `UnixPathResolution.chmod` answers.
    | ChMod of answer : SyscallAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixPathResolution.fchmod` answers.
    | FChMod of answer : SyscallAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixPathResolution.fchmodat` answers.
    | FChModAt of answer : SyscallAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixPathResolution.chown` answers.
    | ChOwn of answer : SyscallAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixPathResolution.lchown` answers.
    | LChOwn of answer : SyscallAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixPathResolution.fchown` answers.
    | FChOwn of answer : SyscallAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixPathResolution.fchownat` answers.
    | FChOwnAt of answer : SyscallAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixPathResolution.utimensat` answers.
    | UTimensAt of answer : SyscallAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixPathResolution.statfs` answers.
    | StatFs of answer : FileSystemStatisticsAnswer
    /// What `UnixPathResolution.fstatfs` answers.
    | FStatFs of answer : FileSystemStatisticsAnswer
    /// What `UnixPathResolution.getcwd` answers.
    | GetCwd of answer : GetCwdAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixPathResolution.chdir` answers.
    | ChDir of answer : SyscallAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixPathResolution.access` answers, or
    /// `UnixPathResolution.accessWithPath` after it.
    | Access of answer : SyscallAnswer
    /// What `UnixPathResolution.faccessat` answers, or
    /// `UnixPathResolution.accessWithPath` after it.
    | FAccessAt of answer : SyscallAnswer
    /// What `UnixNamespace.openPath` answers.
    | Open of outcome : OpenOutcome * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixNamespace.openat` answers.
    | OpenAt of outcome : OpenOutcome * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixNamespace.readlink` answers.
    | ReadLink of answer : ReadLinkAnswer
    /// What `UnixNamespace.readlinkat` answers.
    | ReadLinkAt of answer : ReadLinkAnswer
    /// What `UnixNamespace.readDirectoryEntry` answers.
    | ReadDirectoryEntry of answer : ReadDirectoryAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixNamespace.mkdir` answers.
    | MkDir of answer : SyscallAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixNamespace.mkdirat` answers.
    | MkDirAt of answer : SyscallAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixNamespace.mknod` answers.
    | MkNod of answer : SyscallAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixNamespace.mknodat` answers.
    | MkNodAt of answer : SyscallAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixNamespace.unlink` answers.
    | Unlink of answer : SyscallAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixNamespace.rmdir` answers.
    | RmDir of answer : SyscallAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixNamespace.unlinkat` answers.
    | UnlinkAt of answer : SyscallAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixNamespace.rename` answers, or
    /// `UnixNamespace.renameWithDestination` after it.
    | Rename of answer : SyscallAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixNamespace.renameat` answers, or
    /// `UnixNamespace.renameWithDestination` after it.
    | RenameAt of answer : SyscallAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixNamespace.cloneFile` answers, or what the resumptions after
    /// it answer.
    | CloneFile of answer : SyscallAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixNamespace.symlink` answers, or
    /// `UnixNamespace.symlinkWithPath` after it.
    | Symlink of answer : SyscallAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixNamespace.symlinkat` answers, or
    /// `UnixNamespace.symlinkWithPath` after it.
    | SymlinkAt of answer : SyscallAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixNamespace.link` answers, or
    /// `UnixNamespace.linkWithDestination` after it.
    | Link of answer : SyscallAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixNamespace.linkat` answers, or
    /// `UnixNamespace.linkWithDestination` after it.
    | LinkAt of answer : SyscallAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixReadWrite.read` answers.
    | Read of outcome : ReadOutcome * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixReadWrite.recv` answers.
    | Recv of outcome : ReadOutcome * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixReadWrite.recvfrom` answers, or
    /// `UnixReadWrite.recvfromWithLength` after it.
    | RecvFrom of outcome : RecvFromOutcome * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// A `recvmsg(2)`. Reserved: see `SteppedRecvMsg`.
    | RecvMsg of stepped : SteppedRecvMsg<'Thread, 'Handler, 'Address>
    /// What `UnixReadWrite.pread` answers.
    | PRead of answer : ReadAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixReadWrite.writeWithBytes` answers after `UnixReadWrite.write`,
    /// or what `write` answers, beside no delivery, if it ended before its copy.
    | Write of fate : ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, 'Address> * delivered : Delivery option
    /// What `UnixReadWrite.send` answers, or `UnixReadWrite.sendWithBytes`
    /// after it.
    | Send of fate : ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, 'Address>
    /// What `UnixReadWrite.sendWithBytes` answers after
    /// `UnixReadWrite.sendtoWithAddress`, or either of them or
    /// `UnixReadWrite.sendto` answers first.
    | SendTo of fate : ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, 'Address>
    /// What `UnixReadWrite.sendmsg` answers, or any of the functions that
    /// resume it after it.
    | SendMsg of fate : ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, 'Address>
    /// What `UnixReadWrite.pwrite` answers, or `UnixReadWrite.pwriteWithBytes`
    /// after it.
    | PWrite of answer : WriteAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixReadWrite.copyFileRange` answers.
    | CopyFileRange of answer : SyscallAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixPipe.pipe2` answers.
    | Pipe2 of answer : Pipe2Answer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixSocket.socket` answers.
    | Socket of answer : DescriptorAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixSocket.bind` answers, or `UnixSocket.bindWithAddress` after
    /// it.
    | Bind of answer : BindAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixConnection.connect` answers, or
    /// `UnixConnection.connectWithAddress` after it.
    | Connect of outcome : SyscallOutcome * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixSocket.listen` answers.
    | Listen of answer : ListenAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixConnection.accept` answers.
    | Accept of outcome : AcceptOutcome * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixConnection.shutdown` answers.
    | Shutdown of answer : ShutdownAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixSocket.getsockname` answers.
    | GetSockName of answer : GetSockNameAnswer
    /// What `UnixSocket.getpeername` answers.
    | GetPeerName of answer : GetSockNameAnswer
    /// What `UnixSocket.setsockopt` answers, or
    /// `UnixSocket.setsockoptWithValue` after it.
    | SetSockOpt of answer : SetSockOptAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixSocket.getsockopt` answers, or
    /// `UnixSocket.getsockoptWithLength` after it.
    | GetSockOpt of answer : GetSockOptAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixPoll.poll` answers.
    | Poll of outcome : PollOutcome * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// A `select(2)`. Reserved: see `SteppedSelect`.
    | Select of stepped : SteppedSelect<'Thread, 'Handler, 'Address>
    /// A `pselect(2)`. Reserved: see `SteppedPSelect`.
    | PSelect of stepped : SteppedPSelect<'Thread, 'Handler, 'Address>
    /// What `UnixPoll.epollCreate1` answers.
    | EpollCreate1 of answer : DescriptorAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixPoll.epollCtl` answers.
    | EpollCtl of answer : EpollCtlAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixPoll.epollWait` answers.
    | EpollWait of outcome : EpollWaitOutcome * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixKqueue.kqueue` answers.
    | Kqueue of answer : DescriptorAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixKqueue.kevent` answers.
    | Kevent of outcome : KeventOutcome * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixInotify.inotifyInit1` answers.
    | InotifyInit1 of answer : DescriptorAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixInotify.inotifyAddWatch` answers, or
    /// `UnixInotify.inotifyAddWatchWithPath` after it.
    | InotifyAddWatch of answer : SyscallAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixInotify.inotifyRmWatch` answers.
    | InotifyRmWatch of answer : SyscallAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixSignal.kill` answers.
    | Kill of fate : ProcessFate<KillAnswer, 'Thread, 'Handler, 'Address>
    /// What `UnixSignal.pthreadKill` answers.
    | PthreadKill of fate : ProcessFate<KillAnswer, 'Thread, 'Handler, 'Address>
    /// What `UnixSignal.sigaction` answers.
    | SigAction of answer : SigactionAnswer<'Handler> * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixSignal.sigactionSyscall` answers.
    | SigActionSyscall of answer : SigactionAnswer<'Handler> * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixSignal.pthreadSigmask` answers.
    | PthreadSigMask of answer : SignalMaskAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixSignal.sigprocmask` answers.
    | SigProcMask of answer : SignalMaskAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixSignal.rtSigprocmask` answers.
    | RtSigProcMask of answer : SignalMaskAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixSignal.sigpending` answers.
    | SigPending of pending : SignalMask
    /// What `UnixSignal.sigsuspend` answers.
    | SigSuspend of outcome : SigsuspendOutcome * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixSignal.rtSigsuspend` answers.
    | RtSigSuspend of outcome : SigsuspendOutcome * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixSignal.pause` answers.
    | Pause of outcome : SigsuspendOutcome * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixSignal.sigreturn` answers.
    | SigReturn of system : UnixSystem<'Thread, 'Handler, 'Address>
    /// A `sigwait(3)`. Reserved: see `SteppedSigWait`.
    | SigWait of stepped : SteppedSigWait<'Thread, 'Handler, 'Address>
    /// A `sigwaitinfo(2)`. Reserved: see `SteppedSigWaitInfo`.
    | SigWaitInfo of stepped : SteppedSigWaitInfo<'Thread, 'Handler, 'Address>
    /// A `sigtimedwait(2)`. Reserved: see `SteppedSigTimedWait`.
    | SigTimedWait of stepped : SteppedSigTimedWait<'Thread, 'Handler, 'Address>
    /// What `UnixClock.clockGettime` answers.
    | ClockGetTime of answer : ClockGettimeAnswer
    /// What `UnixClock.gettimeofday` answers.
    | GetTimeOfDay of time : UnixTimestamp
    /// A `nanosleep(2)`. Reserved: see `SteppedNanosleep`.
    | Nanosleep of stepped : SteppedNanosleep<'Thread, 'Handler, 'Address>
    /// A `clock_nanosleep(2)`. Reserved: see `SteppedClockNanosleep`.
    | ClockNanosleep of stepped : SteppedClockNanosleep<'Thread, 'Handler, 'Address>
    /// What `UnixEntropy.getRandom` answers.
    | GetRandom of answer : GetRandomAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixEntropy.getEntropy` answers.
    | GetEntropy of answer : GetEntropyAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixSystem.processId` answers.
    | GetProcessId of pid : ProcessId
    /// What `UnixSystem.umask` answers: the mask `mask` replaced.
    | UMask of previous : PermissionBits * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixCredentials.getresuid` answers.
    | GetResUid of answer : GetIdsAnswer<UserId>
    /// What `UnixCredentials.getresgid` answers.
    | GetResGid of answer : GetIdsAnswer<GroupId>
    /// What `UnixCredentials.setresuid` answers.
    | SetResUid of answer : SyscallAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixCredentials.setresgid` answers.
    | SetResGid of answer : SyscallAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixCredentials.setgroups` answers.
    | SetGroups of answer : SyscallAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixThreadLifecycle.spawn` answers.
    | Spawn of answer : SpawnAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixThreadLifecycle.exitThread` answers.
    | ExitThread of fate : ProcessFate<unit, 'Thread, 'Handler, 'Address>
    /// What `UnixThreadLifecycle.exitGroup` answers: how the process ended,
    /// and the system without it.
    | ExitGroup of ended : EndedProcess * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixScheduling.getcpu` answers.
    | GetCpu of answer : GetCpuAnswer
    /// What `UnixFutex.futexWithWord` answers, or `UnixFutex.futex` where the
    /// call answers before it reads the word.
    | Futex of outcome : SyscallOutcome * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixHostName.getHostName` answers.
    | GetHostName of answer : GetHostNameAnswer
    /// What `UnixPathResolution.futimens` answers.
    | FUTimens of answer : SyscallAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixPathResolution.lchflags` answers.
    | LChFlags of answer : SyscallAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixPathResolution.fchflags` answers.
    | FChFlags of answer : SyscallAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixReadWrite.preadv` answers, or `UnixReadWrite.preadvWithVectors`
    /// after it.
    | PReadV of answer : ReadAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixReadWrite.pwritev` answers, or `UnixReadWrite.pwritevWithVectors`
    /// or `UnixReadWrite.pwritevWithBytes` after it.
    | PWriteV of answer : WriteAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixSocket.procPidFdSocketInfo` answers.
    | ProcPidFdSocketInfo of answer : ProcSocketInfoAnswer
    /// What `UnixCredentials.seteuid` answers.
    | SetEUid of answer : SyscallAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// `fsync(2)`.
    | FSync of answer : SyscallAnswer
    /// `fcntl(2)` with `F_SETLK`.
    | SetRecordLock of answer : SyscallAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// Linux's `fallocate(2)`.
    | FAllocate of answer : SyscallAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// Darwin's `fcntl(2)` with `F_PREALLOCATE`.
    | Preallocate of answer : SyscallAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// What `UnixReadWrite.sendfile` answers.
    | SendFile of fate : ProcessFate<SendFileOutcome<'Thread>, 'Thread, 'Handler, 'Address>
    /// `readv(2)`.
    | ReadV of outcome : ReadOutcome * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// `writev(2)`, and beside its fate the `Delivery` it made, as
    /// `SteppedCall.Write` holds one.
    | WriteV of fate : ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, 'Address> * delivered : Delivery option
    /// What `UnixDescriptor.outOfBandMark` answers.
    | OutOfBandMark of answer : OutOfBandMarkAnswer
    /// What `UnixConnectx.connectx` answers, or what resumes it does.
    | Connectx of answer : ConnectxAnswer * system : UnixSystem<'Thread, 'Handler, 'Address>

[<RequireQualifiedAccess>]
module SteppedCall =

    /// The system after the call that `stepped` describes. If `stepped` holds a
    /// system, this is that system, whatever became of the call: the thread may
    /// be asleep in it or interrupted, or the process may have ended, in which
    /// case the system no longer has the process. If `stepped` holds no system,
    /// because the call could change nothing, this is `madeIn`.
    ///
    /// `madeIn` must be the system in which `UnixSystem.step` made the call.
    /// Nothing checks that it is.
    let system<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (madeIn : UnixSystem<'Thread, 'Handler, 'Address>)
        (stepped : SteppedCall<'Thread, 'Handler, 'Address>)
        : UnixSystem<'Thread, 'Handler, 'Address>
        =
        let ofFate
            (fate : ProcessFate<'Outcome, 'Thread, 'Handler, 'Address>)
            : UnixSystem<'Thread, 'Handler, 'Address>
            =
            match fate with
            | ProcessFate.Continues (_, system)
            | ProcessFate.ProcessEnded (_, system) -> system

        let reserved (name : string) : UnixSystem<'Thread, 'Handler, 'Address> =
            failwith
                $"SteppedCall.system: SteppedCall.%s{name} is reserved, and nothing in this version makes one (this is a bug in this library)."

        match stepped with
        | SteppedCall.Dup (_, system)
        | SteppedCall.Dup2 (_, system)
        | SteppedCall.Dup3 (_, system)
        | SteppedCall.Fcntl (_, system)
        | SteppedCall.LSeek (_, system)
        | SteppedCall.FLock (_, system)
        | SteppedCall.FTruncate (_, system)
        | SteppedCall.Close (_, system)
        | SteppedCall.BytesAvailable (_, system)
        | SteppedCall.ChMod (_, system)
        | SteppedCall.FChMod (_, system)
        | SteppedCall.FChModAt (_, system)
        | SteppedCall.ChOwn (_, system)
        | SteppedCall.LChOwn (_, system)
        | SteppedCall.FChOwn (_, system)
        | SteppedCall.FChOwnAt (_, system)
        | SteppedCall.UTimensAt (_, system)
        | SteppedCall.FUTimens (_, system)
        | SteppedCall.LChFlags (_, system)
        | SteppedCall.FChFlags (_, system)
        | SteppedCall.GetCwd (_, system)
        | SteppedCall.ChDir (_, system)
        | SteppedCall.Open (_, system)
        | SteppedCall.OpenAt (_, system)
        | SteppedCall.ReadDirectoryEntry (_, system)
        | SteppedCall.MkDir (_, system)
        | SteppedCall.MkDirAt (_, system)
        | SteppedCall.MkNod (_, system)
        | SteppedCall.MkNodAt (_, system)
        | SteppedCall.Unlink (_, system)
        | SteppedCall.RmDir (_, system)
        | SteppedCall.UnlinkAt (_, system)
        | SteppedCall.Rename (_, system)
        | SteppedCall.RenameAt (_, system)
        | SteppedCall.CloneFile (_, system)
        | SteppedCall.FileClone (_, system)
        | SteppedCall.Symlink (_, system)
        | SteppedCall.SymlinkAt (_, system)
        | SteppedCall.Link (_, system)
        | SteppedCall.LinkAt (_, system)
        | SteppedCall.Read (_, system)
        | SteppedCall.Recv (_, system)
        | SteppedCall.RecvFrom (_, system)
        | SteppedCall.PRead (_, system)
        | SteppedCall.PReadV (_, system)
        | SteppedCall.PWrite (_, system)
        | SteppedCall.PWriteV (_, system)
        | SteppedCall.CopyFileRange (_, system)
        | SteppedCall.Pipe2 (_, system)
        | SteppedCall.Bind (_, system)
        | SteppedCall.Connect (_, system)
        | SteppedCall.Connectx (_, system)
        | SteppedCall.Listen (_, system)
        | SteppedCall.Accept (_, system)
        | SteppedCall.Shutdown (_, system)
        | SteppedCall.SetSockOpt (_, system)
        | SteppedCall.GetSockOpt (_, system)
        | SteppedCall.Poll (_, system)
        | SteppedCall.EpollCtl (_, system)
        | SteppedCall.EpollWait (_, system)
        | SteppedCall.Socket (_, system)
        | SteppedCall.EpollCreate1 (_, system)
        | SteppedCall.Kqueue (_, system)
        | SteppedCall.Kevent (_, system)
        | SteppedCall.InotifyInit1 (_, system)
        | SteppedCall.InotifyAddWatch (_, system)
        | SteppedCall.InotifyRmWatch (_, system)
        | SteppedCall.SigSuspend (_, system)
        | SteppedCall.RtSigSuspend (_, system)
        | SteppedCall.Pause (_, system)
        | SteppedCall.SigAction (_, system)
        | SteppedCall.SigActionSyscall (_, system)
        | SteppedCall.PthreadSigMask (_, system)
        | SteppedCall.SigProcMask (_, system)
        | SteppedCall.RtSigProcMask (_, system)
        | SteppedCall.GetRandom (_, system)
        | SteppedCall.GetEntropy (_, system)
        | SteppedCall.UMask (_, system)
        | SteppedCall.SetResUid (_, system)
        | SteppedCall.SetResGid (_, system)
        | SteppedCall.SetGroups (_, system)
        | SteppedCall.SetEUid (_, system)
        | SteppedCall.SetRecordLock (_, system)
        | SteppedCall.FAllocate (_, system)
        | SteppedCall.Preallocate (_, system)
        | SteppedCall.ReadV (_, system)
        | SteppedCall.Spawn (_, system)
        | SteppedCall.ExitGroup (_, system)
        | SteppedCall.Futex (_, system) -> system
        | SteppedCall.SigReturn system -> system
        | SteppedCall.Write (fate, _)
        | SteppedCall.WriteV (fate, _)
        | SteppedCall.Send fate
        | SteppedCall.SendTo fate
        | SteppedCall.SendMsg fate -> ofFate fate
        | SteppedCall.SendFile fate -> ofFate fate
        | SteppedCall.ExitThread fate -> ofFate fate
        | SteppedCall.Kill fate
        | SteppedCall.PthreadKill fate -> ofFate fate
        | SteppedCall.PosixFAdvise _
        | SteppedCall.TerminalAttributes _
        | SteppedCall.OutOfBandMark _
        | SteppedCall.FSync _
        | SteppedCall.GetEffectiveUserId _
        | SteppedCall.GetEffectiveGroupId _
        | SteppedCall.GetGroups _
        | SteppedCall.Stat _
        | SteppedCall.FStat _
        | SteppedCall.FStatAt _
        | SteppedCall.StatFs _
        | SteppedCall.FStatFs _
        | SteppedCall.Access _
        | SteppedCall.FAccessAt _
        | SteppedCall.ReadLink _
        | SteppedCall.ReadLinkAt _
        | SteppedCall.GetSockName _
        | SteppedCall.GetPeerName _
        | SteppedCall.ProcPidFdSocketInfo _
        | SteppedCall.SigPending _
        | SteppedCall.ClockGetTime _
        | SteppedCall.GetTimeOfDay _
        | SteppedCall.GetProcessId _
        | SteppedCall.GetResUid _
        | SteppedCall.GetResGid _
        | SteppedCall.GetCpu _
        | SteppedCall.GetHostName _ -> madeIn
        | SteppedCall.RecvMsg _ -> reserved "RecvMsg"
        | SteppedCall.Select _ -> reserved "Select"
        | SteppedCall.PSelect _ -> reserved "PSelect"
        | SteppedCall.SigWait _ -> reserved "SigWait"
        | SteppedCall.SigWaitInfo _ -> reserved "SigWaitInfo"
        | SteppedCall.SigTimedWait _ -> reserved "SigTimedWait"
        | SteppedCall.Nanosleep _ -> reserved "Nanosleep"
        | SteppedCall.ClockNanosleep _ -> reserved "ClockNanosleep"
