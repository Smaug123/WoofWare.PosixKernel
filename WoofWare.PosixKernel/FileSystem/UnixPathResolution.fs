namespace WoofWare.PosixKernel

open System.Collections.Immutable

/// <summary>
/// What <c>stat(2)</c> and its siblings report about one inode.
/// </summary>
/// <remarks>
/// Stored as structured information, rather than the bytes of a <c>struct stat</c>.
/// This is because we don't want to be opinionated about the client's ABI.
/// </remarks>
type FileStatus =
    {
        /// `st_mode`: the file-type band and the permission band together, as
        /// `stat(2)` reports them and in the numbering `S_IFMT` uses. Composed
        /// here rather than by the client, so that the two bands are assembled
        /// in exactly one place.
        Mode : int
        /// <summary>
        /// <c>st_uid</c>.
        /// </summary>
        UserId : UserId
        /// <summary>
        /// <c>st_gid</c>.
        /// </summary>
        GroupId : GroupId
        /// <summary>
        /// <c>st_size</c>.
        /// </summary>
        /// <remarks>
        /// For a symbolic link this is the target's length in bytes, as you'd get
        /// from <c>readlink(2)</c>.
        /// </remarks>
        Size : int64
        /// <summary>
        /// <c>st_atim</c>.
        /// </summary>
        AccessTime : UnixTimestamp
        /// <summary>
        /// <c>st_mtim</c>.
        /// </summary>
        ModificationTime : UnixTimestamp
        /// <summary>
        /// <c>st_ctim</c>.
        /// </summary>
        StatusChangeTime : UnixTimestamp
        /// `st_birthtim`, or `None` on a flavour whose `stat(2)` has no such
        /// field.
        ///
        /// The inode knows when it was born either way; this says whether the
        /// *platform being simulated* would tell a process. `None` is what a
        /// Linux process sees, and a client with a birth-time field fills it
        /// with its own default when the kernel did not supply one.
        BirthTime : UnixTimestamp option
        /// <summary>
        /// <c>st_dev</c>.
        /// </summary>
        DeviceId : int64
        /// <summary>
        /// <c>st_ino</c>.
        /// </summary>
        Inode : InodeNumber
        /// `st_nlink`.
        ///
        /// For a regular file or a symbolic link this is how many names it
        /// has, and 0 once the last has gone while a descriptor still holds
        /// it. A directory's is a rule of the filesystem it is on: on tmpfs 2
        /// plus its subdirectories, and 0 once it has been removed; on APFS 2
        /// plus every name the directory binds. A pipe's is the flavour's. Darwin
        /// reports no more than 65535; see
        /// `SimulatedUnixPlatform.linkCountCeiling`.
        LinkCount : int64
        /// `st_rdev`: which device a character or block special file stands
        /// for, in the flavour's `dev_t` encoding, and 0 for every other kind
        /// of file.
        SpecialFileDevice : int64
        /// `st_blksize`: the size of the transfers the kernel prefers, which
        /// is what a C library sizes a stream's buffer from; or `None` where
        /// nothing in the machine determines it, for every file on NFS, where
        /// it is the mount's.
        ///
        /// 4096 for every file on tmpfs and APFS and for a Linux pipe. A
        /// Darwin pipe reports its buffer's size, 16384 until a write grows the
        /// buffer to 65536, and 16384 again through the write end once the read
        /// end has closed.
        IoBlockSize : int64 option
        /// `st_blocks`: how many 512-byte units the file has allocated, which
        /// is less than its size covers when it has holes; or `None` where
        /// nothing in the machine determines it. A client filling a
        /// `struct stat` chooses what to report for `None`.
        ///
        /// On tmpfs a regular file has 8 for each 4096-byte page that holds
        /// data, a hole holding none unless `fallocate(2)` gave it one, and for
        /// the page a write allocated before its buffer faulted; either may be
        /// past the end of the file. A
        /// symbolic link has 8 once its target is 128 bytes or longer. On APFS
        /// a regular file of no bytes has 0, unless `F_PREALLOCATE` has given it
        /// storage, and one of any other length `None`: APFS allocates as it writes the file back, by when and how
        /// quickly the writes came, filling some holes and allocating ahead of
        /// some appends. Everything on NFS is `None`, being the server's. A
        /// Darwin pipe has 1 while it holds bytes. Everything else has 0.
        AllocatedBlocks : int64 option
        /// `st_flags`, the BSD file flags `chflags(2)` sets, or `None` on a
        /// flavour whose `stat(2)` has no such field.
        ///
        /// On a flavour that has the field it is 0 for a new file, and
        /// `UF_HIDDEN` (0x8000) for one which `lchflags` or `fchflags` has given
        /// that flag, the only one this kernel models.
        FileFlags : uint32 option
    }

/// Why this kernel refused to report a `struct stat` for a path.
[<RequireQualifiedAccess>]
type internal StatRefusal =
    /// The path names a directory on an NFS mount. Its `st_size` and its
    /// `st_nlink` are what the NFS server's GETATTR reports, and nothing in
    /// this machine determines them.
    | NfsDirectorySize of inode : InodeNumber
    /// This kernel will not resolve the path.
    | Path of PathRefusal
    /// The process's `struct stat` has no answer at the copy.
    | Buffer of BufferRefusal

[<RequireQualifiedAccess>]
module internal StatRefusal =
    /// What this kernel knows about why it cannot answer, for a client composing
    /// a diagnostic.
    let describe (refusal : StatRefusal) : string =
        match refusal with
        | StatRefusal.NfsDirectorySize inode ->
            $"inode %O{inode} is a directory on an NFS mount. Its st_size and st_nlink are what the NFS server's GETATTR reports, which nothing in this machine determines, so this kernel will not state them."
        | StatRefusal.Path refusal -> PathRefusal.describe refusal
        | StatRefusal.Buffer refusal -> BufferRefusal.describe refusal

    /// Which exception a public entry point raises this refusal as.
    let kind (refusal : StatRefusal) : RefusalKind =
        match refusal with
        | StatRefusal.NfsDirectorySize _ -> RefusalKind.Unmodelled
        | StatRefusal.Path inner -> PathRefusal.kind inner
        | StatRefusal.Buffer inner -> BufferRefusal.kind inner

/// <summary>
/// Why this kernel refused to report a <c>struct stat</c> for a descriptor.
/// </summary>
/// <remarks>
/// WoofWare.PosixKernel doesn't have an inode for some specific types of file descriptor, so can't provide
/// an answer to <c>fstat</c>.
/// </remarks>
[<RequireQualifiedAccess>]
type internal FStatRefusal =
    /// <summary>
    /// An end of a pipe that the process was launched with, rather than one it made.
    /// </summary>
    /// <remarks>
    /// The pipe's owner and timestamps are those of whoever launched the process, which the launch table
    /// <c>UnixSystem.initial</c> took does not state.
    /// </remarks>
    | LaunchedPipe of pipe : PipeId
    /// <summary>
    /// An event queue: an anonymous kernel object, an epoll instance, a kqueue
    /// or an inotify instance.
    /// </summary>
    | EventQueue
    /// <summary>
    /// A socket, which has an identity in WoofWare.PosixKernel, but not an inode-shaped one.
    /// </summary>
    | Socket of socket : SocketId
    /// <summary>
    /// A directory on an NFS mount.
    /// </summary>
    /// <remarks>
    /// Its <c>st_size</c> and its <c>st_nlink</c> are what the NFS server's GETATTR reports, and nothing in
    /// this machine determines them.
    /// </remarks>
    | NfsDirectorySize of inode : InodeNumber
    /// The process's `struct stat` has no answer at the copy.
    | Buffer of BufferRefusal

[<RequireQualifiedAccess>]
module internal FStatRefusal =
    /// <summary>Human-readable description.</summary>
    let describe (refusal : FStatRefusal) : string =
        match refusal with
        | FStatRefusal.LaunchedPipe pipe ->
            $"the descriptor is an end of pipe %O{pipe}, which the process was launched with rather than one it made. A real kernel answers here -- S_IFIFO, the launcher's user and group, the time the launcher made the pipe -- and the launch table states none of the launcher's half, so it would be invented, with nothing able to say the invention was wrong."
        | FStatRefusal.EventQueue ->
            "the descriptor is an event queue, an anonymous kernel object this kernel holds no inode for. Measured, the two flavours share not one field, and Linux's identity fields are facts about the machine that produced them rather than portable ones: Linux gives `st_mode` 0600 (permission bits and *no* file-type bits), `st_nlink` 1, `st_blksize` 4096, and a real anon-inode `st_dev`/`st_ino`; Darwin gives `st_mode` S_IFIFO (no permission bits), `st_nlink` 0, `st_blksize` 32, and zero for both identity fields."
        | FStatRefusal.Socket socket ->
            $"the descriptor is socket %O{socket}, for which this kernel holds no inode — a `SocketId` is a contention key rather than an inode number. Measured, only Linux gives a socket an inode at all (`st_dev` 8 and a distinct `st_ino` per socket, on `sockfs`), a Darwin AF_INET socket reporting 0 for both; and the rest would be invented either way — `st_mode` is S_IFSOCK|0777 on Linux against S_IFSOCK|0666 on Darwin, `st_nlink` 1 against 0, and Darwin's `st_blksize` varies with the socket itself (131072 for TCP, 9216 for UDP, 8192 for a Unix-domain socket)."
        | FStatRefusal.NfsDirectorySize inode -> StatRefusal.describe (StatRefusal.NfsDirectorySize inode)
        | FStatRefusal.Buffer refusal -> BufferRefusal.describe refusal

    /// Which exception a public entry point raises this refusal as.
    let kind (refusal : FStatRefusal) : RefusalKind =
        match refusal with
        | FStatRefusal.LaunchedPipe _ -> RefusalKind.Unmodelled
        | FStatRefusal.EventQueue -> RefusalKind.Unmodelled
        | FStatRefusal.Socket _ -> RefusalKind.Unmodelled
        | FStatRefusal.NfsDirectorySize _ -> RefusalKind.Unmodelled
        | FStatRefusal.Buffer inner -> BufferRefusal.kind inner

/// Why this kernel will not answer an `fstatat(2)`.
[<RequireQualifiedAccess>]
type internal FStatAtRefusal =
    /// The flag word carries flags the flavour accepts and this library does
    /// not model.
    | UnmodelledFlags of UnmodelledAtFlags
    /// Linux's `AT_EMPTY_PATH`, with a pathname the caller could not read.
    /// Linux reads a NULL pathname under `AT_EMPTY_PATH` as the empty one, and
    /// reports what `dirfd` names; `PathArgumentBytes.Unreadable` does not say
    /// whether the pathname was NULL or some other address it could not read,
    /// and the two answer differently.
    | UnreadableEmptyPath
    /// The path resolved, or would have, and `stat(2)` refuses what it names,
    /// or the process's `struct stat`.
    | Stat of StatRefusal
    /// The empty path named `dirfd` itself, and `fstat(2)` refuses it, or the
    /// process's `struct stat`.
    | Descriptor of FStatRefusal

[<RequireQualifiedAccess>]
module internal FStatAtRefusal =
    /// What this kernel knows about why it will not answer. A client adds which
    /// entry point asked, and with which path.
    let describe (refusal : FStatAtRefusal) : string =
        match refusal with
        | FStatAtRefusal.UnmodelledFlags refused -> UnmodelledAtFlags.describe refused
        | FStatAtRefusal.UnreadableEmptyPath ->
            "AT_EMPTY_PATH with a pathname that could not be read: Linux reads a NULL pathname under AT_EMPTY_PATH as the empty one, and this library is not told whether the pathname was NULL."
        | FStatAtRefusal.Stat refusal -> StatRefusal.describe refusal
        | FStatAtRefusal.Descriptor refusal -> FStatRefusal.describe refusal

    /// Which exception a public entry point raises this refusal as.
    let kind (refusal : FStatAtRefusal) : RefusalKind =
        match refusal with
        | FStatAtRefusal.UnmodelledFlags _ -> RefusalKind.Unmodelled
        | FStatAtRefusal.UnreadableEmptyPath -> RefusalKind.Unmodelled
        | FStatAtRefusal.Stat inner -> StatRefusal.kind inner
        | FStatAtRefusal.Descriptor inner -> FStatRefusal.kind inner

/// Why this kernel will not answer a `statfs(2)`.
[<RequireQualifiedAccess>]
type internal StatFsRefusal =
    /// This kernel will not resolve the path.
    | Path of PathRefusal
    /// The process's `struct statfs` has no answer at the copy.
    | Buffer of BufferRefusal

[<RequireQualifiedAccess>]
module internal StatFsRefusal =
    /// What this kernel knows about why it cannot answer. A client adds which
    /// entry point asked, and with which path.
    let describe (refusal : StatFsRefusal) : string =
        match refusal with
        | StatFsRefusal.Path refusal -> PathRefusal.describe refusal
        | StatFsRefusal.Buffer refusal -> BufferRefusal.describe refusal

    /// Which exception a public entry point raises this refusal as.
    let kind (refusal : StatFsRefusal) : RefusalKind =
        match refusal with
        | StatFsRefusal.Path inner -> PathRefusal.kind inner
        | StatFsRefusal.Buffer inner -> BufferRefusal.kind inner

/// Why this kernel will not change the mode or owner of an inode on Darwin's
/// devfs.
[<RequireQualifiedAccess>]
type internal DevfsAttributeRefusal =
    /// The caller is privileged. devfs refuses every unprivileged caller a
    /// mode change, its owner's included, EPERM (measured); what it answers
    /// root has not been measured.
    | PrivilegedCaller of inode : InodeNumber
    /// An owner change that names an ID, which devfs makes (measured: an
    /// owner naming its own IDs succeeds), moving the change time by a rule
    /// of its own: lazily, by at most a second from where it was, as
    /// `utimensat(2)` with explicit times was measured to.
    | OwnerChange of inode : InodeNumber

[<RequireQualifiedAccess>]
module internal DevfsAttributeRefusal =
    /// What this kernel knows about why it will not answer.
    let describe (refusal : DevfsAttributeRefusal) : string =
        match refusal with
        | DevfsAttributeRefusal.PrivilegedCaller inode ->
            $"a privileged caller would change the mode or owner of inode %O{inode}, on Darwin's devfs. Measured on Darwin 27.0, devfs refuses every unprivileged caller a mode change, the node's owner included, EPERM; what it answers root has not been measured."
        | DevfsAttributeRefusal.OwnerChange inode ->
            $"the call would set the owner of inode %O{inode}, on Darwin's devfs. Measured on Darwin 27.0, devfs makes the change, and moves a node's change time by a rule of its own (lazily, by at most a second from where it was), which this kernel does not model."

    /// Which exception a public entry point raises this refusal as.
    let kind (refusal : DevfsAttributeRefusal) : RefusalKind =
        match refusal with
        | DevfsAttributeRefusal.PrivilegedCaller _ -> RefusalKind.Unmodelled
        | DevfsAttributeRefusal.OwnerChange _ -> RefusalKind.Unmodelled

/// Why this kernel will not answer a `chmod(2)`, or an `fchmodat(2)` that
/// walks its path.
[<RequireQualifiedAccess>]
type internal ChModRefusal =
    /// This kernel will not resolve the path.
    | Path of PathRefusal
    /// The path names an inode on Darwin's devfs.
    | Devfs of DevfsAttributeRefusal

[<RequireQualifiedAccess>]
module internal ChModRefusal =
    /// What this kernel knows about why it will not answer. A client adds which
    /// entry point asked, and with which path.
    let describe (refusal : ChModRefusal) : string =
        match refusal with
        | ChModRefusal.Path refusal -> PathRefusal.describe refusal
        | ChModRefusal.Devfs refusal -> DevfsAttributeRefusal.describe refusal

    /// Which exception a public entry point raises this refusal as.
    let kind (refusal : ChModRefusal) : RefusalKind =
        match refusal with
        | ChModRefusal.Path inner -> PathRefusal.kind inner
        | ChModRefusal.Devfs inner -> DevfsAttributeRefusal.kind inner

/// Why this kernel will not answer an `fchmod(2)`.
[<RequireQualifiedAccess>]
type internal FChModRefusal =
    /// The descriptor is an end of a pipe the process was launched with, on a
    /// flavour where `fchmod` changes a pipe's mode if the caller may. Whether
    /// it may depends on the pipe's owner, which is the launcher's, and the
    /// launch table does not state it.
    | LaunchedPipe of pipe : PipeId
    /// The descriptor is a socket, on a flavour whose sockets have a mode that
    /// `fchmod` changes. This kernel holds no such mode.
    | Socket of socket : SocketId
    /// The descriptor names an inode on Darwin's devfs.
    | Devfs of DevfsAttributeRefusal

[<RequireQualifiedAccess>]
module internal FChModRefusal =
    /// What this kernel knows about why it will not answer. A client adds which
    /// entry point asked, and with which descriptor.
    let describe (refusal : FChModRefusal) : string =
        match refusal with
        | FChModRefusal.LaunchedPipe pipe ->
            $"the descriptor is an end of pipe %O{pipe}, which the process was launched with rather than one it made. Measured on Linux, fchmod on a pipe end changes the mode fstat then reports (0600 to 02750, say) if the caller owns the pipe or is privileged, and answers EPERM otherwise; this pipe's owner is whoever launched the process, which the launch table does not state, so either answer would be a guess."
        | FChModRefusal.Socket socket ->
            $"the descriptor is socket %O{socket}. Measured on Linux, fchmod on a socket of every domain and kind succeeds and changes the mode fstat then reports (0777 to 0600, say); this kernel holds no inode for a socket and so no mode to change, and answering success while changing nothing would be a lie the moment one is modelled."
        | FChModRefusal.Devfs refusal -> DevfsAttributeRefusal.describe refusal

    /// Which exception a public entry point raises this refusal as.
    let kind (refusal : FChModRefusal) : RefusalKind =
        match refusal with
        | FChModRefusal.LaunchedPipe _ -> RefusalKind.Unmodelled
        | FChModRefusal.Socket _ -> RefusalKind.Unmodelled
        | FChModRefusal.Devfs inner -> DevfsAttributeRefusal.kind inner

/// Why this kernel will not answer an `fchmodat(2)`.
[<RequireQualifiedAccess>]
type internal FChModAtRefusal =
    /// The flag word carries flags the flavour accepts and this library does
    /// not model.
    | UnmodelledFlags of UnmodelledAtFlags
    /// The call walked its path, and `chmod(2)` refuses what it reached.
    | ChMod of ChModRefusal
    /// Linux's `AT_EMPTY_PATH` with the empty path named `dirfd` itself, and
    /// `fchmod(2)` refuses it.
    | Descriptor of FChModRefusal

[<RequireQualifiedAccess>]
module internal FChModAtRefusal =
    /// What this kernel knows about why it will not answer. A client adds which
    /// entry point asked, and with which path.
    let describe (refusal : FChModAtRefusal) : string =
        match refusal with
        | FChModAtRefusal.UnmodelledFlags refused -> UnmodelledAtFlags.describe refused
        | FChModAtRefusal.ChMod refusal -> ChModRefusal.describe refusal
        | FChModAtRefusal.Descriptor refusal -> FChModRefusal.describe refusal

    /// Which exception a public entry point raises this refusal as.
    let kind (refusal : FChModAtRefusal) : RefusalKind =
        match refusal with
        | FChModAtRefusal.UnmodelledFlags _ -> RefusalKind.Unmodelled
        | FChModAtRefusal.ChMod inner -> ChModRefusal.kind inner
        | FChModAtRefusal.Descriptor inner -> FChModRefusal.kind inner

/// Why this kernel will not answer a `chown(2)` or `lchown(2)`, or an
/// `fchownat(2)` that walks its path.
[<RequireQualifiedAccess>]
type internal ChOwnRefusal =
    /// This kernel will not resolve the path.
    | Path of PathRefusal
    /// The path names an inode on Darwin's devfs.
    | Devfs of DevfsAttributeRefusal

[<RequireQualifiedAccess>]
module internal ChOwnRefusal =
    /// What this kernel knows about why it will not answer. A client adds which
    /// entry point asked, and with which path.
    let describe (refusal : ChOwnRefusal) : string =
        match refusal with
        | ChOwnRefusal.Path refusal -> PathRefusal.describe refusal
        | ChOwnRefusal.Devfs refusal -> DevfsAttributeRefusal.describe refusal

    /// Which exception a public entry point raises this refusal as.
    let kind (refusal : ChOwnRefusal) : RefusalKind =
        match refusal with
        | ChOwnRefusal.Path inner -> PathRefusal.kind inner
        | ChOwnRefusal.Devfs inner -> DevfsAttributeRefusal.kind inner

/// Why this kernel will not answer an `fchown(2)`.
[<RequireQualifiedAccess>]
type internal FChOwnRefusal =
    /// The descriptor is an end of a pipe the process was launched with, on a
    /// flavour where `fchown` changes a pipe's owner if the caller may. Whether
    /// it may depends on the pipe's owner, which is the launcher's, and the
    /// launch table does not state it.
    | LaunchedPipe of pipe : PipeId
    /// The descriptor is a socket, on a flavour whose sockets have an owner
    /// that `fchown` changes. This kernel holds no such owner.
    | Socket of socket : SocketId
    /// The descriptor names an inode on Darwin's devfs.
    | Devfs of DevfsAttributeRefusal

[<RequireQualifiedAccess>]
module internal FChOwnRefusal =
    /// What this kernel knows about why it will not answer. A client adds which
    /// entry point asked, and with which descriptor.
    let describe (refusal : FChOwnRefusal) : string =
        match refusal with
        | FChOwnRefusal.LaunchedPipe pipe ->
            $"the descriptor is an end of pipe %O{pipe}, which the process was launched with rather than one it made. Measured on Linux, fchown on a pipe end changes the owner fstat then reports by the same rule as a file's, which depends on who owns the pipe; this pipe's owner is whoever launched the process, which the launch table does not state, so any answer would be a guess."
        | FChOwnRefusal.Socket socket ->
            $"the descriptor is socket %O{socket}. Measured on Linux, fchown on a socket of every domain and kind changes the owner fstat then reports, by the same rule as a file's (the owner may give it one of its groups, a non-owner naming a user is EPERM, root may do anything); this kernel holds no owner for a socket, so it has nothing to judge the call against or to change."
        | FChOwnRefusal.Devfs refusal -> DevfsAttributeRefusal.describe refusal

    /// Which exception a public entry point raises this refusal as.
    let kind (refusal : FChOwnRefusal) : RefusalKind =
        match refusal with
        | FChOwnRefusal.LaunchedPipe _ -> RefusalKind.Unmodelled
        | FChOwnRefusal.Socket _ -> RefusalKind.Unmodelled
        | FChOwnRefusal.Devfs inner -> DevfsAttributeRefusal.kind inner

/// Why this kernel will not answer an `fchownat(2)`.
[<RequireQualifiedAccess>]
type internal FChOwnAtRefusal =
    /// The flag word carries flags the flavour accepts and this library does
    /// not model.
    | UnmodelledFlags of UnmodelledAtFlags
    /// The call walked its path, and `chown(2)` or `lchown(2)` refuses what it
    /// reached.
    | ChOwn of ChOwnRefusal
    /// Linux's `AT_EMPTY_PATH` with the empty path named `dirfd` itself, and
    /// `fchown(2)` refuses it.
    | Descriptor of FChOwnRefusal

[<RequireQualifiedAccess>]
module internal FChOwnAtRefusal =
    /// What this kernel knows about why it will not answer. A client adds which
    /// entry point asked, and with which path.
    let describe (refusal : FChOwnAtRefusal) : string =
        match refusal with
        | FChOwnAtRefusal.UnmodelledFlags refused -> UnmodelledAtFlags.describe refused
        | FChOwnAtRefusal.ChOwn refusal -> ChOwnRefusal.describe refusal
        | FChOwnAtRefusal.Descriptor refusal -> FChOwnRefusal.describe refusal

    /// Which exception a public entry point raises this refusal as.
    let kind (refusal : FChOwnAtRefusal) : RefusalKind =
        match refusal with
        | FChOwnAtRefusal.UnmodelledFlags _ -> RefusalKind.Unmodelled
        | FChOwnAtRefusal.ChOwn inner -> ChOwnRefusal.kind inner
        | FChOwnAtRefusal.Descriptor inner -> FChOwnRefusal.kind inner

/// Why this kernel will not answer a `utimensat(2)`, or a change of times that
/// Darwin's `futimens(3)` makes.
[<RequireQualifiedAccess>]
type internal UTimensAtRefusal =
    /// The flag word carries flags the flavour reads and this library does
    /// not model.
    | UnmodelledFlags of UnmodelledAtFlags
    /// Darwin, with a `times` pointer the caller could not read. Darwin's
    /// `utimensat` and `futimens` are its libc's, which reads the times itself
    /// before it makes any syscall, so the fault is the caller's own: no errno.
    | UnreadableTimes
    /// This kernel will not resolve the path.
    | Path of PathRefusal
    /// The call reached a socket, whose times Linux sets; this kernel holds
    /// none for a socket.
    | Socket of socket : SocketId
    /// The call reached an end of a pipe the process was launched with,
    /// whose owner, mode and times are the launcher's, which the launch
    /// table does not state.
    | LaunchedPipe of pipe : PipeId
    /// The call would set a time on a file of this filesystem, whose server
    /// decides what it stores.
    | UnmeasuredFileSystem of fileSystem : EmulatedFileSystemType
    /// The call would set `inode`'s times, on Darwin's devfs. devfs moves the
    /// change time lazily, sometimes to now and sometimes to a second after
    /// where it was, and an explicit time in the epoch's first microsecond
    /// reads as now (measured), by rules this kernel does not model.
    | DevfsTimes of inode : InodeNumber

[<RequireQualifiedAccess>]
module internal UTimensAtRefusal =
    /// What this kernel knows about why it will not answer. A client adds which
    /// entry point asked, and with which path.
    let describe (refusal : UTimensAtRefusal) : string =
        match refusal with
        | UTimensAtRefusal.UnmodelledFlags refused -> UnmodelledAtFlags.describe refused
        | UTimensAtRefusal.UnreadableTimes ->
            "the times pointer could not be read, on Darwin, whose utimensat and futimens are its libc's: the libc reads the times itself before any syscall, so the caller faults (measured on Darwin 27.0 for utimensat: SIGBUS) rather than receiving an errno."
        | UTimensAtRefusal.Path refusal -> PathRefusal.describe refusal
        | UTimensAtRefusal.Socket socket ->
            $"the call reached socket %O{socket}. Measured on Linux 6.18.5, utimensat sets the times fstat then reports for a socket, by the same rules as a file's; this kernel holds no times for a socket."
        | UTimensAtRefusal.LaunchedPipe pipe ->
            $"the call reached an end of pipe %O{pipe}, which the process was launched with rather than one it made. Measured on Linux, utimensat sets a pipe's times by the same rules as a file's, which depend on who owns the pipe; this pipe's owner is whoever launched the process, which the launch table does not state."
        | UTimensAtRefusal.UnmeasuredFileSystem fileSystem ->
            $"the call would set a time on a file of a %O{fileSystem} mount, where the server decides what is stored; measured, tmpfs and APFS each store a time their own way, and nothing here says what this server does."
        | UTimensAtRefusal.DevfsTimes inode ->
            $"the call would set the times of inode %O{inode}, on Darwin's devfs. Measured on Darwin 27.0, devfs moves the change time lazily, to now on one run and to a second after where it was on another, and reads an explicit time in the epoch's first microsecond as now, by rules this kernel does not model."

    /// Which exception a public entry point raises this refusal as.
    let kind (refusal : UTimensAtRefusal) : RefusalKind =
        match refusal with
        | UTimensAtRefusal.UnmodelledFlags _ -> RefusalKind.Unmodelled
        | UTimensAtRefusal.UnreadableTimes -> RefusalKind.Unmodelled
        | UTimensAtRefusal.Path inner -> PathRefusal.kind inner
        | UTimensAtRefusal.Socket _ -> RefusalKind.Unmodelled
        | UTimensAtRefusal.LaunchedPipe _ -> RefusalKind.Unmodelled
        | UTimensAtRefusal.UnmeasuredFileSystem _ -> RefusalKind.Unmodelled
        | UTimensAtRefusal.DevfsTimes _ -> RefusalKind.Unmodelled

/// Why this kernel will not answer an `lchflags(2)` or an `fchflags(2)`.
[<RequireQualifiedAccess>]
type internal ChFlagsRefusal =
    /// This kernel is not Darwin-flavoured, and only Darwin has file flags.
    | UnmodelledFlavour of flavour : SimulatedUnixFlavour
    /// This kernel will not resolve the path.
    | Path of PathRefusal
    /// The caller owns the object, and `flags` would give it flags other than
    /// `UF_HIDDEN`, some of which change what other calls do to it.
    | UnmodelledFlags of flags : uint32
    /// The caller does not own `inode`, or is privileged. Neither has been
    /// measured, but that an unprivileged caller may give another user's object
    /// the flags it already has.
    | UnmeasuredCaller of inode : InodeNumber
    /// The object is `inode`, on Darwin's devfs, where only a few rows have been
    /// measured.
    | Devfs of inode : InodeNumber
    /// The object is a file of this filesystem, whose server decides which flags
    /// it keeps.
    | UnmeasuredFileSystem of fileSystem : EmulatedFileSystemType

[<RequireQualifiedAccess>]
module internal ChFlagsRefusal =
    /// What this kernel knows about why it will not answer. A client adds which
    /// entry point asked, and of what.
    let describe (refusal : ChFlagsRefusal) : string =
        match refusal with
        | ChFlagsRefusal.UnmodelledFlavour flavour ->
            $"this kernel is %O{flavour}-flavoured, and file flags exist on Darwin only."
        | ChFlagsRefusal.Path refusal -> PathRefusal.describe refusal
        | ChFlagsRefusal.UnmodelledFlags flags ->
            $"flags 0x%x{flags} hold flags other than UF_HIDDEN (0x8000), which this kernel does not model. UF_IMMUTABLE, UF_APPEND and UF_NOUNLINK change what every later call may do to the object."
        | ChFlagsRefusal.UnmeasuredCaller inode ->
            $"the caller does not own inode %O{inode}, or is privileged. Darwin's manual page gives EPERM for a caller who neither owns the object nor is privileged, but Darwin 27.3 lets one set the flags the object already has; what it answers otherwise is not measured."
        | ChFlagsRefusal.Devfs inode ->
            $"the object is inode %O{inode}, on Darwin's devfs. Measured on Darwin 27.3, fchflags of /dev/null is ENOTSUP, but no rule for the rest is known."
        | ChFlagsRefusal.UnmeasuredFileSystem fileSystem ->
            $"the object is on a %O{fileSystem} mount, whose server decides which file flags it keeps; only APFS has been measured."

    /// Which exception a public entry point raises this refusal as.
    let kind (refusal : ChFlagsRefusal) : RefusalKind =
        match refusal with
        | ChFlagsRefusal.UnmodelledFlavour _ -> RefusalKind.NotOnPlatform
        | ChFlagsRefusal.Path inner -> PathRefusal.kind inner
        | ChFlagsRefusal.UnmodelledFlags _ -> RefusalKind.Unmodelled
        | ChFlagsRefusal.UnmeasuredCaller _ -> RefusalKind.Unmodelled
        | ChFlagsRefusal.Devfs _ -> RefusalKind.Unmodelled
        | ChFlagsRefusal.UnmeasuredFileSystem _ -> RefusalKind.Unmodelled

/// Why this kernel will not answer a `futimens(3)`.
[<RequireQualifiedAccess>]
type internal FUTimensRefusal =
    /// This kernel is not Darwin-flavoured. A Linux C library makes `futimens`
    /// of `utimensat(2)`, screening the descriptor first or not as it chooses.
    | UnmodelledFlavour of flavour : SimulatedUnixFlavour
    /// As for `utimensat(2)`.
    | Times of UTimensAtRefusal

[<RequireQualifiedAccess>]
module internal FUTimensRefusal =
    /// What this kernel knows about why it will not answer. A client adds which
    /// entry point asked, and of which descriptor.
    let describe (refusal : FUTimensRefusal) : string =
        match refusal with
        | FUTimensRefusal.UnmodelledFlavour flavour ->
            $"only Darwin's futimens is modelled, and this kernel is %O{flavour}, whose C library makes futimens of utimensat with a null path; make that call, after whatever the C library checks first (glibc 2.41 answers EBADF for a negative descriptor itself)."
        | FUTimensRefusal.Times refusal -> UTimensAtRefusal.describe refusal

    /// Which exception a public entry point raises this refusal as.
    let kind (refusal : FUTimensRefusal) : RefusalKind =
        match refusal with
        | FUTimensRefusal.UnmodelledFlavour _ -> RefusalKind.NotOnPlatform
        | FUTimensRefusal.Times inner -> UTimensAtRefusal.kind inner

/// <summary>
/// What <c>stat(2)</c>, <c>lstat(2)</c>, <c>fstat(2)</c> or <c>fstatat(2)</c> reported.
/// </summary>
/// <remarks>
/// This library's functions for those calls take the process's <c>struct stat</c> as a <c>UserBuffer</c>.
/// A call that would report a status through a <c>struct stat</c> naming no storage answers <c>EFAULT</c>
/// instead; every other errno comes first.
/// </remarks>
[<RequireQualifiedAccess>]
type FileStatusAnswer =
    /// <summary>
    /// The status of the inode which the path or descriptor named.
    /// </summary>
    /// <remarks>
    /// The client stores these fields into the process's <c>struct stat</c>, in the platform's layout
    /// (see "What every client does" in the README), and the process's call returns 0.
    /// </remarks>
    | Reported of status : FileStatus
    /// <summary>
    /// The process's call returns -1 with errno set to <c>error</c>, and the client leaves the process's
    /// <c>struct stat</c> untouched.
    /// </summary>
    | Failed of error : UnixError

/// What the process's `getcwd(3)` stores in its buffer, and what it returns.
///
/// On success the process's `getcwd` returns the pointer to its own buffer.
/// This library never sees that pointer, so the client returns the pointer it
/// already holds.
[<RequireQualifiedAccess ; NoComparison>]
type GetCwdAnswer =
    /// The client stores these bytes at the start of the process's buffer.
    /// They already end with a NUL, because `getcwd` writes the terminator
    /// itself. They fit: the kernel has compared the buffer's capacity with
    /// this exact sequence, NUL included, before answering.
    | Reported of path : ImmutableArray<byte>
    /// The process's call returns NULL with errno set to `error`.
    ///
    /// This says nothing about what the buffer holds afterwards. On Linux
    /// every failure leaves it untouched. Darwin's routine, which builds the path
    /// backwards from the end of the buffer, does not: where it climbs (see
    /// `UnixPathResolution.getcwd`) it leaves a NUL at the buffer's last byte and
    /// as much of the path as it had found before it, and a capacity of
    /// `PATH_MAX` or more can hold a stale path at the start as well. A client
    /// that leaves the buffer alone differs there only for a process that reads
    /// the buffer after a failure.
    | Failed of error : UnixError

/// Why this kernel will not answer a `getcwd`.
[<RequireQualifiedAccess>]
type internal GetCwdRefusal =
    /// The buffer has no answer at the step this `getcwd` reached — which is
    /// always the copy, never a screen: measured, neither flavour checks the
    /// destination's address before comparing sizes, so `getcwd(high, 1)` is
    /// ERANGE rather than EFAULT on both.
    | Buffer of BufferRefusal
    /// The destination names no writable storage, on a platform whose `getcwd`
    /// stores from user space. That is a fatal signal rather than an errno, and
    /// this kernel has no way to deliver one; answering EFAULT would turn a
    /// crash into a plausible wrong answer.
    ///
    /// Reported for every capacity of 2 or more, including calls that would
    /// have failed for another reason — because such a flavour may store before
    /// it decides which failure to report, and whether it has depends on a libc
    /// route this library cannot observe. It therefore over-refuses rather than
    /// answer some cells and die in others; the measurements are in
    /// https://github.com/Smaug123/WoofWare.PawPrint/blob/6b4aeb4fce455e8c187157ce020d1058fb0821bf/docs/divergences.md
    | FatalToTheProcess
    /// Under Linux, the current directory's path and its terminator are longer
    /// than `PATH_MAX`.
    ///
    /// The kernel answers `ENAMETOOLONG`, and glibc then finds the path itself by
    /// reading each directory above, which this library does not model there.
    | LongerThanLinuxReports of length : int
    /// The call opens directories, and has no descriptor below this kernel's
    /// bound to open one at.
    | DescriptorLimit of DescriptorLimitRefusal

[<RequireQualifiedAccess>]
module internal GetCwdRefusal =
    /// What this kernel knows about why it cannot answer a `getcwd`. The client
    /// supplies its own half — which entry point, and what the destination
    /// actually was, neither of which this library ever saw.
    let describe (refusal : GetCwdRefusal) : string =
        match refusal with
        | GetCwdRefusal.Buffer refusal -> BufferRefusal.describe refusal
        | GetCwdRefusal.FatalToTheProcess ->
            "the destination names no storage this caller can write, and this platform's `getcwd(3)` assembles the path with stores executed in the caller's own context rather than copying from the kernel. Measured against a `PROT_READ` page: Darwin dies on a signal (SIGSEGV unmapped, SIGBUS read-only) where Linux answers EFAULT. It can die that way on calls that would otherwise report ERANGE or ENOENT, because it stores before it decides -- so this is reported for any capacity of two or more, which over-refuses the cells where the real call answers without storing. A dead process is not an errno, and guessing which cell this is would answer one for a call that really dies."
        | GetCwdRefusal.LongerThanLinuxReports length ->
            $"the current directory's path is %d{length} bytes with its terminator, more than Linux's PATH_MAX. The kernel then answers ENAMETOOLONG, and glibc finds the path itself by reading each directory above, which this library does not model."
        | GetCwdRefusal.DescriptorLimit refusal -> DescriptorLimitRefusal.describe refusal

    /// Which exception a public entry point raises this refusal as.
    let kind (refusal : GetCwdRefusal) : RefusalKind =
        match refusal with
        | GetCwdRefusal.Buffer refusal -> BufferRefusal.kind refusal
        | GetCwdRefusal.FatalToTheProcess -> RefusalKind.Unmodelled
        | GetCwdRefusal.LongerThanLinuxReports _ -> RefusalKind.Unmodelled
        | GetCwdRefusal.DescriptorLimit refusal -> DescriptorLimitRefusal.kind refusal

/// An `access(2)` or `faccessat(2)` whose mode and flag words this kernel has
/// screened and accepted, paused at the point where it copies its path in.
/// Obtain one from `UnixPathResolution.access` or `UnixPathResolution.faccessat`,
/// and finish it with `UnixPathResolution.accessWithPath`.
[<NoEquality ; NoComparison>]
type PausedAccess<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
    =
    private
        {
            System : ProcessView<'Thread, 'Handler, 'Address>
            Directory : AtDirectory
            Arguments : AccessArguments
        }

/// Where a `*at` syscall's copied-in path is taken from.
[<RequireQualifiedAccess>]
type internal PathStart =
    /// Walk the path from this directory. A rooted path is walked from the root
    /// whatever this is.
    | Walk of directory : InodeNumber
    /// The path is empty and the call is about this inode, which `dirfd` names
    /// and need not be a directory.
    | StartingObject of inode : InodeNumber

/// The syscalls that resolve a path or a descriptor to an inode and report or
/// change its attributes, and those that report or change the current
/// directory.
///
/// Each path argument is a `PathArgumentBytes`: the bytes which the client
/// read at the process's pointer, or the client's report that it could not
/// read them. The kernel copies the argument in at the point where the real
/// call does.
///
/// "A path this kernel will not resolve" is one whose walk this library
/// refuses. On Darwin the usual case is a lookup of a name which a directory
/// does not bind byte for byte, while the directory binds another name that
/// might be an equivalent Unicode spelling of it (see "Names in the
/// filesystem" in the README). The rarer cases are a name longer than
/// `NAME_MAX` on Darwin's devfs, an empty path that names a pipe, a socket or
/// an event queue, and, under Linux's `fs.protected_symlinks`, a protected
/// symbolic link far down a chain of links.
[<RequireQualifiedAccess>]
module UnixPathResolution =

    /// `getname()`: copy a syscall's path argument in, as this system's kernel
    /// does, before anything looks at what it says. Every path-taking syscall
    /// here calls this at the point its kernel copies the pathname in.
    let internal copyIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (argument : PathArgumentBytes)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<UnixPath, UnixError>
        =
        PathArgument.copyIn (SimulatedUnixPlatform.pathLimits system.Machine.UnixPlatform) argument

    /// The directory a walk of `path`, given to a `*at` syscall with
    /// `directory`, starts from, or the errno the call answers instead.
    ///
    /// `path` is one this kernel has copied in: every flavour copies the path
    /// in before it looks `dirfd` up. A rooted path never looks `dirfd` up at
    /// all, so any `directory` starts it from the root. Otherwise `directory`
    /// names nothing (EBADF), something other than a directory (see
    /// `StartingPointRules.nonDirectoryAnswer`), or the directory to start
    /// from. The empty path is ENOENT either before that lookup or after it,
    /// as the platform's `StartingPointRules.EmptyPath` says.
    let internal walkStart<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (directory : AtDirectory)
        (path : UnixPath)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<InodeNumber, UnixError>
        =
        let rules = SimulatedUnixPlatform.startingPointRules system.Machine.UnixPlatform

        // The directory `directory` names, or what the call answers for one
        // that names no directory. The process holds the inode either way,
        // through its current directory or through an open description, so
        // the walk starts from whatever that directory has since become:
        // measured on both flavours, a directory renamed after it was opened
        // is walked from its new place, one removed after it was opened holds
        // no name and keeps its "..", and one made unsearchable after it was
        // opened refuses its first component.
        let startingDirectory () : Result<InodeNumber, UnixError> =
            match directory with
            | AtDirectory.CurrentDirectory -> Ok system.Process.CurrentDirectoryInode
            | AtDirectory.Descriptor fd ->

            match FileDescriptorRegistry.tryFind fd (UnixSystemState.fileDescriptors system) with
            | None -> Error UnixError.EBADF
            | Some description ->

            match description.Target with
            | OpenFileTarget.Directory (inode, _) -> Ok inode
            | OpenFileTarget.File _
            | OpenFileTarget.CharacterDevice _
            | OpenFileTarget.Fifo _
            | OpenFileTarget.Inotify _
            | OpenFileTarget.Pipe _
            | OpenFileTarget.Socket _
            | OpenFileTarget.Epoll _
            | OpenFileTarget.Kqueue _ -> Error (StartingPointRules.nonDirectoryAnswer rules description.Target)

        if UnixPath.isRooted path then
            Ok (VirtualFileSystem.root system.Machine.FileSystem)
        elif UnixPath.isEmpty path then
            match rules.EmptyPath with
            | EmptyPathRule.NoSuchEntryBeforeDescriptor -> Error UnixError.ENOENT
            | EmptyPathRule.NoSuchEntryAfterDescriptor ->
                startingDirectory () |> Result.bind (fun _ -> Error UnixError.ENOENT)
        else
            startingDirectory ()

    /// Where `path`, given to a `*at` syscall with `directory`, is taken from:
    /// `walkStart`, except that an empty path the call reads as naming its
    /// starting point names whatever `directory` names, a regular file or a
    /// device as well as a directory.
    ///
    /// Refuses an empty path naming a pipe, a socket or an event queue; see
    /// `PathRefusal.UnmodelledStartingObject`.
    let internal startOf<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (directory : AtDirectory)
        (emptyPath : EmptyPathMeaning)
        (path : UnixPath)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<PathStart, PathFailure>
        =
        match AtPathTarget.classify emptyPath directory path with
        | AtPathTarget.CurrentDirectory -> Ok (PathStart.StartingObject system.Process.CurrentDirectoryInode)
        | AtPathTarget.Descriptor fd ->

            match FileDescriptorRegistry.tryFind fd (UnixSystemState.fileDescriptors system) with
            | None -> Error (PathFailure.Errno UnixError.EBADF)
            | Some description ->

            match OpenFileTable.inodeOf description.Target with
            | Some inode -> Ok (PathStart.StartingObject inode)
            | None -> Error (PathFailure.Refused (PathRefusal.UnmodelledStartingObject fd))
        | AtPathTarget.Walked ->
            walkStart directory path system
            |> Result.map PathStart.Walk
            |> Result.mapError PathFailure.Errno

    /// <summary>
    /// The full result of walking <c>path</c>.
    /// </summary>
    /// <remarks>
    /// Callers that only want the resulting inode should use <c>resolvePath</c> instead.
    /// <c>path</c> is one this kernel has copied in, so within <c>PATH_MAX</c>; see
    /// <c>copyIn</c>.
    /// This function is for callers that must distinguish
    /// "the name exists" from "the name is free in a directory that exists", such as
    /// <c>rename</c>, <c>link</c>, and <c>open</c> with <c>O_CREAT</c>.
    ///
    /// A relative path starts where <c>directory</c> says (see <c>walkStart</c>): at the
    /// <i>inode</i> of the process's current directory or of the directory a descriptor is
    /// open on, not at a re-walk of a path to it.
    /// </remarks>
    let internal resolvePathFull<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (directory : AtDirectory)
        (policy : SymlinkPolicy)
        (trailingSeparatorPolicy : TrailingSeparatorPolicy)
        (path : UnixPath)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<Resolution, PathFailure>
        =
        // The held inode, not a re-walk of a path to it: a real process reaches
        // its current directory, or a directory it has open, through a reference
        // it already holds, so no component of that directory's own path is
        // looked up here and none of their permission bits are consulted.
        // Measured on both kernels — with the cwd at `outer/inner` and `outer`
        // unsearchable, a relative `lstat("target")` succeeds while
        // `lstat("../inner/target")` is EACCES.
        //
        // The starting directory *itself* is not exempt: the walk starts there
        // and checks its search bit the moment it consumes a component, which is
        // what makes `lstat("target")` EACCES when the cwd itself is
        // unsearchable — also measured on both.
        match walkStart directory path system with
        | Error error -> Error (PathFailure.Errno error)
        | Ok start ->

        PathWalk.resolveFull
            (SimulatedUnixPlatform.pathLimits system.Machine.UnixPlatform)
            system.Process.Credentials
            system.Machine.ProtectedFiles.Symlinks
            start
            policy
            trailingSeparatorPolicy
            path
            system.Machine.FileSystem

    /// <summary>
    /// <c>resolvePathFull</c>, but with resolution paused at the directory holding the final name.
    /// </summary>
    /// <remarks>
    /// This is here for <c>rename</c> under Linux.
    /// Linux's walk order resolves <i>both</i> paths' parents before looking up either final component.
    ///
    /// Finish such a walk with <c>PathWalk.completeResolution</c>.
    /// </remarks>
    let internal resolvePathParent<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (directory : AtDirectory)
        (policy : SymlinkPolicy)
        (trailingSeparatorPolicy : TrailingSeparatorPolicy)
        (path : UnixPath)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<PausedResolution, PathFailure>
        =
        match walkStart directory path system with
        | Error error -> Error (PathFailure.Errno error)
        | Ok start ->

        PathWalk.resolveParent
            (SimulatedUnixPlatform.pathLimits system.Machine.UnixPlatform)
            system.Process.Credentials
            system.Machine.ProtectedFiles.Symlinks
            start
            policy
            trailingSeparatorPolicy
            path
            system.Machine.FileSystem

    /// <summary>
    /// The inode a path names, or the errno the lookup would return to the caller.
    /// </summary>
    /// <remarks>
    /// This is the call path for every non-creating caller.
    /// </remarks>
    let internal resolvePath<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (directory : AtDirectory)
        (policy : SymlinkPolicy)
        (path : UnixPath)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<InodeNumber, PathFailure>
        =
        resolvePathFull directory policy TrailingSeparatorPolicy.Demand path system
        |> Result.bind (fun resolution -> PathWalk.existingOf resolution.Target |> Result.mapError PathFailure.Errno)

    /// `resolvePath`, and the name the walk reached the inode through
    /// (`ReachedThrough.ofResolved`), for a call that changes the inode's attributes.
    let internal resolvePathReached<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (directory : AtDirectory)
        (policy : SymlinkPolicy)
        (path : UnixPath)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<InodeNumber * ReachedThrough, PathFailure>
        =
        resolvePathFull directory policy TrailingSeparatorPolicy.Demand path system
        |> Result.bind (fun resolution ->
            PathWalk.existingOf resolution.Target
            |> Result.mapError PathFailure.Errno
            |> Result.map (fun inode -> inode, ReachedThrough.ofResolved resolution.Target system.Machine.FileSystem)
        )

    /// The current directory, reached as the path "." reaches it.
    let private currentDirectoryReached<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : InodeNumber * ReachedThrough
        =
        let cwd = system.Process.CurrentDirectoryInode
        cwd, ReachedThrough.ofDirectory cwd system.Machine.FileSystem

    /// `count` as the platform's `stat(2)` would report it in `st_nlink`.
    let private reportedLinkCount (platform : SimulatedUnixPlatform) (count : int64) : int64 =
        match SimulatedUnixPlatform.linkCountCeiling platform with
        | Some ceiling -> min ceiling count
        | None -> count

    /// `st_flags` for an object which holds `UF_HIDDEN` if `hidden`. Measured 2026-10-02 by `stat-fields.c` on Darwin 27.0: 0 for a fresh
    /// regular file (a dot-file too), directory, symbolic link, FIFO and pipe,
    /// where `chflags(UF_HIDDEN)` on the same file does then report it.
    let private fileFlags (platform : SimulatedUnixPlatform) (hidden : bool) : uint32 option =
        if SimulatedUnixPlatform.reportsFileFlags platform then
            Some (if hidden then FileFlagRules.Hidden else 0u)
        else
            None

    /// The status of an inode this filesystem holds, or `None` if it holds no
    /// such inode.
    ///
    /// The whole of what a `stat`-family syscall reports; the syscalls differ
    /// only in how they reach the inode. `fstat` is this plus a descriptor
    /// lookup, and `stat`/`lstat` are this plus a path resolution.
    ///
    /// Refuses for a directory on an NFS mount, whose size and link count this
    /// kernel cannot state; see `StatRefusal`.
    let internal statOf<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (inode : InodeNumber)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<FileStatus, StatRefusal> option
        =
        match VirtualFileSystem.tryGet inode system.Machine.FileSystem with
        | None -> None
        | Some entry ->

        let permissions = Inode.permissions entry

        let fileSystem = system.Machine.FileSystem
        let flavour = SimulatedUnixPlatform.flavour system.Machine.UnixPlatform

        // The device filesystem's own `st_dev`, or the root filesystem's.
        let deviceId =
            match VirtualFileSystem.mountedRootOf inode fileSystem, system.Machine.DeviceMount with
            | None, _ -> VirtualFileSystem.deviceId
            | Some _, DeviceFileSystemMount.Devtmpfs devtmpfs -> devtmpfs.DeviceId
            | Some _, DeviceFileSystemMount.Devfs devfs -> devfs.DeviceId

        let onFileSystem = UnixMachineState.fileSystemOf inode system.Machine

        let sizeAndLinks : Result<int64 * int64, StatRefusal> =
            match entry.Content with
            | InodeContent.RegularFile (contents, _) ->
                Ok (FileContents.length contents, int64 (VirtualFileSystem.bindingCount inode fileSystem))
            // Measured 0 on both flavours, for every device.
            | InodeContent.CharacterDevice _ -> Ok (0L, int64 (VirtualFileSystem.bindingCount inode fileSystem))
            | InodeContent.Socket _ ->
                failwith
                    $"UnixPathResolution.statOf: inode %O{inode} is a socket. Nothing in this version makes one: InodeContent.Socket is unreachable until pathname sockets are modelled (this is a bug in this library)."
            // Measured 0 on both flavours, through the path and through either
            // end, whatever the FIFO holds.
            | InodeContent.Fifo _ -> Ok (0L, int64 (VirtualFileSystem.bindingCount inode fileSystem))
            // `readlink` reports the target's byte length as the link's size,
            // and a process can see it through `lstat`.
            | InodeContent.Symlink (target, _) ->
                Ok (
                    int64 (UnixByteString.length (SymlinkTarget.toByteString target)),
                    int64 (VirtualFileSystem.bindingCount inode fileSystem)
                )
            | InodeContent.Directory _ ->
                match onFileSystem with
                | InodeFileSystem.Devfs ->
                    Ok (Devfs.directorySize inode fileSystem, Devfs.directoryLinkCount inode fileSystem)
                | InodeFileSystem.Typed fsType ->

                match
                    EmulatedFileSystemType.directorySize fsType (VirtualFileSystem.entryCount inode fileSystem),
                    EmulatedFileSystemType.directoryLinkCount fsType inode fileSystem
                with
                | Some size, Some links -> Ok (size, links)
                | _ ->
                    match fsType with
                    | EmulatedFileSystemType.Nfs -> Error (StatRefusal.NfsDirectorySize inode)
                    | EmulatedFileSystemType.Tmpfs
                    | EmulatedFileSystemType.Apfs ->
                        failwith
                            $"UnixPathResolution.statOf: EmulatedFileSystemType states no size or no link count for a %O{fsType} directory, which has measured ones (this is a bug in this library)"

        let birthTime =
            // Withheld rather than reported when the platform has no
            // `st_birthtime`. The inode knows its birth either way; this governs
            // only what a process is told.
            if SimulatedUnixPlatform.reportsBirthTime system.Machine.UnixPlatform then
                Some entry.Times.Birth
            else
                None

        match sizeAndLinks with
        | Error refusal -> Some (Error refusal)
        | Ok (size, links) ->

        let ioBlockSize, allocatedBlocks =
            match onFileSystem with
            | InodeFileSystem.Devfs ->
                let ioBlockSize, allocatedBlocks = Devfs.allocation inode entry.Content size
                Some ioBlockSize, Some allocatedBlocks
            | InodeFileSystem.Typed fsType ->
                EmulatedFileSystemType.allocation
                    fsType
                    (SimulatedUnixPlatform.pageSize system.Machine.UnixPlatform)
                    entry.Content

        Some (
            Ok
                {
                    Mode = InodeContent.fileTypeBits entry.Content ||| PermissionBits.toInt permissions
                    UserId = entry.Owner.User
                    GroupId = entry.Owner.Group
                    Size = size
                    AccessTime = entry.Times.Access
                    ModificationTime = entry.Times.Modification
                    StatusChangeTime = entry.Times.StatusChange
                    BirthTime = birthTime
                    DeviceId = deviceId
                    Inode = inode
                    LinkCount = reportedLinkCount system.Machine.UnixPlatform links
                    SpecialFileDevice =
                        match entry.Content with
                        | InodeContent.CharacterDevice (number, _) -> DeviceNumber.specialFileDevice flavour number
                        | InodeContent.RegularFile _
                        | InodeContent.Directory _
                        | InodeContent.Symlink _ -> 0L
                        // Measured 0 on both flavours.
                        | InodeContent.Fifo _ -> 0L
                        | InodeContent.Socket _ ->
                            failwith
                                $"UnixPathResolution.statOf: inode %O{inode} is a socket. Nothing in this version makes one: InodeContent.Socket is unreachable until pathname sockets are modelled (this is a bug in this library)."
                    IoBlockSize = ioBlockSize
                    AllocatedBlocks = allocatedBlocks
                    FileFlags = fileFlags system.Machine.UnixPlatform entry.Hidden
                }
        )

    /// `answer` if the kernel's copy of the struct it reports out through
    /// `destination` succeeds, and `faulted` if `destination` names no
    /// storage. Each of `stat`, `lstat`, `fstat`, `fstatat`, `statfs` and
    /// `fstatfs` makes this copy last, after every other check.
    let private storedThrough<'answer, 'Address>
        (destination : UserBuffer<'Address>)
        (answer : 'answer)
        (faulted : 'answer)
        : Result<'answer, BufferRefusal>
        =
        // Measured on both flavours (`docs/probes/stat-output-buffer`,
        // `stat-fault.c`): every errno the probe drew from those calls beat a
        // NULL struct, a `PROT_NONE` one and one at the top of the address
        // space alike, and each of those three answered EFAULT wherever a
        // writable struct succeeded.
        match destination with
        | UserBuffer.Mapped _ -> Ok answer
        | UserBuffer.Unmapped _ -> Ok faulted
        | UserBuffer.Opaque -> Error BufferRefusal.OpaqueAtTransfer
        | UserBuffer.Addressless -> Error BufferRefusal.AddresslessAtTransfer

    /// `answer`, once the kernel copies the status it reports out through
    /// `destination`. A failed answer copies nothing.
    let private storeStatus
        (destination : UserBuffer<'Address>)
        (answer : FileStatusAnswer)
        : Result<FileStatusAnswer, BufferRefusal>
        =
        match answer with
        | FileStatusAnswer.Failed _ -> Ok answer
        | FileStatusAnswer.Reported _ -> storedThrough destination answer (FileStatusAnswer.Failed UnixError.EFAULT)

    /// `answer`, once the kernel copies the statistics it reports out through
    /// `destination`. A failed answer copies nothing.
    let private storeStatistics
        (destination : UserBuffer<'Address>)
        (answer : FileSystemStatisticsAnswer)
        : Result<FileSystemStatisticsAnswer, BufferRefusal>
        =
        match answer with
        | FileSystemStatisticsAnswer.Failed _ -> Ok answer
        | FileSystemStatisticsAnswer.Reported _ ->
            storedThrough destination answer (FileSystemStatisticsAnswer.Failed UnixError.EFAULT)

    /// The status of `inode`, which the caller reached by `reachedBy ()`, as
    /// `stat` copies it out through `destination`.
    let private statInodeThrough<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (reachedBy : unit -> string)
        (inode : InodeNumber)
        (destination : UserBuffer<'Address>)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<FileStatusAnswer, StatRefusal>
        =
        match statOf inode system with
        | Some (Ok status) ->
            FileStatusAnswer.Reported status
            |> storeStatus destination
            |> Result.mapError StatRefusal.Buffer
        | Some (Error refusal) -> Error refusal
        | None ->
            failwith
                $"UnixPathResolution.stat: %s{reachedBy ()} reached inode %O{inode}, which the filesystem does not contain. Run UnixSystem.checkInvariants (this is a bug in this library)."

    /// `fstatat` without `AT_EMPTY_PATH`, of a path this kernel has already
    /// copied in, starting from `directory` if it is relative, with the
    /// process's `struct stat` at `destination`.
    let internal statParsed<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (directory : AtDirectory)
        (policy : SymlinkPolicy)
        (path : UnixPath)
        (destination : UserBuffer<'Address>)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<FileStatusAnswer, StatRefusal>
        =
        match resolvePath directory policy path system with
        | Error (PathFailure.Errno error) -> Ok (FileStatusAnswer.Failed error)
        | Error (PathFailure.Refused refusal) -> Error (StatRefusal.Path refusal)
        | Ok inode -> statInodeThrough (fun () -> $"resolving %O{path}") inode destination system

    /// `tryStat` once `Entry` has admitted its caller.
    let private tryStatIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (policy : SymlinkPolicy)
        (path : PathArgumentBytes)
        (destination : UserBuffer<'Address>)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<FileStatusAnswer, StatRefusal>
        =
        match copyIn path system with
        | Error error -> Ok (FileStatusAnswer.Failed error)
        | Ok path -> statParsed AtDirectory.CurrentDirectory policy path destination system

    /// `stat`, with a refusal answered as the `Error` rather than raised.
    let internal tryStat<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (policy : SymlinkPolicy)
        (path : PathArgumentBytes)
        (destination : UserBuffer<'Address>)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<FileStatusAnswer, StatRefusal>
        =
        Entry.call
            "UnixPathResolution.stat"
            CallerRequirement.Running
            caller
            Shape.answer
            (tryStatIn policy path destination)
            system

    /// `stat(2)` and `lstat(2)`: report the status of the inode which `path`
    /// names. The two differ only in whether a symbolic link in the final
    /// position is followed. Each is `fstatat` from `AT_FDCWD`, and `lstat`
    /// adds `AT_SYMLINK_NOFOLLOW`.
    ///
    /// The kernel copies `path` in before anything else. It answers EFAULT if
    /// the client could not read it (`PathArgumentBytes.Unreadable`), and
    /// ENAMETOOLONG if the process's memory held no NUL within
    /// `PathLimits.pathMaxBytes` bytes.
    ///
    /// `destination` is the process's `struct stat`, which the kernel copies
    /// the status out to last, after every other check: a call that would
    /// report a status answers EFAULT instead when `destination` is
    /// `UserBuffer.Unmapped`. Otherwise the client stores the reported status
    /// there (see `FileStatusAnswer`).
    ///
    /// This changes nothing and returns no system, because a `stat` records no
    /// access.
    ///
    /// Refused for a directory on an NFS mount, whose size and link count
    /// this kernel cannot state, for a path this kernel will not resolve
    /// (see "Names in the filesystem" in the README), and for a status
    /// reported through a `UserBuffer.Opaque` or `UserBuffer.Addressless`
    /// destination.
    let stat<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (policy : SymlinkPolicy)
        (path : PathArgumentBytes)
        (destination : UserBuffer<'Address>)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : FileStatusAnswer
        =
        tryStat caller policy path destination system
        |> Refusal.orRaise "UnixPathResolution.stat" StatRefusal.kind StatRefusal.describe

    /// What `fstat` of `fd` reports, before the kernel copies it out.
    let private fstatOf<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (fd : int)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<FileStatusAnswer, FStatRefusal>
        =
        match FileDescriptorRegistry.tryFindTarget fd (UnixSystemState.fileDescriptors system) with
        | None -> Ok (FileStatusAnswer.Failed UnixError.EBADF)
        | Some (OpenFileTarget.Kqueue _)
        | Some (OpenFileTarget.Epoll _)
        // On the anonymous inode an epoll instance is on: measured
        // (`inotify-probe.c` row I fstat), the same `st_dev` and `st_ino`,
        // mode 0600, one link.
        | Some (OpenFileTarget.Inotify _) -> Error FStatRefusal.EventQueue
        | Some (OpenFileTarget.Socket socketId) -> Error (FStatRefusal.Socket socketId)
        | Some (OpenFileTarget.Pipe (pipeId, pipeEnd)) ->
            let pipe = UnixMachineState.pipe pipeId system.Machine

            match pipe.Origin with
            | PipeOrigin.Launched _ -> Error (FStatRefusal.LaunchedPipe pipeId)
            | PipeOrigin.Made status ->

            let flavour = SimulatedUnixPlatform.flavour system.Machine.UnixPlatform
            let fifo = 0o010000

            // Linux reports 0 always. Darwin reports the bytes held, through the
            // write end too -- but not once the read end has closed, when the
            // write end reports 0 while FIONREAD on a surviving read end would
            // still see them.
            let readerGone =
                match pipeEnd with
                | PipeEnd.Read -> false
                | PipeEnd.Write -> not (UnixMachineState.pipeEndOpen pipeId pipe PipeEnd.Read system.Machine)

            let size =
                match flavour with
                | SimulatedUnixFlavour.Linux -> 0L
                | SimulatedUnixFlavour.Darwin ->
                    if readerGone then
                        0L
                    else
                        int64 (PipeBuffer.held pipe.Buffer)

            // Measured 2026-10-18 by `stat-blocks.c`: Darwin's write end
            // reports 16384, the size its buffer starts at, once the read end
            // has closed, however far the buffer had grown.
            let ioBlockSize =
                match flavour with
                | SimulatedUnixFlavour.Darwin when readerGone -> 16384L
                | SimulatedUnixFlavour.Linux
                | SimulatedUnixFlavour.Darwin -> PipeBuffer.ioBlockSize pipe.Buffer

            // Measured: Linux 0 always; Darwin 1 while the end reports bytes
            // held, which never exceed its `st_blksize`.
            let allocatedBlocks =
                match flavour with
                | SimulatedUnixFlavour.Linux -> 0L
                | SimulatedUnixFlavour.Darwin -> if size > 0L then 1L else 0L

            let inode =
                match status.Inodes, pipeEnd with
                | PipeInodes.Shared inode, _ -> inode
                | PipeInodes.PerEnd (readEnd, _), PipeEnd.Read -> readEnd
                | PipeInodes.PerEnd (_, writeEnd), PipeEnd.Write -> writeEnd

            let access =
                match flavour, pipeEnd with
                | SimulatedUnixFlavour.Linux, _
                | SimulatedUnixFlavour.Darwin, PipeEnd.Read -> status.Times.ReadEndAccess
                | SimulatedUnixFlavour.Darwin, PipeEnd.Write -> status.Times.Created

            // Darwin reports a pipe's birth time as 0: the epoch, not its
            // creation.
            let birthTime =
                if SimulatedUnixPlatform.reportsBirthTime system.Machine.UnixPlatform then
                    Some UnixTimestamp.epoch
                else
                    None

            // Measured 2026-10-02 by `stat-fields.c`: 1 through either end on
            // Linux 6.18.5 and 0 on Darwin 27.0, and the same through the read
            // end once the write end has closed.
            let links =
                match flavour with
                | SimulatedUnixFlavour.Linux -> 1L
                | SimulatedUnixFlavour.Darwin -> 0L

            {
                Mode = fifo ||| PermissionBits.toInt status.Permissions
                UserId = status.Owner.User
                GroupId = status.Owner.Group
                Size = size
                AccessTime = access
                ModificationTime = status.Times.Modification
                StatusChangeTime = status.Times.StatusChange
                BirthTime = birthTime
                DeviceId = system.Machine.PipeDevice
                Inode = inode
                LinkCount = reportedLinkCount system.Machine.UnixPlatform links
                // Measured 0 through either end on both flavours.
                SpecialFileDevice = 0L
                IoBlockSize = Some ioBlockSize
                AllocatedBlocks = Some allocatedBlocks
                FileFlags = fileFlags system.Machine.UnixPlatform false
            }
            |> FileStatusAnswer.Reported
            |> Ok
        | Some (OpenFileTarget.File (inode, _))
        | Some (OpenFileTarget.Directory (inode, _))
        | Some (OpenFileTarget.CharacterDevice (inode, _, _))
        // Measured on both flavours: `fstat` through either end of a FIFO, or
        // through an `O_RDWR` description, reports what `stat` of its path does.
        | Some (OpenFileTarget.Fifo (inode, _)) ->

        match statOf inode system with
        | Some (Ok status) -> Ok (FileStatusAnswer.Reported status)
        | Some (Error (StatRefusal.NfsDirectorySize inode)) -> Error (FStatRefusal.NfsDirectorySize inode)
        | Some (Error (StatRefusal.Path refusal)) ->
            failwith
                $"UnixPathResolution.fstat: reporting the status of inode %O{inode} refused a path, though fstat resolves none: %s{PathRefusal.describe refusal} (this is a bug in this library)."
        | Some (Error (StatRefusal.Buffer refusal)) ->
            failwith
                $"UnixPathResolution.fstat: reporting the status of inode %O{inode} refused a destination, though nothing has been copied out yet: %s{BufferRefusal.describe refusal} (this is a bug in this library)."
        | None ->
            failwith
                $"UnixPathResolution.fstat: fd %d{fd} names inode %O{inode}, which the filesystem does not contain. A descriptor outliving its inode means an unlink or rmdir removed a still-open file or directory; the open file description must keep it alive (this is a bug in this library)."

    /// `tryFstat` once `Entry` has admitted its caller.
    let private tryFstatIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (fd : int)
        (destination : UserBuffer<'Address>)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<FileStatusAnswer, FStatRefusal>
        =
        match fstatOf fd system, destination with
        | Ok answer, _ -> storeStatus destination answer |> Result.mapError FStatRefusal.Buffer
        // A real kernel reports a status for each of these, which this kernel
        // cannot state; but the status is copied out last, so through no
        // storage the call answers EFAULT whatever it held. Measured on both
        // flavours for an inherited pipe, a socket and an event queue
        // (`docs/probes/stat-output-buffer`). Not for a directory on NFS, whose
        // status the server's GETATTR may fail to supply.
        | Error (FStatRefusal.LaunchedPipe _), UserBuffer.Unmapped _
        | Error FStatRefusal.EventQueue, UserBuffer.Unmapped _
        | Error (FStatRefusal.Socket _), UserBuffer.Unmapped _ -> Ok (FileStatusAnswer.Failed UnixError.EFAULT)
        | Error refusal, _ -> Error refusal

    /// `fstat`, with a refusal answered as the `Error` rather than raised.
    let internal tryFstat<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (destination : UserBuffer<'Address>)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<FileStatusAnswer, FStatRefusal>
        =
        Entry.call
            "UnixPathResolution.fstat"
            CallerRequirement.Running
            caller
            Shape.answer
            (tryFstatIn fd destination)
            system

    /// `fstat(2)`: report the status of the inode which `fd` names.
    ///
    /// `destination` is the process's `struct stat`, which the kernel copies
    /// the status out to last: EBADF comes first, and a call that would
    /// report a status answers EFAULT instead when `destination` is
    /// `UserBuffer.Unmapped`. Otherwise the client stores the reported status
    /// there (see `FileStatusAnswer`).
    ///
    /// This changes nothing and returns no system, because a real `fstat`
    /// records no access.
    ///
    /// An end of a pipe which the process made reports `S_IFIFO`, with each
    /// flavour's own permission bits, size, timestamps and identity: see
    /// `PipeInodes`, `PipeTimes` and `UnixBootImage.withPipeDevice`.
    ///
    /// Refused for a descriptor for which this kernel holds no inode (an event
    /// queue or a socket), and for an end of a pipe with which the process was
    /// launched, because that pipe's owner and timestamps come from whatever
    /// launched the process, which this kernel does not model. Each of those
    /// answers EFAULT through a `UserBuffer.Unmapped` destination, since the
    /// status it cannot state would never reach the process. Also refused for
    /// a directory on an NFS mount, and for a status reported through a
    /// `UserBuffer.Opaque` or `UserBuffer.Addressless` destination, as `stat`
    /// is.
    let fstat<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (destination : UserBuffer<'Address>)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : FileStatusAnswer
        =
        tryFstat caller fd destination system
        |> Refusal.orRaise "UnixPathResolution.fstat" FStatRefusal.kind FStatRefusal.describe

    /// `tryFstatat` once `Entry` has admitted its caller.
    let private tryFstatatIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (dirfd : int)
        (path : PathArgumentBytes)
        (destination : UserBuffer<'Address>)
        (flags : int)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<FileStatusAnswer, FStatAtRefusal>
        =
        let flavour = SimulatedUnixPlatform.flavour system.Machine.UnixPlatform

        match AtFlags.screen flavour (AtFlagRules.fstatat flavour) flags with
        | AtFlagScreen.Failed error -> Ok (FileStatusAnswer.Failed error)
        | AtFlagScreen.Unmodelled refused -> Error (FStatAtRefusal.UnmodelledFlags refused)
        | AtFlagScreen.Screened arguments ->

        let directory = AtDirectory.decode flavour dirfd

        // What the empty path reports under `AT_EMPTY_PATH`: what `dirfd`
        // names, or the current directory for `AT_FDCWD`.
        let startingPoint () : Result<FileStatusAnswer, FStatAtRefusal> =
            match directory with
            | AtDirectory.Descriptor fd -> tryFstatIn fd destination system |> Result.mapError FStatAtRefusal.Descriptor
            | AtDirectory.CurrentDirectory ->
                statInodeThrough
                    (fun () -> "the current directory")
                    system.Process.CurrentDirectoryInode
                    destination
                    system
                |> Result.mapError FStatAtRefusal.Stat

        match arguments.EmptyPath, path with
        | EmptyPathMeaning.NamesStartingPoint, PathArgumentBytes.Unreadable ->
            // A NULL pathname reads as the empty one, and any other unreadable
            // one faults as it is copied in, ahead of `dirfd` (measured,
            // `docs/probes/stat-output-buffer`: EFAULT through a closed
            // descriptor too). Where the empty path would also answer EFAULT,
            // so does the call, whichever the pathname was.
            match startingPoint () with
            | Ok (FileStatusAnswer.Failed UnixError.EFAULT) -> Ok (FileStatusAnswer.Failed UnixError.EFAULT)
            | Ok _
            | Error _ -> Error FStatAtRefusal.UnreadableEmptyPath
        | EmptyPathMeaning.NamesStartingPoint, PathArgumentBytes.Bytes _
        | EmptyPathMeaning.Walked, _ ->

        match copyIn path system with
        | Error error -> Ok (FileStatusAnswer.Failed error)
        | Ok path ->

        // Measured by `fstatat-empty-path.c` on Linux 6.18.5: under
        // AT_EMPTY_PATH an empty path reports, byte for byte, what fstat of
        // the descriptor does (or stat of "." for AT_FDCWD), for every kind of
        // descriptor, AT_SYMLINK_NOFOLLOW or not; and a path that is not
        // empty answers as it does without the flag.
        match AtPathTarget.classify arguments.EmptyPath directory path with
        | AtPathTarget.Descriptor _
        | AtPathTarget.CurrentDirectory -> startingPoint ()
        | AtPathTarget.Walked ->
            statParsed directory arguments.FinalSymlink path destination system
            |> Result.mapError FStatAtRefusal.Stat

    /// `fstatat`, with a refusal answered as the `Error` rather than raised.
    let internal tryFstatat<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (dirfd : int)
        (path : PathArgumentBytes)
        (destination : UserBuffer<'Address>)
        (flags : int)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<FileStatusAnswer, FStatAtRefusal>
        =
        Entry.call
            "UnixPathResolution.fstatat"
            CallerRequirement.Running
            caller
            Shape.answer
            (tryFstatatIn dirfd path destination flags)
            system

    /// `fstatat(2)`: report the status of the inode `path` names, starting
    /// from `dirfd` if it is relative; `stat(2)` and `lstat(2)` are this from
    /// the current directory.
    ///
    /// `dirfd` and `flags` are raw, in this platform's own numbering. The flag
    /// word is screened before anything else: Linux accepts
    /// `AT_SYMLINK_NOFOLLOW` (0x100) and `AT_EMPTY_PATH` (0x1000), and Darwin
    /// `AT_SYMLINK_NOFOLLOW` (0x20); each answers EINVAL for any other flag,
    /// except those it accepts and this library does not model, which are
    /// refused. `path` is the argument's bytes, copied in next. A relative path
    /// then starts where `dirfd` says, as every `*at` call's does, and resolves
    /// as `stat`'s does.
    ///
    /// Under Linux's `AT_EMPTY_PATH` an empty path names what `dirfd` names,
    /// whatever kind of descriptor it is, and the call reports exactly what
    /// `fstat` would of it, or what `stat` would of the current directory for
    /// `AT_FDCWD`. A path that is not empty is resolved as if the flag were
    /// absent.
    ///
    /// `destination` is the process's `struct stat`, which the kernel copies
    /// the status out to last, as `stat` does: a call that would report a
    /// status answers EFAULT instead when `destination` is
    /// `UserBuffer.Unmapped`. Like `stat` and `fstat`, this changes nothing
    /// and returns no system (see `FileStatusAnswer`).
    ///
    /// Refused for the flags which this library does not model, for
    /// `PathArgumentBytes.Unreadable` under Linux's `AT_EMPTY_PATH` (Linux
    /// reads a NULL pathname there as the empty one, and `Unreadable` does not
    /// say whether the pointer was NULL) unless the empty path would answer
    /// EFAULT too, and for whatever `stat` or `fstat` refuses about the object
    /// the call reaches or about the destination.
    let fstatat<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (dirfd : int)
        (path : PathArgumentBytes)
        (destination : UserBuffer<'Address>)
        (flags : int)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : FileStatusAnswer
        =
        tryFstatat caller dirfd path destination flags system
        |> Refusal.orRaise "UnixPathResolution.fstatat" FStatAtRefusal.kind FStatAtRefusal.describe

    /// What `chmod` and `fchmod` do once they have reached `inode`, which is a
    /// regular file, a device, a directory, or a symbolic link on a flavour
    /// whose links change (`SymlinkModeChange.ChangesLink`), this filesystem
    /// holds: EPERM changing nothing, or the new bits with `ctime` moved.
    /// The caller reached `inode` `through` a path or a descriptor.
    ///
    /// On Darwin's devfs, EPERM to every unprivileged caller, its owner
    /// included, and refused to a privileged one.
    let private changeModeOf<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (through : ReachedThrough)
        (inode : InodeNumber)
        (mode : int)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<SyscallAnswer * ProcessView<'Thread, 'Handler, 'Address>, DevfsAttributeRefusal>
        =
        let entry =
            VirtualFileSystem.get "UnixPathResolution.changeModeOf" inode system.Machine.FileSystem

        // Measured on Darwin 27.0 (`docs/probes/devfs-darwin`, NS and CONSOLE
        // rows): `chmod` of `/dev`, `/dev/null` and `/dev/monotonic` is EPERM,
        // and so is that of `/dev/console` by its owner, to its own mode.
        if VirtualFileSystem.isOnDevfs inode system.Machine.FileSystem then
            match CallerPrivilege.ofCredentials system.Process.Credentials with
            | CallerPrivilege.Unprivileged -> Ok (SyscallAnswer.Failed UnixError.EPERM, system)
            | CallerPrivilege.Privileged -> Error (DevfsAttributeRefusal.PrivilegedCaller inode)
        else

        match PermissionBits.afterModeChange (Standing.toward system.Process.Credentials entry.Owner) mode with
        | ModeChange.Forbidden -> Ok (SyscallAnswer.Failed UnixError.EPERM, system)
        | ModeChange.Permitted bits ->

        let now = UnixMachineState.realtime system.Scheduling system.Machine

        let set =
            { AttributesSet.none with
                Mode = true
            }

        Ok (
            SyscallAnswer.Completed 0L,
            { system with
                Machine =
                    UnixMachineState.commitFileSystem
                        (ChangeNotice.SetAttributes (through, set))
                        (VirtualFileSystem.setPermissions inode bits now system.Machine.FileSystem)
                        system.Machine
            }
        )

    /// `fchmodat` without `AT_EMPTY_PATH`, of a path this kernel has already
    /// copied in, starting from `directory` if it is relative.
    let internal chmodParsed<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (directory : AtDirectory)
        (policy : SymlinkPolicy)
        (path : UnixPath)
        (mode : int)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<SyscallAnswer * ProcessView<'Thread, 'Handler, 'Address>, ChModRefusal>
        =
        // Measured on both platforms (`chmod-rules.c`): through a link to a
        // file or a directory the target changes and the link does not;
        // "d/" and "ld/" are the directory, "f/" and "lf/" ENOTDIR, a
        // dangling link and an absent name ENOENT, a link to itself ELOOP,
        // the empty path ENOENT and "f/under" ENOTDIR. Those are exactly what
        // `Follow` with a demanded trailing separator answers. Under
        // AT_SYMLINK_NOFOLLOW (`chmod-chown-at.c`, NOFOLLOW; `lchmod-rules.c`,
        // CALLS) a final link is the link itself, dangling or looping or not,
        // and "ld/" is still the directory and "lf/" ENOTDIR, as
        // `NoFollowFinal` answers.
        match resolvePathReached directory policy path system with
        | Error (PathFailure.Errno error) -> Ok (SyscallAnswer.Failed error, system)
        | Error (PathFailure.Refused refusal) -> Error (ChModRefusal.Path refusal)
        | Ok (inode, through) ->

        let entry =
            VirtualFileSystem.get "UnixPathResolution.chmodParsed" inode system.Machine.FileSystem

        let changeable =
            match entry.Content with
            | InodeContent.Symlink _ ->
                match SimulatedUnixPlatform.symlinkModeChange system.Machine.UnixPlatform with
                | SymlinkModeChange.NotSupported -> false
                | SymlinkModeChange.ChangesLink -> true
            | InodeContent.RegularFile _
            | InodeContent.Directory _
            | InodeContent.Socket _
            | InodeContent.Fifo _
            | InodeContent.CharacterDevice _ -> true

        if changeable then
            changeModeOf through inode mode system |> Result.mapError ChModRefusal.Devfs
        else
            Ok (SyscallAnswer.Failed UnixError.EOPNOTSUPP, system)

    /// What `fd` names, if it is live, and the object a description of it is:
    /// one lookup.
    let private objectReached<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (fd : int)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : (ReachedDescription * OpenFileObject) option
        =
        FileDescriptorRegistry.tryFindReached fd (UnixSystemState.fileDescriptors system)
        |> Option.map (fun reached -> reached, OpenFileDescription.object reached.Id reached.Description)

    /// `tryChmod` once `Entry` has admitted its caller.
    let private tryChmodIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (path : PathArgumentBytes)
        (mode : int)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<SyscallAnswer * ProcessView<'Thread, 'Handler, 'Address>, ChModRefusal>
        =
        match copyIn path system with
        | Error error -> Ok (SyscallAnswer.Failed error, system)
        | Ok path -> chmodParsed AtDirectory.CurrentDirectory SymlinkPolicy.Follow path mode system

    /// `chmod`, with a refusal answered as the `Error` rather than raised.
    let internal tryChmod<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (path : PathArgumentBytes)
        (mode : int)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<SyscallAnswer * UnixSystem<'Thread, 'Handler, 'Address>, ChModRefusal>
        =
        Entry.call
            "UnixPathResolution.chmod"
            CallerRequirement.Running
            caller
            (Shape.result Shape.withSystem)
            (tryChmodIn path mode)
            system

    /// `chmod(2)`: change the mode of the inode which `path` names. This is
    /// `fchmodat` from `AT_FDCWD` with no flags.
    ///
    /// `mode` is the raw mode word, of which only the low twelve bits are read.
    /// An unprivileged caller that does not own the inode is answered EPERM.
    /// One that owns it gets every bit it asks for, except that `S_ISGID` is
    /// silently dropped when the caller is not in the inode's group. A
    /// privileged caller gets exactly the twelve bits it asks for.
    ///
    /// A symbolic link in the final position is followed, so the link's target
    /// changes and a dangling link is ENOENT. Every failure other than EPERM
    /// comes from resolving the path.
    ///
    /// Refused for a path this kernel will not resolve (see "Names in the
    /// filesystem" in the README), and for a privileged caller's change to an
    /// inode on Darwin's devfs.
    ///
    /// The kernel copies `path` in before anything else. It answers EFAULT if
    /// the client could not read it (`PathArgumentBytes.Unreadable`), and
    /// ENAMETOOLONG if the process's memory held no NUL within
    /// `PathLimits.pathMaxBytes` bytes.
    let chmod<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (path : PathArgumentBytes)
        (mode : int)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : SyscallAnswer * UnixSystem<'Thread, 'Handler, 'Address>
        =
        tryChmod caller path mode system
        |> Refusal.orRaise "UnixPathResolution.chmod" ChModRefusal.kind ChModRefusal.describe

    /// What `fchmod(2)` and `fchown(2)` reach through a descriptor. The two
    /// answer every kind alike, but for the change they make.
    [<RequireQualifiedAccess>]
    type private DescriptorAttributeTarget =
        /// An inode, reached through `through`.
        | Inode of inode : InodeNumber * through : ReachedThrough
        /// On Linux, an end of the pipe `pipe`, which the process made and
        /// whose status is `status`.
        | Pipe of pipe : PipeId * status : PipeStatus
        /// On Linux, a socket, whose mode and owner this kernel does not hold.
        | Socket of socket : SocketId
        /// On Linux, an end of the pipe `pipe`, which the process was launched
        /// with, whose mode and owner are the launcher's.
        | LaunchedPipe of pipe : PipeId
        /// The call answers this errno, changing nothing.
        | Fails of error : UnixError

    /// What `fchmod(2)` or `fchown(2)`, which `operation` names, reach
    /// through `fd`.
    let private descriptorAttributeTarget<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (operation : string)
        (fd : int)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : DescriptorAttributeTarget
        =
        let flavour = SimulatedUnixPlatform.flavour system.Machine.UnixPlatform

        match objectReached fd system with
        | None -> DescriptorAttributeTarget.Fails UnixError.EBADF
        | Some (reached, OpenFileObject.File inode) ->
            DescriptorAttributeTarget.Inode (inode, ReachedDescription.through operation reached)
        // An epoll instance (Linux) and a kqueue (Darwin).
        | Some (_, OpenFileObject.AnonymousInode) -> DescriptorAttributeTarget.Fails UnixError.EOPNOTSUPP
        | Some (_, OpenFileObject.Kqueue _) -> DescriptorAttributeTarget.Fails UnixError.EINVAL
        | Some (_, OpenFileObject.Socket socket) ->
            match flavour with
            | SimulatedUnixFlavour.Linux -> DescriptorAttributeTarget.Socket socket
            | SimulatedUnixFlavour.Darwin -> DescriptorAttributeTarget.Fails UnixError.EINVAL
        | Some (_, OpenFileObject.Pipe pipeId) ->
            match flavour with
            | SimulatedUnixFlavour.Darwin -> DescriptorAttributeTarget.Fails UnixError.EINVAL
            | SimulatedUnixFlavour.Linux ->

            match (UnixMachineState.pipe pipeId system.Machine).Origin with
            | PipeOrigin.Launched _ -> DescriptorAttributeTarget.LaunchedPipe pipeId
            | PipeOrigin.Made status -> DescriptorAttributeTarget.Pipe (pipeId, status)

    /// `system` with the pipe `pipeId`, one the process made, reporting
    /// `status`.
    let private withPipeStatus<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (pipeId : PipeId)
        (status : PipeStatus)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : ProcessView<'Thread, 'Handler, 'Address>
        =
        { system with
            Machine = UnixMachineState.withMadePipeStatus pipeId status system.Machine
        }

    /// `tryFchmod` once `Entry` has admitted its caller.
    let private tryFchmodIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (fd : int)
        (mode : int)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<SyscallAnswer * ProcessView<'Thread, 'Handler, 'Address>, FChModRefusal>
        =
        // Measured on both platforms (`chmod-rules.c`): a regular file open
        // read-only, write-only and read-write, a directory, and a file whose
        // last name has gone, all change; someone else's file is EPERM
        // however it was opened; a closed descriptor and -1 are EBADF. The
        // rest is per flavour: Linux changes the mode of a pipe end and of an
        // AF_INET, AF_INET6 and AF_UNIX socket, stream or datagram, listening
        // or not (fstat reports the new mode), and answers EOPNOTSUPP for an
        // epoll instance; Darwin answers EINVAL for all of those and for a
        // kqueue. A Linux pipe follows the same rule as a file, over every
        // mode, for its owner in and out of its group, a non-owner in and out
        // of it, and root; the change shows through both ends, and moves both
        // ends' ctime and nothing else.
        match descriptorAttributeTarget "UnixPathResolution.fchmod" fd system with
        | DescriptorAttributeTarget.Fails error -> Ok (SyscallAnswer.Failed error, system)
        | DescriptorAttributeTarget.Socket socket -> Error (FChModRefusal.Socket socket)
        | DescriptorAttributeTarget.LaunchedPipe pipeId -> Error (FChModRefusal.LaunchedPipe pipeId)
        | DescriptorAttributeTarget.Inode (inode, through) ->
            changeModeOf through inode mode system |> Result.mapError FChModRefusal.Devfs
        | DescriptorAttributeTarget.Pipe (pipeId, status) ->

        match PermissionBits.afterModeChange (Standing.toward system.Process.Credentials status.Owner) mode with
        | ModeChange.Forbidden -> Ok (SyscallAnswer.Failed UnixError.EPERM, system)
        | ModeChange.Permitted bits ->

        let changed =
            { status with
                Permissions = bits
            }
            |> PipeStatus.statusChangedAt (UnixMachineState.realtime system.Scheduling system.Machine)

        Ok (SyscallAnswer.Completed 0L, withPipeStatus pipeId changed system)

    /// `fchmod`, with a refusal answered as the `Error` rather than raised.
    let internal tryFchmod<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (mode : int)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<SyscallAnswer * UnixSystem<'Thread, 'Handler, 'Address>, FChModRefusal>
        =
        Entry.call
            "UnixPathResolution.fchmod"
            CallerRequirement.Running
            caller
            (Shape.result Shape.withSystem)
            (tryFchmodIn fd mode)
            system

    /// `fchmod(2)`: change the mode of the inode `fd` names.
    ///
    /// `mode` is the raw mode word, as for `chmod`. The descriptor's access mode
    /// plays no part: a descriptor open only for reading will do.
    ///
    /// A descriptor naming something other than a regular file or a directory
    /// answers as its flavour does, which on Linux can be a refusal: a socket
    /// or an end of a launched pipe, whose mode this kernel does not hold.
    let fchmod<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (mode : int)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : SyscallAnswer * UnixSystem<'Thread, 'Handler, 'Address>
        =
        tryFchmod caller fd mode system
        |> Refusal.orRaise "UnixPathResolution.fchmod" FChModRefusal.kind FChModRefusal.describe

    /// What `chown`, `lchown` and `fchown` do once they have reached `inode`,
    /// which is an inode of any kind this filesystem holds: EPERM changing
    /// nothing, success changing nothing, or the new owner and bits with
    /// `ctime` moved. The caller reached `inode` `through` a path or a
    /// descriptor.
    ///
    /// On Darwin's devfs, a change that names an ID is refused.
    let private changeOwnerOf<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (through : ReachedThrough)
        (inode : InodeNumber)
        (user : UserId option)
        (group : GroupId option)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<SyscallAnswer * ProcessView<'Thread, 'Handler, 'Address>, DevfsAttributeRefusal>
        =
        let entry =
            VirtualFileSystem.get "UnixPathResolution.changeOwnerOf" inode system.Machine.FileSystem

        let platform = system.Machine.UnixPlatform
        let credentials = system.Process.Credentials

        let target, bits =
            match entry.Content with
            | InodeContent.RegularFile (_, bits)
            | InodeContent.CharacterDevice (_, bits)
            | InodeContent.Socket bits
            | InodeContent.Fifo bits -> OwnerChangeTarget.NonDirectory, bits
            | InodeContent.Directory directory -> OwnerChangeTarget.Directory, directory.Permissions
            | InodeContent.Symlink (_, bits) -> OwnerChangeTarget.NonDirectory, bits

        match
            OwnerChangeRules.verdict
                (SimulatedUnixPlatform.ownerChangeRule platform)
                (Standing.toward credentials entry.Owner)
                (OwnerChangeRequest.classify credentials entry.Owner user group)
                target
                bits
        with
        | OwnerChange.Forbidden -> Ok (SyscallAnswer.Failed UnixError.EPERM, system)
        | OwnerChange.Untouched -> Ok (SyscallAnswer.Completed 0L, system)
        // Measured on Darwin 27.0 (`docs/probes/devfs-darwin`, NS and CONSOLE
        // rows): `chown(-1, -1)` of `/dev/null` and `/dev/monotonic` succeeds,
        // a non-owner naming itself is EPERM, and the owner of `/dev/console`
        // naming its own IDs succeeds, at a change time this kernel cannot say.
        | OwnerChange.Changed _ when VirtualFileSystem.isOnDevfs inode system.Machine.FileSystem ->
            Error (DevfsAttributeRefusal.OwnerChange inode)
        | OwnerChange.Changed changed ->

        let now = UnixMachineState.realtime system.Scheduling system.Machine

        let owner =
            {
                User = defaultArg user entry.Owner.User
                Group = defaultArg group entry.Owner.Group
            }

        let mutation = VirtualFileSystem.setOwner inode owner now system.Machine.FileSystem

        // Measured on Darwin (`chmod-chown-at.c`, LINKSETID): a link's set-ID
        // bits go exactly as a regular file's do. One mutation with the owner's,
        // because a watcher hears of the two as one event (measured,
        // `inotify-delivery-probe.c` row Z chown-at-one-short).
        let mutation =
            if changed = bits then
                mutation
            else
                VfsMutation.andThen
                    (VirtualFileSystem.setPermissions inode changed now (VfsMutation.after mutation))
                    mutation

        // Measured (`inotify-delivery-probe.c` section C): naming neither ID
        // moves `ctime` and raises no event, and naming either, even the one
        // the inode has, raises `IN_ATTRIB`.
        let set =
            { AttributesSet.none with
                Owner = user.IsSome || group.IsSome
                Mode = changed <> bits
            }

        Ok (
            SyscallAnswer.Completed 0L,
            { system with
                Machine =
                    UnixMachineState.commitFileSystem
                        (ChangeNotice.SetAttributes (through, set))
                        mutation
                        system.Machine
            }
        )

    /// `fchownat` without `AT_EMPTY_PATH`, of a path this kernel has already
    /// copied in, starting from `directory` if it is relative.
    let internal chownParsed<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (directory : AtDirectory)
        (policy : SymlinkPolicy)
        (path : UnixPath)
        (user : UserId option)
        (group : GroupId option)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<SyscallAnswer * ProcessView<'Thread, 'Handler, 'Address>, ChOwnRefusal>
        =
        // Measured on both platforms (`chown-rules.c`): through a link to a
        // file or a directory the target changes and the link does not;
        // "d/" and "ld/" are the directory, "f/" and "lf/" ENOTDIR, a
        // dangling link and an absent name ENOENT, a link to itself ELOOP,
        // the empty path ENOENT, "f/under" ENOTDIR, and a path through an
        // unsearchable directory EACCES even naming another's uid. Someone
        // else's file named as "f/" or "f/under" is ENOTDIR, not EPERM.
        // Without following (`lchown`): a link to a file, a link to a
        // directory, a dangling link and a link to itself each change
        // themselves; "ld/" changes the directory and "lf/" is ENOTDIR; the
        // remaining path rows answer as `chown`'s do. `chmod-chown-at.c`
        // (LCHOWN): `fchownat` with AT_SYMLINK_NOFOLLOW answers every one of
        // those as `lchown` does.
        match resolvePathReached directory policy path system with
        | Error (PathFailure.Errno error) -> Ok (SyscallAnswer.Failed error, system)
        | Error (PathFailure.Refused refusal) -> Error (ChOwnRefusal.Path refusal)
        | Ok (inode, through) ->
            changeOwnerOf through inode user group system
            |> Result.mapError ChOwnRefusal.Devfs

    /// `tryChown` once `Entry` has admitted its caller.
    let private tryChownIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (path : PathArgumentBytes)
        (user : UserId option)
        (group : GroupId option)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<SyscallAnswer * ProcessView<'Thread, 'Handler, 'Address>, ChOwnRefusal>
        =
        match copyIn path system with
        | Error error -> Ok (SyscallAnswer.Failed error, system)
        | Ok path -> chownParsed AtDirectory.CurrentDirectory SymlinkPolicy.Follow path user group system

    /// `chown`, with a refusal answered as the `Error` rather than raised.
    let internal tryChown<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (path : PathArgumentBytes)
        (user : UserId option)
        (group : GroupId option)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<SyscallAnswer * UnixSystem<'Thread, 'Handler, 'Address>, ChOwnRefusal>
        =
        Entry.call
            "UnixPathResolution.chown"
            CallerRequirement.Running
            caller
            (Shape.result Shape.withSystem)
            (tryChownIn path user group)
            system

    /// `chown(2)`: change the owner and group of the inode `path` names. This
    /// is `fchownat` from `AT_FDCWD` with no flags.
    ///
    /// `None` is `(uid_t)-1` or `(gid_t)-1`, which leaves that ID as it is.
    /// Who may name which IDs, and which set-ID bits a change clears, is the
    /// platform's `OwnerChangeRule` (`SimulatedUnixPlatform.ownerChangeRule`).
    ///
    /// A symbolic link in the final position is followed, so the link's target
    /// changes and a dangling link is ENOENT. Every failure other than EPERM
    /// comes from resolving the path, and comes first: a path through a
    /// directory which the caller may not search is EACCES whatever it asks.
    ///
    /// Refused for a path this kernel will not resolve (see "Names in the
    /// filesystem" in the README), and on Darwin's devfs for a privileged
    /// caller's change and for an owner change that names an ID.
    ///
    /// The kernel copies `path` in before anything else. It answers EFAULT if
    /// the client could not read it (`PathArgumentBytes.Unreadable`), and
    /// ENAMETOOLONG if the process's memory held no NUL within
    /// `PathLimits.pathMaxBytes` bytes.
    let chown<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (path : PathArgumentBytes)
        (user : UserId option)
        (group : GroupId option)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : SyscallAnswer * UnixSystem<'Thread, 'Handler, 'Address>
        =
        tryChown caller path user group system
        |> Refusal.orRaise "UnixPathResolution.chown" ChOwnRefusal.kind ChOwnRefusal.describe

    /// `tryLchown` once `Entry` has admitted its caller.
    let private tryLchownIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (path : PathArgumentBytes)
        (user : UserId option)
        (group : GroupId option)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<SyscallAnswer * ProcessView<'Thread, 'Handler, 'Address>, ChOwnRefusal>
        =
        match copyIn path system with
        | Error error -> Ok (SyscallAnswer.Failed error, system)
        | Ok path -> chownParsed AtDirectory.CurrentDirectory SymlinkPolicy.NoFollowFinal path user group system

    /// `lchown`, with a refusal answered as the `Error` rather than raised.
    let internal tryLchown<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (path : PathArgumentBytes)
        (user : UserId option)
        (group : GroupId option)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<SyscallAnswer * UnixSystem<'Thread, 'Handler, 'Address>, ChOwnRefusal>
        =
        Entry.call
            "UnixPathResolution.lchown"
            CallerRequirement.Running
            caller
            (Shape.result Shape.withSystem)
            (tryLchownIn path user group)
            system

    /// `lchown(2)`: change the owner and group of the inode `path` names,
    /// without following a symbolic link in the final position, so a link
    /// itself changes. This is `fchownat` from `AT_FDCWD` with
    /// `AT_SYMLINK_NOFOLLOW`.
    ///
    /// A trailing separator makes the final component a directory, so "l/" for
    /// a link to a directory changes the directory, and for a link to anything
    /// else is ENOTDIR. Otherwise as `chown`.
    ///
    /// The kernel copies `path` in before anything else. It answers EFAULT if
    /// the client could not read it (`PathArgumentBytes.Unreadable`), and
    /// ENAMETOOLONG if the process's memory held no NUL within
    /// `PathLimits.pathMaxBytes` bytes.
    let lchown<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (path : PathArgumentBytes)
        (user : UserId option)
        (group : GroupId option)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : SyscallAnswer * UnixSystem<'Thread, 'Handler, 'Address>
        =
        tryLchown caller path user group system
        |> Refusal.orRaise "UnixPathResolution.lchown" ChOwnRefusal.kind ChOwnRefusal.describe

    /// `tryFchown` once `Entry` has admitted its caller.
    let private tryFchownIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (fd : int)
        (user : UserId option)
        (group : GroupId option)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<SyscallAnswer * ProcessView<'Thread, 'Handler, 'Address>, FChOwnRefusal>
        =
        // Measured on both platforms (`chown-rules.c`): a regular file open
        // read-only, write-only and read-write, a directory, and a file whose
        // last name has gone, all change; someone else's file opened for
        // reading answers as `chown` would; a closed descriptor and -1 are
        // EBADF. Per flavour: Linux changes the owner of a pipe end (by the
        // same rule as a file, over every mode, for every caller standing,
        // seen through both ends, moving both ends' ctime) and of an AF_INET,
        // AF_INET6 and AF_UNIX socket, stream or datagram, and answers
        // EOPNOTSUPP for an epoll instance whoever asks; Darwin answers EINVAL
        // for a pipe end, every one of those sockets, and a kqueue.
        match descriptorAttributeTarget "UnixPathResolution.fchown" fd system with
        | DescriptorAttributeTarget.Fails error -> Ok (SyscallAnswer.Failed error, system)
        | DescriptorAttributeTarget.Socket socket -> Error (FChOwnRefusal.Socket socket)
        | DescriptorAttributeTarget.LaunchedPipe pipeId -> Error (FChOwnRefusal.LaunchedPipe pipeId)
        | DescriptorAttributeTarget.Inode (inode, through) ->
            changeOwnerOf through inode user group system
            |> Result.mapError FChOwnRefusal.Devfs
        | DescriptorAttributeTarget.Pipe (pipeId, status) ->

        let credentials = system.Process.Credentials

        match
            OwnerChangeRules.verdict
                (SimulatedUnixPlatform.ownerChangeRule system.Machine.UnixPlatform)
                (Standing.toward credentials status.Owner)
                (OwnerChangeRequest.classify credentials status.Owner user group)
                OwnerChangeTarget.NonDirectory
                status.Permissions
        with
        | OwnerChange.Forbidden -> Ok (SyscallAnswer.Failed UnixError.EPERM, system)
        | OwnerChange.Untouched -> Ok (SyscallAnswer.Completed 0L, system)
        | OwnerChange.Changed bits ->

        let changed =
            { status with
                Owner =
                    {
                        User = defaultArg user status.Owner.User
                        Group = defaultArg group status.Owner.Group
                    }
                Permissions = bits
            }
            |> PipeStatus.statusChangedAt (UnixMachineState.realtime system.Scheduling system.Machine)

        Ok (SyscallAnswer.Completed 0L, withPipeStatus pipeId changed system)

    /// `fchown`, with a refusal answered as the `Error` rather than raised.
    let internal tryFchown<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (user : UserId option)
        (group : GroupId option)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<SyscallAnswer * UnixSystem<'Thread, 'Handler, 'Address>, FChOwnRefusal>
        =
        Entry.call
            "UnixPathResolution.fchown"
            CallerRequirement.Running
            caller
            (Shape.result Shape.withSystem)
            (tryFchownIn fd user group)
            system

    /// `fchown(2)`: change the owner and group of the inode `fd` names.
    ///
    /// `None` is `(uid_t)-1` or `(gid_t)-1`, as for `chown`. The descriptor's
    /// access mode plays no part: a descriptor open only for reading will do.
    ///
    /// A descriptor naming something other than a regular file or a directory
    /// answers as its flavour does, which on Linux can be a refusal: a socket
    /// or an end of a launched pipe, whose owner this kernel does not hold.
    let fchown<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (user : UserId option)
        (group : GroupId option)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : SyscallAnswer * UnixSystem<'Thread, 'Handler, 'Address>
        =
        tryFchown caller fd user group system
        |> Refusal.orRaise "UnixPathResolution.fchown" FChOwnRefusal.kind FChOwnRefusal.describe

    /// `tryFchmodat` once `Entry` has admitted its caller.
    let private tryFchmodatIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (dirfd : int)
        (path : PathArgumentBytes)
        (mode : int)
        (flags : int)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<SyscallAnswer * ProcessView<'Thread, 'Handler, 'Address>, FChModAtRefusal>
        =
        let flavour = SimulatedUnixPlatform.flavour system.Machine.UnixPlatform

        match AtFlags.screen flavour (AtFlagRules.attributeChange flavour) flags with
        | AtFlagScreen.Failed error -> Ok (SyscallAnswer.Failed error, system)
        | AtFlagScreen.Unmodelled refused -> Error (FChModAtRefusal.UnmodelledFlags refused)
        | AtFlagScreen.Screened arguments ->

        let directory = AtDirectory.decode flavour dirfd

        // Measured by `chmod-chown-at.c` (EMPTY) on Linux 6.18.5, as root and
        // as uid 1000: under AT_EMPTY_PATH, NULL is EFAULT, and the empty path
        // answers and changes exactly what fchmod of the descriptor does (or
        // chmod of "." for AT_FDCWD), for every kind of descriptor -- pipes,
        // sockets, epoll, /dev/null, unlinked files, removed directories, one
        // root opened on the caller's behalf -- AT_SYMLINK_NOFOLLOW or not.
        // EMPTYPATH: a path that is not empty answers as it does without it.
        match copyIn path system with
        | Error error -> Ok (SyscallAnswer.Failed error, system)
        | Ok path ->

        match AtPathTarget.classify arguments.EmptyPath directory path with
        | AtPathTarget.Descriptor fd -> tryFchmodIn fd mode system |> Result.mapError FChModAtRefusal.Descriptor
        | AtPathTarget.CurrentDirectory ->
            let cwd, through = currentDirectoryReached system

            changeModeOf through cwd mode system
            |> Result.mapError (ChModRefusal.Devfs >> FChModAtRefusal.ChMod)
        | AtPathTarget.Walked ->
            chmodParsed directory arguments.FinalSymlink path mode system
            |> Result.mapError FChModAtRefusal.ChMod

    /// `fchmodat`, with a refusal answered as the `Error` rather than raised.
    let internal tryFchmodat<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (dirfd : int)
        (path : PathArgumentBytes)
        (mode : int)
        (flags : int)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<SyscallAnswer * UnixSystem<'Thread, 'Handler, 'Address>, FChModAtRefusal>
        =
        Entry.call
            "UnixPathResolution.fchmodat"
            CallerRequirement.Running
            caller
            (Shape.result Shape.withSystem)
            (tryFchmodatIn dirfd path mode flags)
            system

    /// `fchmodat(2)`: change the mode of the inode `path` names, starting
    /// from `dirfd` if it is relative; `chmod(2)` is this from the current
    /// directory with no flags.
    ///
    /// `dirfd` and `flags` are raw, in this platform's own numbering. The flag
    /// word is screened before anything else: Linux accepts
    /// `AT_SYMLINK_NOFOLLOW` (0x100) and `AT_EMPTY_PATH` (0x1000), and Darwin
    /// `AT_SYMLINK_NOFOLLOW` (0x20) and three flags this library does not
    /// model, which are refused; each answers EINVAL for a word carrying any
    /// other bit. `path` is the argument's bytes, copied in next. A relative
    /// path then starts where `dirfd` says, as every `*at` call's does, and the
    /// inode it names changes as under `chmod`.
    ///
    /// Under `AT_SYMLINK_NOFOLLOW` a symbolic link in the final position is
    /// itself the inode, and what that does is the flavour's
    /// (`SimulatedUnixPlatform.symlinkModeChange`): Linux answers EOPNOTSUPP,
    /// changing nothing; Darwin changes the link's own mode by `chmod`'s
    /// rule, moving the link's `ctime` and nothing of its target's.
    ///
    /// On Linux, glibc's `lchmod(3)` is this call from `AT_FDCWD` with
    /// `AT_SYMLINK_NOFOLLOW`. Darwin's is not: its libc calls `setattrlist(2)`
    /// instead, which answers a non-owner EACCES rather than EPERM, and
    /// answers EPERM for `S_ISGID` outside the inode's group rather than
    /// dropping the bit. This library does not model `setattrlist`.
    ///
    /// Under Linux's `AT_EMPTY_PATH` the empty path is `fchmod(2)` of
    /// `dirfd`, whatever kind of descriptor it is, or `chmod` of the current
    /// directory for `AT_FDCWD`; an unreadable pathname is EFAULT, NULL
    /// included. A path that is not empty is resolved as if the flag were
    /// absent.
    ///
    /// Refuses the flags the screen does not model, and whatever `chmod` or
    /// `fchmod` refuses of what the call reaches.
    let fchmodat<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (dirfd : int)
        (path : PathArgumentBytes)
        (mode : int)
        (flags : int)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : SyscallAnswer * UnixSystem<'Thread, 'Handler, 'Address>
        =
        tryFchmodat caller dirfd path mode flags system
        |> Refusal.orRaise "UnixPathResolution.fchmodat" FChModAtRefusal.kind FChModAtRefusal.describe

    /// `tryFchownat` once `Entry` has admitted its caller.
    let private tryFchownatIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (dirfd : int)
        (path : PathArgumentBytes)
        (user : UserId option)
        (group : GroupId option)
        (flags : int)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<SyscallAnswer * ProcessView<'Thread, 'Handler, 'Address>, FChOwnAtRefusal>
        =
        let flavour = SimulatedUnixPlatform.flavour system.Machine.UnixPlatform

        match AtFlags.screen flavour (AtFlagRules.attributeChange flavour) flags with
        | AtFlagScreen.Failed error -> Ok (SyscallAnswer.Failed error, system)
        | AtFlagScreen.Unmodelled refused -> Error (FChOwnAtRefusal.UnmodelledFlags refused)
        | AtFlagScreen.Screened arguments ->

        let directory = AtDirectory.decode flavour dirfd

        // Measured by `chmod-chown-at.c` (EMPTY, EMPTYPATH) as `fchmodat`'s
        // is, for the caller's own group and for uid 2000 alike.
        match copyIn path system with
        | Error error -> Ok (SyscallAnswer.Failed error, system)
        | Ok path ->

        match AtPathTarget.classify arguments.EmptyPath directory path with
        | AtPathTarget.Descriptor fd -> tryFchownIn fd user group system |> Result.mapError FChOwnAtRefusal.Descriptor
        | AtPathTarget.CurrentDirectory ->
            let cwd, through = currentDirectoryReached system

            changeOwnerOf through cwd user group system
            |> Result.mapError (ChOwnRefusal.Devfs >> FChOwnAtRefusal.ChOwn)
        | AtPathTarget.Walked ->
            chownParsed directory arguments.FinalSymlink path user group system
            |> Result.mapError FChOwnAtRefusal.ChOwn

    /// `fchownat`, with a refusal answered as the `Error` rather than raised.
    let internal tryFchownat<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (dirfd : int)
        (path : PathArgumentBytes)
        (user : UserId option)
        (group : GroupId option)
        (flags : int)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<SyscallAnswer * UnixSystem<'Thread, 'Handler, 'Address>, FChOwnAtRefusal>
        =
        Entry.call
            "UnixPathResolution.fchownat"
            CallerRequirement.Running
            caller
            (Shape.result Shape.withSystem)
            (tryFchownatIn dirfd path user group flags)
            system

    /// `fchownat(2)`: change the owner and group of the inode `path` names,
    /// starting from `dirfd` if it is relative; `chown(2)` is this from the
    /// current directory with no flags, and `lchown(2)` with
    /// `AT_SYMLINK_NOFOLLOW`.
    ///
    /// `dirfd` and `flags` are raw, in this platform's own numbering, and
    /// screened as `fchmodat`'s are. `None` is `(uid_t)-1` or `(gid_t)-1`, as
    /// for `chown`. A relative path starts where `dirfd` says, and the inode
    /// it names changes as under `chown`, or under `lchown` with
    /// `AT_SYMLINK_NOFOLLOW`.
    ///
    /// Under Linux's `AT_EMPTY_PATH` the empty path is `fchown(2)` of
    /// `dirfd`, whatever kind of descriptor it is, or `chown` of the current
    /// directory for `AT_FDCWD`; an unreadable pathname is EFAULT, NULL
    /// included. A path that is not empty is resolved as if the flag were
    /// absent.
    ///
    /// Refuses the flags the screen does not model, and whatever `chown` or
    /// `fchown` refuses of what the call reaches.
    let fchownat<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (dirfd : int)
        (path : PathArgumentBytes)
        (user : UserId option)
        (group : GroupId option)
        (flags : int)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : SyscallAnswer * UnixSystem<'Thread, 'Handler, 'Address>
        =
        tryFchownat caller dirfd path user group flags system
        |> Refusal.orRaise "UnixPathResolution.fchownat" FChOwnAtRefusal.kind FChOwnAtRefusal.describe

    /// The object `utimensat(2)` sets the times of.
    [<RequireQualifiedAccess>]
    type private TimesTarget =
        /// An inode, reached through a name, or through none, by a path or by
        /// the walk that opened a descriptor onto it.
        | Inode of inode : InodeNumber * through : ReachedThrough
        /// What a descriptor names that is not an inode.
        | NotInode of OpenFileObject

    /// What `utimensat(2)` does once it has found the object whose times it
    /// sets: Linux's EINVAL for a nanosecond field it does not accept, then
    /// the permission check, then the change. `toldNow` is
    /// `TimestampChangeRules.permission`'s.
    let private setTimesOf<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (toldNow : bool)
        (target : TimesTarget)
        (access : TimestampRequest)
        (modification : TimestampRequest)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<SyscallAnswer * ProcessView<'Thread, 'Handler, 'Address>, UTimensAtRefusal>
        =
        // Measured by `utimensat-rules.c` (ORDER, NSECOBJ): Linux checks the
        // nanosecond fields once the object is found, after a bad descriptor's
        // EBADF and the walk's failures, and before anything the object
        // answers: a file's or a pipe's EACCES and EPERM, by root and uid 1000
        // alike, an epoll instance's EACCES and EOPNOTSUPP, and a socket's
        // success.
        match access, modification with
        | TimestampRequest.Invalid _, _
        | _, TimestampRequest.Invalid _ -> Ok (SyscallAnswer.Failed UnixError.EINVAL, system)
        | _ ->

        let flavour = SimulatedUnixPlatform.flavour system.Machine.UnixPlatform
        let credentials = system.Process.Credentials
        let now = UnixMachineState.realtime system.Scheduling system.Machine

        let asNow =
            match flavour with
            | SimulatedUnixFlavour.Linux -> now
            | SimulatedUnixFlavour.Darwin -> UnixClock.gettimeofdayIn system

        match target with
        | TimesTarget.Inode (inode, through) ->
            let entry =
                VirtualFileSystem.get "UnixPathResolution.utimensat" inode system.Machine.FileSystem

            match
                TimestampChangeRules.permission
                    flavour
                    toldNow
                    (Standing.toward credentials entry.Owner)
                    (Inode.permissions entry)
                    access
                    modification
            with
            | TimestampChangePermission.Denied error -> Ok (SyscallAnswer.Failed error, system)
            | TimestampChangePermission.Permitted ->

            match access, modification with
            // Darwin, which walks the path even when nothing is to be set.
            | TimestampRequest.Omit, TimestampRequest.Omit -> Ok (SyscallAnswer.Completed 0L, system)
            | _ ->

            let changed =
                match UnixMachineState.fileSystemOf inode system.Machine with
                | InodeFileSystem.Typed fileSystem ->
                    match TimestampChangeRules.rangeOf fileSystem with
                    | None -> Error (UTimensAtRefusal.UnmeasuredFileSystem fileSystem)
                    | Some range ->
                        Ok (TimestampChangeRules.changed flavour range now asNow access modification entry.Times)
                // Measured on Darwin 27.0 (`docs/probes/devfs-darwin`, TIMES
                // rows after `utimes` and `utimensat` with no times and with
                // both UTIME_NOW, and CONSOLE rows): the access and
                // modification times move to now, to the microsecond, but the
                // change time moved to now on one run and to a second after
                // its old value on another.
                | InodeFileSystem.Devfs -> Error (UTimensAtRefusal.DevfsTimes inode)

            match changed with
            | Error refusal -> Error refusal
            | Ok times ->

            let set =
                { AttributesSet.none with
                    AccessTime = access <> TimestampRequest.Omit
                    ModificationTime = modification <> TimestampRequest.Omit
                }

            Ok (
                SyscallAnswer.Completed 0L,
                { system with
                    Machine =
                        UnixMachineState.commitFileSystem
                            (ChangeNotice.SetAttributes (through, set))
                            (VirtualFileSystem.setTimes inode times system.Machine.FileSystem)
                            system.Machine
                }
            )
        | TimesTarget.NotInode (OpenFileObject.File inode) ->
            failwith
                $"UnixPathResolution.utimensat: inode %O{inode} was given as no inode, where an inode is TimesTarget.Inode (this is a bug in this library)."
        | TimesTarget.NotInode (OpenFileObject.Socket socket) -> Error (UTimensAtRefusal.Socket socket)
        | TimesTarget.NotInode OpenFileObject.AnonymousInode ->
            // Measured by `utimensat-rules.c` (NULLFD, EMPTY) on Linux 6.18.5:
            // an epoll instance's inode is root's, mode 0600; both times now
            // are EACCES for uid 1000 and EOPNOTSUPP for root, and every other
            // times argument is EOPNOTSUPP for both, with no EPERM for a
            // caller who does not own it.
            match access, modification with
            | TimestampRequest.Now, TimestampRequest.Now ->
                let anonymousInodeOwner : InodeOwner =
                    {
                        User = UserId.root
                        Group = GroupId.parseOrFail "UnixPathResolution.utimensat" 0u
                    }

                match
                    TimestampChangeRules.permission
                        flavour
                        toldNow
                        (Standing.toward credentials anonymousInodeOwner)
                        (PermissionBits.parseOrFail "UnixPathResolution.utimensat" 0o600)
                        access
                        modification
                with
                | TimestampChangePermission.Denied error -> Ok (SyscallAnswer.Failed error, system)
                | TimestampChangePermission.Permitted -> Ok (SyscallAnswer.Failed UnixError.EOPNOTSUPP, system)
            | _ -> Ok (SyscallAnswer.Failed UnixError.EOPNOTSUPP, system)
        | TimesTarget.NotInode (OpenFileObject.Kqueue _) ->
            failwith
                "UnixPathResolution.utimensat: a kqueue reached the descriptor's own times, which only Linux's null pathname and AT_EMPTY_PATH reach, and a Linux process holds no kqueue (this is a bug in this library)."
        | TimesTarget.NotInode (OpenFileObject.Pipe pipeId) ->
            match flavour with
            | SimulatedUnixFlavour.Darwin ->
                failwith
                    "UnixPathResolution.utimensat: a pipe reached the descriptor's own times on Darwin, whose utimensat reaches no descriptor's own object (this is a bug in this library)."
            | SimulatedUnixFlavour.Linux ->

            let pipe = UnixMachineState.pipe pipeId system.Machine

            match pipe.Origin with
            | PipeOrigin.Launched _ -> Error (UTimensAtRefusal.LaunchedPipe pipeId)
            | PipeOrigin.Made status ->

            match
                TimestampChangeRules.permission
                    flavour
                    toldNow
                    (Standing.toward credentials status.Owner)
                    status.Permissions
                    access
                    modification
            with
            | TimestampChangePermission.Denied error -> Ok (SyscallAnswer.Failed error, system)
            | TimestampChangePermission.Permitted ->

            // Linux's two ends are one inode, with one set of times; measured
            // by `utimensat-rules.c` (NSECX), a pipe keeps every second count
            // as tmpfs does.
            let times =
                TimestampChangeRules.changed
                    flavour
                    TimestampRange.Seconds64
                    now
                    asNow
                    access
                    modification
                    (PipeTimes.asInodeTimes status.Times)

            let changed =
                { status with
                    Times = PipeTimes.withInodeTimes times status.Times
                }

            Ok (SyscallAnswer.Completed 0L, withPipeStatus pipeId changed system)

    /// `setTimesOf` the object `fd` names, as `utimensat(2)` does, or EBADF.
    let private setDescriptorTimes<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (fd : int)
        (access : TimestampRequest)
        (modification : TimestampRequest)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<SyscallAnswer * ProcessView<'Thread, 'Handler, 'Address>, UTimensAtRefusal>
        =
        match objectReached fd system with
        | None -> Ok (SyscallAnswer.Failed UnixError.EBADF, system)
        | Some (reached, OpenFileObject.File inode) ->
            let through = ReachedDescription.through "UnixPathResolution.utimensat" reached

            setTimesOf true (TimesTarget.Inode (inode, through)) access modification system
        | Some (_, object) -> setTimesOf true (TimesTarget.NotInode object) access modification system

    /// `utimensat` once the times are read: screen the flag word, copy the
    /// path in (the null pointer is EFAULT here), and set the times of what
    /// it names, starting from `directory` if it is relative.
    let private utimensatWalked<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (directory : AtDirectory)
        (path : NullablePathArgument)
        (access : TimestampRequest)
        (modification : TimestampRequest)
        (flags : int)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<SyscallAnswer * ProcessView<'Thread, 'Handler, 'Address>, UTimensAtRefusal>
        =
        let flavour = SimulatedUnixPlatform.flavour system.Machine.UnixPlatform

        match AtFlags.screen flavour (AtFlagRules.utimensat flavour) flags with
        | AtFlagScreen.Failed error -> Ok (SyscallAnswer.Failed error, system)
        | AtFlagScreen.Unmodelled refused -> Error (UTimensAtRefusal.UnmodelledFlags refused)
        | AtFlagScreen.Screened arguments ->

        let copied =
            match path with
            | NullablePathArgument.Null -> Error UnixError.EFAULT
            | NullablePathArgument.NotNull bytes -> copyIn bytes system

        match copied with
        | Error error -> Ok (SyscallAnswer.Failed error, system)
        | Ok path ->

        // Measured by `utimensat-rules.c` (EMPTY) on Linux 6.18.5: under
        // AT_EMPTY_PATH the empty path sets the times of what the descriptor
        // names, exactly as a null pathname does (NULLFD), or of the current
        // directory for AT_FDCWD; a path that is not empty answers as
        // without the flag.
        match AtPathTarget.classify arguments.EmptyPath directory path with
        | AtPathTarget.Descriptor fd -> setDescriptorTimes fd access modification system
        | AtPathTarget.CurrentDirectory ->
            let cwd, through = currentDirectoryReached system
            setTimesOf true (TimesTarget.Inode (cwd, through)) access modification system
        | AtPathTarget.Walked ->

        // Measured by `utimensat-rules.c` (TRAIL, EFFECT): "f/" and "lf/" are
        // ENOTDIR and "ld/" the directory with or without
        // AT_SYMLINK_NOFOLLOW, and a dangling link is ENOENT unless it is not
        // followed, as `resolvePath` answers.
        match resolvePathReached directory arguments.FinalSymlink path system with
        | Error (PathFailure.Errno error) -> Ok (SyscallAnswer.Failed error, system)
        | Error (PathFailure.Refused refusal) -> Error (UTimensAtRefusal.Path refusal)
        | Ok (inode, through) -> setTimesOf true (TimesTarget.Inode (inode, through)) access modification system

    /// `tryUtimensat` once `Entry` has admitted its caller.
    let private tryUtimensatIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (dirfd : int)
        (path : NullablePathArgument)
        (times : TimesArgument)
        (flags : int)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<SyscallAnswer * ProcessView<'Thread, 'Handler, 'Address>, UTimensAtRefusal>
        =
        let flavour = SimulatedUnixPlatform.flavour system.Machine.UnixPlatform
        let directory = AtDirectory.decode flavour dirfd

        let requested =
            match times with
            | TimesArgument.Unreadable -> None
            | TimesArgument.Null -> Some (TimestampRequest.Now, TimestampRequest.Now)
            | TimesArgument.Fields (access, modification) ->
                Some (TimestampChangeRules.decode flavour access, TimestampChangeRules.decode flavour modification)

        match flavour with
        | SimulatedUnixFlavour.Darwin ->
            // Measured by `utimensat-rules.c` (ORDER): an unreadable times
            // pointer kills the caller with SIGBUS, whatever else it passed.
            match requested with
            | None -> Error UTimensAtRefusal.UnreadableTimes
            | Some (access, modification) -> utimensatWalked directory path access modification flags system
        | SimulatedUnixFlavour.Linux ->

        // Measured by `utimensat-rules.c` (ORDER, NULLFD): the times are
        // copied in first; both omitted is then success, ahead of a rejected
        // flag, a null or unreadable path and a bad descriptor; a null path
        // with a descriptor answers EINVAL for any flag ahead of EBADF.
        match requested with
        | None -> Ok (SyscallAnswer.Failed UnixError.EFAULT, system)
        | Some (TimestampRequest.Omit, TimestampRequest.Omit) -> Ok (SyscallAnswer.Completed 0L, system)
        | Some (access, modification) ->

        match path, directory with
        | NullablePathArgument.Null, AtDirectory.Descriptor fd ->
            if flags <> 0 then
                Ok (SyscallAnswer.Failed UnixError.EINVAL, system)
            else
                setDescriptorTimes fd access modification system
        | NullablePathArgument.Null, AtDirectory.CurrentDirectory
        | NullablePathArgument.NotNull _, _ -> utimensatWalked directory path access modification flags system

    /// `utimensat`, with a refusal answered as the `Error` rather than raised.
    let internal tryUtimensat<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (dirfd : int)
        (path : NullablePathArgument)
        (times : TimesArgument)
        (flags : int)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<SyscallAnswer * UnixSystem<'Thread, 'Handler, 'Address>, UTimensAtRefusal>
        =
        Entry.call
            "UnixPathResolution.utimensat"
            CallerRequirement.Running
            caller
            (Shape.result Shape.withSystem)
            (tryUtimensatIn dirfd path times flags)
            system

    /// `utimensat(2)`: set the access and modification times of the object
    /// `path` names, starting from `dirfd` if it is relative.
    ///
    /// `dirfd` and `flags` are raw, in this platform's own numbering, and
    /// `times` holds the fields the caller stored, which the flavour reads as
    /// `UTIME_NOW` (Linux 0x3FFFFFFF, Darwin -1), `UTIME_OMIT` (Linux
    /// 0x3FFFFFFE, Darwin -2), or a time. A null `times` is both times now.
    /// `TimestampChangeRules.rangeOf` says what a time beyond a filesystem's
    /// range stores.
    ///
    /// On both flavours the owner may set any times, and a caller who may
    /// write the object may set both to now. Linux lets a privileged caller
    /// do anything, and answers EACCES where only both times now were asked
    /// and EPERM otherwise. Darwin answers EACCES, or EPERM for a symbolic
    /// link. Linux moves the status-change time whatever was asked, and
    /// never the birth time. Darwin moves the status-change time only with
    /// the modification time, and a modification time earlier than the birth
    /// time pulls the birth time back to it, unless it is before the epoch.
    ///
    /// On Linux, in this order: an unreadable `times` is EFAULT; both times
    /// `UTIME_OMIT` is success at once, whatever else the call is given; a
    /// null `path` with a descriptor rather than `AT_FDCWD` sets the times of
    /// what the descriptor names, as `futimens(2)` does, with EINVAL for any
    /// flag and EBADF for a descriptor not held; otherwise the flag word is
    /// screened (EINVAL for any bit but `AT_SYMLINK_NOFOLLOW`, 0x100, and
    /// `AT_EMPTY_PATH`, 0x1000), the path copied in (a null
    /// one is EFAULT), and a relative path started where `dirfd` says, as
    /// every `*at` call's is. Under `AT_EMPTY_PATH` the empty path names what
    /// `dirfd` names, or the current directory for `AT_FDCWD`. Once the
    /// object is found, a nanosecond field outside `[0, 1e9)` that is neither
    /// marker is EINVAL, then the permission check answers.
    ///
    /// On Darwin, whose `utimensat` is its libc's: the libc reads the times
    /// itself, so an unreadable `times` is refused (`UnreadableTimes`); no
    /// flag bit is rejected; a null `path` is EFAULT; the path is walked even
    /// when both times are `UTIME_OMIT`, which then succeeds changing nothing
    /// without any permission check.
    ///
    /// Refuses the flags the screen does not model, a socket's times, an end
    /// of a pipe the process was launched with, and a time on an NFS mount.
    let utimensat<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (dirfd : int)
        (path : NullablePathArgument)
        (times : TimesArgument)
        (flags : int)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : SyscallAnswer * UnixSystem<'Thread, 'Handler, 'Address>
        =
        tryUtimensat caller dirfd path times flags system
        |> Refusal.orRaise "UnixPathResolution.utimensat" UTimensAtRefusal.kind UTimensAtRefusal.describe

    /// `tryFutimens` once `Entry` has admitted its caller.
    let private tryFutimensIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (fd : int)
        (times : TimesArgument)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<SyscallAnswer * ProcessView<'Thread, 'Handler, 'Address>, FUTimensRefusal>
        =
        let flavour = SimulatedUnixPlatform.flavour system.Machine.UnixPlatform

        match flavour with
        | SimulatedUnixFlavour.Linux -> Error (FUTimensRefusal.UnmodelledFlavour flavour)
        | SimulatedUnixFlavour.Darwin ->

        let requested =
            match times with
            | TimesArgument.Unreadable -> None
            | TimesArgument.Null -> Some (TimestampRequest.Now, TimestampRequest.Now)
            | TimesArgument.Fields (access, modification) ->
                Some (TimestampChangeRules.decode flavour access, TimestampChangeRules.decode flavour modification)

        match requested with
        | None -> Error (FUTimensRefusal.Times UTimensAtRefusal.UnreadableTimes)
        | Some (access, modification) ->

        // Measured by `futimens-darwin.c` (OTHER) on Darwin 27.3: a pipe's
        // ends, a Unix-domain and an Internet socket and a kqueue are EINVAL
        // for every times argument, both omitted among them.
        match objectReached fd system with
        | None -> Ok (SyscallAnswer.Failed UnixError.EBADF, system)
        | Some (reached, OpenFileObject.File inode) ->
            let through = ReachedDescription.through "UnixPathResolution.futimens" reached

            setTimesOf false (TimesTarget.Inode (inode, through)) access modification system
            |> Result.mapError FUTimensRefusal.Times
        | Some (_, OpenFileObject.Pipe _)
        | Some (_, OpenFileObject.Socket _)
        | Some (_, OpenFileObject.Kqueue _) -> Ok (SyscallAnswer.Failed UnixError.EINVAL, system)
        | Some (_, OpenFileObject.AnonymousInode) ->
            failwith
                "UnixPathResolution.futimens: a descriptor names an anonymous inode on Darwin, where nothing makes one (this is a bug in this library)."

    /// `futimens`, with a refusal answered as the `Error` rather than raised.
    let internal tryFutimens<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (times : TimesArgument)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<SyscallAnswer * UnixSystem<'Thread, 'Handler, 'Address>, FUTimensRefusal>
        =
        Entry.call
            "UnixPathResolution.futimens"
            CallerRequirement.Running
            caller
            (Shape.result Shape.withSystem)
            (tryFutimensIn fd times)
            system

    /// Darwin's `futimens(3)`: set the access and modification times of the
    /// object `fd` names.
    ///
    /// It reads and stores `times` as `utimensat` does, and moves the same
    /// timestamps, but only the object's owner and a privileged caller may set
    /// any time, both times now included: anyone else is EACCES, unless both
    /// times are `UTIME_OMIT`, which changes nothing. A descriptor on anything
    /// but a file, a directory or a device is EINVAL, and one not held EBADF.
    ///
    /// Refuses what `utimensat` refuses of the times and of the object, and any
    /// call on Linux, where `futimens` is the C library's use of
    /// `utimensat(fd, NULL, times, 0)`, which `utimensat` answers.
    let futimens<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (times : TimesArgument)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : SyscallAnswer * UnixSystem<'Thread, 'Handler, 'Address>
        =
        tryFutimens caller fd times system
        |> Refusal.orRaise "UnixPathResolution.futimens" FUTimensRefusal.kind FUTimensRefusal.describe

    /// What `lchflags(2)` and `fchflags(2)` do to the inode they reached.
    let private changeFlagsOf<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (through : ReachedThrough)
        (inode : InodeNumber)
        (flags : uint32)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<SyscallAnswer * ProcessView<'Thread, 'Handler, 'Address>, ChFlagsRefusal>
        =
        match UnixMachineState.fileSystemOf inode system.Machine with
        | InodeFileSystem.Devfs -> Error (ChFlagsRefusal.Devfs inode)
        | InodeFileSystem.Typed (EmulatedFileSystemType.Nfs as fileSystem)
        | InodeFileSystem.Typed (EmulatedFileSystemType.Tmpfs as fileSystem) ->
            Error (ChFlagsRefusal.UnmeasuredFileSystem fileSystem)
        | InodeFileSystem.Typed EmulatedFileSystemType.Apfs ->

        let entry =
            VirtualFileSystem.get "UnixPathResolution.changeFlagsOf" inode system.Machine.FileSystem

        match FileFlagRules.change (Standing.toward system.Process.Credentials entry.Owner) flags with
        | FileFlagChange.Fails error -> Ok (SyscallAnswer.Failed error, system)
        | FileFlagChange.UnmodelledFlags -> Error (ChFlagsRefusal.UnmodelledFlags flags)
        | FileFlagChange.UnmeasuredCaller -> Error (ChFlagsRefusal.UnmeasuredCaller inode)
        | FileFlagChange.SetHidden hidden ->

        let now = UnixMachineState.realtime system.Scheduling system.Machine

        Ok (
            SyscallAnswer.Completed 0L,
            { system with
                Machine =
                    UnixMachineState.commitFileSystem
                        (ChangeNotice.SetAttributes (through, AttributesSet.none))
                        (VirtualFileSystem.setHidden inode hidden now system.Machine.FileSystem)
                        system.Machine
            }
        )

    /// `tryLchflags` once `Entry` has admitted its caller.
    let private tryLchflagsIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (path : PathArgumentBytes)
        (flags : uint32)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<SyscallAnswer * ProcessView<'Thread, 'Handler, 'Address>, ChFlagsRefusal>
        =
        match SimulatedUnixPlatform.flavour system.Machine.UnixPlatform with
        | SimulatedUnixFlavour.Linux -> Error (ChFlagsRefusal.UnmodelledFlavour SimulatedUnixFlavour.Linux)
        | SimulatedUnixFlavour.Darwin ->

        // Measured by `chflags-darwin.c` (PATH): the copy-in and the walk
        // answer ahead of the word, and a final link is the object itself,
        // unless a trailing separator asks for what it leads to.
        match copyIn path system with
        | Error error -> Ok (SyscallAnswer.Failed error, system)
        | Ok path ->

        match resolvePathReached AtDirectory.CurrentDirectory SymlinkPolicy.NoFollowFinal path system with
        | Error (PathFailure.Errno error) -> Ok (SyscallAnswer.Failed error, system)
        | Error (PathFailure.Refused refusal) -> Error (ChFlagsRefusal.Path refusal)
        | Ok (inode, through) -> changeFlagsOf through inode flags system

    /// `lchflags`, with a refusal answered as the `Error` rather than raised.
    let internal tryLchflags<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (path : PathArgumentBytes)
        (flags : uint32)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<SyscallAnswer * UnixSystem<'Thread, 'Handler, 'Address>, ChFlagsRefusal>
        =
        Entry.call
            "UnixPathResolution.lchflags"
            CallerRequirement.Running
            caller
            (Shape.result Shape.withSystem)
            (tryLchflagsIn path flags)
            system

    /// Darwin's `lchflags(2)`: give the object `path` names the BSD file flags
    /// `flags`, in place of those it has. A final symbolic link is not
    /// followed.
    ///
    /// `flags` is raw, in Darwin's `<sys/stat.h>` numbering. Its top two bits
    /// are ignored, and a word holding a flag only a privileged process may set
    /// is EPERM, once the path has been copied in and walked. The status-change
    /// time moves whether or not the flags change, and no other time does.
    ///
    /// Refuses a word that would set any flag but `UF_HIDDEN` (0x8000), a caller
    /// who does not own the object or is privileged, an object on the device
    /// filesystem or an NFS mount, a path this kernel will not resolve, and any
    /// call on Linux, which has no file flags.
    let lchflags<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (path : PathArgumentBytes)
        (flags : uint32)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : SyscallAnswer * UnixSystem<'Thread, 'Handler, 'Address>
        =
        tryLchflags caller path flags system
        |> Refusal.orRaise "UnixPathResolution.lchflags" ChFlagsRefusal.kind ChFlagsRefusal.describe

    /// `tryFchflags` once `Entry` has admitted its caller.
    let private tryFchflagsIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (fd : int)
        (flags : uint32)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<SyscallAnswer * ProcessView<'Thread, 'Handler, 'Address>, ChFlagsRefusal>
        =
        match SimulatedUnixPlatform.flavour system.Machine.UnixPlatform with
        | SimulatedUnixFlavour.Linux -> Error (ChFlagsRefusal.UnmodelledFlavour SimulatedUnixFlavour.Linux)
        | SimulatedUnixFlavour.Darwin ->

        // Measured by `chflags-darwin.c` (FD): the descriptor's access mode does
        // not matter; a pipe, a socket and a kqueue are EINVAL.
        match objectReached fd system with
        | None -> Ok (SyscallAnswer.Failed UnixError.EBADF, system)
        | Some (reached, OpenFileObject.File inode) ->
            changeFlagsOf (ReachedDescription.through "UnixPathResolution.fchflags" reached) inode flags system
        | Some (_, OpenFileObject.Pipe _)
        | Some (_, OpenFileObject.Socket _)
        | Some (_, OpenFileObject.Kqueue _) -> Ok (SyscallAnswer.Failed UnixError.EINVAL, system)
        | Some (_, OpenFileObject.AnonymousInode) ->
            failwith
                "UnixPathResolution.fchflags: a descriptor names an anonymous inode on Darwin, where nothing makes one (this is a bug in this library)."

    /// `fchflags`, with a refusal answered as the `Error` rather than raised.
    let internal tryFchflags<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (flags : uint32)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<SyscallAnswer * UnixSystem<'Thread, 'Handler, 'Address>, ChFlagsRefusal>
        =
        Entry.call
            "UnixPathResolution.fchflags"
            CallerRequirement.Running
            caller
            (Shape.result Shape.withSystem)
            (tryFchflagsIn fd flags)
            system

    /// Darwin's `fchflags(2)`: `lchflags` of the object `fd` names. A descriptor
    /// on a pipe, a socket or a kqueue is EINVAL, and one not held EBADF. It
    /// refuses what `lchflags` refuses, but for the path.
    let fchflags<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (flags : uint32)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : SyscallAnswer * UnixSystem<'Thread, 'Handler, 'Address>
        =
        tryFchflags caller fd flags system
        |> Refusal.orRaise "UnixPathResolution.fchflags" ChFlagsRefusal.kind ChFlagsRefusal.describe

    /// What `statfs(2)` reports for the filesystem `inode` is on.
    let private statisticsOfInode<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (inode : InodeNumber)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : FileSystemStatisticsAnswer
        =
        match VirtualFileSystem.mountedRootOf inode system.Machine.FileSystem with
        | None ->
            FileSystemStatistics.ofObject system.Machine.UnixPlatform system.Machine.Mount (OpenFileObject.File inode)
        | Some _ ->
            FileSystemStatistics.ofDeviceMount system.Machine.UnixPlatform system.Machine.DeviceMount
            |> FileSystemStatisticsAnswer.Reported

    /// `statfs`, of a path this kernel has already copied in, with the
    /// process's `struct statfs` at `destination`.
    let internal statfsParsed<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (path : UnixPath)
        (destination : UserBuffer<'Address>)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<FileSystemStatisticsAnswer, StatFsRefusal>
        =
        FileSystemStatistics.assertCoherent "UnixPathResolution.statfs" system.Machine.UnixPlatform system.Machine.Mount

        match resolvePath AtDirectory.CurrentDirectory SymlinkPolicy.Follow path system with
        | Error (PathFailure.Errno error) -> Ok (FileSystemStatisticsAnswer.Failed error)
        | Error (PathFailure.Refused refusal) -> Error (StatFsRefusal.Path refusal)
        | Ok inode ->
            statisticsOfInode inode system
            |> storeStatistics destination
            |> Result.mapError StatFsRefusal.Buffer

    /// `tryStatfs` once `Entry` has admitted its caller.
    let private tryStatfsIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (path : PathArgumentBytes)
        (destination : UserBuffer<'Address>)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<FileSystemStatisticsAnswer, StatFsRefusal>
        =
        FileSystemStatistics.assertCoherent "UnixPathResolution.statfs" system.Machine.UnixPlatform system.Machine.Mount

        match copyIn path system with
        | Error error -> Ok (FileSystemStatisticsAnswer.Failed error)
        | Ok path -> statfsParsed path destination system

    /// `statfs`, with a refusal answered as the `Error` rather than raised.
    let internal tryStatfs<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (path : PathArgumentBytes)
        (destination : UserBuffer<'Address>)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<FileSystemStatisticsAnswer, StatFsRefusal>
        =
        Entry.call
            "UnixPathResolution.statfs"
            CallerRequirement.Running
            caller
            Shape.answer
            (tryStatfsIn path destination)
            system

    /// `statfs(2)`: report the filesystem which holds the inode that `path`
    /// names.
    ///
    /// A symbolic link in the final position is followed, as `statfs` always
    /// does, so a dangling link is ENOENT. Every failure but the destination's
    /// EFAULT comes from resolving the path, as for `stat(2)`.
    ///
    /// This changes nothing and returns no system. `destination` is the
    /// process's `struct statfs`, which the kernel copies the answer out to
    /// last, after every other check: a call that would report statistics
    /// answers EFAULT instead when `destination` is `UserBuffer.Unmapped`.
    /// Otherwise the client stores the answer there. Reading some of the
    /// answer's field groups throws `UnmodelledException` (see
    /// `FileSystemStatistics`), so the client finds out only when it reads
    /// them.
    ///
    /// Refused for a path this kernel will not resolve (see "Names in the
    /// filesystem" in the README), and for statistics reported through a
    /// `UserBuffer.Opaque` or `UserBuffer.Addressless` destination. Throws for
    /// a machine whose platform and mount do not describe one machine,
    /// whatever the path.
    ///
    /// The kernel copies `path` in before anything else. It answers EFAULT if
    /// the client could not read it (`PathArgumentBytes.Unreadable`), and
    /// ENAMETOOLONG if the process's memory held no NUL within
    /// `PathLimits.pathMaxBytes` bytes.
    let statfs<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (path : PathArgumentBytes)
        (destination : UserBuffer<'Address>)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : FileSystemStatisticsAnswer
        =
        tryStatfs caller path destination system
        |> Refusal.orRaise "UnixPathResolution.statfs" StatFsRefusal.kind StatFsRefusal.describe

    /// `tryFstatfs` once `Entry` has admitted its caller.
    let private tryFstatfsIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (fd : int)
        (destination : UserBuffer<'Address>)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<FileSystemStatisticsAnswer, BufferRefusal>
        =
        FileSystemStatistics.assertCoherent
            "UnixPathResolution.fstatfs"
            system.Machine.UnixPlatform
            system.Machine.Mount

        let answer =
            match FileDescriptorRegistry.tryFindObject fd (UnixSystemState.fileDescriptors system) with
            | None -> FileSystemStatisticsAnswer.Failed UnixError.EBADF
            | Some (OpenFileObject.File inode) -> statisticsOfInode inode system
            | Some target -> FileSystemStatistics.ofObject system.Machine.UnixPlatform system.Machine.Mount target

        storeStatistics destination answer

    /// `fstatfs`, with a refusal answered as the `Error` rather than raised.
    let internal tryFstatfs<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (destination : UserBuffer<'Address>)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<FileSystemStatisticsAnswer, BufferRefusal>
        =
        Entry.call
            "UnixPathResolution.fstatfs"
            CallerRequirement.Running
            caller
            Shape.answer
            (tryFstatfsIn fd destination)
            system

    /// `fstatfs(2)`: report the filesystem which holds the object that `fd`
    /// names.
    ///
    /// A descriptor which the process does not hold is EBADF. A file or
    /// directory is on the root filesystem or the device filesystem. On Linux
    /// every other object is on one of the kernel's internal filesystems, and
    /// on Darwin such an object is EINVAL.
    ///
    /// This changes nothing and returns no system. `destination` is the
    /// process's `struct statfs`, which the kernel copies the answer out to
    /// last, as `statfs` does: EBADF and Darwin's EINVAL come first, and a
    /// call that would report statistics answers EFAULT instead when
    /// `destination` is `UserBuffer.Unmapped`. Otherwise the client stores the
    /// answer there. Reading some of the answer's field groups throws
    /// `UnmodelledException` (see `FileSystemStatistics`), so the client finds
    /// out only when it reads them.
    ///
    /// Refused for statistics reported through a `UserBuffer.Opaque` or
    /// `UserBuffer.Addressless` destination. Throws for a machine whose
    /// platform and mount do not describe one machine, whatever the
    /// descriptor.
    let fstatfs<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (destination : UserBuffer<'Address>)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : FileSystemStatisticsAnswer
        =
        tryFstatfs caller fd destination system
        |> Refusal.orRaise "UnixPathResolution.fstatfs" BufferRefusal.kind BufferRefusal.describe

    /// `currentDirectoryPath` once `Entry` has admitted the process.
    let private currentDirectoryPathIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (system : ProcessReading<'Thread, 'Handler, 'Address>)
        : AbsoluteUnixPath option
        =
        // Measured on both flavours; see docs/probes/chdir.
        VirtualFileSystem.pathOfDirectory system.Process.CurrentDirectoryInode system.Machine.FileSystem

    /// <summary>
    /// The absolute path of this process's current working directory, or <c>None</c> if
    /// no path reaches it any more.
    /// </summary>
    /// <remarks>
    /// You get <c>None</c> if the working directory was deleted while the process was running.
    /// In that case, relative paths still resolve (because they start from the inode, which the
    /// process still holds), and you can use <c>chdir("..")</c>, for example, to step to a different
    /// directory and get a path again.
    /// </remarks>
    let currentDirectoryPath<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (pid : ProcessId)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : AbsoluteUnixPath option
        =
        Entry.query "UnixPathResolution.currentDirectoryPath" pid currentDirectoryPathIn system

    /// The directory `inode`, which is the current directory or one above it.
    let private directoryOnTheWay (inode : InodeNumber) (vfs : VirtualFileSystem) : Inode * DirectoryContent =
        let found = VirtualFileSystem.get "UnixPathResolution.getcwd" inode vfs

        match found.Content with
        | InodeContent.Directory content -> found, content
        | other ->
            failwith
                $"UnixPathResolution.getcwd: inode %O{inode}, on the way up from the current directory, is %A{other}, not a directory (this is a bug in this library)."

    /// Whether the process may make `request` of the directory `inode`.
    let private directoryAllows<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (request : AccessRequest)
        (inode : InodeNumber)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : bool
        =
        let found, content = directoryOnTheWay inode system.Machine.FileSystem

        PermissionBits.deniedTo (Standing.toward system.Process.Credentials found.Owner) request content.Permissions
        |> not

    /// How Darwin's `getcwd(3)` finds a current directory which it cannot ask the
    /// kernel about: by opening and reading each directory above it, and looking
    /// there for the one it came from. `capacity` is at least 2.
    ///
    /// The system answered has the access times moved of the directories read.
    //
    // Libc's `getcwd.c`, held to `docs/probes/getcwd`: sections M, R, S, U, L and
    // V for the answers, and A for the access times. It assembles the path from
    // the end of the buffer backwards, so a buffer that is too small is found out
    // at the first name which does not fit, after any error met below it.
    let private darwinClimb<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (capacity : uint64)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<GetCwdAnswer * ProcessView<'Thread, 'Handler, 'Address>, GetCwdRefusal>
        =
        let vfs = system.Machine.FileSystem
        let now = UnixMachineState.realtime system.Scheduling system.Machine

        let allows (request : AccessRequest) (inode : InodeNumber) : bool = directoryAllows request inode system

        /// Whether any name in `parent` but its own dots is a directory's.
        let holdsDirectory (parent : InodeNumber) : bool =
            (snd (directoryOnTheWay parent vfs)).Entries
            |> Map.exists (fun _ child ->
                match VirtualFileSystem.tryGetContent child vfs with
                | Some (InodeContent.Directory _) -> true
                | Some _
                | None -> false
            )

        let fail (error : UnixError) (system : ProcessView<'Thread, 'Handler, 'Address>) =
            Ok (GetCwdAnswer.Failed error, system)

        // `free` is how many bytes of the buffer are left, and `path` the names
        // found so far with a slash before each.
        let rec climb
            (current : InodeNumber)
            (free : uint64)
            (path : byte list)
            (system : ProcessView<'Thread, 'Handler, 'Address>)
            : Result<GetCwdAnswer * ProcessView<'Thread, 'Handler, 'Address>, GetCwdRefusal>
            =
            if current = VirtualFileSystem.root vfs then
                let path =
                    if path.IsEmpty then
                        [ UnixPathText.separatorByte ]
                    else
                        path

                Ok (GetCwdAnswer.Reported ((ImmutableArray.CreateRange path).Add 0uy), system)
            else

            let atStart = path.IsEmpty
            let isMountedRoot = VirtualFileSystem.mountedRootOf current vfs = Some current

            // The next directory up is opened as "..", from the last one opened, which
            // stays open meanwhile. The descriptor is allocated before anything is
            // looked up (measured, section F).
            match
                FileDescriptorRegistry.room
                    (SimulatedUnixPlatform.descriptorBound system.Machine.UnixPlatform)
                    0
                    (if atStart then 1 else 2)
                    (UnixSystemState.fileDescriptors system)
            with
            | Error refusal -> Error (GetCwdRefusal.DescriptorLimit refusal)
            | Ok () ->

            // Measured (section V, where the covered directory was 0755), looking ".."
            // up asks nothing of the root of a mounted filesystem.
            if
                not atStart
                && not isMountedRoot
                && not (allows AccessRequest.SearchDirectory current)
            then
                fail UnixError.EACCES system
            else

            let parent = (snd (directoryOnTheWay current vfs)).Parent

            if not (allows AccessRequest.Read parent) then
                fail UnixError.EACCES system
            else

            let system =
                { system with
                    Machine = UnixMachineState.afterRead parent now system.Machine
                }

            // A directory's entries carry the inode numbers of their own
            // filesystem, so one that has been removed, or is mounted there, is
            // looked for by a `stat` of each subdirectory, or of each entry. A
            // `stat` that fails is reported only if nothing is found.
            let statsFail = not (allows AccessRequest.SearchDirectory parent)

            match VirtualFileSystem.nameIn parent current vfs with
            | Some _ when isMountedRoot && statsFail -> fail UnixError.EACCES system
            | None when statsFail && holdsDirectory parent -> fail UnixError.EACCES system
            | None -> fail UnixError.ENOENT system
            | Some name ->

            let name =
                UnixByteString.toBytes (DirectoryEntryName.toByteString name) |> Seq.toList

            let length = uint64 name.Length

            // Room is kept for the slash the path begins with, and the slash
            // after this name is written only now.
            if free < length + (if atStart then 1UL else 2UL) then
                fail UnixError.ERANGE system
            else

            climb
                parent
                (free - length - (if atStart then 0UL else 1UL))
                (UnixPathText.separatorByte :: name @ path)
                system

        let cwd = system.Process.CurrentDirectoryInode

        // It starts from an `lstat` of ".".
        if not (allows AccessRequest.SearchDirectory cwd) then
            fail UnixError.EACCES system
        else
            // Less the terminator.
            climb cwd (capacity - 1UL) [] system

    /// Whether Darwin's `getcwd(3)` learns the current directory's path, `path`,
    /// from the kernel: it opens ".", asks `F_GETPATH` where that is, which
    /// answers nothing longer than `PATH_MAX`, and checks by a `stat` that the
    /// path still leads there.
    let private darwinAsksKernel<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (path : AbsoluteUnixPath)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : bool
        =
        let root = VirtualFileSystem.root system.Machine.FileSystem

        let rec reached (inode : InodeNumber) : bool =
            directoryAllows AccessRequest.SearchDirectory inode system
            && (inode = root
                || reached (snd (directoryOnTheWay inode system.Machine.FileSystem)).Parent)

        directoryAllows AccessRequest.Read system.Process.CurrentDirectoryInode system
        && UnixByteString.length (AbsoluteUnixPath.toByteString path) < PathLimits.pathMaxBytes (
            SimulatedUnixPlatform.pathLimits system.Machine.UnixPlatform
        )
        && reached system.Process.CurrentDirectoryInode

    /// `tryGetcwd` once `Entry` has admitted its caller.
    let private tryGetcwdIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (destination : UserBuffer<'Address>)
        (capacity : uint64)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<GetCwdAnswer * ProcessView<'Thread, 'Handler, 'Address>, GetCwdRefusal>
        =
        // The whole measured ordering lives here, and the destination's
        // classification is consulted last on both flavours — a too-small buffer is
        // ERANGE whatever the destination is, and a removed current directory
        // outranks even that on Linux.

        /// The destination is about to be written. Every caller of this has
        /// already decided that the bytes are wanted, so a destination that
        /// cannot take them is the last thing left to fail.
        let transfer
            (onWritten : GetCwdAnswer)
            (system : ProcessView<'Thread, 'Handler, 'Address>)
            : Result<GetCwdAnswer * ProcessView<'Thread, 'Handler, 'Address>, GetCwdRefusal>
            =
            match destination with
            | UserBuffer.Mapped _ -> Ok (onWritten, system)
            | UserBuffer.Opaque -> Error (GetCwdRefusal.Buffer BufferRefusal.OpaqueAtTransfer)
            | UserBuffer.Addressless -> Error (GetCwdRefusal.Buffer BufferRefusal.AddresslessAtTransfer)
            | UserBuffer.Unmapped _ ->
                match SimulatedUnixPlatform.getCwdDestinationFault system.Machine.UnixPlatform with
                | GetCwdDestinationFault.ReportedAsEfault -> Ok (GetCwdAnswer.Failed UnixError.EFAULT, system)
                | GetCwdDestinationFault.FatalToTheProcess -> Error GetCwdRefusal.FatalToTheProcess

        /// Whether a destination this caller cannot write makes the call fatal
        /// rather than answerable, on a flavour that assembles the path with
        /// stores executed in the caller's own context.
        let storeWouldBeFatal : bool =
            match destination with
            | UserBuffer.Unmapped _ ->
                match SimulatedUnixPlatform.getCwdDestinationFault system.Machine.UnixPlatform with
                | GetCwdDestinationFault.FatalToTheProcess -> true
                | GetCwdDestinationFault.ReportedAsEfault -> false
            // `Opaque` and `Addressless` name memory a real `getcwd` writes
            // perfectly well; what is missing is this client's ability to
            // perform the store. That only matters where bytes are actually
            // reported, so those two are screened at the transfer instead.
            | UserBuffer.Mapped _
            | UserBuffer.Opaque
            | UserBuffer.Addressless -> false

        // Measured first on both, and it beats the removed-directory case below:
        // with the current directory gone, `getcwd(buf, 0)` is still EINVAL.
        if capacity = 0UL then
            Ok (GetCwdAnswer.Failed UnixError.EINVAL, system)
        elif capacity >= 2UL && storeWouldBeFatal then
            // From capacity 2 up, such a flavour may have stored *before* it
            // decides which answer to give, so a destination it cannot write
            // kills the process on paths that would otherwise be ERANGE or
            // ENOENT -- not only on the success path.
            //
            // Whether it has stored yet depends on which of libc's internal
            // routes the call took, and that is selected by the current
            // directory's own length against a threshold that is *not* a kernel
            // fact: measured on macOS 26.6 at capacity 8 with an unmapped
            // destination, a path of 1015 bytes is a clean ERANGE and one of
            // 1016 bytes is a SIGSEGV. That is neither PATH_MAX (1024) nor any
            // documented constant -- it is one libc build's internal slack.
            //
            // So this refuses from capacity 2 up rather than encoding 1016.
            // It deliberately over-refuses the short-path cell, where the real
            // call answers ERANGE without touching the destination: a refusal
            // says "this library cannot tell you", which is honest, where
            // picking a side would answer ERANGE for a call that really dies.
            Error GetCwdRefusal.FatalToTheProcess
        else

        let path = currentDirectoryPathIn (ProcessReading.ofView system)

        /// The bytes a successful call would place, terminator included. Also
        /// what the comparison producing ERANGE is made against, so the two
        /// cannot disagree about whether the path fits.
        let terminated (path : AbsoluteUnixPath) : ImmutableArray<byte> =
            (UnixByteString.toBytes (AbsoluteUnixPath.toByteString path)).Add 0uy

        /// `getcwd` needs room for the path *and* its NUL, which is why a
        /// buffer of the path's own length is one byte short rather than an
        /// exact fit. Measured with an unwritable destination too: on the
        /// flavour that copies from the kernel this answers before the
        /// destination is looked at, `getcwd((char*)123, 1)` being ERANGE
        /// rather than EFAULT.
        let report (path : AbsoluteUnixPath) =
            let terminated = terminated path

            if capacity < uint64 terminated.Length then
                Ok (GetCwdAnswer.Failed UnixError.ERANGE, system)
            else
                transfer (GetCwdAnswer.Reported terminated) system

        match SimulatedUnixPlatform.flavour system.Machine.UnixPlatform, path with
        | SimulatedUnixFlavour.Linux, None ->
            // `sys_getcwd` builds the path, fails because it is disconnected, and
            // never reaches the length comparison.
            Ok (GetCwdAnswer.Failed UnixError.ENOENT, system)
        | SimulatedUnixFlavour.Linux, Some path ->
            let length = UnixByteString.length (AbsoluteUnixPath.toByteString path) + 1

            if length > PathLimits.pathMaxBytes (SimulatedUnixPlatform.pathLimits system.Machine.UnixPlatform) then
                Error (GetCwdRefusal.LongerThanLinuxReports length)
            else
                report path
        | SimulatedUnixFlavour.Darwin, _ when capacity = 1UL ->
            // Not enough for "/" and its terminator, which the C checks before
            // anything else.
            Ok (GetCwdAnswer.Failed UnixError.ERANGE, system)
        | SimulatedUnixFlavour.Darwin, Some path when darwinAsksKernel path system ->
            // The root needs no descriptor: finding it by climbing opens nothing.
            if system.Process.CurrentDirectoryInode = VirtualFileSystem.root system.Machine.FileSystem then
                report path
            else

            match
                FileDescriptorRegistry.room
                    (SimulatedUnixPlatform.descriptorBound system.Machine.UnixPlatform)
                    0
                    1
                    (UnixSystemState.fileDescriptors system)
            with
            | Error refusal -> Error (GetCwdRefusal.DescriptorLimit refusal)
            | Ok () -> report path
        | SimulatedUnixFlavour.Darwin, _ ->
            darwinClimb capacity system
            |> Result.bind (fun (answer, system) ->
                match answer with
                | GetCwdAnswer.Reported _ -> transfer answer system
                | GetCwdAnswer.Failed _ -> Ok (answer, system)
            )

    /// `getcwd`, with a refusal answered as the `Error` rather than raised.
    let internal tryGetcwd<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (destination : UserBuffer<'Address>)
        (capacity : uint64)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<GetCwdAnswer * UnixSystem<'Thread, 'Handler, 'Address>, GetCwdRefusal>
        =
        Entry.call
            "UnixPathResolution.getcwd"
            CallerRequirement.Running
            caller
            (Shape.result Shape.withSystem)
            (tryGetcwdIn destination capacity)
            system

    /// <summary>
    /// <c>getcwd(3)</c>: report the path of the caller's current directory, for the client to store
    /// into the process's buffer.
    /// </summary>
    /// <remarks>
    /// This library writes nothing into the process's memory: on success the client
    /// stores the bytes of <c>GetCwdAnswer.Reported</c> (see "What every client does" in the README).
    /// <para />
    /// A <c>capacity</c> of 0 is <c>EINVAL</c>.
    /// <para />
    /// On Linux, a current directory that no path reaches any more is <c>ENOENT</c>, a <c>capacity</c>
    /// smaller than the path plus its NUL is <c>ERANGE</c>, and last, an <c>Unmapped</c> destination is
    /// <c>EFAULT</c>. The process needs no permission on any directory. Nothing changes. A path longer
    /// than <c>PATH_MAX</c> is refused.
    /// <para />
    /// On Darwin this is a library routine, which needs permissions, and may change the access times of
    /// directories. A <c>capacity</c> of 1 is <c>ERANGE</c>. An <c>Unmapped</c> destination with a larger
    /// one is refused, whatever else the call would answer (see
    /// <c>SimulatedUnixPlatform.getCwdDestinationFault</c>). A process that may read its current
    /// directory, and search it and every directory above, gets the path, or <c>ERANGE</c> if it does not
    /// fit. Otherwise, and if no path reaches the directory or its path is not shorter than
    /// <c>PATH_MAX</c>, the routine climbs to the root, reading each directory above: it answers
    /// <c>EACCES</c> for the first it may not read or search, and <c>ENOENT</c> if the current directory
    /// has been removed. A client that keeps the system it passed in loses the access times that moves.
    /// <para />
    /// On either flavour an <c>Opaque</c> or <c>Addressless</c> destination is refused when there is a path
    /// to store.
    /// </remarks>
    /// <param name="caller">
    /// The thread making the call.
    /// </param>
    /// <param name="destination">
    /// The client's description of the process's buffer. The kernel looks at it only to decide whether
    /// the call answers <c>EFAULT</c> or is refused; it never writes there.
    /// </param>
    /// <param name="capacity">
    /// The size of the process's buffer, as the <c>size_t</c> it is. It must have room for the path's NUL.
    /// </param>
    /// <param name="system">
    /// The state of the kernel we're reading data out of.
    /// </param>
    let getcwd<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (destination : UserBuffer<'Address>)
        (capacity : uint64)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : GetCwdAnswer * UnixSystem<'Thread, 'Handler, 'Address>
        =
        tryGetcwd caller destination capacity system
        |> Refusal.orRaise "UnixPathResolution.getcwd" GetCwdRefusal.kind GetCwdRefusal.describe

    /// `chdir`, of a path this kernel has already copied in.
    let internal chdirParsed<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (path : UnixPath)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<SyscallAnswer * ProcessView<'Thread, 'Handler, 'Address>, PathRefusal>
        =
        // Conformance across platforms was measured on both kernels across object type, final
        // symlink following, trailing separator, which permission bit, name length,
        // navigation, and the current directory removed underneath the process —
        // every row identical. See `docs/probes/chdir/`.
        //
        // `Follow`, which carries `TrailingSeparatorPolicy.Demand`. That one
        // call is most of this syscall's error surface: ENOENT for a name that
        // is not there and for a dangling link, ENOTDIR for a regular file and
        // for "f/", ENAMETOOLONG for an over-long component, ELOOP for a cycle —
        // and it follows "ld" to what it names, which is why `getcwd` afterwards
        // reports the target rather than the link.
        match resolvePath AtDirectory.CurrentDirectory SymlinkPolicy.Follow path system with
        | Error (PathFailure.Errno error) -> Ok (SyscallAnswer.Failed error, system)
        | Error (PathFailure.Refused refusal) -> Error refusal
        | Ok target ->

        let reached =
            VirtualFileSystem.get "UnixPathResolution.chdir" target system.Machine.FileSystem

        match reached.Content with
        // Reached by a symbolic link to a regular file as well as by a plain
        // one: `Follow` lands on the file, and only then is it a type error.
        | InodeContent.RegularFile _
        | InodeContent.Socket _
        | InodeContent.Fifo _
        | InodeContent.CharacterDevice _ -> Ok (SyscallAnswer.Failed UnixError.ENOTDIR, system)
        | InodeContent.Symlink _ ->
            // Unreachable, and asserted rather than answered: `Follow` traverses
            // a final symlink, so the walk above cannot hand back a link — a
            // chain that never terminates is ELOOP and one that ends nowhere is
            // ENOENT, both refused before here. Answering ENOTDIR instead would
            // be a plausible-looking reply from a walk that had stopped doing
            // what this syscall asked of it. Found by mutation: the arm was
            // dead, so nothing could tell the two apart.
            failwith
                $"UnixPathResolution.chdir: the walk resolved \"%s{UnixPath.toEscaped path}\" to inode %O{target}, which is a symbolic link -- but it ran under SymlinkPolicy.Follow, which never finishes on one (this is a bug in this library)."
        | InodeContent.Directory directory ->

        // The *search* bit, and not the read bit: measured on both kernels, a
        // 0o100 directory can be entered and a 0o400 one is EACCES. That is the
        // opposite way round from `opendir`, which wants read — the second place
        // the two have come apart.
        //
        // The walk above checks search on every directory it *traverses*; this
        // is the target's own bit, which nothing has asked about yet.
        let owner = reached.Owner

        if
            PermissionBits.deniedTo
                (Standing.toward system.Process.Credentials owner)
                AccessRequest.SearchDirectory
                directory.Permissions
        then
            Ok (SyscallAnswer.Failed UnixError.EACCES, system)
        else

        let previous = system.Process.CurrentDirectoryInode

        // Only the inode moves. `getcwd` derives the path from it, so the two
        // measured facts about the path come out on their own: `chdir("ld")`
        // with `ld -> d` reports d's path because d is the inode the walk landed
        // on, and `chdir(".")` in an `rmdir`'d directory reports nothing because
        // no path reaches that inode.
        let moved =
            { system with
                Machine =
                    system.Machine
                    |> UnixMachineState.holdCurrentDirectory target
                    |> UnixMachineState.releaseCurrentDirectory previous
                Process =
                    { system.Process with
                        CurrentDirectoryInode = target
                    }
            }

        // The current directory is pinned — the machine counts the processes
        // standing in it (`UnixMachineState.CurrentDirectories`) — so leaving
        // one is a reference-dropping operation, and the directory a process
        // `rmdir`d before stepping out of it becomes free exactly here, unless
        // another process stands in it too. Without this it would be stranded
        // for the run.
        Ok (SyscallAnswer.Completed 0L, ObjectLifetime.forgetIfUnheld previous moved)

    /// `tryChdir` once `Entry` has admitted its caller.
    let private tryChdirIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (path : PathArgumentBytes)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<SyscallAnswer * ProcessView<'Thread, 'Handler, 'Address>, PathRefusal>
        =
        match copyIn path system with
        | Error error -> Ok (SyscallAnswer.Failed error, system)
        | Ok path -> chdirParsed path system

    /// `chdir`, with a refusal answered as the `Error` rather than raised.
    let internal tryChdir<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (path : PathArgumentBytes)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<SyscallAnswer * UnixSystem<'Thread, 'Handler, 'Address>, PathRefusal>
        =
        Entry.call
            "UnixPathResolution.chdir"
            CallerRequirement.Running
            caller
            (Shape.result Shape.withSystem)
            (tryChdirIn path)
            system

    /// <summary>
    /// <c>chdir(2)</c>: set the relative-path resolution base directory to <c>path</c>.
    /// </summary>
    /// <remarks>
    /// The kernel copies <c>path</c> in before anything else. It answers <c>EFAULT</c> if the client could
    /// not read it (<c>PathArgumentBytes.Unreadable</c>), and <c>ENAMETOOLONG</c> if the process's memory held
    /// no NUL within <c>PathLimits.pathMaxBytes</c> bytes.
    ///
    /// Refused for a path this kernel will not resolve (see "Names in the filesystem" in the README).
    /// </remarks>
    let chdir<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (path : PathArgumentBytes)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : SyscallAnswer * UnixSystem<'Thread, 'Handler, 'Address>
        =
        tryChdir caller path system
        |> Refusal.orRaise "UnixPathResolution.chdir" PathRefusal.kind PathRefusal.describe

    // The order of every step of `access` and `faccessat` is measured by
    // `access-rules.c`, on Linux 6.18.5 and Darwin 27.0: the mode and flag
    // words (`AccessRules.screen`), then the path's copy-in (an unreadable
    // pointer is EFAULT, and an over-long one ENAMETOOLONG, ahead of any
    // dirfd), then the dirfd and the empty path as every `*at` call takes
    // them (`walkStart`, measured again by `at-dirfd.c`), then the walk, then
    // the permission bits. An absolute path never looks at its dirfd, even one
    // naming nothing.

    let private screenFrom<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (directory : AtDirectory)
        (mode : int)
        (flags : int)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<CallProgress<PausedAccess<'Thread, 'Handler, 'Address>, SyscallAnswer>, AccessRefusal>
        =
        match AccessRules.screen (SimulatedUnixPlatform.flavour system.Machine.UnixPlatform) mode flags with
        | AtFlagScreen.Unmodelled refused -> Error (AccessRefusal.UnmodelledFlags refused)
        | AtFlagScreen.Failed error -> Ok (CallProgress.Answered (SyscallAnswer.Failed error))
        | AtFlagScreen.Screened arguments ->
            Ok (
                CallProgress.NeedsCopyIn
                    {
                        System = system
                        Directory = directory
                        Arguments = arguments
                    }
            )

    /// `tryFaccessat` once `Entry` has admitted its caller.
    let private tryFaccessatIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (dirfd : int)
        (mode : int)
        (flags : int)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<CallProgress<PausedAccess<'Thread, 'Handler, 'Address>, SyscallAnswer>, AccessRefusal>
        =
        let directory =
            AtDirectory.decode (SimulatedUnixPlatform.flavour system.Machine.UnixPlatform) dirfd

        screenFrom directory mode flags system

    /// `faccessat`, with a refusal answered as the `Error` rather than raised.
    let internal tryFaccessat<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (dirfd : int)
        (mode : int)
        (flags : int)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<CallProgress<PausedAccess<'Thread, 'Handler, 'Address>, SyscallAnswer>, AccessRefusal>
        =
        Entry.call
            "UnixPathResolution.faccessat"
            CallerRequirement.Running
            caller
            (Shape.result (Shape.progress Shape.answer))
            (tryFaccessatIn dirfd mode flags)
            system

    /// `tryAccess` once `Entry` has admitted its caller.
    let private tryAccessIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (mode : int)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<CallProgress<PausedAccess<'Thread, 'Handler, 'Address>, SyscallAnswer>, AccessRefusal>
        =
        screenFrom AtDirectory.CurrentDirectory mode 0 system

    /// `access`, with a refusal answered as the `Error` rather than raised.
    let internal tryAccess<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (mode : int)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<CallProgress<PausedAccess<'Thread, 'Handler, 'Address>, SyscallAnswer>, AccessRefusal>
        =
        Entry.call
            "UnixPathResolution.access"
            CallerRequirement.Running
            caller
            (Shape.result (Shape.progress Shape.answer))
            (tryAccessIn mode)
            system

    /// <summary>
    /// <c>faccessat(2)</c>: whether the calling process may do what <c>mode</c> asks of
    /// the inode its path names, starting from <c>dirfd</c> if the path is relative.
    /// </summary>
    /// <remarks>
    /// <c>dirfd</c>, <c>mode</c> and <c>flags</c> are raw, in this platform's own numbering.
    /// Linux answers <c>EINVAL</c> for any mode bit beyond the low three, and then for any flag
    /// beyond <c>AT_SYMLINK_NOFOLLOW</c> (0x100), <c>AT_EACCESS</c> (0x200) and
    /// <c>AT_EMPTY_PATH</c> (0x1000). Darwin answers <c>EINVAL</c> for any flag beyond
    /// <c>AT_EACCESS</c> (0x10) and <c>AT_SYMLINK_NOFOLLOW</c> (0x20) and the three it accepts
    /// but this library refuses; it rejects no mode word, ignores bits 3 to 8 and 22 to 31, and
    /// reads bits 9 to 21 as its extended rights.
    ///
    /// Those screens come before the kernel copies the path in, as both kernels make them:
    /// a call they answer is <c>CallProgress.Answered</c>, and the path may be a pointer the
    /// client could not read at all. Otherwise the call stops at the copy, and
    /// <c>accessWithPath</c>, given the path's bytes, finishes it.
    ///
    /// Without <c>AT_EACCESS</c> the path is walked, and the inode judged, with the process's
    /// <i>real</i> user and group (see <c>Credentials.realIdsAsEffective</c>); with it, with
    /// the effective ones, as every other syscall is. On Darwin the two are always the
    /// same, since <c>ProcessLaunch.withCredentials</c> admits no Darwin process whose real
    /// and effective IDs differ.
    ///
    /// Answers 0 or the errno, and changes nothing: measured on both, it moves no
    /// timestamp. EACCES is the permission check's; every other failure is the
    /// screens', the copy-in's, the dirfd's or the walk's. This library models one
    /// filesystem, writable and not mounted <c>noexec</c>, so the EROFS a read-only mount
    /// gives <c>W_OK</c> and the EACCES a <c>noexec</c> one gives <c>X_OK</c> on a regular
    /// file are never answered.
    ///
    /// Refuses Darwin's extended rights and the flags Darwin accepts without this library
    /// modelling them, a privileged caller's execute question under a flavour where that is
    /// unmeasured, and Linux's <c>AT_EMPTY_PATH</c> with a <c>dirfd</c> naming a pipe, a socket
    /// or an event queue.
    /// </remarks>
    let faccessat<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (dirfd : int)
        (mode : int)
        (flags : int)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : CallProgress<PausedAccess<'Thread, 'Handler, 'Address>, SyscallAnswer>
        =
        tryFaccessat caller dirfd mode flags system
        |> Refusal.orRaise "UnixPathResolution.faccessat" AccessRefusal.kind AccessRefusal.describe

    /// <c>access(2)</c>: <c>faccessat</c> from the current directory with no flags, so
    /// checking with the process's real user and group. Measured on both, the two agree on
    /// every mode word and every path the probe asked. It stops where the kernel copies the
    /// path in, as <c>faccessat</c> does, and <c>accessWithPath</c> finishes it.
    let access<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (mode : int)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : CallProgress<PausedAccess<'Thread, 'Handler, 'Address>, SyscallAnswer>
        =
        tryAccess caller mode system
        |> Refusal.orRaise "UnixPathResolution.access" AccessRefusal.kind AccessRefusal.describe

    /// `tryAccessWithPath`, before `Entry.resume` hands its answer back.
    let private tryAccessWithPathIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (path : PathArgumentBytes)
        (paused : PausedAccess<'Thread, 'Handler, 'Address>)
        : Result<SyscallAnswer, AccessRefusal>
        =
        CallProgress.requirePaused "UnixPathResolution.accessWithPath" "UnixPathResolution.access or faccessat" paused

        let system = paused.System
        let directory = paused.Directory
        let arguments = paused.Arguments
        let platform = system.Machine.UnixPlatform
        let vfs = system.Machine.FileSystem

        match copyIn path system with
        | Error error -> Ok (SyscallAnswer.Failed error)
        | Ok path ->

        let credentials =
            match arguments.Ids with
            | AccessIds.Real -> Credentials.realIdsAsEffective system.Process.Credentials
            | AccessIds.Effective -> system.Process.Credentials

        let target : Result<Result<InodeNumber, UnixError>, AccessRefusal> =
            match startOf directory arguments.EmptyPath path system with
            | Error (PathFailure.Refused refusal) -> Error (AccessRefusal.Path refusal)
            | Error (PathFailure.Errno error) -> Ok (Error error)
            | Ok (PathStart.StartingObject inode) -> Ok (Ok inode)
            | Ok (PathStart.Walk start) ->

            match
                PathWalk.resolveFull
                    (SimulatedUnixPlatform.pathLimits platform)
                    credentials
                    system.Machine.ProtectedFiles.Symlinks
                    start
                    arguments.FinalSymlink
                    TrailingSeparatorPolicy.Demand
                    path
                    vfs
            with
            | Error (PathFailure.Refused refusal) -> Error (AccessRefusal.Path refusal)
            | Error (PathFailure.Errno error) -> Ok (Error error)
            | Ok resolution -> Ok (PathWalk.existingOf resolution.Target)

        match target with
        | Error refusal -> Error refusal
        | Ok (Error error) -> Ok (SyscallAnswer.Failed error)
        | Ok (Ok inode) ->

        if arguments.ExtendedRights <> 0 then
            Error (AccessRefusal.ExtendedRights (inode, arguments.ExtendedRights))
        else

        let entry = VirtualFileSystem.get "UnixPathResolution.faccessat" inode vfs

        let bits = Inode.permissions entry

        match
            AccessRules.denied
                (SimulatedUnixPlatform.privilegedExecution platform)
                (Standing.toward credentials entry.Owner)
                entry.Content
                bits
                arguments.Question
        with
        | Error refusal -> Error (AccessRefusal.UnmeasuredExecution (inode, refusal))
        | Ok (Some error) -> Ok (SyscallAnswer.Failed error)
        | Ok None -> Ok (SyscallAnswer.Completed 0L)

    /// `accessWithPath`, with a refusal answered as the `Error` rather than raised.
    let internal tryAccessWithPath<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (path : PathArgumentBytes)
        (paused : PausedAccess<'Thread, 'Handler, 'Address>)
        : Result<SyscallAnswer, AccessRefusal>
        =
        Entry.resume<'Thread, 'Handler, 'Address, _, _> Shape.answer (tryAccessWithPathIn path paused)

    /// <summary>
    /// The second half of <c>access(2)</c> or <c>faccessat(2)</c>: copy in <c>path</c>, and
    /// answer the call <c>paused</c> describes.
    /// </summary>
    /// <remarks>
    /// See <c>faccessat</c> for what it answers and refuses.
    /// </remarks>
    let accessWithPath<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (path : PathArgumentBytes)
        (paused : PausedAccess<'Thread, 'Handler, 'Address>)
        : SyscallAnswer
        =
        tryAccessWithPath path paused
        |> Refusal.orRaise "UnixPathResolution.accessWithPath" AccessRefusal.kind AccessRefusal.describe
