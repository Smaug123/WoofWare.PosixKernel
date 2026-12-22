namespace WoofWare.PosixKernel

/// The file-type field of a `mknod(2)` mode word, `mode & S_IFMT`, which both
/// flavours number alike. Only those four bits are read for the type, and
/// only the low twelve for the permissions; every other bit is ignored.
[<RequireQualifiedAccess>]
type internal NodeTypeField =
    /// 0: no type named. Linux makes a regular file of it.
    | Unset
    /// `S_IFIFO`, 0o010000.
    | Fifo
    /// `S_IFCHR`, 0o020000.
    | CharacterDevice
    /// `S_IFDIR`, 0o040000.
    | Directory
    /// `S_IFBLK`, 0o060000.
    | BlockDevice
    /// `S_IFREG`, 0o100000.
    | Regular
    /// `S_IFLNK`, 0o120000.
    | SymbolicLink
    /// `S_IFSOCK`, 0o140000.
    | Socket
    /// Any other value of the field, as it stands in the mode word: 0o030000, 0o050000, 0o070000,
    /// 0o110000, 0o130000, 0o150000, 0o160000 (Darwin's `S_IFWHT`) or 0o170000.
    | Unnamed of bits : int

[<RequireQualifiedAccess>]
module internal NodeTypeField =
    /// The type field of a raw `mknod(2)` mode word.
    let ofMode (mode : int) : NodeTypeField =
        // Measured by `mknodat-rules.c` (WIDE) on Linux 6.18.5 and Darwin
        // 27.0: bits above the sixteen of `mode_t` change nothing on either.
        match mode &&& 0o170000 with
        | 0 -> NodeTypeField.Unset
        | 0o010000 -> NodeTypeField.Fifo
        | 0o020000 -> NodeTypeField.CharacterDevice
        | 0o040000 -> NodeTypeField.Directory
        | 0o060000 -> NodeTypeField.BlockDevice
        | 0o100000 -> NodeTypeField.Regular
        | 0o120000 -> NodeTypeField.SymbolicLink
        | 0o140000 -> NodeTypeField.Socket
        | bits -> NodeTypeField.Unnamed bits

/// How a flavour's `mknod(2)` treats the type of node it is asked for, and so
/// what it does before it reads its path.
///
/// Of the nodes `mknod(2)` can make, this library makes a regular file and a
/// FIFO. Wherever a call would make a socket, a character device or a block
/// device, this library refuses it. Each case below says where in the call
/// that happens.
///
/// `SimulatedUnixPlatform.mkNodRules` hands this out, and the simulated kernel
/// already applies it. A client reads it only to learn what the kernel will do;
/// no function takes one, and building one changes nothing (see "Flavours and
/// divergence from host platforms" in the README).
[<RequireQualifiedAccess>]
type MkNodRules =
    /// Linux's. The kernel screens the type first, ahead of the path's copy-in
    /// and the `dirfd`, whoever the caller is: a directory is EPERM, and a type
    /// field naming no type that Linux makes (a symbolic link among them) is
    /// EINVAL. For any other type, the kernel walks the path without following
    /// a final link, as `SimulatedUnixPlatform.finalNameTrailingSeparator` says,
    /// and checks the new name as `open(O_CREAT|O_EXCL)` checks it. A character
    /// or block device needs privilege only once its name has been found free
    /// and its directory writable, except that anyone may make a character
    /// device numbered 0. This library refuses the nodes it does not make
    /// only after all these checks have passed. A FIFO's permission bits are
    /// those a file made by `open(O_CREAT|O_EXCL)` would have.
    | TypeBeforePath
    /// Darwin's. For a caller without privilege, the kernel answers EPERM for
    /// every type but a FIFO, a regular file included, before it copies the path
    /// in. For a FIFO, and for a privileged caller whatever the type, the
    /// kernel walks the path as `open(O_CREAT|O_EXCL)` walks it. Then any type
    /// but a FIFO, a character device or a block device is EINVAL, and this
    /// library refuses the two devices.
    ///
    /// A FIFO keeps all twelve permission bits of its mode under the umask,
    /// where a file keeps nine. If a set-group-ID bit is among them, a caller
    /// without privilege who is not in the FIFO's group, which is its
    /// directory's, is answered EPERM, after every other check but EILSEQ's. This library
    /// refuses a privileged caller there.
    | PrivilegeBeforePath

/// What `mknod(2)` goes on to make once the type field has passed its
/// screen.
[<RequireQualifiedAccess>]
type internal MkNodNode =
    /// `S_IFREG`, or a type field of 0.
    | RegularFile
    /// `S_IFIFO`.
    | Fifo
    /// `S_IFSOCK`.
    | Socket
    /// `S_IFCHR`, standing for the raw device number `dev`.
    | CharacterDevice of dev : uint32
    /// `S_IFBLK`, standing for the raw device number `dev`.
    | BlockDevice of dev : uint32
    /// A type field Darwin's privileged `mknod` makes nothing of: EINVAL
    /// once the path has been found free.
    | Invalid

/// Why this kernel will not answer a `mknod(2)` or `mknodat(2)`.
[<RequireQualifiedAccess>]
type internal MkNodRefusal =
    /// This kernel will not resolve the pathname.
    | Path of refusal : PathRefusal
    /// The call, by a privileged caller on Darwin, would make a FIFO with a
    /// set-group-ID bit in a group the caller is not in. Without privilege that
    /// is EPERM; with it, the answer has not been measured. Every other check
    /// that would fail the call has already passed.
    | PrivilegedSetGroupIdFifo
    /// The call would make a socket inode, which this library does not model.
    /// Every check that would fail the call has already passed.
    | Socket
    /// The call would make a character device node for the raw device number
    /// `dev`: by a privileged caller, or, for `dev` 0, which Linux makes for
    /// anyone as an overlay filesystem's whiteout, by any caller. Every check
    /// that would fail the call has already passed.
    | CharacterDevice of dev : uint32
    /// The call would make a block device node for the raw device number
    /// `dev`, by a privileged caller. Every check that would fail the call
    /// has already passed.
    | BlockDevice of dev : uint32

[<RequireQualifiedAccess>]
module internal MkNodRefusal =
    /// What this kernel knows about why it will not answer. A client adds which
    /// entry point asked, and with which pathname.
    let describe (refusal : MkNodRefusal) : string =
        match refusal with
        | MkNodRefusal.Path refusal -> PathRefusal.describe refusal
        | MkNodRefusal.PrivilegedSetGroupIdFifo ->
            "the call would make a FIFO with a set-group-ID bit in a group the caller is not in, on Darwin with privilege. Measured on Darwin 27.3, a caller without privilege is answered EPERM there; what a privileged one is answered is not measured."
        | MkNodRefusal.Socket -> "the call would make a socket inode, which this library does not model."
        | MkNodRefusal.CharacterDevice dev ->
            $"the call would make a character device node for device 0x%x{dev}, which this library does not model."
        | MkNodRefusal.BlockDevice dev ->
            $"the call would make a block device node for device 0x%x{dev}, which this library does not model."

    /// Which exception a public entry point raises this refusal as.
    let kind (refusal : MkNodRefusal) : RefusalKind =
        match refusal with
        | MkNodRefusal.Path inner -> PathRefusal.kind inner
        | MkNodRefusal.PrivilegedSetGroupIdFifo -> RefusalKind.Unmodelled
        | MkNodRefusal.Socket -> RefusalKind.Unmodelled
        | MkNodRefusal.CharacterDevice _ -> RefusalKind.Unmodelled
        | MkNodRefusal.BlockDevice _ -> RefusalKind.Unmodelled

/// What a `mknod(2)` does before it reads its path.
[<RequireQualifiedAccess>]
type internal MkNodScreen =
    /// Answer with this errno. The path is never read.
    | Fails of error : UnixError
    /// Copy the path in and walk it, to make `node` if `MkNodRules.verdict`
    /// says so.
    | Walks of node : MkNodNode

/// What a `mknod(2)` does once its path has resolved.
[<RequireQualifiedAccess>]
type internal MkNodVerdict =
    /// Answer the caller with this errno.
    | Refuse of error : UnixError
    /// Bind a new empty regular file under `name` in `directory`.
    | CreateRegularFile of directory : InodeNumber * name : DirectoryEntryName
    /// Bind a new FIFO under `name` in `directory`, if `MkNodRules.fifoMode`
    /// allows its mode.
    | CreateFifo of directory : InodeNumber * name : DirectoryEntryName
    /// This kernel will not answer.
    | Refused of refusal : MkNodRefusal

/// The permission bits of a FIFO a `mknod(2)` is about to make.
[<RequireQualifiedAccess>]
type internal FifoMode =
    | Made of PermissionBits
    /// Answer the caller with this errno, making nothing.
    | Fails of error : UnixError
    /// This kernel will not answer.
    | Refused of refusal : MkNodRefusal

[<RequireQualifiedAccess>]
module internal MkNodRules =
    /// What a `mknod(2)` under `rules`, by a caller with `credentials`, does
    /// with the raw `mode` and `dev` before it reads its path: only the type
    /// field of `mode` is read here (`NodeTypeField.ofMode`).
    let screen (rules : MkNodRules) (credentials : Credentials) (mode : int) (dev : uint32) : MkNodScreen =
        // Measured by `mknodat-rules.c` (ORDER, TYPE) on Linux 6.18.5, root
        // and uid 1000, and Darwin 27.0, uid 501: each answer here beats a
        // NULL path, an unreadable one, PATH_MAX bytes with no NUL, the empty
        // path, -1 and a file as `dirfd`, an existing name and an unwritable
        // directory.
        let field = NodeTypeField.ofMode mode

        match rules with
        | MkNodRules.TypeBeforePath ->
            let walks (node : MkNodNode) = MkNodScreen.Walks node

            match field with
            | NodeTypeField.Unset
            | NodeTypeField.Regular -> walks MkNodNode.RegularFile
            | NodeTypeField.Fifo -> walks MkNodNode.Fifo
            | NodeTypeField.Socket -> walks MkNodNode.Socket
            | NodeTypeField.CharacterDevice -> walks (MkNodNode.CharacterDevice dev)
            | NodeTypeField.BlockDevice -> walks (MkNodNode.BlockDevice dev)
            | NodeTypeField.Directory -> MkNodScreen.Fails UnixError.EPERM
            | NodeTypeField.SymbolicLink
            | NodeTypeField.Unnamed _ -> MkNodScreen.Fails UnixError.EINVAL
        | MkNodRules.PrivilegeBeforePath ->
            match CallerPrivilege.ofCredentials credentials with
            | CallerPrivilege.Unprivileged ->
                match field with
                // `mkfifo(2)`: `mknodat-rules.c`'s ORDER and PATHTYPE rows give
                // it every answer they give `open(O_CREAT|O_EXCL)`.
                | NodeTypeField.Fifo -> MkNodScreen.Walks MkNodNode.Fifo
                | NodeTypeField.Unset
                | NodeTypeField.Regular
                | NodeTypeField.Socket
                | NodeTypeField.CharacterDevice
                | NodeTypeField.BlockDevice
                | NodeTypeField.Directory
                | NodeTypeField.SymbolicLink
                | NodeTypeField.Unnamed _ -> MkNodScreen.Fails UnixError.EPERM
            | CallerPrivilege.Privileged ->
                // Measured as root on Darwin 27.0 (`docs/probes/darwin-root/root-files.c`,
                // MKNOD): every type field at an existing name is EEXIST, at a
                // missing parent, a trailing separator or the empty path
                // ENOENT, and at NULL EFAULT; at a free name a FIFO, a
                // character device and a block device are made, and every
                // other type, 0 and S_IFREG included, is EINVAL.
                match field with
                | NodeTypeField.Fifo -> MkNodScreen.Walks MkNodNode.Fifo
                | NodeTypeField.CharacterDevice -> MkNodScreen.Walks (MkNodNode.CharacterDevice dev)
                | NodeTypeField.BlockDevice -> MkNodScreen.Walks (MkNodNode.BlockDevice dev)
                | NodeTypeField.Unset
                | NodeTypeField.Regular
                | NodeTypeField.Socket
                | NodeTypeField.Directory
                | NodeTypeField.SymbolicLink
                | NodeTypeField.Unnamed _ -> MkNodScreen.Walks MkNodNode.Invalid

    /// What a `mknod(2)` of `node`, by a caller with `credentials`, owes,
    /// given what `CreatingOpenRules.verdict` decided for an `O_CREAT|O_EXCL`
    /// open of the path it walked.
    ///
    /// Every refusal that verdict gives is `mknod`'s too, in its order: an
    /// existing name or a path naming no final component is EEXIST, a free
    /// name with a trailing separator is ENOENT, an orphaned directory is
    /// ENOENT, and an unwritable directory EACCES. Only then does the type
    /// matter: a regular file or a FIFO is made, a character or block device
    /// by a caller without privilege is EPERM, an invalid type is EINVAL, and
    /// anything else is a node this library does not model.
    let verdict (credentials : Credentials) (node : MkNodNode) (creation : CreatingOpenVerdict) : MkNodVerdict =
        // Measured by `mknodat-rules.c` (PATH, PATHTYPE, TYPE) on Linux 6.18.5,
        // root and uid 1000, ext4 and tmpfs: every type gets the same errno as
        // a regular file wherever a regular file is not made, and a device's
        // EPERM comes after EEXIST, ENOENT and EACCES. Linux lets anyone make
        // a character device numbered 0, an overlay filesystem's whiteout.
        match creation with
        | CreatingOpenVerdict.Refuse error -> MkNodVerdict.Refuse error
        | CreatingOpenVerdict.OpenExisting inode ->
            failwith
                $"MkNodRules.verdict: an O_CREAT|O_EXCL verdict said to open existing inode %O{inode}, which it never says (this is a bug in this library)."
        | CreatingOpenVerdict.Create (directory, name) ->

        match node with
        | MkNodNode.RegularFile -> MkNodVerdict.CreateRegularFile (directory, name)
        | MkNodNode.Fifo -> MkNodVerdict.CreateFifo (directory, name)
        | MkNodNode.Socket -> MkNodVerdict.Refused MkNodRefusal.Socket
        | MkNodNode.CharacterDevice dev ->
            match CallerPrivilege.ofCredentials credentials with
            | CallerPrivilege.Unprivileged when dev <> 0u -> MkNodVerdict.Refuse UnixError.EPERM
            | CallerPrivilege.Unprivileged
            | CallerPrivilege.Privileged -> MkNodVerdict.Refused (MkNodRefusal.CharacterDevice dev)
        | MkNodNode.BlockDevice dev ->
            match CallerPrivilege.ofCredentials credentials with
            | CallerPrivilege.Unprivileged -> MkNodVerdict.Refuse UnixError.EPERM
            | CallerPrivilege.Privileged -> MkNodVerdict.Refused (MkNodRefusal.BlockDevice dev)
        | MkNodNode.Invalid -> MkNodVerdict.Refuse UnixError.EINVAL

    /// The mode of a FIFO which a caller with `credentials` makes under `rules`
    /// for the raw `mode`, in a directory with `parentPermissions` towards
    /// which the caller stands as `parentStanding`, where the FIFO's owner will
    /// be `owner`. `creating` is the same flavour's rules for a file.
    let fifoMode
        (rules : MkNodRules)
        (creating : CreatingOpenRules)
        (credentials : Credentials)
        (parentStanding : Standing)
        (parentPermissions : PermissionBits)
        (owner : InodeOwner)
        (umask : PermissionBits)
        (mode : int)
        : FifoMode
        =
        // Measured by `fifo-inode.c` (MODE) for ten modes under seven umasks, in
        // plain and set-group-ID directories of the caller's group and of
        // another: on Linux 6.18.5, root and uid 1000, a FIFO always has the
        // mode a file has; on Darwin 27.3, uid 501, it has every bit the umask
        // leaves, or EPERM. ORDER: that EPERM comes ahead of EILSEQ and after EEXIST, ENOENT,
        // ENOTDIR and EACCES, and leaves no name.
        match rules with
        | MkNodRules.TypeBeforePath ->
            CreatingOpenRules.createdPermissions creating parentStanding parentPermissions umask mode
            |> FifoMode.Made
        | MkNodRules.PrivilegeBeforePath ->
            let every = PermissionBits.parseOrFail "MkNodRules.fifoMode" 0o7777
            let made = PermissionBits.fromCreationMode every umask mode
            let standing = Standing.toward credentials owner

            if
                PermissionBits.toInt made &&& PermissionBits.setGroupId <> 0
                && not standing.InGroup
            then
                match standing.Privilege with
                | CallerPrivilege.Unprivileged -> FifoMode.Fails UnixError.EPERM
                | CallerPrivilege.Privileged -> FifoMode.Refused MkNodRefusal.PrivilegedSetGroupIdFifo
            else
                FifoMode.Made made
