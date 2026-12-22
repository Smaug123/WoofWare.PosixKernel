namespace WoofWare.PosixKernel

/// When a flavour's `link(2)` answers `EPERM` for a source that is a directory.
[<RequireQualifiedAccess>]
type DirectorySourceRefusal =
    /// EPERM as soon as the source has resolved, before the new pathname is
    /// copied in, whoever the caller is. Darwin.
    | BeforeDestination
    /// EPERM only once every other check has passed, the write check's EACCES
    /// included. Linux.
    | Last

/// Two ways in which a flavour's `link(2)` and `linkat(2)` differ from the
/// other flavour's. The walk of the new name is
/// `SimulatedUnixPlatform.finalNameTrailingSeparator`'s, and Linux's
/// `fs.protected_hardlinks` is the machine's `ProtectedFiles` configuration.
///
/// `SimulatedUnixPlatform.linkRules` hands this out, and the simulated kernel
/// already applies it. A client reads it only to learn what the kernel will do;
/// no function takes one, and building one changes nothing (see "Flavours and
/// divergence from host platforms" in the README).
type LinkRules =
    {
        /// Whether plain `link(2)` follows a symbolic link in its source's
        /// final position: Darwin's is `linkat(AT_SYMLINK_FOLLOW)`, Linux's
        /// `linkat(0)`.
        PlainLinkSource : SymlinkPolicy
        /// When a directory source is refused.
        DirectorySource : DirectorySourceRefusal
    }

/// What `link(2)` should do, now that both pathnames have resolved.
[<RequireQualifiedAccess>]
type internal LinkVerdict =
    /// Answer the caller with this errno.
    | Refuse of error : UnixError
    /// Bind the source under `name` in `directory`.
    | Create of directory : InodeNumber * name : DirectoryEntryName

[<RequireQualifiedAccess>]
module internal LinkRules =

    /// Decide what a `link(2)` owes once its source has resolved to the inode
    /// `source` and its new pathname to `resolution`.
    ///
    /// In order, each beating those below it:
    ///
    ///  * a new pathname with no final name ("/", ".", "..") is EEXIST;
    ///  * nothing can be created in a directory whose last name has gone:
    ///    ENOENT;
    ///  * an existing final name is EEXIST, whatever it is;
    ///  * a free final name with a trailing separator is ENOENT;
    ///  * a source on another filesystem than the new name's directory is
    ///    EXDEV;
    ///  * a source `protection` forbids the caller to link is EPERM (see
    ///    `ProtectedFiles.refusesToLink`);
    ///  * binding a name needs write on the directory that will hold it:
    ///    EACCES;
    ///  * a directory source is EPERM, where the flavour refuses it last (see
    ///    `LinkRules.DirectorySource`);
    ///  * a source with no name left, which only Linux's `AT_EMPTY_PATH` can
    ///    name, is ENOENT;
    ///  * a name `bindable` does not admit is EILSEQ.
    let verdict
        (rules : LinkRules)
        (protection : HardlinkProtection)
        (bindable : BindableEntryNames)
        (credentials : Credentials)
        (source : InodeNumber)
        (resolution : Resolution)
        (vfs : VirtualFileSystem)
        : LinkVerdict
        =
        // Measured by `link-symlink.c` (LINKDST, LINKDEV, LINKPERM) and
        // `link-rules.c` (ORDER, DESTMORE) on Linux 6.18.5 and Darwin 27.0, and
        // the orphan's ENOENT by `at-dirfd.c`.
        // Darwin refuses a directory source before the new pathname is
        // copied in, so a directory reaching here is Linux's, refused last.
        match rules.DirectorySource, VirtualFileSystem.tryGetContent source vfs with
        | DirectorySourceRefusal.BeforeDestination, Some (InodeContent.Directory _) ->
            failwith
                $"LinkRules.verdict: the source (inode %O{source}) is a directory, which this flavour refuses before the destination is resolved (this is a bug in the caller)."
        | DirectorySourceRefusal.BeforeDestination, _
        | DirectorySourceRefusal.Last, _ ->

        // Darwin's devfs refuses an unprivileged caller a link from it or onto
        // anything of it EPERM once the destination has been walked, ahead of
        // the existing name's EEXIST, the cross-mount EXDEV and the write
        // check, and behind only a destination directory that has been
        // removed and a free name's trailing separator, each ENOENT (measured
        // on Darwin 27.0, `docs/probes/devfs-darwin`, NS link rows, among them
        // `link(/dev/null, tmp/.)`, `link(tmp/f, /dev)`, `link(tmp/f, /dev/.)`
        // and `linkat` into a removed directory; and `link-symlink.c` LINKDEV
        // rows).
        let onDevfs (inode : InodeNumber) = VirtualFileSystem.isOnDevfs inode vfs

        let devfsRefuses =
            CallerPrivilege.ofCredentials credentials = CallerPrivilege.Unprivileged
            && match resolution.Target with
               | ResolvedTarget.Entry (directory, _, existing) ->
                   (onDevfs source || onDevfs directory || Option.exists onDevfs existing)
                   && not (VirtualFileSystem.isOrphanedDirectory directory vfs)
                   && (existing.IsSome || not resolution.TrailingSeparatorDemanded)
               | ResolvedTarget.Directory (inode, _) -> onDevfs source || onDevfs inode

        if devfsRefuses then
            LinkVerdict.Refuse UnixError.EPERM
        else

        match
            NewNameRules.verdict
                FreeNameTrailingSeparator.NoSuchEntry
                (NewNameSource.Linked (source, protection))
                bindable
                credentials
                resolution
                vfs
        with
        | NewNameVerdict.Refuse error -> LinkVerdict.Refuse error
        | NewNameVerdict.Bind (directory, name, _) -> LinkVerdict.Create (directory, name)
