namespace WoofWare.PosixKernel

/// The filesystem a machine holds (`UnixMachineState.CommittedFileSystem`),
/// and the cookie the next rename's inotify records share.
///
/// Its representation is private to this file, so only two functions make
/// one: `CommittedFileSystem.initial`, which boot calls, and
/// `CommittedFileSystem.commit`, which every syscall that changes the
/// filesystem calls. A graph `commit` stores is the `After` of a
/// `VfsMutation`, which only a `VirtualFileSystem` mutator makes, so `commit`
/// sees the changes that mutator reported, and reports them to every inotify
/// instance watching what they changed.
type internal CommittedFileSystem =
    private
        {
            Graph : VirtualFileSystem
            NextCookie : uint32
        }

[<RequireQualifiedAccess>]
module internal CommittedFileSystem =

    /// The inode graph.
    let graph (committed : CommittedFileSystem) : VirtualFileSystem = committed.Graph

    /// A filesystem no syscall has changed: the graph a machine boots with
    /// (`UnixSystem.initial`, `UnixBootImage.withFileSystem`), or one a test
    /// forges a machine around. A syscall's change goes through `commit`.
    let initial (graph : VirtualFileSystem) : CommittedFileSystem =
        {
            Graph = graph
            NextCookie = 1u
        }

    /// The filesystem after `mutation`, which must have been made from
    /// `committed`'s own graph, and `openFiles` with the records its changes
    /// raise queued on every inotify instance watching what they changed,
    /// each instance's limit being `maxQueuedEvents` records
    /// (`InotifyDelivery`), each watch on an inode that went for inotify
    /// ended, a file with no link left going as `fileGoes` says, or nothing
    /// queued at all where it is `None`, a kernel with no inotify, and each description's record of the name it was opened
    /// through moved or marked unlinked by them
    /// (`OpenFileTable.followChanges`). `notice` says how the syscall reached
    /// what it changed, or that a description was released or let go of a
    /// name (`ChangeNotice.Released`, `ChangeNotice.NameReleased`, with
    /// `VirtualFileSystem.unchanged`).
    let commit
        (notice : ChangeNotice)
        (fileGoes : LinuxFileGoesForInotify option)
        (maxQueuedEvents : int)
        (mutation : VfsMutation)
        (openFiles : OpenFileTable)
        (committed : CommittedFileSystem)
        : CommittedFileSystem * OpenFileTable
        =
        // By reference rather than by value: the graph a mutator was handed is
        // the very object this holds, and comparing two maps of every inode
        // would cost a walk of the filesystem per syscall.
        if not (LanguagePrimitives.PhysicalEquality (VfsMutation.before mutation) committed.Graph) then
            failwith
                "CommittedFileSystem.commit: the mutation was made from a graph other than the one this machine holds, so committing it would lose every change between the two (this is a bug in the caller)."

        let effects, nextCookie =
            InotifyDelivery.notifications fileGoes notice mutation openFiles committed.NextCookie

        {
            Graph = VfsMutation.after mutation
            NextCookie = nextCookie
        },
        InotifyDelivery.deliver maxQueuedEvents effects openFiles
        |> OpenFileTable.followChanges (VfsMutation.changes mutation)
