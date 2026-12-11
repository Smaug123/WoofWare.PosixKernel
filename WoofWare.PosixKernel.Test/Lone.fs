namespace WoofWare.PosixKernel.Test

open WoofWare.PosixKernel

/// `Proc` for a test of a system holding one process: the same reach into
/// that process's internals, without naming it.
///
/// Each function fails loudly unless the system holds exactly one process. A
/// test of a system holding several names the process, through `Proc`.
[<RequireQualifiedAccess>]
module internal Lone =

    let private only<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (operation : string)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : ProcessId
        =
        match Set.toList (UnixSystem.processIds system) with
        | [ pid ] -> pid
        | live -> failwith $"Lone.%s{operation}: the system holds the processes %A{live}, not exactly one"

    /// The ID of the only process on the machine: for a helper that takes the
    /// process as `Proc` does, to call it on a machine holding one.
    let pid<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : ProcessId
        =
        only "pid" system

    /// The view of `system` from its only process: what a function that works
    /// on one process's view, such as a call's body, takes.
    let view<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : ProcessView<'Thread, 'Handler, 'Address>
        =
        Proc.view (only "view" system) system

    /// The reading of `system` from its only process.
    let reading<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : ProcessReading<'Thread, 'Handler, 'Address>
        =
        Proc.reading (only "reading" system) system

    /// The system `view` is a view of, with the view's process as the view
    /// has it.
    let unview<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (view : ProcessView<'Thread, 'Handler, 'Address>)
        : UnixSystem<'Thread, 'Handler, 'Address>
        =
        Proc.unview view

    /// `unview` of a view whose process carries on, and the system without
    /// the process of one whose process has ended, as `Shape.map` takes them.
    let unfocus<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        : Unfocus<ProcessView<'Thread, 'Handler, 'Address>, UnixSystem<'Thread, 'Handler, 'Address>> =
        Proc.unfocus

    /// `f` in the view of the only process, and the system its view is a view
    /// of.
    let inView<'Thread, 'Handler, 'Result, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (f : ProcessView<'Thread, 'Handler, 'Address> -> 'Result * ProcessView<'Thread, 'Handler, 'Address>)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : 'Result * UnixSystem<'Thread, 'Handler, 'Address>
        =
        Proc.inView (only "inView" system) f system

    /// The only process's own state.
    let proc<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : UnixProcessState<'Thread, 'Handler, 'Address>
        =
        Proc.state (only "proc" system) system

    /// `system` with the only process's own state rewritten by `f`.
    let mapProc<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (f : UnixProcessState<'Thread, 'Handler, 'Address> -> UnixProcessState<'Thread, 'Handler, 'Address>)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : UnixSystem<'Thread, 'Handler, 'Address>
        =
        Proc.mapState (only "mapProc" system) f system

    /// The only process's thread table, as the internal functions of
    /// `UnixThreadTable` take it: for the tests of the table itself. Every
    /// other test asks about one thread at a time (`thread`, `parkOf`,
    /// `parkedIn`, `owedBy`), or reads `threadMap`.
    let threadTable<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : ThreadTable<'Thread, 'Address>
        =
        Proc.threadTable (only "threadTable" system) system

    /// The only process's threads, by the client's name for each, read from
    /// its thread table as `Proc.threadMap` reads them.
    let threadMap<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Map<'Thread, UnixThreadState<'Address>>
        =
        Proc.threadMap (only "threadMap" system) system

    /// The only process's thread `thread`, as a client reads it. Fails loudly
    /// unless the process has that thread.
    let thread<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : UnixThreadState<'Address>
        =
        Proc.thread (Caller.make (only "thread" system) thread) system

    /// The park the only process's thread `thread` is in, with its place in
    /// park order, if it is parked (`UnixThreadState.park`).
    let parkOf<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : ThreadPark<'Address> option
        =
        Proc.parkOf (Caller.make (only "parkOf" system) thread) system

    /// The syscall the only process's thread `thread` is parked in, if any
    /// (`UnixThreadState.parkedIn`).
    let parkedIn<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : ParkedSyscall<'Address> option
        =
        Proc.parkedIn (Caller.make (only "parkedIn" system) thread) system

    /// What the only process's thread `thread` owes before it makes another
    /// call, if anything (`UnixThreadState.Owes`).
    let owedBy<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : OwedReturn option
        =
        Proc.owedBy (Caller.make (only "owedBy" system) thread) system

    /// The only process's leader: the thread it started with.
    let leader<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : 'Thread
        =
        Proc.leader (only "leader" system) system

    /// `system` with `leader` recorded as the only process's leader, whether or
    /// not it is one of the process's threads.
    let withLeader<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (leader : 'Thread)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : UnixSystem<'Thread, 'Handler, 'Address>
        =
        Proc.withLeader (only "withLeader" system) leader system

    /// The only process's descriptor table, read against the machine's open
    /// file descriptions.
    let fileDescriptors<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : FileDescriptorRegistry
        =
        Proc.fileDescriptors (only "fileDescriptors" system) system

    /// `system` with `registry`'s descriptor table as the only process's, and
    /// its open file descriptions as the machine's.
    let withFileDescriptors<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (registry : FileDescriptorRegistry)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : UnixSystem<'Thread, 'Handler, 'Address>
        =
        Proc.withFileDescriptors (only "withFileDescriptors" system) registry system

    /// `system` with the machine's open file descriptions rewritten by `f`.
    let mapOpenFiles<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (f : OpenFileTable -> OpenFileTable)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : UnixSystem<'Thread, 'Handler, 'Address>
        =
        only "mapOpenFiles" system |> ignore

        Kernel.mapMachine
            (fun machine ->
                { machine with
                    OpenFiles = f machine.OpenFiles
                }
            )
            system

    /// `UnixWait.wake` of the only process's threads, each woken thread
    /// answered by its name, and the system with them woken.
    let wake<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : ('Thread * Set<WakePrimitive>) list * UnixSystem<'Thread, 'Handler, 'Address>
        =
        only "wake" system |> ignore
        let woken, system = UnixWait.wake system
        woken |> List.map (fun (caller, fired) -> Caller.thread caller, fired), system

    /// The threads of the only process that `UnixWait.wake` would wake, each
    /// answered by its name: `wake`'s answer, for a test that asks only who
    /// wakes, and finishes no call in the system it was asked of.
    let wakes<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : ('Thread * Set<WakePrimitive>) list
        =
        fst (wake system)

    /// `system` after `UnixWait.wake`, which must wake exactly the threads of
    /// the only process `expected` names, in that order.
    let waking<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (expected : 'Thread list)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : UnixSystem<'Thread, 'Handler, 'Address>
        =
        let woken, system = wake system
        let woken = woken |> List.map fst

        if woken <> expected then
            failwith $"Lone.waking: expected UnixWait.wake to wake %A{expected}, but it woke %A{woken}"

        system

    /// `UnixWait.deadlines` of the only process's sleeping threads.
    let deadlines<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : int64 list
        =
        only "deadlines" system |> ignore
        UnixWait.deadlines system

    /// The only process's threads asleep in a call (`ParkState.Asleep`).
    let asleep<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Set<'Thread>
        =
        threadMap system
        |> Map.toSeq
        |> Seq.choose (fun (thread, state) ->
            match UnixThreadState.park state with
            | Some {
                       State = ParkState.Asleep
                   } -> Some thread
            | Some _
            | None -> None
        )
        |> Set.ofSeq

    /// `system` with the machine's record of the directories processes stand
    /// in saying where the only process stands: for a test that has moved the
    /// process's current directory by hand.
    let restand<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : UnixSystem<'Thread, 'Handler, 'Address>
        =
        let standing = (Proc.state (only "restand" system) system).CurrentDirectoryInode

        Kernel.mapMachine
            (fun machine ->
                { machine with
                    CurrentDirectories = Map.ofList [ standing, 1 ]
                }
            )
            system

    // The library's functions that work on one process's view, which tests
    // call directly, each made in the view of the only process: they take the
    // system, focus it (`view`), and put back each view they answer
    // (`unview`). A test of a system holding several processes focuses one
    // through `Proc.view`.

    /// `WoofWare.PosixKernel.Parking`'s parks, made in the view of the only
    /// process.
    [<RequireQualifiedAccess>]
    module Parking =
        let park<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (thread : 'Thread)
            (parked : ParkedSyscall<'Address>)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : UnixSystem<'Thread, 'Handler, 'Address>
            =
            view system |> WoofWare.PosixKernel.Parking.park thread parked |> unview

        let parkWaiting<'Thread, 'Handler, 'Address
            when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (thread : 'Thread)
            (parked : ParkedSyscall<'Address>)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : UnixSystem<'Thread, 'Handler, 'Address>
            =
            view system |> WoofWare.PosixKernel.Parking.parkWaiting thread parked |> unview

    /// `WoofWare.PosixKernel.UnixParkState`, made in the view of the only
    /// process.
    [<RequireQualifiedAccess>]
    module UnixParkState =
        let setPark<'Thread, 'Handler, 'Address
            when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (thread : 'Thread)
            (park : ThreadPark<'Address>)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : UnixSystem<'Thread, 'Handler, 'Address>
            =
            view system |> WoofWare.PosixKernel.UnixParkState.setPark thread park |> unview

        let unpark<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (thread : 'Thread)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : UnixSystem<'Thread, 'Handler, 'Address>
            =
            view system |> WoofWare.PosixKernel.UnixParkState.unpark thread |> unview

    /// `WoofWare.PosixKernel.WakeCondition`, asked in the reading of the only
    /// process.
    [<RequireQualifiedAccess>]
    module WakeCondition =
        let satisfied<'Thread, 'Handler, 'Address
            when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (thread : 'Thread)
            (condition : WakeCondition)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : Set<WakePrimitive>
            =
            WoofWare.PosixKernel.WakeCondition.satisfied thread condition (reading system)

    /// `WoofWare.PosixKernel.ObjectLifetime`, made in the view of the only
    /// process.
    [<RequireQualifiedAccess>]
    module ObjectLifetime =
        let forgetIfUnheld<'Thread, 'Handler, 'Address
            when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (inode : InodeNumber)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : UnixSystem<'Thread, 'Handler, 'Address>
            =
            view system
            |> WoofWare.PosixKernel.ObjectLifetime.forgetIfUnheld inode
            |> unview

        let releaseUnreferencedUnrefusable<'Thread, 'Handler, 'Address
            when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (caller : string)
            (descriptions : OpenFileDescriptionId list)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : UnixSystem<'Thread, 'Handler, 'Address>
            =
            view system
            |> WoofWare.PosixKernel.ObjectLifetime.releaseUnreferencedUnrefusable caller descriptions
            |> unview

    /// `WoofWare.PosixKernel.EpollReadyList`, made in the view of the only
    /// process.
    [<RequireQualifiedAccess>]
    module EpollReadyList =
        let drain<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (epollId : OpenFileDescriptionId)
            (maxCount : int)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : (uint64 * uint32) list * UnixSystem<'Thread, 'Handler, 'Address>
            =
            let events, after =
                WoofWare.PosixKernel.EpollReadyList.drain epollId maxCount (view system)

            events, unview after

        let hasDeliverableEvent<'Thread, 'Handler, 'Address
            when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (epollId : OpenFileDescriptionId)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : bool
            =
            WoofWare.PosixKernel.EpollReadyList.hasDeliverableEvent epollId (Kernel.machine system)

    /// `WoofWare.PosixKernel.LinuxReadiness`, read of the machine.
    [<RequireQualifiedAccess>]
    module LinuxReadiness =
        let ofDescription<'Thread, 'Handler, 'Address
            when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (targetId : OpenFileDescriptionId)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : uint32
            =
            WoofWare.PosixKernel.LinuxReadiness.ofDescription targetId (Kernel.machine system)

    /// `answer`, with the view it holds put back.
    let private unviewed<'Answer, 'Thread, 'Handler, 'Refusal, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (answer : Result<'Answer * ProcessView<'Thread, 'Handler, 'Address>, 'Refusal>)
        : Result<'Answer * UnixSystem<'Thread, 'Handler, 'Address>, 'Refusal>
        =
        answer |> Result.map (fun (answer, after) -> answer, unview after)

    /// `WoofWare.PosixKernel.UnixConnection`'s steps, made in the view of the
    /// only process.
    [<RequireQualifiedAccess>]
    module UnixConnection =
        let acceptConnection<'Thread, 'Handler, 'Address
            when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (socketId : SocketId)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : int * TcpConnection * UnixSystem<'Thread, 'Handler, 'Address>
            =
            let fd, connection, after =
                WoofWare.PosixKernel.UnixConnection.acceptConnection socketId (view system)

            fd, connection, unview after

        let connectDecoded<'Thread, 'Handler, 'Address
            when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (socketId : SocketId)
            (nonBlocking : bool)
            (declaredLength : uint32)
            (address : ConnectAddress)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : Result<SyscallAnswer * UnixSystem<'Thread, 'Handler, 'Address>, ConnectRefusal>
            =
            WoofWare.PosixKernel.UnixConnection.connectDecoded socketId nonBlocking declaredLength address (view system)
            |> unviewed

        let connectSocket<'Thread, 'Handler, 'Address
            when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (socketId : SocketId)
            (nonBlocking : bool)
            (declaredLength : uint32)
            (copied : System.Collections.Immutable.ImmutableArray<byte>)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : Result<SyscallAnswer * UnixSystem<'Thread, 'Handler, 'Address>, ConnectRefusal>
            =
            WoofWare.PosixKernel.UnixConnection.connectSocket socketId nonBlocking declaredLength copied (view system)
            |> unviewed

        let tryConnectBytes<'Thread, 'Handler, 'Address
            when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (fd : int)
            (destination : UserBuffer<'Address>)
            (declaredLength : uint32)
            (copied : System.Collections.Immutable.ImmutableArray<byte>)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : Result<SyscallAnswer * UnixSystem<'Thread, 'Handler, 'Address>, ConnectRefusal>
            =
            WoofWare.PosixKernel.UnixConnection.tryConnectBytes fd destination declaredLength copied (view system)
            |> unviewed

    /// `WoofWare.PosixKernel.UnixDescriptor`'s steps, made in the view of the
    /// only process.
    [<RequireQualifiedAccess>]
    module UnixDescriptor =
        let truncateAt<'Thread, 'Handler, 'Address
            when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (through : ReachedThrough)
            (inode : InodeNumber)
            (length : int64)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : Result<UnixSystem<'Thread, 'Handler, 'Address>, TruncationRefusal>
            =
            WoofWare.PosixKernel.UnixDescriptor.truncateAt through inode length (view system)
            |> Result.map unview

    /// `WoofWare.PosixKernel.UnixNamespace`'s steps after the path is copied
    /// in, made in the view of the only process.
    [<RequireQualifiedAccess>]
    module UnixNamespace =
        let mkdirParsed<'Thread, 'Handler, 'Address
            when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (directory : AtDirectory)
            (path : UnixPath)
            (mode : int)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : Result<SyscallAnswer * UnixSystem<'Thread, 'Handler, 'Address>, PathRefusal>
            =
            WoofWare.PosixKernel.UnixNamespace.mkdirParsed directory path mode (view system)
            |> unviewed

        let openPathParsed<'Thread, 'Handler, 'Address
            when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (directory : AtDirectory)
            (path : UnixPath)
            (flags : OpenFlags)
            (mode : int)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : Result<DescriptorAnswer * UnixSystem<'Thread, 'Handler, 'Address>, OpenRefusal>
            =
            WoofWare.PosixKernel.UnixNamespace.openPathParsed directory path flags mode (view system)
            |> unviewed

        let readlinkParsed<'Thread, 'Handler, 'Address
            when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (directory : AtDirectory)
            (path : UnixPath)
            (destination : UserBuffer<'Address>)
            (capacity : int)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : Result<ReadLinkAnswer, ReadLinkRefusal>
            =
            WoofWare.PosixKernel.UnixNamespace.readlinkParsed directory path destination capacity (view system)

        let rmdirParsed<'Thread, 'Handler, 'Address
            when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (directory : AtDirectory)
            (path : UnixPath)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : Result<SyscallAnswer * UnixSystem<'Thread, 'Handler, 'Address>, RemovalRefusal>
            =
            WoofWare.PosixKernel.UnixNamespace.rmdirParsed directory path (view system)
            |> unviewed

        let unlinkParsed<'Thread, 'Handler, 'Address
            when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (directory : AtDirectory)
            (path : UnixPath)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : Result<SyscallAnswer * UnixSystem<'Thread, 'Handler, 'Address>, RemovalRefusal>
            =
            WoofWare.PosixKernel.UnixNamespace.unlinkParsed directory path (view system)
            |> unviewed

    /// `WoofWare.PosixKernel.UnixPathResolution`'s walks and steps after the
    /// path is copied in, made in the view of the only process.
    [<RequireQualifiedAccess>]
    module UnixPathResolution =
        let chdirParsed<'Thread, 'Handler, 'Address
            when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (path : UnixPath)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : Result<SyscallAnswer * UnixSystem<'Thread, 'Handler, 'Address>, PathRefusal>
            =
            WoofWare.PosixKernel.UnixPathResolution.chdirParsed path (view system)
            |> unviewed

        let chmodParsed<'Thread, 'Handler, 'Address
            when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (directory : AtDirectory)
            (policy : SymlinkPolicy)
            (path : UnixPath)
            (mode : int)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : Result<SyscallAnswer * UnixSystem<'Thread, 'Handler, 'Address>, ChModRefusal>
            =
            WoofWare.PosixKernel.UnixPathResolution.chmodParsed directory policy path mode (view system)
            |> unviewed

        let chownParsed<'Thread, 'Handler, 'Address
            when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (directory : AtDirectory)
            (policy : SymlinkPolicy)
            (path : UnixPath)
            (user : UserId option)
            (group : GroupId option)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : Result<SyscallAnswer * UnixSystem<'Thread, 'Handler, 'Address>, ChOwnRefusal>
            =
            WoofWare.PosixKernel.UnixPathResolution.chownParsed directory policy path user group (view system)
            |> unviewed

        let copyIn<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (argument : PathArgumentBytes)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : Result<UnixPath, UnixError>
            =
            WoofWare.PosixKernel.UnixPathResolution.copyIn argument (view system)

        let resolvePath<'Thread, 'Handler, 'Address
            when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (directory : AtDirectory)
            (policy : SymlinkPolicy)
            (path : UnixPath)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : Result<InodeNumber, PathFailure>
            =
            WoofWare.PosixKernel.UnixPathResolution.resolvePath directory policy path (view system)

        let resolvePathFull<'Thread, 'Handler, 'Address
            when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (directory : AtDirectory)
            (policy : SymlinkPolicy)
            (trailingSeparatorPolicy : TrailingSeparatorPolicy)
            (path : UnixPath)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : Result<Resolution, PathFailure>
            =
            WoofWare.PosixKernel.UnixPathResolution.resolvePathFull
                directory
                policy
                trailingSeparatorPolicy
                path
                (view system)

        let resolvePathParent<'Thread, 'Handler, 'Address
            when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (directory : AtDirectory)
            (policy : SymlinkPolicy)
            (trailingSeparatorPolicy : TrailingSeparatorPolicy)
            (path : UnixPath)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : Result<PausedResolution, PathFailure>
            =
            WoofWare.PosixKernel.UnixPathResolution.resolvePathParent
                directory
                policy
                trailingSeparatorPolicy
                path
                (view system)

        let statOf<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (inode : InodeNumber)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : Result<FileStatus, StatRefusal> option
            =
            WoofWare.PosixKernel.UnixPathResolution.statOf inode (view system)

        let statParsed<'Thread, 'Handler, 'Address
            when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (directory : AtDirectory)
            (policy : SymlinkPolicy)
            (path : UnixPath)
            (destination : UserBuffer<'Address>)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : Result<FileStatusAnswer, StatRefusal>
            =
            WoofWare.PosixKernel.UnixPathResolution.statParsed directory policy path destination (view system)

        let statfsParsed<'Thread, 'Handler, 'Address
            when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (path : UnixPath)
            (destination : UserBuffer<'Address>)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : Result<FileSystemStatisticsAnswer, StatFsRefusal>
            =
            WoofWare.PosixKernel.UnixPathResolution.statfsParsed path destination (view system)

        let walkStart<'Thread, 'Handler, 'Address
            when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (directory : AtDirectory)
            (path : UnixPath)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : Result<InodeNumber, UnixError>
            =
            WoofWare.PosixKernel.UnixPathResolution.walkStart directory path (view system)

    /// `answer`, with the view the step holds put back.
    let private unviewedStep<'Answer, 'Thread, 'Handler, 'Refusal, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (answer : Result<WriteStep<'Answer, ProcessView<'Thread, 'Handler, 'Address>, 'Thread>, 'Refusal>)
        : Result<WriteStep<'Answer, UnixSystem<'Thread, 'Handler, 'Address>, 'Thread>, 'Refusal>
        =
        answer |> Result.map (WriteStep.map unfocus)

    /// `WoofWare.PosixKernel.UnixReadWrite`'s steps either side of the copy,
    /// made in the view of the only process.
    [<RequireQualifiedAccess>]
    module UnixReadWrite =
        let tryAdmitWrite<'Thread, 'Handler, 'Address
            when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (thread : 'Thread)
            (fd : int)
            (buffer : UserBuffer<'Address>)
            (count : uint64)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : Result<WriteStep<WriteAdmission<'Address>, UnixSystem<'Thread, 'Handler, 'Address>, 'Thread>, WriteRefusal>
            =
            WoofWare.PosixKernel.UnixReadWrite.tryAdmitWrite thread fd buffer count (view system)
            |> unviewedStep

        let tryAdmitSend<'Thread, 'Handler, 'Address
            when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (thread : 'Thread)
            (fd : int)
            (buffer : UserBuffer<'Address>)
            (count : uint64)
            (flags : int)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : Result<WriteStep<WriteAdmission<'Address>, UnixSystem<'Thread, 'Handler, 'Address>, 'Thread>, SendRefusal>
            =
            WoofWare.PosixKernel.UnixReadWrite.tryAdmitSend thread fd buffer count flags (view system)
            |> unviewedStep

        let tryAdmitFinishWrite<'Thread, 'Handler, 'Address
            when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (thread : 'Thread)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : Result<
                  WriteStep<WriteResumption<'Address>, UnixSystem<'Thread, 'Handler, 'Address>, 'Thread>,
                  WriteRefusal
               >
            =
            WoofWare.PosixKernel.UnixReadWrite.tryAdmitFinishWrite thread (view system)
            |> unviewedStep

        let tryAdmitPWrite<'Thread, 'Handler, 'Address
            when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (fd : int)
            (buffer : UserBuffer<'Address>)
            (count : uint64)
            (offset : int64)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : Result<PWriteAdmission, PWriteRefusal>
            =
            WoofWare.PosixKernel.UnixReadWrite.tryAdmitPWrite fd buffer count offset (view system)

        let tryApplyPWrite<'Thread, 'Handler, 'Address
            when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (fd : int)
            (offset : int64)
            (into : PWriteInto)
            (bytes : System.Collections.Immutable.ImmutableArray<byte>)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : Result<WriteAnswer * UnixSystem<'Thread, 'Handler, 'Address>, PWriteRefusal>
            =
            WoofWare.PosixKernel.UnixReadWrite.tryApplyPWrite fd offset into bytes (view system)
            |> unviewed

        let applyPWriteDeviceAnswer<'Thread, 'Handler, 'Address
            when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (answer : WriteAnswer)
            (inode : InodeNumber)
            (through : ReachedThrough)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : WriteAnswer * UnixSystem<'Thread, 'Handler, 'Address>
            =
            let answer, after =
                WoofWare.PosixKernel.UnixReadWrite.applyPWriteDeviceAnswer answer inode through (view system)

            answer, unview after

        let tryApplyResumedWrite<'Thread, 'Handler, 'Address
            when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (thread : 'Thread)
            (into : WriteResumed<'Address>)
            (bytes : System.Collections.Immutable.ImmutableArray<byte>)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : Result<WriteStep<WriteAnswer, UnixSystem<'Thread, 'Handler, 'Address>, 'Thread>, WriteRefusal>
            =
            WoofWare.PosixKernel.UnixReadWrite.tryApplyResumedWrite thread into bytes (view system)
            |> unviewedStep

        let tryApplySend<'Thread, 'Handler, 'Address
            when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (into : WriteInto)
            (bytes : System.Collections.Immutable.ImmutableArray<byte>)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : Result<WriteStep<WriteAnswer, UnixSystem<'Thread, 'Handler, 'Address>, 'Thread>, SendRefusal>
            =
            WoofWare.PosixKernel.UnixReadWrite.tryApplySend into bytes (view system)
            |> unviewedStep

        /// `tryApplyWrite` of a `write` through `fd`, marked as a `write`
        /// is (`UnixReadWrite.markedThrough`), and beside it the delivery it
        /// made.
        let tryApplyWriteThrough<'Thread, 'Handler, 'Address
            when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (fd : int)
            (into : WriteInto)
            (bytes : System.Collections.Immutable.ImmutableArray<byte>)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : Result<
                  WriteStep<WriteAnswer, UnixSystem<'Thread, 'Handler, 'Address>, 'Thread> * Delivery option,
                  WriteRefusal
               >
            =
            let before = view system

            WoofWare.PosixKernel.UnixReadWrite.tryApplyWrite into bytes before
            |> Result.map (fun (step, delivery) ->
                WriteStep.map unfocus (WoofWare.PosixKernel.UnixReadWrite.markedThrough fd before step), delivery
            )

        /// `applyWriteThenSleep` of a `write` through `fd`, marked as a
        /// `write` is (`UnixReadWrite.markedThrough`).
        let applyWriteThenSleepThrough<'Thread, 'Handler, 'Address
            when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (thread : 'Thread)
            (fd : int)
            (total : int)
            (into : WriteIntoThenSleep<'Address>)
            (bytes : System.Collections.Immutable.ImmutableArray<byte>)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : WriteStep<WriteAnswer, UnixSystem<'Thread, 'Handler, 'Address>, 'Thread>
            =
            let before = view system

            WoofWare.PosixKernel.UnixReadWrite.applyWriteThenSleep thread total into bytes before
            |> WoofWare.PosixKernel.UnixReadWrite.markedThrough fd before
            |> WriteStep.map unfocus

        /// `applyWriteThenSleep`, unmarked, as a `send` makes it.
        let applyWriteThenSleep<'Thread, 'Handler, 'Address
            when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (thread : 'Thread)
            (total : int)
            (into : WriteIntoThenSleep<'Address>)
            (bytes : System.Collections.Immutable.ImmutableArray<byte>)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : WriteStep<WriteAnswer, UnixSystem<'Thread, 'Handler, 'Address>, 'Thread>
            =
            WoofWare.PosixKernel.UnixReadWrite.applyWriteThenSleep thread total into bytes (view system)
            |> WriteStep.map unfocus

    /// `WoofWare.PosixKernel.UnixSocket`'s steps either side of the copy,
    /// made in the view of the only process.
    [<RequireQualifiedAccess>]
    module UnixSocket =
        let bindDecoded<'Thread, 'Handler, 'Address
            when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (fd : int)
            (declaredLength : uint32)
            (copied : CopiedInternetSockaddr)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : Result<BindAnswer * UnixSystem<'Thread, 'Handler, 'Address>, BindRefusal>
            =
            WoofWare.PosixKernel.UnixSocket.bindDecoded fd declaredLength copied (view system)
            |> unviewed

        let tryAdmitGetSockOpt<'Thread, 'Handler, 'Address
            when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (fd : int)
            (level : int)
            (optionName : int)
            (value : UserBuffer<'Address>)
            (length : UserBuffer<'Address>)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : Result<GetSockOptAdmission, SocketOptionRefusal>
            =
            WoofWare.PosixKernel.UnixSocket.tryAdmitGetSockOpt fd level optionName value length (view system)

        let tryAdmitSetSockOpt<'Thread, 'Handler, 'Address
            when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (fd : int)
            (level : int)
            (optionName : int)
            (value : UserBuffer<'Address>)
            (optionLength : uint32)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : Result<SetSockOptAdmission, SocketOptionRefusal>
            =
            WoofWare.PosixKernel.UnixSocket.tryAdmitSetSockOpt fd level optionName value optionLength (view system)

        let tryAdmitSockaddrCopy<'Thread, 'Handler, 'Address
            when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (syscall : SockaddrCopySyscall)
            (fd : int)
            (destination : UserBuffer<'Address>)
            (declaredLength : uint32)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : Result<SockaddrCopyAdmission, SockaddrCopyRefusal>
            =
            WoofWare.PosixKernel.UnixSocket.tryAdmitSockaddrCopy syscall fd destination declaredLength (view system)

        let tryBindBytes<'Thread, 'Handler, 'Address
            when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (fd : int)
            (destination : UserBuffer<'Address>)
            (declaredLength : uint32)
            (copied : System.Collections.Immutable.ImmutableArray<byte>)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : Result<BindAnswer * UnixSystem<'Thread, 'Handler, 'Address>, BindRefusal>
            =
            WoofWare.PosixKernel.UnixSocket.tryBindBytes fd destination declaredLength copied (view system)
            |> unviewed

        let tryGetsockoptLength<'Thread, 'Handler, 'Address
            when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (fd : int)
            (level : int)
            (optionName : int)
            (value : UserBuffer<'Address>)
            (length : UserBuffer<'Address>)
            (declaredLength : uint32 option)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : Result<GetSockOptAnswer * UnixSystem<'Thread, 'Handler, 'Address>, SocketOptionRefusal>
            =
            WoofWare.PosixKernel.UnixSocket.tryGetsockoptLength
                fd
                level
                optionName
                value
                length
                declaredLength
                (view system)
            |> unviewed

        let trySetsockoptBytes<'Thread, 'Handler, 'Address
            when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (fd : int)
            (level : int)
            (optionName : int)
            (value : UserBuffer<'Address>)
            (optionLength : uint32)
            (supplied : System.Collections.Immutable.ImmutableArray<byte> option)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : Result<SetSockOptAnswer * UnixSystem<'Thread, 'Handler, 'Address>, SocketOptionRefusal>
            =
            WoofWare.PosixKernel.UnixSocket.trySetsockoptBytes
                fd
                level
                optionName
                value
                optionLength
                supplied
                (view system)
            |> unviewed

    /// `WoofWare.PosixKernel.ProcessSignal`, made in the view of the only
    /// process.
    [<RequireQualifiedAccess>]
    module ProcessSignal =
        /// Fails the test on a full queue, which no caller expects.
        let generate<'Thread, 'Handler, 'Address
            when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (sender : SignalSender)
            (entry : PendingSignal<'Thread>)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : Result<
                  Result<ProcessFate<KillOutcome, 'Thread, 'Handler, 'Address>, ProcessEndRefusal>,
                  SignalReceiverRefusal
               >
            =
            match WoofWare.PosixKernel.ProcessSignal.generate sender entry (view system) with
            | Error refusal -> Error refusal
            | Ok (SignalSent.Fate fate) -> Ok (Ok (Shape.map unfocus Shape.fate fate))
            | Ok (SignalSent.EndRefused refusal) -> Ok (Error refusal)
            | Ok SignalSent.QueueFull -> failwith $"generating %O{entry} found the queue full"

    /// `WoofWare.PosixKernel.UnixThreadLifecycle`, made in the view of the
    /// only process.
    [<RequireQualifiedAccess>]
    module UnixThreadLifecycle =
        let tryEndProcess<'Thread, 'Handler, 'Address
            when 'Thread : comparison and 'Handler : equality and 'Address : equality>
            (termination : ProcessTermination)
            (system : UnixSystem<'Thread, 'Handler, 'Address>)
            : Result<EndedProcess * UnixSystem<'Thread, 'Handler, 'Address>, ProcessEndRefusal>
            =
            WoofWare.PosixKernel.UnixThreadLifecycle.tryEndProcess termination (view system)
            |> Shape.map unfocus (Shape.result Shape.ended)
