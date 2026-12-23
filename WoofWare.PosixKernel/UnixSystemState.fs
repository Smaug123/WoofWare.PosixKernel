namespace WoofWare.PosixKernel

/// One process of a `UnixSystem`: its own state, its threads, and its leader.
type internal ProcessSlot<'Thread, 'Handler, 'Address
    when 'Thread : comparison and 'Handler : equality and 'Address : equality> =
    {
        Process : UnixProcessState<'Thread, 'Handler, 'Address>
        /// The process's threads. A thread is named by the client, separately in
        /// each process: two processes may each have a thread the client calls
        /// by the same name.
        Threads : ThreadTable<'Thread, 'Address>
        /// The process's first thread, which it started with: its thread-group
        /// leader.
        ///
        /// Always in `Threads`. It cannot exit while another thread lives
        /// (`UnixThreadLifecycle.exitThread` refuses that), so it is a thread for as
        /// long as the process is running. On Linux its thread ID is the process ID.
        Leader : 'Thread
    }

/// Every process of a `UnixSystem`, keyed by its process ID's `pid_t`
/// (`ProcessId.toInt32`), with the keys of those with a thread parked in a
/// syscall.
///
/// Its representation is private to this file, so that the functions of
/// `ProcessTable`, which keep those keys with every change to a slot, are the
/// only way to change one; a sweep of the sleeping threads (`UnixWait.wake`)
/// reads those keys rather than every process.
type internal ProcessTable<'Thread, 'Handler, 'Address
    when 'Thread : comparison and 'Handler : equality and 'Address : equality> =
    private
        {
            Slots : Map<int32, ProcessSlot<'Thread, 'Handler, 'Address>>
            /// The keys of the slots in `Slots` some thread of whose is parked
            /// (`UnixThreadTable.parked`), and of no others.
            WithParks : Set<int32>
        }

// Keyed by the `pid_t` rather than by the `ProcessId`, a struct, because a
// `Map` compares a struct key through F#'s generic comparison, which boxes
// both keys at every comparison (measured: 48 bytes a lookup), and
// `UnixScheduling.dispatch`, which a client makes before every instruction,
// finds its caller's process here and must allocate nothing.

/// Reading and changing a `ProcessTable`.
[<RequireQualifiedAccess>]
module internal ProcessTable =

    /// No process.
    let empty<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        : ProcessTable<'Thread, 'Handler, 'Address> =
        {
            Slots = Map.empty
            WithParks = Set.empty
        }

    /// Every process's slot, by its key.
    let slots<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (table : ProcessTable<'Thread, 'Handler, 'Address>)
        : Map<int32, ProcessSlot<'Thread, 'Handler, 'Address>>
        =
        table.Slots

    /// The keys of the processes some thread of whose is parked in a syscall,
    /// asleep or woken, in increasing order.
    let withParks<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (table : ProcessTable<'Thread, 'Handler, 'Address>)
        : Set<int32>
        =
        table.WithParks

    /// The slot under `key`, or `None` if `table` holds none.
    let tryFind<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (key : int32)
        (table : ProcessTable<'Thread, 'Handler, 'Address>)
        : ProcessSlot<'Thread, 'Handler, 'Address> option
        =
        Map.tryFind key table.Slots

    /// The slot under `key`, failing loudly if `table` holds none: `operation`
    /// names the function that read it, whose caller knows the key is there.
    let find<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (operation : string)
        (key : int32)
        (table : ProcessTable<'Thread, 'Handler, 'Address>)
        : ProcessSlot<'Thread, 'Handler, 'Address>
        =
        let mutable slot = Unchecked.defaultof<ProcessSlot<'Thread, 'Handler, 'Address>>

        if table.Slots.TryGetValue (key, &slot) then
            slot
        else
            failwith $"%s{operation}: the kernel holds no process under %d{key} (this is a bug in this library)."

    /// `table` with `slot` under `key`, in place of any slot there.
    let add<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (key : int32)
        (slot : ProcessSlot<'Thread, 'Handler, 'Address>)
        (table : ProcessTable<'Thread, 'Handler, 'Address>)
        : ProcessTable<'Thread, 'Handler, 'Address>
        =
        let parks = not (UnixThreadTable.parked slot.Threads).IsEmpty
        let listed = Set.contains key table.WithParks

        {
            Slots = Map.add key slot table.Slots
            WithParks =
                if parks && not listed then Set.add key table.WithParks
                elif listed && not parks then Set.remove key table.WithParks
                else table.WithParks
        }

    /// `table` without a slot under `key`.
    let remove<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (key : int32)
        (table : ProcessTable<'Thread, 'Handler, 'Address>)
        : ProcessTable<'Thread, 'Handler, 'Address>
        =
        {
            Slots = Map.remove key table.Slots
            WithParks =
                if Set.contains key table.WithParks then
                    Set.remove key table.WithParks
                else
                    table.WithParks
        }

    /// Whether the keys `table` keeps of its processes with a parked thread
    /// are those a scan of every process finds, and each process's own names
    /// of its parked threads are those a scan of its threads finds.
    let parksFresh<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (table : ProcessTable<'Thread, 'Handler, 'Address>)
        : bool
        =
        let withParks =
            (Set.empty, table.Slots)
            ||> Map.fold (fun withParks key slot ->
                if (UnixThreadTable.parked slot.Threads).IsEmpty then
                    withParks
                else
                    Set.add key withParks
            )

        withParks = table.WithParks
        && table.Slots
           |> Map.forall (fun _ slot -> UnixThreadTable.parkedNamesFresh slot.Threads)

/// What a sweep of a kernel's sleeping threads that woke none of them read:
/// everything a wake condition is asked of but the clock, among it which
/// threads sleep, and the earliest deadline any of those threads waits for.
[<NoEquality ; NoComparison>]
type internal RememberedSweep<'Thread, 'Handler, 'Address
    when 'Thread : comparison and 'Handler : equality and 'Address : equality> =
    {
        Machine : UnixMachineState
        /// Every process's state and threads, whose parks say which threads
        /// sleep.
        Processes : ProcessTable<'Thread, 'Handler, 'Address>
        /// The earliest `WakePrimitive.DeadlinePassed` among the wake
        /// conditions of the threads asleep in `Processes`, if any has one.
        EarliestDeadline : int64 voption
#if DEBUG
        /// How many answers `UnixWait.wake` has given from this sweep, which
        /// decides the ones it checks against a sweep (`WakeMemo.crossChecks`).
        ///
        /// Mutable, and counted atomically, so that an answer from the memo
        /// answers the very kernel it was asked of, allocating nothing, and
        /// still counts itself. It decides only which answers are checked, never
        /// what any answer is.
        mutable HitsSinceSweep : int
#endif
    }

/// The wake memo a kernel carries (`UnixSystem.Sweep`): the last sweep of it
/// that woke no thread, if it remembers one, which lets `UnixWait.wake` answer
/// without asking any wake condition while nothing that sweep read has changed.
///
/// Equality ignores it: any two are equal and hash alike, so two kernels that
/// differ only in what their memos remember are equal. It has no comparison,
/// as `UnixSystem` has none.
[<Struct ; CustomEquality ; NoComparison>]
type internal WakeMemo<'Thread, 'Handler, 'Address
    when 'Thread : comparison and 'Handler : equality and 'Address : equality> =
    {
        Remembered : RememberedSweep<'Thread, 'Handler, 'Address> voption
    }

    override this.Equals (other : obj) : bool =
        other :? WakeMemo<'Thread, 'Handler, 'Address>

    override this.GetHashCode () : int = 0

    interface System.IEquatable<WakeMemo<'Thread, 'Handler, 'Address>> with
        member this.Equals (_ : WakeMemo<'Thread, 'Handler, 'Address>) : bool = true

/// The whole simulated kernel: the machine, which thread each of its
/// processors runs, and every process on it, with its threads.
///
/// Generic in what names a thread and what a signal handler is, for the same
/// reason `SignalState` is: those are the client's identities and this library
/// never learns them. Generic too in what names a piece of the process's
/// memory (`'Address`, as `UserBuffer.Mapped` holds it), which a sleeping
/// call keeps in its park.
///
/// Opaque: a client reads it through the queries in the `UnixSystem` module.
/// Every function that changes it returns a new system, which the client keeps
/// in place of the one it passed in. These are the syscall functions, the
/// return to user mode (`UnixSignal.onReturnToUser`), `UnixWait.wake` (which
/// marks threads woken), `UnixScheduling.dispatch`, `UnixSystem.launch`,
/// `UnixSystem.advanceClock` and `UnixSystem.writePidMaxSysctl`. See "What
/// every client does" in the README.
type UnixSystem<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality> =
    internal
        {
            Machine : UnixMachineState
            /// How long the machine has been up, and which thread each of its
            /// processors runs: see `UnixSchedulingState`.
            Scheduling : UnixSchedulingState
            /// Every process on the machine.
            Processes : ProcessTable<'Thread, 'Handler, 'Address>
            /// The wake memo (`UnixWait.wake`), which equality ignores. Every
            /// change but a wake carries it into the kernel it makes: it
            /// compares what it read by reference, so it never answers for a
            /// kernel that differs from the one it read.
            Sweep : WakeMemo<'Thread, 'Handler, 'Address>
        }

/// Every process on the machine but the one a `ProcessView` is of: what a
/// call's body may read of the other processes, which it may not change.
///
/// Its representation is private to this file, so that the queries of
/// `OtherProcesses`, which only read, are all a call's body can do with it,
/// and `ProcessView.unfocus` puts every other process back as it was.
[<Struct>]
type internal OtherProcesses<'Thread, 'Handler, 'Address
    when 'Thread : comparison and 'Handler : equality and 'Address : equality> =
    private
        {
            Table : ProcessTable<'Thread, 'Handler, 'Address>
        }

/// Reading the other processes of a `ProcessView`.
[<RequireQualifiedAccess>]
module internal OtherProcesses =

    /// Every other process's slot, by its key (`ProcessTable.slots`).
    let slots<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (others : OtherProcesses<'Thread, 'Handler, 'Address>)
        : Map<int32, ProcessSlot<'Thread, 'Handler, 'Address>>
        =
        ProcessTable.slots others.Table

    /// The keys of the other processes some thread of whose is parked in a
    /// syscall, asleep or woken, in increasing order
    /// (`ProcessTable.withParks`).
    let withParks<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (others : OtherProcesses<'Thread, 'Handler, 'Address>)
        : Set<int32>
        =
        ProcessTable.withParks others.Table

    /// The slot under `key`, failing loudly if there is none
    /// (`ProcessTable.find`): `operation` names the function that read it.
    let find<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (operation : string)
        (key : int32)
        (others : OtherProcesses<'Thread, 'Handler, 'Address>)
        : ProcessSlot<'Thread, 'Handler, 'Address>
        =
        ProcessTable.find operation key others.Table

/// One process's view of a `UnixSystem`, which a call's body works on: the
/// machine, which thread each processor runs, the process with its threads,
/// and every other process, held apart from it.
///
/// `Entry` focuses the caller's process to make one (`ProcessView.ofSlot`) and
/// puts each view in the body's answer back into the kernel
/// (`ProcessView.unfocus`), or, for a process that ended, makes the kernel
/// without it (`ProcessView.unfocusWithout`). A view holds the rest of the
/// kernel, so a value that holds a view, such as a call paused at a copy,
/// holds everything its resumption needs to answer a whole kernel.
type internal ProcessView<'Thread, 'Handler, 'Address
    when 'Thread : comparison and 'Handler : equality and 'Address : equality> =
    {
        Machine : UnixMachineState
        /// How long the machine has been up, and which thread each of its
        /// processors runs: see `UnixSchedulingState`.
        Scheduling : UnixSchedulingState
        /// The process this is the view of: the key its slot goes back under.
        ProcessId : ProcessId
        Process : UnixProcessState<'Thread, 'Handler, 'Address>
        /// The process's threads: see `ProcessSlot.Threads`.
        Threads : ThreadTable<'Thread, 'Address>
        /// The process's leader: see `ProcessSlot.Leader`.
        Leader : 'Thread
        /// Every process on the machine but this one, which a call's body
        /// reads and does not change.
        Others : OtherProcesses<'Thread, 'Handler, 'Address>
        /// The kernel's wake memo (`UnixSystem.Sweep`), which no call's body
        /// reads: held so that putting the view back puts it back too.
        Sweep : WakeMemo<'Thread, 'Handler, 'Address>
    }

/// Moving between a `UnixSystem` and the view of it from one of its
/// processes.
[<RequireQualifiedAccess>]
module internal ProcessView =

    /// The view of `system` from the process `pid`, whose slot is `slot`.
    let ofSlot<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (pid : ProcessId)
        (slot : ProcessSlot<'Thread, 'Handler, 'Address>)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : ProcessView<'Thread, 'Handler, 'Address>
        =
        {
            Machine = system.Machine
            Scheduling = system.Scheduling
            ProcessId = pid
            Process = slot.Process
            Threads = slot.Threads
            Leader = slot.Leader
            Others =
                {
                    Table = ProcessTable.remove (ProcessId.toInt32 pid) system.Processes
                }
            Sweep = system.Sweep
        }

    /// The kernel `view` is a view of, as the view has it: its machine and
    /// scheduling, and its process back among the others, under its ID.
    let unfocus<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (view : ProcessView<'Thread, 'Handler, 'Address>)
        : UnixSystem<'Thread, 'Handler, 'Address>
        =
        {
            Machine = view.Machine
            Scheduling = view.Scheduling
            Processes =
                ProcessTable.add
                    (ProcessId.toInt32 view.ProcessId)
                    {
                        Process = view.Process
                        Threads = view.Threads
                        Leader = view.Leader
                    }
                    view.Others.Table
            Sweep = view.Sweep
        }

    /// The kernel `view` is a view of, as the view has it, without the view's
    /// process, which has ended: its machine and scheduling, and every other
    /// process.
    ///
    /// Fails loudly if the process still has a thread: only a process's end
    /// takes the process out of the kernel, and that ends every thread first.
    let unfocusWithout<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (view : ProcessView<'Thread, 'Handler, 'Address>)
        : UnixSystem<'Thread, 'Handler, 'Address>
        =
        if not (UnixThreadTable.byName view.Threads).IsEmpty then
            failwith
                $"ProcessView.unfocusWithout: process %O{view.ProcessId} still has the threads %A{Map.keys (UnixThreadTable.byName view.Threads) |> List.ofSeq}, so it has not ended (this is a bug in this library)."

        {
            Machine = view.Machine
            Scheduling = view.Scheduling
            Processes = view.Others.Table
            Sweep = view.Sweep
        }

    /// Whether every part of `view` is the very value `focused` holds: the
    /// same objects, not merely equal ones, but for the leader, which is the
    /// client's value and is compared for equality.
    let internal unchangedFrom<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (focused : ProcessView<'Thread, 'Handler, 'Address>)
        (view : ProcessView<'Thread, 'Handler, 'Address>)
        : bool
        =
        obj.ReferenceEquals (view.Machine, focused.Machine)
        && obj.ReferenceEquals (view.Scheduling, focused.Scheduling)
        && ProcessId.toInt32 view.ProcessId = ProcessId.toInt32 focused.ProcessId
        && obj.ReferenceEquals (view.Process, focused.Process)
        && obj.ReferenceEquals (view.Threads, focused.Threads)
        && obj.ReferenceEquals (view.Others.Table, focused.Others.Table)
        && System.Collections.Generic.EqualityComparer<'Thread>.Default.Equals (view.Leader, focused.Leader)

    /// `unfocus`, for a view derived from `focused`, the view of `origin` a
    /// call began with: `origin` itself, the same value, if `view` is
    /// unchanged from `focused` (`unchangedFrom`), so that a call that changed
    /// nothing answers the kernel it was given.
    let unfocusFrom<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (origin : UnixSystem<'Thread, 'Handler, 'Address>)
        (focused : ProcessView<'Thread, 'Handler, 'Address>)
        (view : ProcessView<'Thread, 'Handler, 'Address>)
        : UnixSystem<'Thread, 'Handler, 'Address>
        =
        if unchangedFrom focused view then origin else unfocus view

/// What a question about one process reads of a `UnixSystem`: the machine,
/// which thread each processor runs, and the process with its threads. It
/// holds no other process, so nothing that reads one can read another, and
/// making one costs the same however many processes the machine holds.
///
/// `Entry.query` makes one for a query's body (`ProcessReading.ofSlot`), and a
/// call's body that asks such a question makes one of its view
/// (`ProcessReading.ofView`).
type internal ProcessReading<'Thread, 'Handler, 'Address
    when 'Thread : comparison and 'Handler : equality and 'Address : equality> =
    {
        Machine : UnixMachineState
        /// How long the machine has been up, and which thread each of its
        /// processors runs: see `UnixSchedulingState`.
        Scheduling : UnixSchedulingState
        /// The process this is the reading of.
        ProcessId : ProcessId
        Process : UnixProcessState<'Thread, 'Handler, 'Address>
        /// The process's threads: see `ProcessSlot.Threads`.
        Threads : ThreadTable<'Thread, 'Address>
        /// The process's leader: see `ProcessSlot.Leader`.
        Leader : 'Thread
    }

/// Making a `ProcessReading`.
[<RequireQualifiedAccess>]
module internal ProcessReading =

    /// The reading of `system` from the process `pid`, whose slot is `slot`.
    let ofSlot<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (pid : ProcessId)
        (slot : ProcessSlot<'Thread, 'Handler, 'Address>)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : ProcessReading<'Thread, 'Handler, 'Address>
        =
        {
            Machine = system.Machine
            Scheduling = system.Scheduling
            ProcessId = pid
            Process = slot.Process
            Threads = slot.Threads
            Leader = slot.Leader
        }

    /// The reading of the kernel `view` is a view of, from its process, as the
    /// view has it.
    let ofView<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (view : ProcessView<'Thread, 'Handler, 'Address>)
        : ProcessReading<'Thread, 'Handler, 'Address>
        =
        {
            Machine = view.Machine
            Scheduling = view.Scheduling
            ProcessId = view.ProcessId
            Process = view.Process
            Threads = view.Threads
            Leader = view.Leader
        }

    /// The process's descriptor table, read against the machine's open file
    /// descriptions.
    let fileDescriptors<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (reading : ProcessReading<'Thread, 'Handler, 'Address>)
        : FileDescriptorRegistry
        =
        FileDescriptorRegistry.ofTables reading.Process.FileDescriptors reading.Machine.OpenFiles

/// Reading and writing a `ProcessView`'s process's descriptor table together
/// with the machine's open file descriptions it names.
[<RequireQualifiedAccess>]
module internal UnixSystemState =
    /// The process's descriptor table, read against the machine's open file
    /// descriptions.
    let fileDescriptors<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : FileDescriptorRegistry
        =
        FileDescriptorRegistry.ofTables system.Process.FileDescriptors system.Machine.OpenFiles

    /// `system` with `registry`'s descriptor table as the process's, and its open
    /// file descriptions as the machine's.
    let withFileDescriptors<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (registry : FileDescriptorRegistry)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : ProcessView<'Thread, 'Handler, 'Address>
        =
        { system with
            Machine =
                { system.Machine with
                    OpenFiles = FileDescriptorRegistry.openFiles registry
                }
            Process =
                { system.Process with
                    FileDescriptors = FileDescriptorRegistry.descriptorTable registry
                }
        }

    /// `system` with its machine's open file descriptions rewritten by `f`.
    let mapOpenFiles<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (f : OpenFileTable -> OpenFileTable)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : ProcessView<'Thread, 'Handler, 'Address>
        =
        { system with
            Machine =
                { system.Machine with
                    OpenFiles = f system.Machine.OpenFiles
                }
        }

    /// The numbering `system`'s signals are read under: its machine's
    /// platform's.
    let signalNumbering<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : SignalNumbering
        =
        SimulatedUnixPlatform.signalNumbering system.Machine.UnixPlatform

    /// `system` with `signals` as its process's signal state.
    let withSignals<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (signals : SignalState<'Thread, 'Handler>)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : ProcessView<'Thread, 'Handler, 'Address>
        =
        { system with
            Process =
                { system.Process with
                    Signals = signals
                }
        }

/// Recording that a thread must return to user mode before it makes another
/// call. A thread owes that return as soon as a signal is deliverable to it
/// (`SignalState.deliverable`) while it is in no syscall: every change that
/// can make a signal so marks the thread there, through `markIfDue`.
[<RequireQualifiedAccess>]
module internal OwedReturns =
    /// A signal deliverable to `thread` in `system`: see
    /// `SignalState.deliverable`.
    let deliverable<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Signal voption
        =
        SignalState.deliverable (UnixSystemState.signalNumbering system) system.Leader thread system.Process.Signals

    /// `system` with `thread` owing a return to user mode if a signal is
    /// deliverable to it (`deliverable`), and otherwise `system` itself: a
    /// thread that has exited, is parked, or owes a return already, is left
    /// as it is. A parked thread takes its signals once it leaves the park
    /// (`UnixParkState.unpark`).
    let markIfDue<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : ProcessView<'Thread, 'Handler, 'Address>
        =
        match UnixThreadTable.tryFind thread system.Threads with
        | Some {
                   Parked = None
                   Owes = None
               } when (deliverable thread system).IsSome ->
            { system with
                Threads = UnixThreadTable.owe thread OwedReturn.SignalDue system.Threads
            }
        | Some _
        | None -> system

    /// `system` with `thread` having returned to user mode, owing nothing.
    let settle<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : ProcessView<'Thread, 'Handler, 'Address>
        =
        match UnixThreadTable.owedBy thread system.Threads with
        | None -> system
        | Some _ ->
            { system with
                Threads = UnixThreadTable.settle thread system.Threads
            }

    /// `system` with `thread`, whose return to user mode is not over, owing
    /// the rest of it.
    let returnGoesOn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : ProcessView<'Thread, 'Handler, 'Address>
        =
        { system with
            Threads = UnixThreadTable.owe thread OwedReturn.SignalDue system.Threads
        }

    /// `system` with `thread`, whose call `interruption` interrupted and which
    /// is parked no longer, owing the return to user mode that decides how the
    /// call ends, in place of the `SignalDue` its leaving the park may have
    /// marked it with.
    let interrupt<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (interruption : Interruption)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : ProcessView<'Thread, 'Handler, 'Address>
        =
        // The return that decides how the call ends takes the signal that
        // made the thread owe it too, so the one mark stands for both.
        let threads =
            match UnixThreadTable.owedBy thread system.Threads with
            | Some OwedReturn.SignalDue -> UnixThreadTable.settle thread system.Threads
            | Some (OwedReturn.Interrupted _)
            | None -> system.Threads

        { system with
            Threads = UnixThreadTable.owe thread (OwedReturn.Interrupted interruption) threads
        }

/// Writing a thread's park, together with the holds it takes on open file
/// descriptions.
[<RequireQualifiedAccess>]
module internal UnixParkState =
    /// The machine's open file table with the holds of `released` let go of and
    /// those of `taken` taken: one per time a park names a description
    /// (`ParkedSyscall.descriptions`).
    let private moveHolds
        (released : ThreadPark<'Address> option)
        (taken : ThreadPark<'Address> option)
        (openFiles : OpenFileTable)
        : OpenFileTable
        =
        let descriptions (park : ThreadPark<'Address> option) : OpenFileDescriptionId list =
            match park with
            | None -> []
            | Some park -> ParkedSyscall.descriptions park.Syscall

        let openFiles =
            (openFiles, descriptions released)
            ||> List.fold (fun openFiles id -> OpenFileTable.releaseHold id openFiles)

        (openFiles, descriptions taken)
        ||> List.fold (fun openFiles id -> OpenFileTable.hold id openFiles)

    /// The machine's sleeping Darwin polls' kqueues with the one `released`
    /// names destroyed, unless `taken` names it too: a Darwin poll's park holds
    /// its kqueue, and a re-park of the call keeps it.
    let private moveQueue
        (released : ThreadPark<'Address> option)
        (taken : ThreadPark<'Address> option)
        (queues : PollQueueTable)
        : PollQueueTable
        =
        let queueOf (park : ThreadPark<'Address> option) : PollQueueId option =
            match park with
            | Some {
                       Syscall = ParkedSyscall.KqueuePoll poll
                   } -> Some poll.Queue
            | Some _
            | None -> None

        match queueOf released with
        | Some queue when queueOf taken <> Some queue -> PollQueueTable.remove queue queues
        | Some _
        | None -> queues

    /// `machine` without the choice an arrival made of the datagram receive
    /// `released` parks in (`UnixMachineState.ChosenDatagramReceives`),
    /// unless `taken` is that same park, under the same ordinal: a choice
    /// names one park, and goes when the call finishes, ends or parks again.
    let private releaseChoice
        (released : ThreadPark<'Address> option)
        (taken : ThreadPark<'Address> option)
        (machine : UnixMachineState)
        : UnixMachineState
        =
        match released with
        | Some ({
                    Syscall = ParkedSyscall.DatagramReceive receive
                } as park) when taken |> Option.forall (fun taken -> taken.Ordinal <> park.Ordinal) ->
            let socket =
                match receive.Socket with
                | SleepTarget.EndedByClose socket -> Some socket
                | SleepTarget.Waiting (description, _) ->
                    match OpenFileTable.tryFind description machine.OpenFiles with
                    | Some {
                               Target = OpenFileTarget.Socket socket
                           } -> Some socket
                    | Some _
                    | None -> None

            match socket with
            | Some socket -> UnixMachineState.withoutDatagramReceiveChosen socket park.Ordinal machine
            | None -> machine
        | Some _
        | None -> machine

    /// `system` with `thread` parked in `park`, which replaces any park it was in,
    /// and with the holds the machine records moved to match: the old park's
    /// let go of, and the new park's taken; and a Darwin poll's kqueue the old
    /// park held destroyed, unless the new one holds it too; and an arrival's
    /// choice of the old park, if it was a datagram receive's, let go of,
    /// unless the new park is under the same ordinal. Every write of a park
    /// goes through here or `unpark`, so the holds the open file table
    /// records are always those the parks name, the machine holds the
    /// kqueue of exactly the Darwin polls asleep, and every choice an
    /// arrival made names a live park.
    ///
    /// Refuses to replace a park of one syscall with a park of another, as
    /// `UnixThreadTable.withPark` does. Writes `park` as it stands, ordinal and
    /// all: `Parking.park` is what mints a fresh ordinal.
    let setPark<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (park : ThreadPark<'Address>)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : ProcessView<'Thread, 'Handler, 'Address>
        =
        let previous = UnixThreadTable.parkOf thread system.Threads
        let machine = releaseChoice previous (Some park) system.Machine

        { system with
            Machine =
                { machine with
                    OpenFiles = moveHolds previous (Some park) machine.OpenFiles
                    PollQueues = moveQueue previous (Some park) machine.PollQueues
                }
            Threads = UnixThreadTable.withPark thread park system.Threads
        }

    /// `system` with `thread` no longer parked, its call having returned or been
    /// ended, and the holds its park took let go of; and with the thread owing
    /// a return to user mode if a signal is deliverable to it
    /// (`OwedReturns.markIfDue`), since it takes its signals once it has left
    /// the park. Destroys no description: a description only the park held
    /// stays in the table until the call's finishing function releases it
    /// (`ObjectLifetime.finishReleasingParkWith`). A Darwin poll's kqueue,
    /// which nothing but its park reaches, goes with the park, as does an
    /// arrival's choice of a datagram receive.
    let unpark<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : ProcessView<'Thread, 'Handler, 'Address>
        =
        let previous = UnixThreadTable.parkOf thread system.Threads
        let machine = releaseChoice previous None system.Machine

        { system with
            Machine =
                { machine with
                    OpenFiles = moveHolds previous None machine.OpenFiles
                    PollQueues = moveQueue previous None machine.PollQueues
                }
            Threads = UnixThreadTable.unpark thread system.Threads
        }
        |> OwedReturns.markIfDue thread

/// The seed a machine's root filesystem is realised from, with what
/// realising it needs beside its entries.
type internal RootFileSystemSeed =
    {
        /// Every seeded inode's birth, mtime, ctime and atime.
        SeedCreatedAt : UnixTimestamp
        /// The owner of the root and of every entry that states none.
        SeedOwner : InodeOwner
        /// What the root directory holds.
        SeedEntries : Map<DirectoryEntryName, SeedEntry>
    }

/// A simulated machine before it has booted: its platform, and what has been
/// asked of it. `UnixSystem.initial` makes one, the setters in `UnixBootImage`
/// record what a client asks for, and `UnixBootImage.boot` checks it all,
/// builds the machine and launches its first process (`ProcessLaunch`), to
/// give the `UnixSystem` that syscalls take.
///
/// Opaque, so that the only way to a system from it is `boot`, after which no
/// setter applies.
type UnixBootImage =
    internal
        {
            // What was asked for, none of it yet checked against the platform:
            // `UnixBootImage.tryMachine` is what parses it into a machine. An
            // option is `None` until a setter asks for something, and then
            // means the platform's own default.
            Platform : SimulatedUnixPlatform
            ProcessId : ProcessId
            LeaderThreadId : uint64 option
            RootSeed : RootFileSystemSeed
            /// What the device filesystem holds.
            DeviceContents : Map<DirectoryEntryName, SeedEntry>
            UserAddressLimit : uint64 option
            EntropySeed : uint64
            ProcessorCount : int
            HostName : UnixByteString
            MacOsProductVersion : MacOsProductVersion option
            EphemeralPortRange : (uint16 * uint16) option
            UnprivilegedPortStart : uint16 option
            BootTime : UnixTimestamp
            LocalIpv4Addresses : Ipv4Address list
            LocalRoutes : Ipv4Prefix list
            Mount : EmulatedMount option
            ProtectedFiles : ProtectedFiles
            PipeDevice : int64 option
            SoMaxConn : int option
            InotifyLimits : InotifyLimits option
            Ipv6OnlyByDefault : bool
            TcpSendSpace : int option
            TcpReceiveSpace : int option
            UdpReceiveSpace : int option
            TcpSendSpaceMax : int option
        }

/// What the process's call returns, for a call this library could answer: a
/// number, or an errno.
[<RequireQualifiedAccess>]
type SyscallAnswer =
    /// The process's call succeeds and returns `answer`.
    | Completed of answer : int64
    /// The process's call fails with `error`.
    ///
    /// This library does not choose how the failure reaches the process. A C
    /// library function returns -1 and sets errno, so a client answering one
    /// stores `error` wherever that C library keeps errno. A client answering
    /// a raw system call encodes `error` as that system call's own return
    /// convention requires. `UnixError.toRawErrnoUnder` gives the number in
    /// the flavour's own numbering.
    ///
    /// A failed call can still change the system, as a real one can: on
    /// Linux, an `flock` that fails to convert a lock to another mode has
    /// already dropped the lock it held (see `ParkedFlock.Mode`).
    | Failed of error : UnixError

/// What a call that makes a descriptor answered: `open(2)` and `openat(2)`
/// (inside an `OpenOutcome`), `dup(2)`, `dup2(2)`, `dup3(2)`, `socket(2)`,
/// `epoll_create1(2)`, `inotify_init1(2)` and `kqueue(2)`.
[<RequireQualifiedAccess>]
type DescriptorAnswer =
    /// The process's call succeeds and returns `fd`, which now names the open
    /// file description that the call made or duplicated.
    | Returned of fd : int
    /// The process's call fails with `error`, which the client delivers to
    /// the process as `SyscallAnswer.Failed` describes.
    | Failed of error : UnixError

/// A process that has ended, and how. Only a syscall that ends the process
/// makes one, and answers it beside the system without the process
/// (`ProcessFate.ProcessEnded`, `UnixThreadLifecycle.exitGroup`).
/// `EndedProcess.termination` and `EndedProcess.processId` read it.
type EndedProcess =
    internal
        {
            /// How the process ended, which is what its parent's `wait` reads.
            Termination : ProcessTermination
            /// The ID the process had.
            ProcessId : ProcessId
        }

[<RequireQualifiedAccess>]
module EndedProcess =

    /// How the process ended, which is what its parent's `wait` reads.
    let termination (ended : EndedProcess) : ProcessTermination = ended.Termination

    /// The ID of the process that ended. No process on the machine has it now:
    /// no `wait` is modelled, so nothing keeps the process for a parent to
    /// reap.
    let processId (ended : EndedProcess) : ProcessId = ended.ProcessId

/// What a syscall that can end the whole process did to it: the call's own
/// outcome and the system it left the process in, or the process ended.
///
/// `'Outcome` is what the call says besides, which never includes the process
/// ending: a `WriteOutcome` for a write, a `KillAnswer` for `kill(2)`, a
/// `ReturnToUserOutcome` for a return to user mode, and `unit` for a thread's
/// exit, which says nothing more.
[<RequireQualifiedAccess>]
type ProcessFate<'Outcome, 'Thread, 'Handler, 'Address
    when 'Thread : comparison and 'Handler : equality and 'Address : equality> =
    /// The process carries on, as `system`.
    | Continues of outcome : 'Outcome * system : UnixSystem<'Thread, 'Handler, 'Address>
    /// The process has ended, and the call never returns to it. `ended` says
    /// how it ended. `system` no longer holds the process, and holds every
    /// other process as the call left it. The process's descriptors are
    /// closed, as `UnixThreadLifecycle.exitGroup` closes them. None of the
    /// process's threads exists any more, so a `Caller` naming one of them is
    /// no longer one this library accepts.
    | ProcessEnded of ended : EndedProcess * system : UnixSystem<'Thread, 'Handler, 'Address>

/// What a call's body that can end the whole process did to it, before `Entry`
/// makes a kernel of its view: a `ProcessFate` whose systems are `'View`s.
/// `Shape.fate` makes the `ProcessFate` of it.
[<RequireQualifiedAccess>]
type internal ViewFate<'Outcome, 'View> =
    /// The process carries on, as `view`.
    | Continues of outcome : 'Outcome * view : 'View
    /// The process has ended, and never returns from the call: how it ended,
    /// and the view of it with no thread or descriptor left, which `Shape.fate`
    /// takes out of the kernel.
    | ProcessEnded of ended : EndedProcess * view : 'View

/// How `Shape.map` makes a kernel of each view in a call's answer: one whose
/// process carries on goes `Back` into the kernel, and one whose process has
/// ended leaves the kernel `Without` it.
[<Struct>]
type internal Unfocus<'View, 'Kernel> =
    {
        /// The kernel with the view's process as the view has it.
        Back : 'View -> 'Kernel
        /// The kernel without the view's process, which has ended.
        Without : 'View -> 'Kernel
    }

/// Where the systems sit in a call's answer, built from the `Shape` module's
/// functions, which nest as the answer's type does: `kill`'s
/// `Result<ProcessFate<_, _, _>, KillRefusal>` is `Shape.result Shape.fate`.
///
/// `'InView` is the answer as a call's body gives it, each system in it a
/// `'View`, and `'InKernel` is that answer with a `'Kernel` made of each of
/// those systems, which `Shape.map` does. `Entry` takes shapes whose `'View`
/// is `ProcessView`, the view of the caller's process a call's body runs
/// over, and whose `'Kernel` is `UnixSystem`, the kernel the call hands back.
[<Struct>]
type internal Shape<'View, 'Kernel, 'InView, 'InKernel> =
    // `'View` and `'Kernel` are separate parameters, and the primitives that
    // can be are generic in them, so that one has no way to make a `'Kernel`
    // but of a `'View`, through the `Unfocus` it is given: the compiler
    // rejects one that leaves a view where it was, or that answers a process's
    // end without the view it ended in.
    private | Shape of map : (Unfocus<'View, 'Kernel> -> 'InView -> 'InKernel)

/// What `Shape.union` hands the code that makes a union's answer, in place of
/// the `Unfocus` the shape is given: a way to make a kernel of each view in a
/// part of the answer only as one of the `Shape` module's shapes says.
type internal ShapeMap<'View, 'Kernel> =
    /// `answer` with a kernel made of each view in it, where `shape` says they
    /// sit, as `Shape.map` makes it with the `Unfocus` the union's shape was
    /// given.
    abstract Map<'InView, 'InKernel> :
        shape : Shape<'View, 'Kernel, 'InView, 'InKernel> -> answer : 'InView -> 'InKernel

[<RequireQualifiedAccess>]
module internal Shape =

    /// `answer` with a kernel made of each system in it, where `shape` says
    /// they sit, and nothing else in it changed: `unfocus.Back` of each view
    /// whose process carries on, and `unfocus.Without` of each whose process
    /// has ended, once each.
    let map<'View, 'Kernel, 'InView, 'InKernel>
        (unfocus : Unfocus<'View, 'Kernel>)
        (shape : Shape<'View, 'Kernel, 'InView, 'InKernel>)
        (answer : 'InView)
        : 'InKernel
        =
        match shape with
        | Shape map -> map unfocus answer

    /// An answer holding no system, however it nests.
    let answer<'View, 'Kernel, 'Answer> : Shape<'View, 'Kernel, 'Answer, 'Answer> =
        Shape (fun (_ : Unfocus<'View, 'Kernel>) (answer : 'Answer) -> answer)

    /// A system alone.
    let system<'View, 'Kernel> : Shape<'View, 'Kernel, 'View, 'Kernel> =
        Shape (fun (unfocus : Unfocus<'View, 'Kernel>) (view : 'View) -> unfocus.Back view)

    /// An answer holding no system, and the system the call left.
    let withSystem<'View, 'Kernel, 'Answer> : Shape<'View, 'Kernel, 'Answer * 'View, 'Answer * 'Kernel> =
        Shape (fun (unfocus : Unfocus<'View, 'Kernel>) ((answer : 'Answer), (view : 'View)) ->
            answer, unfocus.Back view
        )

    /// A `Result` whose `Ok` is shaped as `ok` says. Its `Error` holds no
    /// system.
    let result<'View, 'Kernel, 'InView, 'InKernel, 'Error>
        (ok : Shape<'View, 'Kernel, 'InView, 'InKernel>)
        : Shape<'View, 'Kernel, Result<'InView, 'Error>, Result<'InKernel, 'Error>>
        =
        Shape (fun (unfocus : Unfocus<'View, 'Kernel>) (result : Result<'InView, 'Error>) ->
            match result with
            | Ok answer -> Ok (map unfocus ok answer)
            | Error error -> Error error
        )

    /// A pair whose first part is shaped as `first` says. Its second part
    /// holds no system.
    let beside<'View, 'Kernel, 'InView, 'InKernel, 'Answer>
        (first : Shape<'View, 'Kernel, 'InView, 'InKernel>)
        : Shape<'View, 'Kernel, 'InView * 'Answer, 'InKernel * 'Answer>
        =
        Shape (fun (unfocus : Unfocus<'View, 'Kernel>) ((part : 'InView), (answer : 'Answer)) ->
            map unfocus first part, answer
        )

    /// A `CallProgress` whose `Answered` is shaped as `answered` says. Its
    /// paused value is left as it is, holding the view the call paused in, and
    /// with it the rest of the kernel: the call's resumption answers from that
    /// view, and puts it back through `Entry.resume`.
    let progress<'View, 'Kernel, 'Paused, 'InView, 'InKernel>
        (answered : Shape<'View, 'Kernel, 'InView, 'InKernel>)
        : Shape<'View, 'Kernel, CallProgress<'Paused, 'InView>, CallProgress<'Paused, 'InKernel>>
        =
        Shape (fun (unfocus : Unfocus<'View, 'Kernel>) (progress : CallProgress<'Paused, 'InView>) ->
            match progress with
            | CallProgress.Answered answer -> CallProgress.Answered (map unfocus answered answer)
            | CallProgress.NeedsCopyIn paused -> CallProgress.NeedsCopyIn paused
        )

    /// A process that ended, and the view it ended in, of which the kernel
    /// without it is made.
    let ended<'View, 'Kernel> : Shape<'View, 'Kernel, EndedProcess * 'View, EndedProcess * 'Kernel> =
        Shape (fun (unfocus : Unfocus<'View, 'Kernel>) ((ended : EndedProcess), (view : 'View)) ->
            ended, unfocus.Without view
        )

    /// A body's `ViewFate` as the call's `ProcessFate`: the view the process
    /// carries on as put back, or the process ended, shaped as `ended` says.
    let fate<'View, 'Outcome, 'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        : Shape<
              'View,
              UnixSystem<'Thread, 'Handler, 'Address>,
              ViewFate<'Outcome, 'View>,
              ProcessFate<'Outcome, 'Thread, 'Handler, 'Address>
           > =
        Shape (fun
                   (unfocus : Unfocus<'View, UnixSystem<'Thread, 'Handler, 'Address>>)
                   (fate : ViewFate<'Outcome, 'View>) ->
            match fate with
            | ViewFate.Continues (outcome, view) -> ProcessFate.Continues (outcome, unfocus.Back view)
            | ViewFate.ProcessEnded (ended', view) -> ProcessFate.ProcessEnded (map unfocus ended (ended', view))
        )

    /// A union whose cases hold their systems each where a shape of its own
    /// says: `cases` makes the answer of each case, putting back the views in
    /// it through the `ShapeMap` it is handed, which maps each part as the
    /// shape it is given says.
    ///
    /// `cases` is generic in the view, as every primitive is, so that the
    /// compiler rejects one that leaves a view where it was; and it is handed no
    /// `Unfocus`, so it puts a view back only as another shape does.
    let union<'View, 'Kernel, 'InView, 'InKernel>
        (cases : ShapeMap<'View, 'Kernel> -> 'InView -> 'InKernel)
        : Shape<'View, 'Kernel, 'InView, 'InKernel>
        =
        Shape (fun (unfocus : Unfocus<'View, 'Kernel>) (answer : 'InView) ->
            let shapes =
                { new ShapeMap<'View, 'Kernel> with
                    member _.Map<'Part, 'PartInKernel>
                        (shape : Shape<'View, 'Kernel, 'Part, 'PartInKernel>)
                        (part : 'Part)
                        : 'PartInKernel
                        =
                        map unfocus shape part
                }

            cases shapes answer
        )

/// What the thread making a call must be doing as it makes it, which `Entry`
/// checks before the call runs.
[<RequireQualifiedAccess>]
type internal CallerRequirement =
    /// Running its own code, so parked in no syscall and owing no return to
    /// user mode: what a call requires of the thread making it.
    | Running
    /// Parked in a syscall, and woken by `UnixWait.wake`: what a finishing
    /// function requires of the thread whose call it finishes.
    | Woken
    /// Parked in no syscall, whether or not it owes a return: what
    /// `UnixSignal.onReturnToUser` requires of the thread returning to user
    /// mode.
    | Returning
    /// Any thread of the process, parked or not: what `UnixScheduling.dispatch`
    /// requires of the thread it reports running.
    | Exists

/// The way into a call, and out of one resumed after it paused to copy from
/// the caller's memory; and the way into a query about one process.
[<RequireQualifiedAccess>]
module internal Entry =

    /// The slot of the caller's process, once the check `call` makes before
    /// its body runs has passed: fails with `InvalidOperationException` unless
    /// `caller` is a thread of one of the kernel's processes that meets
    /// `requirement`. `operation` names the function the client called.
    ///
    /// Allocates nothing.
    let admitted<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (operation : string)
        (requirement : CallerRequirement)
        (caller : Caller<'Thread>)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : ProcessSlot<'Thread, 'Handler, 'Address>
        =
        // `TryGetValue` rather than `Map.tryFind`, which would allocate an
        // option.
        let mutable slot = Unchecked.defaultof<ProcessSlot<'Thread, 'Handler, 'Address>>

        if
            not ((ProcessTable.slots system.Processes).TryGetValue (ProcessId.toInt32 (Caller.processId caller), &slot))
        then
            invalidOp
                $"%s{operation}: the caller is %O{caller}, but the system holds no process %O{Caller.processId caller}, so the call cannot be made in it (this is a bug in the client)."

        let thread = Caller.thread caller

        match requirement with
        | CallerRequirement.Running -> UnixThreadTable.requireIssuer operation thread slot.Threads
        | CallerRequirement.Woken -> UnixThreadTable.requireWoken operation thread slot.Threads
        | CallerRequirement.Returning -> UnixThreadTable.requireReturning operation thread slot.Threads
        | CallerRequirement.Exists ->
            UnixThreadTable.requireThread operation thread slot.Threads
            |> ignore<UnixThreadState<'Address>>

        slot

    /// The check `call` makes before its body runs, as `admitted` makes it,
    /// for a call that must allocate nothing, which the closures `call` takes
    /// would make it do: `UnixScheduling.dispatch`, which a client makes
    /// before every instruction.
    let admit<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (operation : string)
        (requirement : CallerRequirement)
        (caller : Caller<'Thread>)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : unit
        =
        admitted operation requirement caller system
        |> ignore<ProcessSlot<'Thread, 'Handler, 'Address>>

    /// A call: fails with `InvalidOperationException` unless `caller` is a
    /// thread of one of the kernel's processes that meets `requirement`, and
    /// otherwise answers what `body` answers for the view of the caller's
    /// process. `shape` says where the views sit in that answer, and each is
    /// put back into the kernel as the body left it; the kernel itself, if the
    /// body changed nothing (`ProcessView.unfocusFrom`); or, for a process that
    /// ended, the kernel without it (`ProcessView.unfocusWithout`).
    /// `operation` names the function the client called.
    let call<'Thread, 'Handler, 'Address, 'InView, 'InKernel
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (operation : string)
        (requirement : CallerRequirement)
        (caller : Caller<'Thread>)
        (shape :
            Shape<ProcessView<'Thread, 'Handler, 'Address>, UnixSystem<'Thread, 'Handler, 'Address>, 'InView, 'InKernel>)
        (body : ProcessView<'Thread, 'Handler, 'Address> -> 'InView)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : 'InKernel
        =
        let slot = admitted operation requirement caller system
        let focused = ProcessView.ofSlot (Caller.processId caller) slot system

        let unfocus =
            {
                Back = ProcessView.unfocusFrom system focused
                Without = ProcessView.unfocusWithout
            }

        Shape.map unfocus shape (body focused)

    /// A call resumed after it paused to copy from the caller's memory:
    /// `answer`, which the resumption gave from the view the paused value
    /// held. `shape` says where the views sit in it, and each is put back into
    /// the kernel as the resumption left it, or, for a process that ended,
    /// leaves the kernel without it.
    ///
    /// The caller is not checked again. It was checked as the call began, and
    /// the paused value holds the view, with the rest of the kernel, so nothing
    /// can have happened to the caller since.
    let resume<'Thread, 'Handler, 'Address, 'InView, 'InKernel
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (shape :
            Shape<ProcessView<'Thread, 'Handler, 'Address>, UnixSystem<'Thread, 'Handler, 'Address>, 'InView, 'InKernel>)
        (answer : 'InView)
        : 'InKernel
        =
        let unfocus =
            {
                Back = ProcessView.unfocus
                Without = ProcessView.unfocusWithout
            }

        Shape.map unfocus shape answer

    /// `resume`, for a call whose paused value kept `origin`, the kernel the
    /// call was made in, and `focused`, the view it made of it: each view is
    /// put back as `call` puts it back, so a resumption that changed nothing
    /// hands back `origin` itself (`ProcessView.unfocusFrom`).
    let resumeFrom<'Thread, 'Handler, 'Address, 'InView, 'InKernel
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (origin : UnixSystem<'Thread, 'Handler, 'Address>)
        (focused : ProcessView<'Thread, 'Handler, 'Address>)
        (shape :
            Shape<ProcessView<'Thread, 'Handler, 'Address>, UnixSystem<'Thread, 'Handler, 'Address>, 'InView, 'InKernel>)
        (answer : 'InView)
        : 'InKernel
        =
        let unfocus =
            {
                Back = ProcessView.unfocusFrom origin focused
                Without = ProcessView.unfocusWithout
            }

        Shape.map unfocus shape answer

    /// A question about the process `pid` that no thread of it asks, such as
    /// which threads it has: fails with `InvalidOperationException` unless
    /// the kernel holds a process `pid`, and otherwise answers what `body`
    /// answers for the reading of it (`ProcessReading`). `operation` names the
    /// function the client called.
    ///
    /// The answer holds no system, so nothing is handed back.
    let query<'Thread, 'Handler, 'Address, 'Answer
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (operation : string)
        (pid : ProcessId)
        (body : ProcessReading<'Thread, 'Handler, 'Address> -> 'Answer)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : 'Answer
        =
        // `TryGetValue` rather than `Map.tryFind`, which would allocate an
        // option.
        let mutable slot = Unchecked.defaultof<ProcessSlot<'Thread, 'Handler, 'Address>>

        if not ((ProcessTable.slots system.Processes).TryGetValue (ProcessId.toInt32 pid, &slot)) then
            invalidOp
                $"%s{operation}: the question is about process %O{pid}, but the system holds no process %O{pid}, so it cannot be asked of it (this is a bug in the client)."

        body (ProcessReading.ofSlot pid slot system)
