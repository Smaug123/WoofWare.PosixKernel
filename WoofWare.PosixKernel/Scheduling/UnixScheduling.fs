namespace WoofWare.PosixKernel

/// One of the machine's NUMA nodes, as `getcpu(2)` reports it.
type NumaNode =
    | NumaNode of int

    /// <summary>
    /// A human-readable description of the NUMA node.
    /// </summary>
    override this.ToString () =
        match this with
        | NumaNode.NumaNode i -> $"<numa node #%i{i}>"

/// What `getcpu(2)` answers: where the calling thread is running.
type GetCpuAnswer =
    {
        /// The logical processor the thread is running on.
        Cpu : CpuId
        /// The NUMA node that processor belongs to. This library models a
        /// machine with one node, so it is always node 0, which is what every
        /// `getcpu` answered on Linux 6.18.5 at two and at five processors
        /// (`docs/plans/2026-08-23-posix-kernel-extraction/cpu-placement.c`).
        Node : NumaNode
    }

/// Why this kernel will not answer a `getcpu(2)`.
[<RequireQualifiedAccess>]
type internal GetCpuRefusal =
    /// This kernel is not Linux-flavoured, and only Linux has `getcpu`.
    | UnmodelledFlavour of flavour : SimulatedUnixFlavour

[<RequireQualifiedAccess>]
module internal GetCpuRefusal =
    /// What this kernel knows about why it cannot answer. The client supplies
    /// its own half -- which of its entry points asked.
    let describe (refusal : GetCpuRefusal) : string =
        match refusal with
        | GetCpuRefusal.UnmodelledFlavour flavour ->
            $"this kernel is %O{flavour}-flavoured, and getcpu exists on Linux only. Darwin's libc has neither sched_getcpu nor getcpu."

    /// Which exception a public entry point raises this refusal as.
    let kind (refusal : GetCpuRefusal) : RefusalKind =
        match refusal with
        | GetCpuRefusal.UnmodelledFlavour _ -> RefusalKind.NotOnPlatform

/// Which thread runs on which of the machine's logical processors.
///
/// The client chooses which thread runs where, and reports each choice with
/// `dispatch`; this library records it, and answers `getcpu` from the record.
/// A thread's processor (`UnixThreadState.cpu`) is the one it last ran on, or,
/// before it first runs, the one its creator named. Each processor of the
/// machine runs at most one thread, whichever process it belongs to, and a thread
/// is running exactly when it is its processor's (`runningOn`).
///
/// A thread stops running when the client dispatches another to its processor,
/// when it parks in a syscall, and when it exits or its process ends. A parked
/// thread may be dispatched: that is how a woken thread gets back onto a processor
/// to finish its call.
[<RequireQualifiedAccess>]
module UnixScheduling =

    /// `dispatch` of `thread` of the process `pid`, whose slot is `slot`, once
    /// `Entry` has admitted it. Works on the kernel and the one slot, rather
    /// than on a view of the process, and allocates nothing when the thread is
    /// already running on `cpu`.
    let private dispatchIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (pid : ProcessId)
        (slot : ProcessSlot<'Thread, 'Handler, 'Address>)
        (thread : 'Thread)
        (cpu : CpuId)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : UnixSystem<'Thread, 'Handler, 'Address>
        =
        let state = UnixThreadTable.get thread slot.Threads

        if not (UnixMachineState.hasProcessor cpu system.Machine) then
            raise (
                Refusal.exceptionOf
                    "UnixScheduling.dispatch"
                    (RefusalKind.OutOfRange "cpu")
                    $"%O{thread} was dispatched to %O{cpu}, but the machine has %d{system.Machine.ProcessorCount} logical processors, numbered from 0 (this is a bug in the client)."
            )

        if
            state.Cpu = cpu
            && UnixSchedulingState.runs cpu state.OsThreadId system.Scheduling
        then
            system
        else

        let scheduling =
            let vacated =
                UnixSchedulingState.vacate state.Cpu state.OsThreadId system.Scheduling

            { vacated with
                Occupants = Map.add cpu state.OsThreadId vacated.Occupants
            }

        let processes =
            if state.Cpu = cpu then
                system.Processes
            else
                let threads = UnixThreadTable.withCpu thread cpu slot.Threads

                ProcessTable.add
                    (ProcessId.toInt32 pid)
                    { slot with
                        Threads = threads
                    }
                    system.Processes

        { system with
            Scheduling = scheduling
            Processes = processes
        }

    /// The thread `caller` names is now running on the logical processor `cpu`:
    /// the client's report of a dispatch.
    ///
    /// The thread's processor becomes `cpu`. Whichever thread `cpu` was running,
    /// in this process or another on the machine, stops running there and
    /// keeps `cpu` as its processor, as a preempted thread does. If the thread was
    /// running on another processor, that one is now idle. Dispatching a thread
    /// to the processor it is already running on changes nothing, and answers
    /// `system` itself.
    ///
    /// A parked thread may be dispatched, whether or not `UnixWait.wake` has
    /// woken it.
    ///
    /// Throws `InvalidOperationException` if `caller` names no thread, and
    /// `ArgumentOutOfRangeException` if `cpu` is not one of the machine's
    /// processors (`UnixSystem.processorCount`): each is a bug in the client.
    let dispatch<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (cpu : CpuId)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : UnixSystem<'Thread, 'Handler, 'Address>
        =
        // `Entry.call` with `Shape.system`, written out on the kernel: a client
        // reports the thread it runs before every instruction, and the closure
        // `call` takes, and the view it focuses, would make each report
        // allocate.
        let slot =
            Entry.admitted "UnixScheduling.dispatch" CallerRequirement.Exists caller system

        dispatchIn (Caller.processId caller) slot (Caller.thread caller) cpu system

    /// `runningOn` once `Entry` has admitted the process.
    let private runningOnIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (system : ProcessReading<'Thread, 'Handler, 'Address>)
        : CpuId option
        =
        match UnixThreadTable.tryFind thread system.Threads with
        | Some state when UnixSchedulingState.runs state.Cpu state.OsThreadId system.Scheduling -> Some state.Cpu
        | Some _
        | None -> None

    /// The logical processor the thread `caller` names is running on: `None` if
    /// it is not running, because the client has not dispatched it since it
    /// was created or since it last parked, or has dispatched another thread to
    /// its processor since, and `None` if its process has no thread by that
    /// name.
    let runningOn<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : CpuId option
        =
        Entry.query "UnixScheduling.runningOn" (Caller.processId caller) (runningOnIn (Caller.thread caller)) system

    /// `tryGetcpu` once `Entry` has admitted its caller.
    let private tryGetcpuIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<GetCpuAnswer, GetCpuRefusal>
        =
        match SimulatedUnixPlatform.flavour system.Machine.UnixPlatform with
        | SimulatedUnixFlavour.Darwin -> Error (GetCpuRefusal.UnmodelledFlavour SimulatedUnixFlavour.Darwin)
        | SimulatedUnixFlavour.Linux ->

        let state = UnixThreadTable.get thread system.Threads

        match Map.tryFind state.Cpu system.Scheduling.Occupants with
        | Some running when running = state.OsThreadId ->
            Ok
                {
                    Cpu = state.Cpu
                    Node = NumaNode 0
                }
        | occupant ->
            let occupied =
                match occupant with
                | Some other -> $"%O{state.Cpu} is running the thread with thread ID %O{other}"
                | None -> $"%O{state.Cpu} is idle"

            invalidOp
                $"UnixScheduling.getcpu: thread %O{thread} is not running on any processor (%s{occupied}), so it cannot be making the getcpu syscall. Report each thread the client runs with UnixScheduling.dispatch (this is a bug in the client)."

    /// `getcpu`, with a refusal answered as the `Error` rather than raised.
    let internal tryGetcpu<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<GetCpuAnswer, GetCpuRefusal>
        =
        Entry.call
            "UnixScheduling.getcpu"
            CallerRequirement.Running
            caller
            Shape.answer
            (tryGetcpuIn (Caller.thread caller))
            system

    /// <summary>
    /// `getcpu(2)`, made by the thread that `caller` names: the processor on which
    /// that thread is running, and that processor's NUMA node. glibc's
    /// `sched_getcpu(3)` reads the same value.
    ///
    /// Throws `PlatformNotSupportedException` under Darwin, which has no `getcpu`.
    ///
    /// Throws `InvalidOperationException` if `caller` names no thread, or a thread
    /// that is parked in a syscall or not running (`runningOn`). A thread making a
    /// syscall is running, so each of these means that the client's record of which
    /// thread runs where disagrees with this library's, which is a bug in the client.
    /// </summary>
    /// <exception cref="T:System.InvalidOperationException">The thread is not running: the client has not dispatched it, or has dispatched another thread to its processor since.</exception>
    /// <exception cref="T:System.PlatformNotSupportedException">This kernel is not Linux-flavoured, and only Linux has `getcpu`.</exception>
    let getcpu<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : GetCpuAnswer
        =
        tryGetcpu caller system
        |> Refusal.orRaise "UnixScheduling.getcpu" GetCpuRefusal.kind GetCpuRefusal.describe
