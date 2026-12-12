namespace WoofWare.PosixKernel

/// Why this library will not answer a `kill(2)`: something it does not model,
/// rather than an error a kernel would report.
[<RequireQualifiedAccess>]
type internal KillRefusal =
    /// The process ID of another process on the machine, or under Linux the
    /// thread ID of one of its threads. Sending a signal to another process is
    /// not modelled.
    | OtherProcess of pid : int32
    /// Zero or a negative number: a process group, or every process the caller
    /// may signal.
    | ProcessGroup of pid : int32
    /// The calling process is process ID 1. An init process ignores, from
    /// inside its own PID namespace, every signal it has not installed a
    /// handler for, SIGKILL included, and this library does not model that.
    | InitProcess
    /// The signal is sent to the calling process, and which of its threads would
    /// receive it is not modelled.
    | Receiver of SignalReceiverRefusal
    /// The signal ends the calling process, and the process's end is refused.
    | ProcessEnd of ProcessEndRefusal
    /// Process ID 1, which no process on the machine has. Every real machine
    /// has a process 1, its init, which this library's machine never holds,
    /// so the answer a real kernel gives (0 or EPERM, by the credentials)
    /// would be about a process this library does not know.
    | ProcessOne
    /// Under Linux, the thread ID of one of the calling process's threads other
    /// than its leader. Linux sends the signal to the process with that thread
    /// preferred to take it, and this library delivers a process's own signals
    /// to its leader only.
    | OwnThread of tid : int32

[<RequireQualifiedAccess>]
module internal KillRefusal =
    /// What this kernel knows about why it cannot answer. The client supplies
    /// its own half: which thread made the call.
    let describe (refusal : KillRefusal) : string =
        match refusal with
        | KillRefusal.OtherProcess pid ->
            $"the signal is sent to process %d{pid}, another process on the machine (or one of its threads), and sending a signal to another process is not modelled."
        | KillRefusal.ProcessGroup pid ->
            $"the signal is sent to process ID %d{pid}, which names a process group or every process the caller may signal, and neither is modelled."
        | KillRefusal.InitProcess ->
            "the calling process is process ID 1. An init process ignores, from inside its own PID namespace, every signal it has not installed a handler for, SIGKILL included, and this kernel does not model that."
        | KillRefusal.Receiver refusal -> SignalReceiverRefusal.describe refusal
        | KillRefusal.ProcessEnd refusal ->
            $"the signal ends the calling process; %s{ProcessEndRefusal.describe refusal}"
        | KillRefusal.ProcessOne ->
            "the signal is sent to process ID 1. Every real machine has a process 1, its init, and this kernel's machine never holds one, so a real kernel's answer would be about a process this kernel does not know."
        | KillRefusal.OwnThread tid ->
            $"the signal is sent to %d{tid}, the thread ID of one of the calling process's threads other than its leader. Linux sends it to the process with that thread preferred to take it, and this kernel delivers a process's own signals to its leader only."

    /// Which exception a public entry point raises this refusal as.
    let kind (refusal : KillRefusal) : RefusalKind =
        match refusal with
        | KillRefusal.OtherProcess _ -> RefusalKind.Unmodelled
        | KillRefusal.ProcessGroup _ -> RefusalKind.Unmodelled
        | KillRefusal.InitProcess -> RefusalKind.Unmodelled
        | KillRefusal.Receiver inner -> SignalReceiverRefusal.kind inner
        | KillRefusal.ProcessEnd inner -> ProcessEndRefusal.kind inner
        | KillRefusal.ProcessOne -> RefusalKind.Unmodelled
        | KillRefusal.OwnThread _ -> RefusalKind.Unmodelled

/// Why this library will not answer a `pthread_kill(3)`: something it does not
/// model, rather than an error a kernel would report.
[<RequireQualifiedAccess>]
type internal ThreadKillRefusal =
    /// The calling process is process ID 1. An init process ignores, from
    /// inside its own PID namespace, every signal it has not installed a
    /// handler for, SIGKILL included, and this library does not model that.
    | InitProcess
    /// What the signal would do to the process is not modelled.
    | Receiver of SignalReceiverRefusal
    /// The signal ends the process, and the process's end is refused.
    | ProcessEnd of ProcessEndRefusal

[<RequireQualifiedAccess>]
module internal ThreadKillRefusal =
    /// What this kernel knows about why it cannot answer. The client supplies
    /// its own half: which thread made the call, and at which thread it aimed.
    let describe (refusal : ThreadKillRefusal) : string =
        match refusal with
        | ThreadKillRefusal.InitProcess ->
            "the calling process is process ID 1. An init process ignores, from inside its own PID namespace, every signal it has not installed a handler for, SIGKILL included, and this kernel does not model that."
        | ThreadKillRefusal.Receiver refusal -> SignalReceiverRefusal.describe refusal
        | ThreadKillRefusal.ProcessEnd refusal -> $"the signal ends the process; %s{ProcessEndRefusal.describe refusal}"

    /// Which exception a public entry point raises this refusal as.
    let kind (refusal : ThreadKillRefusal) : RefusalKind =
        match refusal with
        | ThreadKillRefusal.InitProcess -> RefusalKind.Unmodelled
        | ThreadKillRefusal.Receiver inner -> SignalReceiverRefusal.kind inner
        | ThreadKillRefusal.ProcessEnd inner -> ProcessEndRefusal.kind inner

/// Why this library will not answer a thread's return to user mode: something
/// it does not model, rather than anything a kernel would report.
[<RequireQualifiedAccess>]
type internal ReturnToUserRefusal =
    /// What a signal the thread would take does is not modelled
    /// (`SignalReceiverRefusal`).
    | Receiver of SignalReceiverRefusal
    /// The thread takes a signal whose default action ends the process, and
    /// the process's end is refused.
    | ProcessEnd of ProcessEndRefusal
    /// A signal interrupted the thread's call, which `SA_RESTART` restarts,
    /// and of the handlers the thread runs as it returns, those for
    /// `restarting` were installed with `SA_RESTART` and those for `failing`
    /// without.
    | MixedRestartFlags of restarting : Signal list * failing : Signal list
    /// A signal interrupted the thread's call, and the first signal the thread
    /// takes as it returns is `signal`, at its default, which stops or
    /// continues the process.
    | DefaultAction of signal : Signal
    /// `signal` interrupted the thread's Linux `poll`, or its futex wait with a
    /// relative timeout, and no handler runs as the thread returns. Linux restarts
    /// such a call with what is left of its timeout, which the call as first
    /// made does not. `signal` is `None` where the signal that woke the call had gone
    /// by the time the call was finished (`Interruption.Signal`).
    | RestartWithRemainingTime of signal : Signal option
    /// `signal` interrupted the thread's call, no handler runs as the thread
    /// returns, and what the call then does is unmeasured. `signal` is `None`
    /// where the signal that woke the call had gone by the time the call was
    /// finished.
    | UnmeasuredWithoutHandler of signal : Signal option
    /// Under `flavour`, `signal` interrupted the thread's call, and how the
    /// call ends from the signals as the thread returns differs from how it
    /// ended from the signals as the call was interrupted: another thread
    /// changed a disposition or a mask in between. `signal` is `None` where
    /// the signal that woke the call had gone by the time the call was
    /// finished.
    | ChangedSinceInterruption of signal : Signal option * flavour : SimulatedUnixFlavour
    /// The thread returns from a `sigsuspend` or `pause` running no handler,
    /// and the mask the call replaced, which the return restores, lets
    /// through `signal`, pending while the call's temporary mask blocked it.
    | RestoredMaskLetsThrough of signal : Signal

[<RequireQualifiedAccess>]
module internal ReturnToUserRefusal =
    /// The signal that interrupted a call, for a message: `signal`, or one
    /// that had gone by the time the call was finished.
    let private interrupter (signal : Signal option) : string =
        match signal with
        | Some signal -> $"%O{signal}"
        | None -> "a signal that had gone by the time the call was finished"

    /// What this kernel knows about why it cannot answer. The client supplies
    /// its own half: which thread was returning.
    let describe (refusal : ReturnToUserRefusal) : string =
        match refusal with
        | ReturnToUserRefusal.Receiver refusal -> SignalReceiverRefusal.describe refusal
        | ReturnToUserRefusal.ProcessEnd refusal ->
            $"the thread takes a signal that ends the process; %s{ProcessEndRefusal.describe refusal}"
        | ReturnToUserRefusal.MixedRestartFlags (restarting, failing) ->
            $"a signal interrupted the thread's call, which SA_RESTART restarts, and the thread runs handlers for %A{restarting}, installed with SA_RESTART, and for %A{failing}, installed without it, as it returns. Which of them decides whether the call restarts is unmeasured."
        | ReturnToUserRefusal.DefaultAction signal ->
            $"a signal interrupted the thread's call, and the first signal it takes as it returns is %O{signal}, at a default that stops or continues the process. What that does to the call is unmeasured."
        | ReturnToUserRefusal.RestartWithRemainingTime signal ->
            $"%s{interrupter signal} interrupted the thread's poll, or its futex wait with a relative timeout, and no handler runs as the thread returns. Linux restarts such a call with what is left of its timeout (restart_syscall), which a client making the call again with its own arguments cannot do."
        | ReturnToUserRefusal.UnmeasuredWithoutHandler signal ->
            $"%s{interrupter signal} interrupted the thread's call, and no handler runs as the thread returns: by then the signal has been discarded or is blocked. What the call does then is unmeasured."
        | ReturnToUserRefusal.ChangedSinceInterruption (signal, flavour) ->
            $"%s{interrupter signal} interrupted the thread's call, and since then another thread has changed what the thread takes as it returns, so that the handlers it runs now would end the call otherwise than those it would have run then. Under the %O{flavour} flavour, which of the two the kernel goes by is unmeasured."
        | ReturnToUserRefusal.RestoredMaskLetsThrough signal ->
            $"the thread returns from sigsuspend or pause running no handler, and the mask the call replaced, which the return restores, lets through %O{signal}, which the call's temporary mask kept pending. Whether the kernel delivers it in the same return is unmeasured."

    /// Which exception a public entry point raises this refusal as.
    let kind (refusal : ReturnToUserRefusal) : RefusalKind =
        match refusal with
        | ReturnToUserRefusal.Receiver inner -> SignalReceiverRefusal.kind inner
        | ReturnToUserRefusal.ProcessEnd inner -> ProcessEndRefusal.kind inner
        | ReturnToUserRefusal.MixedRestartFlags _ -> RefusalKind.Unmodelled
        | ReturnToUserRefusal.DefaultAction _ -> RefusalKind.Unmodelled
        | ReturnToUserRefusal.RestartWithRemainingTime _ -> RefusalKind.Unmodelled
        | ReturnToUserRefusal.UnmeasuredWithoutHandler _ -> RefusalKind.Unmodelled
        | ReturnToUserRefusal.ChangedSinceInterruption _ -> RefusalKind.Unmodelled
        | ReturnToUserRefusal.RestoredMaskLetsThrough _ -> RefusalKind.Unmodelled

/// Why this library will not answer a `sigprocmask(2)`: something it does not
/// model, rather than an error a kernel would report.
[<RequireQualifiedAccess>]
type internal SigprocmaskRefusal<'Thread> =
    /// Under Darwin, whose `sigprocmask` changes every thread's mask, the call
    /// would unblock `signal` for `thread`, which is not the caller, while
    /// `signal` is pending where `thread` would take it: on `thread` itself, or,
    /// for the process's leader, on the process.
    ///
    /// Darwin was measured not to wake such a thread, if it is asleep in a
    /// system call, and not always to deliver the signal as the thread next
    /// returns to user mode: whether it did depended on the call the thread was
    /// in and on what the thread had done since the signal was sent, which this
    /// library does not record. This library delivers every signal a thread's
    /// mask lets through at its next return to user mode, and wakes a sleeping
    /// thread for one, so it cannot express what the thread does next.
    | DarwinUnblockedForAnotherThread of thread : 'Thread * signal : Signal

[<RequireQualifiedAccess>]
module internal SigprocmaskRefusal =
    /// What this kernel knows about why it cannot answer. The client supplies
    /// its own half: which thread made the call.
    let describe<'Thread> (refusal : SigprocmaskRefusal<'Thread>) : string =
        match refusal with
        | SigprocmaskRefusal.DarwinUnblockedForAnotherThread (thread, signal) ->
            $"under Darwin, sigprocmask changes every thread's mask, and this call would unblock %O{signal} for thread %O{thread}, which is not the caller, while %O{signal} is pending for that thread. Darwin was measured neither to wake that thread from a sleep for it nor always to deliver it as the thread next returns to user mode, which depended on the call the thread was in and on what it had done since the signal was sent, and this kernel does not record that."

    /// Which exception a public entry point raises this refusal as.
    let kind (refusal : SigprocmaskRefusal<'Thread>) : RefusalKind =
        match refusal with
        | SigprocmaskRefusal.DarwinUnblockedForAnotherThread _ -> RefusalKind.Unmodelled

/// Why this kernel will not answer an `rt_sigprocmask`.
[<RequireQualifiedAccess>]
type internal RtSigprocmaskRefusal =
    /// This flavour has no such system call: Darwin's raw `sigprocmask` and
    /// `__pthread_sigmask` are `UnixSignal.sigprocmask` and
    /// `UnixSignal.pthreadSigmask`.
    | NoSuchCall of flavour : SimulatedUnixFlavour

[<RequireQualifiedAccess>]
module internal RtSigprocmaskRefusal =
    /// What this kernel knows about why it cannot answer. The client supplies
    /// its own half: which thread made the call.
    let describe (refusal : RtSigprocmaskRefusal) : string =
        match refusal with
        | RtSigprocmaskRefusal.NoSuchCall flavour ->
            $"a %O{flavour} process has no rt_sigprocmask system call; its raw sigprocmask and __pthread_sigmask are UnixSignal.sigprocmask and UnixSignal.pthreadSigmask."

    /// Which exception a public entry point raises this refusal as.
    let kind (refusal : RtSigprocmaskRefusal) : RefusalKind =
        match refusal with
        | RtSigprocmaskRefusal.NoSuchCall _ -> RefusalKind.NotOnPlatform

/// Why this kernel will not answer an `rt_sigsuspend`. One it has parked is
/// finished as a `sigsuspend` is, by `UnixSignal.finishSigsuspend`.
[<RequireQualifiedAccess>]
type internal RtSigsuspendRefusal =
    /// This flavour has no such system call: Darwin's `sigsuspend` is
    /// `UnixSignal.sigsuspend`.
    | NoSuchCall of flavour : SimulatedUnixFlavour
    /// What `sigsuspend` refuses, which `rt_sigsuspend` refuses too.
    | Sigsuspend of SigsuspendRefusal

[<RequireQualifiedAccess>]
module internal RtSigsuspendRefusal =
    /// What this kernel knows about why it cannot answer. The client supplies
    /// its own half: which thread made the call.
    let describe (refusal : RtSigsuspendRefusal) : string =
        match refusal with
        | RtSigsuspendRefusal.NoSuchCall flavour ->
            $"a %O{flavour} process has no rt_sigsuspend system call; its sigsuspend is UnixSignal.sigsuspend."
        | RtSigsuspendRefusal.Sigsuspend inner -> SigsuspendRefusal.describe inner

    /// Which exception a public entry point raises this refusal as.
    let kind (refusal : RtSigsuspendRefusal) : RefusalKind =
        match refusal with
        | RtSigsuspendRefusal.NoSuchCall _ -> RefusalKind.NotOnPlatform
        | RtSigsuspendRefusal.Sigsuspend inner -> SigsuspendRefusal.kind inner

/// What a thread's return to user mode did, as `UnixSignal.onReturnToUser`
/// answers it, if it did not end the process (see `ProcessFate`): run the
/// handlers of the caught signals it took, or apply a signal's kernel default;
/// and, if a signal interrupted the call the thread is returning from, how that
/// call ends.
[<RequireQualifiedAccess>]
type ReturnToUserOutcome<'Thread, 'Handler, 'Address
    when 'Thread : comparison and 'Handler : equality and 'Address : equality> =
    /// The thread took nothing the client acts on, and runs its own code next.
    ///
    /// `interrupted` is `Some` if a signal interrupted the call the thread is
    /// returning from (an `Interrupted` answer): the call fails with `EINTR`,
    /// or restarts, the client making it again before the thread runs any
    /// other code of its own.
    | Resumes of interrupted : InterruptedCall option
    /// One frame for each caught signal the thread takes now, all pushed at
    /// once, innermost first. Never empty.
    ///
    /// The client runs the handlers itself, one at a time, starting with the
    /// head of the list. For each frame, it runs the frame's handler
    /// (`HandlerFrame.Action`) on the thread, for the frame's signal
    /// (`HandlerFrame.Entry`). When that handler returns, the client calls
    /// `UnixSignal.sigreturn` with the frame's `HandlerFrame.Id`, and then
    /// `UnixSignal.onReturnToUser` again, which may push more frames before the
    /// next frame down runs. This library has written nothing to the process's
    /// stack: see `HandlerFrame`, and "Running a signal handler" in the README.
    ///
    /// `interrupted` is `Some` if a signal interrupted the call from which the
    /// thread is returning (an `Interrupted` answer). Once every handler has
    /// returned, that call either fails with `EINTR`, or restarts, in which
    /// case the client makes it again before the thread runs any other code of
    /// its own.
    | RunHandlers of frames : HandlerFrame<'Thread, 'Handler> list * interrupted : InterruptedCall option
    /// No handler claims the signal, and its default action stops the whole
    /// process.
    ///
    /// This library keeps no stopped state, and nothing in it continues a
    /// stopped process. So a client should treat the stop as unsupported and
    /// stop running the process, rather than carry on as if the process were
    /// still running (see "Signals" in the README).
    ///
    /// If another signal is still deliverable to the thread, its return to
    /// user mode is not over, and `UnixSignal.owesReturn` answers `true`. A
    /// client that carries on regardless calls `UnixSignal.onReturnToUser`
    /// again before the thread runs its own code.
    | ProcessStopped of signal : Signal
    /// No handler claims the signal, its kernel default is to resume a stopped
    /// process, and the thread does not block it: the kernel discarded it as it
    /// was delivered, and the process carries on. A blocked
    /// one stays pending, as any other signal does, and `sigpending` reports
    /// it.
    ///
    /// Such a signal is pending only if it was generated while the thread it was
    /// aimed at blocked it (for one sent to the process, every thread that could
    /// take it), and the thread has since unblocked it. One generated otherwise
    /// is discarded as it is sent, as an ignored signal is (see
    /// `UnixSignal.kill`).
    ///
    /// The thread's return to user mode is not over: the client asks
    /// `onReturnToUser` again, and the thread may take more signals, under the
    /// temporary mask of a `sigsuspend(2)` it is returning from. A client
    /// that let the thread run its own code instead would leave it with that
    /// temporary mask.
    ///
    /// On a real kernel the resumption itself happens at generation, whatever
    /// any mask says. This library has no stopped process to resume (a stop is
    /// answered as `KillOutcome.ProcessStopped` or `ProcessStopped`, for the
    /// client to act on), so the generation has nothing to do, and what
    /// remains is the pending signal, gated by the mask like any other.
    | ContinueDiscarded of signal : Signal

/// What a `sigaction(2)` answered.
[<RequireQualifiedAccess>]
type SigactionAnswer<'Handler when 'Handler : equality> =
    /// The call returned 0: `previous` is the disposition the signal had
    /// before the call.
    | Completed of previous : SignalDisposition<'Handler>
    /// The process's call failed with `error`, and changed nothing. The client
    /// delivers `error` to the process as `SyscallAnswer.Failed` describes:
    /// `sigaction(3)` returns -1 and sets errno, and the raw system call that
    /// `UnixSignal.sigactionSyscall` answers reports it by its own convention.
    | Failed of error : UnixError

/// What a call that changes a thread's signal mask answered:
/// `pthread_sigmask(3)`, `sigprocmask(2)` and Linux's `rt_sigprocmask(2)`.
[<RequireQualifiedAccess>]
type SignalMaskAnswer =
    /// The call returned 0: `previous` is the calling thread's mask before
    /// the call.
    | Completed of previous : SignalMask
    /// The process's call changed nothing, and failed with `error`. The client
    /// delivers `error` to the process as that call reports failure:
    /// `sigprocmask` returns -1 and sets errno; `rt_sigprocmask`, a raw system
    /// call, reports it by its own convention; and `pthread_sigmask` returns
    /// `error` itself, leaving errno alone.
    | Failed of error : UnixError

/// What became of a `sigsuspend(2)` or `pause(2)` this kernel could answer.
[<RequireQualifiedAccess>]
type SigsuspendOutcome =
    /// The call failed with this errno: Linux's `rt_sigsuspend` answers
    /// `EINVAL` for a set size other than 8, having changed nothing.
    | Failed of error : UnixError
    /// The call did not return. The calling thread is parked, with the temporary
    /// mask in force, and sleeps until `UnixWait.wake` wakes it for this
    /// condition; then `UnixSignal.finishSigsuspend` finishes the
    /// call.
    | WouldBlock of WakeCondition
    /// A signal the thread takes under the temporary mask has ended the call,
    /// which is how every call that began ends. The thread owes a return to
    /// user mode (`UnixSignal.onReturnToUser`), which it makes before any
    /// other call. That return says whether the call fails with `EINTR`, as
    /// it does once a handler has run, the first of whose frames saves the
    /// mask from before the call, or restarts; or it applies a default that
    /// terminates the process, which then never sees the call return. Until
    /// that return the thread's mask is still the temporary one, with the mask
    /// to restore beside it (`SignalState.maskToRestore`).
    | Interrupted

[<RequireQualifiedAccess>]
module UnixSignal =

    let private threadsOf<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Set<'Thread>
        =
        UnixThreadTable.byName system.Threads |> Map.keys |> Set.ofSeq

    /// The answer of a `kill` or `pthread_kill` whose signal did `fate`.
    let private completed<'View> (fate : ViewFate<KillOutcome, 'View>) : ViewFate<KillAnswer, 'View> =
        match fate with
        | ViewFate.Continues (outcome, view) -> ViewFate.Continues (KillAnswer.Completed outcome, view)
        | ViewFate.ProcessEnded (ended, view) -> ViewFate.ProcessEnded (ended, view)

    /// `tryKill` once `Entry` has admitted its caller.
    let private tryKillIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (pid : int32)
        (signo : int32)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<ViewFate<KillAnswer, ProcessView<'Thread, 'Handler, 'Address>>, KillRefusal>
        =
        let self = ProcessId.toInt32 system.Process.ProcessId
        let numbering = UnixSystemState.signalNumbering system

        let isThreadOf (threads : Map<'Thread, UnixThreadState<'Address>>) : bool =
            threads
            |> Map.exists (fun _ thread -> OsThreadId.toUInt64 thread.OsThreadId = uint64 pid)

        // Linux's thread IDs come from the counter its process IDs do, and its
        // `kill` finds a thread by its ID; Darwin's `kill` looks up process IDs
        // alone.
        let linux =
            match SimulatedUnixPlatform.flavour system.Machine.UnixPlatform with
            | SimulatedUnixFlavour.Linux -> true
            | SimulatedUnixFlavour.Darwin -> false

        // A pid that names nothing is ESRCH. Linux looks the target up before
        // it reads the number, so it says ESRCH whatever the number; Darwin
        // checks the number first and says EINVAL (measured,
        // `docs/plans/2026-08-23-posix-kernel-extraction/kill-arguments.c` and
        // `docs/probes/kill-targets`). A target the model holds no rule for is
        // refused before the number is read.
        if pid <= 0 then
            Error (KillRefusal.ProcessGroup pid)
        elif pid <> self then
            if
                Map.containsKey pid (OtherProcesses.slots system.Others)
                || (linux
                    && OtherProcesses.slots system.Others
                       |> Map.exists (fun _ slot -> isThreadOf (UnixThreadTable.byName slot.Threads)))
            then
                Error (KillRefusal.OtherProcess pid)
            elif pid = 1 then
                Error KillRefusal.ProcessOne
            elif linux && isThreadOf (UnixThreadTable.byName system.Threads) then
                Error (KillRefusal.OwnThread pid)
            elif not linux && signo <> 0 && (Signal.ofRawSignoUnder numbering signo).IsNone then
                Ok (ViewFate.Continues (KillAnswer.Failed UnixError.EINVAL, system))
            else
                Ok (ViewFate.Continues (KillAnswer.Failed UnixError.ESRCH, system))
        elif ProcessSignal.isInit system then
            Error KillRefusal.InitProcess
        elif signo = 0 then
            Ok (ViewFate.Continues (KillAnswer.Completed KillOutcome.ProcessRuns, system))
        else

        match Signal.ofRawSignoUnder numbering signo with
        | ValueNone -> Ok (ViewFate.Continues (KillAnswer.Failed UnixError.EINVAL, system))
        | ValueSome signal ->
            let entry =
                {
                    Signal = signal
                    Target = ValueNone
                }

            match ProcessSignal.generate SignalSender.Kill entry system with
            | Error refusal -> Error (KillRefusal.Receiver refusal)
            | Ok (SignalSent.EndRefused refusal) -> Error (KillRefusal.ProcessEnd refusal)
            | Ok SignalSent.QueueFull ->
                failwith
                    $"UnixSignal.kill: %O{signal} found the queue full, which only a signal sent by tgkill can (this is a bug in this library)."
            | Ok (SignalSent.Fate fate) -> Ok (completed fate)

    /// `kill`, with a refusal answered as the `Error` rather than raised.
    let internal tryKill<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (pid : int32)
        (signo : int32)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<ProcessFate<KillAnswer, 'Thread, 'Handler, 'Address>, KillRefusal>
        =
        Entry.call
            "UnixSignal.kill"
            CallerRequirement.Running
            caller
            (Shape.result Shape.fate)
            (tryKillIn pid signo)
            system

    /// `kill(2)`, sent by `caller`'s process to `pid`, with `signo` read under
    /// the process's own signal numbering.
    ///
    /// The signal is pending on the process as a whole, so its leader receives
    /// it unless it blocks the signal. A signal that kills the process ends it,
    /// and the answer is then the ended process, beside the system without it
    /// (`ProcessFate.ProcessEnded`): its descriptors are closed as
    /// `UnixThreadLifecycle.exitGroup` closes them, and refused where that
    /// would be.
    ///
    /// What a signal does as it is generated, here and wherever else this
    /// library generates one (`pthreadKill`, and the `SIGPIPE` a write raises):
    ///   * at its default disposition, where some thread could receive it, it
    ///     takes that default at once: it terminates the process
    ///     (`ProcessFate.ProcessEnded`, with the core flag set if its default
    ///     dumps core and the process's `CoreDumps` allows a dump), stops it
    ///     (`KillOutcome.ProcessStopped`), or, if the default is to discard it
    ///     or to continue the process (SIGCONT, which has no stopped process to
    ///     continue), is discarded;
    ///   * ignored, where some thread could receive it, it is discarded;
    ///   * otherwise it is pending, including when every thread that could
    ///     receive it blocks it, and a thread takes it as it returns to user mode
    ///     (`onReturnToUser`) once it can. A standard signal already pending in
    ///     the same pending set is not added again; a real-time one is. The
    ///     thread it is deliverable to, if any, owes that return at once, and
    ///     makes no other call before it.
    ///
    /// Under Linux a pending signal counts against the receiving process's
    /// `RLIMIT_SIGPENDING` (`ProcessLaunch.withPendingSignalLimit`), which
    /// bounds the signals queued for its real user in all that user's
    /// processes. A signal sent by `kill` past the limit is pending all the
    /// same if it is a standard one; a real-time one is lost if an instance of
    /// it is pending in its set already, and is otherwise pending without the
    /// information it was sent with, counting against nothing, until an
    /// instance sent within the limit replaces it.
    ///
    /// Before any of that, under Darwin's numbering an ignored signal other
    /// than SIGCONT is discarded, whatever any mask says; under Linux's, an
    /// ignored signal that every receiver blocks stays pending until one can
    /// take it (`Signal.blockedIgnoredSignalStaysPendingUnder`, and see
    /// `onReturnToUser`). A stop signal that is not discarded discards any
    /// pending SIGCONT, and SIGCONT discards every pending stop signal, on
    /// every thread and on the process.
    ///
    /// For an ignored signal, whether some thread "could receive" it is decided
    /// by a mask: for one sent to a thread, that thread's; for one sent to the
    /// process, any thread's under Darwin's numbering, and the leader's alone
    /// under Linux's, which leaves one the leader blocks pending on the
    /// process until another thread takes it and discards it.
    ///
    /// Refuses a signal sent to the process that only
    /// a thread other than the leader could receive, where it is caught, or,
    /// under Linux's numbering, ignored; under Linux's numbering, a caught one
    /// sent while the leader is not running (it is asleep in a call, or
    /// `UnixScheduling.runningOn` answers `None`) and already has a signal to
    /// take, where another
    /// thread does not block it and it is not a standard signal already
    /// pending on the process, which Linux would wake that thread for too; and, under
    /// Darwin's numbering, a standard signal it would leave pending on the
    /// process while an instance is pending on the leader alone, or the other
    /// way round, which Darwin holds as one instance where this library holds
    /// two.
    ///
    /// Signal number 0 sends nothing, and a number that is neither 0 nor a
    /// signal is `EINVAL`. A positive `pid` that names no process on the
    /// machine, and under Linux no thread either, is `ESRCH`: under Linux
    /// whatever the number, and under Darwin once the number is 0 or a signal.
    /// A process that has ended is gone, as if its parent had reaped it.
    /// Each errno is `KillAnswer.Failed`, with the system unchanged
    /// (`ProcessFate.Continues`).
    ///
    /// Every other target but the calling process is refused: zero or a
    /// negative `pid` (a process group, or every process the caller may
    /// signal); process ID 1, which every real machine has and this library's
    /// machine never holds; another process on the machine, or under Linux one
    /// of its threads; and under Linux one of the calling process's own
    /// threads other than its leader, which Linux would prefer to take the
    /// signal.
    let kill<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (pid : int32)
        (signo : int32)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : ProcessFate<KillAnswer, 'Thread, 'Handler, 'Address>
        =
        tryKill caller pid signo system
        |> Refusal.orRaise "UnixSignal.kill" KillRefusal.kind KillRefusal.describe

    /// The signals the C library keeps for its own threads and screens out of
    /// the signal calls it wraps, before the kernel sees them: Linux's 32 and
    /// 33, the first two real-time signals, which glibc uses as SIGCANCEL and
    /// SIGSETXID. Darwin's C library keeps none.
    let private reservedByCLibrary (numbering : SignalNumbering) (signal : Signal) : bool =
        match numbering, signal with
        | SignalNumbering.Linux, Signal.RealTime 0
        | SignalNumbering.Linux, Signal.RealTime 1 -> true
        | _, _ -> false

    /// How the call `interruption` describes ends, under `flavour`, as its
    /// thread returns to user mode running the handlers of `frames`, innermost
    /// first, or none.
    let private endOfInterrupted<'Thread, 'Handler>
        (flavour : SimulatedUnixFlavour)
        (interruption : Interruption)
        (frames : HandlerFrame<'Thread, 'Handler> list)
        : Result<InterruptedCall, ReturnToUserRefusal>
        =
        // Measured on Linux 6.18.5 and Darwin 27.0.0
        // (`docs/probes/disposition-before-return`, the held rows): with the
        // disposition changed after the signal woke the sleeper and before it
        // ran, the handler it then ran decided the call by its own SA_RESTART,
        // and with none run the call ended as `withoutHandler` says. By
        // Linux's source the call's own code only notes that a signal is
        // pending, and the disposition is read as the thread returns, so the
        // same holds of a change made between the call's answer and its
        // return. By XNU's, Darwin's `_sleep` reads SA_RESTART as the woken
        // thread runs, before the return delivers the signal, and the probe
        // cannot tell those apart; so under Darwin a return that would end the
        // call otherwise than the return made as it was interrupted is refused.
        let atReturn =
            match frames with
            | [] ->
                match interruption.Unhandled with
                | UnhandledInterruption.Ends ending -> Ok ending
                | UnhandledInterruption.RestartsWithRemainingTime ->
                    Error (ReturnToUserRefusal.RestartWithRemainingTime interruption.Signal)
                | UnhandledInterruption.Unmeasured ->
                    Error (ReturnToUserRefusal.UnmeasuredWithoutHandler interruption.Signal)
            | _ :: _ ->
                SyscallInterruption.byHandlers interruption.Rule frames
                |> Result.mapError ReturnToUserRefusal.MixedRestartFlags

        match flavour, atReturn with
        | SimulatedUnixFlavour.Linux, _
        | SimulatedUnixFlavour.Darwin, Error _ -> atReturn
        | SimulatedUnixFlavour.Darwin, Ok ending when interruption.AtInterruption = Some ending -> atReturn
        | SimulatedUnixFlavour.Darwin, Ok _ ->
            Error (ReturnToUserRefusal.ChangedSinceInterruption (interruption.Signal, SimulatedUnixFlavour.Darwin))

    /// `tryOnReturnToUser` once `Entry` has admitted its caller.
    let private tryOnReturnToUserIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<
              ViewFate<ReturnToUserOutcome<'Thread, 'Handler, 'Address>, ProcessView<'Thread, 'Handler, 'Address>>,
              ReturnToUserRefusal
           >
        =
        match
            SignalState.onReturnToUser
                (UnixSystemState.signalNumbering system)
                system.Process.CoreDumps
                system.Leader
                (threadsOf system)
                thread
                system.Process.Signals
        with
        | Error refusal -> Error (ReturnToUserRefusal.Receiver refusal)
        | Ok (delivery, signals) ->

        let after = UnixSystemState.withSignals signals system |> OwedReturns.settle thread

        let interrupted =
            match UnixThreadTable.owedBy thread system.Threads with
            | Some (OwedReturn.Interrupted interruption) -> Some interruption
            | Some OwedReturn.SignalDue
            | None -> None

        let flavour = SimulatedUnixPlatform.flavour system.Machine.UnixPlatform

        // The thread owes the rest of its return where a signal is still
        // deliverable to it, which only a walk that stopped at a default
        // leaves. A leader's frames add to its mask, so may come to block a
        // signal pending on the process that another thread does not, which
        // that thread then takes, under Linux.
        let owing (view : ProcessView<'Thread, 'Handler, 'Address>) : ProcessView<'Thread, 'Handler, 'Address> =
            let view = OwedReturns.markIfDue thread view

            if thread = view.Leader then
                (view, Map.keys (UnixThreadTable.byName view.Threads))
                ||> Seq.fold (fun view other -> OwedReturns.markIfDue other view)
            else
                view

        // A walk that pushed no frame took every signal it could reach, so
        // only the mask a `sigsuspend` replaced, restored as the return runs
        // no handler, can let another through.
        let resumes
            (ending : InterruptedCall option)
            : Result<
                  ViewFate<ReturnToUserOutcome<'Thread, 'Handler, 'Address>, ProcessView<'Thread, 'Handler, 'Address>>,
                  ReturnToUserRefusal
               >
            =
            match OwedReturns.deliverable thread after with
            | ValueSome signal -> Error (ReturnToUserRefusal.RestoredMaskLetsThrough signal)
            | ValueNone -> Ok (ViewFate.Continues (ReturnToUserOutcome.Resumes ending, owing after))

        match delivery, interrupted with
        | None, None -> resumes None
        | None, Some interruption ->
            endOfInterrupted<'Thread, 'Handler> flavour interruption []
            |> Result.bind (fun ending -> resumes (Some ending))
        | Some (SignalDelivery.RunHandlers frames), None ->
            Ok (ViewFate.Continues (ReturnToUserOutcome.RunHandlers (frames, None), owing after))
        | Some (SignalDelivery.RunHandlers frames), Some interruption ->
            endOfInterrupted flavour interruption frames
            |> Result.map (fun ending ->
                ViewFate.Continues (ReturnToUserOutcome.RunHandlers (frames, Some ending), owing after)
            )
        | Some (SignalDelivery.DefaultStop signal), Some _
        | Some (SignalDelivery.DefaultContinue signal), Some _ -> Error (ReturnToUserRefusal.DefaultAction signal)
        | Some (SignalDelivery.DefaultStop signal), None ->
            Ok (ViewFate.Continues (ReturnToUserOutcome.ProcessStopped signal, owing after))
        | Some (SignalDelivery.DefaultContinue signal), None ->
            Ok (
                ViewFate.Continues (ReturnToUserOutcome.ContinueDiscarded signal, OwedReturns.returnGoesOn thread after)
            )
        // Measured (`docs/probes/disposition-before-return`, the held `dfl`
        // rows): a signal whose default terminates ends the process however
        // the call was interrupted.
        | Some (SignalDelivery.DefaultTerminate (signal, coreDumped)), _ ->
            match UnixThreadLifecycle.tryEndProcess (ProcessTermination.Signaled (signal, coreDumped)) after with
            | Ok (ended, dead) -> Ok (ViewFate.ProcessEnded (ended, dead))
            | Error refusal -> Error (ReturnToUserRefusal.ProcessEnd refusal)

    /// `onReturnToUser`, with a refusal answered as the `Error` rather than raised.
    let internal tryOnReturnToUser<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<
              ProcessFate<ReturnToUserOutcome<'Thread, 'Handler, 'Address>, 'Thread, 'Handler, 'Address>,
              ReturnToUserRefusal
           >
        =
        Entry.call
            "UnixSignal.onReturnToUser"
            CallerRequirement.Returning
            caller
            (Shape.result Shape.fate)
            (tryOnReturnToUserIn (Caller.thread caller))
            system

    /// The return to user mode of the thread that `caller` names: which pending
    /// signals the thread takes, and what each does. The thread takes its own
    /// signals, and, if it is the process's leader, the process's too. Under
    /// Linux, a thread other than the leader also takes a signal pending on the
    /// process if the leader blocks the signal, this thread does not block it,
    /// and the signal's default action terminates or stops the process.
    ///
    /// When to call it: the thread must make this return before its next call
    /// whenever `owesReturn` answers `true`, which is after a call that a signal
    /// interrupted (an `Interrupted` answer), from the moment a signal is
    /// deliverable to it, whichever thread's call made it so, and while a
    /// return it began is not over. Until it returns, every
    /// call the thread makes throws `InvalidOperationException`. A signal can
    /// become deliverable to a thread while the thread makes no call at all,
    /// when another thread's `kill` or `pthreadKill` sends it one, so calling
    /// this after each of the thread's own calls is not enough: the client
    /// asks `owesReturn` before the thread runs again, and calls this when it
    /// answers `true`. The client may also call this when nothing is owed, at
    /// any time the thread is not parked in a syscall, as a preempted thread
    /// returns to user mode. A thread that `UnixWait.wake` has woken is still
    /// parked until its call is finished. Such a call is still subject to the refusals
    /// below: under Linux, for example, a leader that owes nothing is refused
    /// when it blocks a caught process-directed signal that another thread
    /// does not. See "What every client
    /// does" in the README.
    ///
    /// Every case answers a system, which the client keeps even when the
    /// answer asks it to do nothing: the return can still have changed the
    /// state, for example by discarding an ignored signal (see below). A client
    /// that dropped that system would find the same signals to discard on
    /// every later return.
    ///
    /// The signals are walked in the order a thread takes them, skipping any
    /// that the thread's mask blocks, and what happens to each is its disposition
    /// *now*, not at generation:
    ///   * caught — a handler frame is pushed for it, and the walk goes on
    ///     under the mask the frame says, so that every caught signal the thread
    ///     can take gets a frame before any handler runs. Their handlers run
    ///     innermost first, the reverse of the order they were taken in.
    ///     Under `SA_RESETHAND` the disposition returns to the default as the
    ///     frame is pushed;
    ///   * ignored, whether by `SIG_IGN` or by a default of Ignore — it is
    ///     discarded silently, the walk continuing past it. Under Linux's
    ///     numbering an ignored signal that was blocked as it was generated
    ///     stayed pending (see `kill`), and this is what un-pends it: it
    ///     becomes receivable while still ignored and is dropped, or a handler
    ///     arrives first and it is delivered;
    ///   * the default, where that is to terminate or stop — surfaced as its
    ///     case for the client to act on, a termination with its core flag as
    ///     the process's `CoreDumps` decides.
    ///
    /// Within one pending set, Darwin takes the lowest-numbered signal first,
    /// and Linux takes SIGILL, SIGTRAP, SIGBUS, SIGFPE, SIGSEGV and SIGSYS
    /// first and then the lowest-numbered; several instances of one real-time
    /// signal come in the order they were generated. Linux takes every signal
    /// of the thread's own set before any of the process's; Darwin takes the two
    /// as one set.
    ///
    /// A pending signal whose default is to continue the process, at its
    /// default, surfaces as `ReturnToUserOutcome.ContinueDiscarded` if the thread
    /// does not block it, and stays pending if it does. Only one generated
    /// while it was blocked is pending at all (see `kill`). The thread's return
    /// is not over:
    /// the client asks again before the thread runs its own code, and that answer
    /// may take more signals.
    ///
    /// A thread returning from `sigsuspend` or `pause` (`SignalState.maskToRestore`
    /// is `Some`) takes its signals under the call's temporary mask, and gets
    /// the mask the call replaced back as it returns: the first frame pushed
    /// (the outermost) saves that mask rather than the temporary one, so the
    /// handler's `sigreturn` restores it, and a return that pushes no frame
    /// restores it at once, unless it answers
    /// `ReturnToUserOutcome.ContinueDiscarded`, after which the return goes on
    /// under the temporary mask when the client calls this again. Each frame
    /// after the first saves the mask the one before it set, as for any other
    /// return.
    ///
    /// Refuses, whichever thread is asked, while any signal pending on the
    /// process could be received by a thread other than the leader but not by
    /// the leader, unless, under Linux, its default terminates or stops the
    /// process; the refusal names the first such signal in
    /// `SignalState.pending`'s order. Refuses a stop or continue default
    /// reached after frames were pushed. A refusal changes nothing, a mask to
    /// restore included.
    ///
    /// A signal whose default terminates the process ends it here, and the
    /// answer is then the ended process, beside the system without it
    /// (`ProcessFate.ProcessEnded`), as `kill` answers one that kills at once:
    /// its descriptors are closed as `UnixThreadLifecycle.exitGroup` closes
    /// them, and the return is refused where that would be.
    /// `EndedProcess.termination` is `ProcessTermination.Signaled`
    /// with the signal and the core flag: a parent's `wait` reports the process
    /// as killed by the signal (`WIFSIGNALED`, `WTERMSIG`), with the core flag
    /// set iff a core was dumped; `128 + signo` is only how a shell renders
    /// that as an exit status. No handler runs, not even one whose frame was
    /// pushed for another signal at the same return.
    ///
    /// A thread asleep in a syscall is not in user mode, and returns to it only
    /// once the syscall has answered. A signal ends that sleep through the
    /// syscall's finishing call, which answers `Interrupted`, after which the
    /// thread returns to user mode here, and this return says how the call
    /// ends (`ReturnToUserOutcome.Resumes` and `ReturnToUserOutcome.RunHandlers`
    /// carry it), from the signals as they are now rather than as they were
    /// when the call was interrupted. When handlers run, their `SA_RESTART`
    /// decides, as `SyscallInterruption.ruleOf` says; when none does, because
    /// another thread has since ignored the signal or reset it to a default
    /// that discards it, the call restarts, but for Linux's `epoll_wait` and
    /// Darwin's `poll` and `kevent`, which fail with `EINTR`. A default that
    /// terminates the process ends it, as at any return.
    ///
    /// Refuses, for an interrupted call: a default that stops or continues the
    /// process; handlers that disagree about `SA_RESTART`, for a call it
    /// restarts; no handler for a Linux `poll` with a timeout, which Linux
    /// restarts with what is left of it, or for a call with a timeout under
    /// `epoll_wait` or `kevent`, or a Darwin `poll`, which is unmeasured;
    /// under Darwin, an end other than the one a return made as the call was
    /// interrupted would have given; and no handler for a `sigsuspend` or
    /// `pause`, where the mask the return gives back lets through a signal the
    /// call's temporary mask kept pending, which is unmeasured.
    ///
    /// Where the return stops the process with another signal still
    /// deliverable to the thread, the thread owes the rest of its return. And
    /// the frames a leader's return pushes may come to block a signal pending
    /// on the process that, under Linux, another thread then takes: that thread
    /// owes its return.
    ///
    /// Fails loudly if `caller` names no thread, or is asleep in a syscall, each of
    /// which is a bug in the client.
    let onReturnToUser<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : ProcessFate<ReturnToUserOutcome<'Thread, 'Handler, 'Address>, 'Thread, 'Handler, 'Address>
        =
        tryOnReturnToUser caller system
        |> Refusal.orRaise "UnixSignal.onReturnToUser" ReturnToUserRefusal.kind ReturnToUserRefusal.describe

    /// Whether the thread whose state is `state` owes a return to user mode:
    /// it carries the mark `Entry` refuses a call for
    /// (`UnixThreadTable.requireIssuer`), which no parked thread carries.
    let private owes<'Address> (state : UnixThreadState<'Address>) : bool = state.Owes.IsSome

    /// `owesReturn` once `Entry` has admitted the process.
    let private owesReturnIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (system : ProcessReading<'Thread, 'Handler, 'Address>)
        : bool
        =
        match UnixThreadTable.tryFind thread system.Threads with
        | Some state -> owes state
        | None -> false

    /// Whether the thread that `caller` names must make a return to user mode
    /// (`onReturnToUser`) before it makes another call. It answers `true`
    /// exactly when any call the thread made now would throw
    /// `InvalidOperationException` because of that owed return. The thread
    /// owes one after a call that a signal interrupted, from the moment a
    /// signal is deliverable to it, whichever thread's call made it so, and
    /// while a return it began is not over. Changes nothing.
    ///
    /// A client asks this before the thread runs more of its own code, and
    /// calls `onReturnToUser` when it answers `true`. Calling `onReturnToUser`
    /// after each of the thread's calls does not replace this check: another
    /// thread's `kill` or `pthreadKill` can make a signal deliverable to this
    /// thread between its calls (see "What every client does" in the
    /// README).
    ///
    /// Answers `false` for a thread asleep in a syscall, which owes nothing
    /// until its call has answered, and for a name by which the process has no
    /// thread.
    ///
    /// Throws `InvalidOperationException` if the system holds no process
    /// `Caller.processId caller`, which is a bug in the client.
    let owesReturn<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : bool
        =
        Entry.query "UnixSignal.owesReturn" (Caller.processId caller) (owesReturnIn (Caller.thread caller)) system

    /// `owingReturn` once `Entry` has admitted the process.
    let private owingReturnIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (system : ProcessReading<'Thread, 'Handler, 'Address>)
        : Set<'Thread>
        =
        (UnixThreadTable.byName system.Threads, Set.empty)
        ||> Map.foldBack (fun thread state owing -> if owes state then Set.add thread owing else owing)

    /// The threads of the process `pid` of which `owesReturn` answers `true`:
    /// every thread that must return to user mode before it makes another
    /// call. Asks the process once, however many threads it has, so a client
    /// that checks every thread before each instruction asks this rather than
    /// `owesReturn` of each. Changes nothing.
    ///
    /// Throws `InvalidOperationException` if the system holds no process
    /// `pid`, which is a bug in the client.
    let owingReturn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (pid : ProcessId)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Set<'Thread>
        =
        Entry.query "UnixSignal.owingReturn" pid owingReturnIn system

    /// `sigreturn` once `Entry` has admitted its caller.
    let private sigreturnIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (frame : HandlerFrameId)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : ProcessView<'Thread, 'Handler, 'Address>
        =
        UnixSystemState.withSignals (SignalState.sigreturn thread frame system.Process.Signals) system
        |> OwedReturns.markIfDue thread

    /// `sigreturn(2)`, made by `caller`: its thread's handler for the frame
    /// `frame` has returned, and the frame is popped, restoring the mask that
    /// was in force before it was pushed (`HandlerFrame.SavedMask`), whatever
    /// the handler did to the mask meanwhile. The client then asks
    /// `onReturnToUser` again, since signals the frame blocked may now be
    /// deliverable, and the thread owes that return if one is.
    ///
    /// Throws `ArgumentException` unless `frame` is the thread's innermost
    /// frame: handlers return innermost first, so anything else is a bug in the
    /// client.
    let sigreturn<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (frame : HandlerFrameId)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : UnixSystem<'Thread, 'Handler, 'Address>
        =
        Entry.call
            "UnixSignal.sigreturn"
            CallerRequirement.Running
            caller
            Shape.system
            (sigreturnIn (Caller.thread caller) frame)
            system

    /// `tryPthreadKill` once `Entry` has admitted its caller.
    let private tryPthreadKillIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (target : 'Thread)
        (signo : int32)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<ViewFate<KillAnswer, ProcessView<'Thread, 'Handler, 'Address>>, ThreadKillRefusal>
        =
        if not (UnixThreadTable.contains target system.Threads) then
            raise (
                Refusal.exceptionOf
                    "UnixSignal.pthreadKill"
                    (RefusalKind.Contradictory "target")
                    $"thread %O{target} is not one of the process's threads (this is a bug in the client)."
            )

        let numbering = UnixSystemState.signalNumbering system

        // Measured by `docs/plans/2026-08-23-posix-kernel-extraction/raise-sweep.c`
        // on Linux 6.18.5 (glibc 2.41) and Darwin 27.0.0, from -1 to two past the
        // highest signal and at 65, 66, 128, 1000, INT_MIN and INT_MAX, through
        // `raise` and through `pthread_kill(pthread_self())`, which agreed on
        // every row: 0 sends nothing; every signal but Linux's 32 and 33 is sent;
        // every other number is EINVAL. glibc refuses 32 and 33 before the
        // kernel sees them: `kill(2)` sends both (`kill-arguments.c`).
        if ProcessSignal.isInit system then
            Error ThreadKillRefusal.InitProcess
        elif signo = 0 then
            Ok (ViewFate.Continues (KillAnswer.Completed KillOutcome.ProcessRuns, system))
        else

        match Signal.ofRawSignoUnder numbering signo with
        | ValueNone -> Ok (ViewFate.Continues (KillAnswer.Failed UnixError.EINVAL, system))
        | ValueSome signal when reservedByCLibrary numbering signal ->
            Ok (ViewFate.Continues (KillAnswer.Failed UnixError.EINVAL, system))
        | ValueSome signal ->
            let entry =
                {
                    Signal = signal
                    Target = ValueSome target
                }

            match ProcessSignal.generate SignalSender.ThreadKill entry system with
            | Error refusal -> Error (ThreadKillRefusal.Receiver refusal)
            | Ok (SignalSent.EndRefused refusal) -> Error (ThreadKillRefusal.ProcessEnd refusal)
            | Ok SignalSent.QueueFull -> Ok (ViewFate.Continues (KillAnswer.Failed UnixError.EAGAIN, system))
            | Ok (SignalSent.Fate fate) -> Ok (completed fate)

    /// `pthreadKill`, with a refusal answered as the `Error` rather than raised.
    let internal tryPthreadKill<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (target : 'Thread)
        (signo : int32)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<ProcessFate<KillAnswer, 'Thread, 'Handler, 'Address>, ThreadKillRefusal>
        =
        Entry.call
            "UnixSignal.pthreadKill"
            CallerRequirement.Running
            caller
            (Shape.result Shape.fate)
            (tryPthreadKillIn target signo)
            system

    /// `pthread_kill(3)`, sent by `caller` to `target`, one of its process's
    /// own threads, with `signo` read under the process's own signal numbering.
    /// `raise(3)` is this, aimed at the calling thread.
    ///
    /// The signal is pending on `target` alone: no other thread takes it, even
    /// while `target` blocks it and another thread does not. See `kill` for what
    /// the signal then does: a caught one that `target` does not block is
    /// delivered as `target` next returns to user mode, which for `raise(3)` is
    /// before the call returns. A signal that kills the process ends it, as
    /// `kill` says.
    ///
    /// Signal number 0 sends nothing, and a number that is neither 0 nor a
    /// signal is `EINVAL`. So, under Linux's numbering, are 32 and 33, which
    /// the C library keeps for its own threads and will not send this way,
    /// though `kill(2)` sends them.
    ///
    /// Under Linux, past the receiving user's `RLIMIT_SIGPENDING` (see `kill`),
    /// a real-time signal is `EAGAIN`, and nothing is sent; a standard one is
    /// pending without the information it was sent with, counting against
    /// nothing.
    ///
    /// Throws `ArgumentException` if `target` is not one of the process's
    /// threads, which is a bug in the client.
    let pthreadKill<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (target : 'Thread)
        (signo : int32)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : ProcessFate<KillAnswer, 'Thread, 'Handler, 'Address>
        =
        tryPthreadKill caller target signo system
        |> Refusal.orRaise "UnixSignal.pthreadKill" ThreadKillRefusal.kind ThreadKillRefusal.describe

    /// `sigaction(2)` as the kernel answers it, with `signo` read under the
    /// process's own signal numbering. `newAction` is `None` to ask for the
    /// signal's disposition without changing it, and the answer is the
    /// disposition the signal had before the call.
    let private sigactionUnder<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (cLibrary : bool)
        (signo : int32)
        (newAction : SignalDisposition<'Handler> option)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : SigactionAnswer<'Handler> * ProcessView<'Thread, 'Handler, 'Address>
        =
        let numbering = UnixSystemState.signalNumbering system

        // Measured by `docs/plans/2026-08-23-posix-kernel-extraction/sigaction-sweep.c`
        // on Linux 6.18.5 (aarch64, glibc 2.41) and Darwin 27.0.0, from -1 to two
        // past the highest signal and at 65, 66, 128, 1000, INT_MIN and INT_MAX:
        // a query, a handler, SIG_IGN and SIG_DFL in turn, through the C library
        // and through the raw system call. Every number that is not a signal was
        // EINVAL for each. Linux reported SIGKILL and SIGSTOP as SIG_DFL and
        // refused to install anything for them; Darwin refused even to report
        // them, through either route. glibc refused 32 and 33 for every call,
        // the query included, where the raw `rt_sigaction` treated them as any
        // other signal.
        match Signal.ofRawSignoUnder numbering signo with
        | ValueNone -> SigactionAnswer.Failed UnixError.EINVAL, system
        | ValueSome signal when cLibrary && reservedByCLibrary numbering signal ->
            SigactionAnswer.Failed UnixError.EINVAL, system
        | ValueSome signal ->

        let onlyDefault = SignalState.kernelHoldsOnlyDefault signal

        match numbering, newAction with
        | SignalNumbering.Darwin, _ when onlyDefault -> SigactionAnswer.Failed UnixError.EINVAL, system
        | SignalNumbering.Linux, Some _ when onlyDefault -> SigactionAnswer.Failed UnixError.EINVAL, system
        | _, None -> SigactionAnswer.Completed (SignalState.disposition numbering signal system.Process.Signals), system
        | _, Some action ->
            let old = SignalState.disposition numbering signal system.Process.Signals

            SigactionAnswer.Completed old,
            UnixSystemState.withSignals
                (SignalState.setDisposition numbering signal action system.Process.Signals)
                system

    /// `sigaction(3)` as a program calls it, made by `caller` through its C
    /// library, which on Linux refuses glibc's own 32 and 33 before the kernel
    /// sees them: see `sigactionSyscall` for the rest of the answer.
    let sigaction<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (signo : int32)
        (newAction : SignalDisposition<'Handler> option)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : SigactionAnswer<'Handler> * UnixSystem<'Thread, 'Handler, 'Address>
        =
        Entry.call
            "UnixSignal.sigaction"
            CallerRequirement.Running
            caller
            Shape.withSystem
            (sigactionUnder true signo newAction)
            system

    /// `sigaction(2)`, made by `caller` as a system call rather than through
    /// the C library, with `signo` read under the process's own signal numbering:
    /// Linux's `rt_sigaction`, and on Darwin the same call `sigaction` makes.
    /// `newAction` is `None` to ask for the signal's disposition without
    /// changing it, and `Some action` to install `action`. Either way the
    /// answer is the disposition the signal had before the call, with the
    /// system as the call leaves it.
    ///
    /// Installing a disposition that ignores the signal discards every pending
    /// instance of it, on every thread and on the process: `SIG_IGN`, and
    /// `SIG_DFL` for a signal whose default is to discard it or to continue the
    /// process. A handler's mask is stored without SIGKILL and SIGSTOP, which
    /// nothing can block.
    ///
    /// A number that is not a signal is `EINVAL`, and so is installing
    /// anything for SIGKILL or SIGSTOP. Darwin refuses even to report those
    /// two, where Linux reports them as `SIG_DFL`.
    let sigactionSyscall<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (signo : int32)
        (newAction : SignalDisposition<'Handler> option)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : SigactionAnswer<'Handler> * UnixSystem<'Thread, 'Handler, 'Address>
        =
        Entry.call
            "UnixSignal.sigactionSyscall"
            CallerRequirement.Running
            caller
            Shape.withSystem
            (sigactionUnder false signo newAction)
            system

    /// `how` as the numbering's `<signal.h>` numbers it: `SIG_BLOCK`,
    /// `SIG_UNBLOCK` and `SIG_SETMASK` are 0, 1 and 2 on Linux and 1, 2 and 3
    /// on Darwin. Every other number names nothing.
    let private decodeHow (numbering : SignalNumbering) (how : int32) : SignalMaskChange voption =
        match numbering, how with
        | SignalNumbering.Linux, 0
        | SignalNumbering.Darwin, 1 -> ValueSome SignalMaskChange.Block
        | SignalNumbering.Linux, 1
        | SignalNumbering.Darwin, 2 -> ValueSome SignalMaskChange.Unblock
        | SignalNumbering.Linux, 2
        | SignalNumbering.Darwin, 3 -> ValueSome SignalMaskChange.SetMask
        | _, _ -> ValueNone

    /// Which threads a mask call changes.
    [<RequireQualifiedAccess>]
    type private MaskScope =
        /// The calling thread alone.
        | Caller
        /// Every thread of the process: Darwin's `sigprocmask`.
        | EveryThread

    /// The mask calls' common answer. `screened` are the signals the C
    /// library takes out of `set` before the kernel sees it.
    let private changeMaskUnder<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (scope : MaskScope)
        (screened : Set<Signal>)
        (thread : 'Thread)
        (how : int32)
        (set : SignalMask option)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : SignalMaskAnswer * ProcessView<'Thread, 'Handler, 'Address>
        =
        let numbering = UnixSystemState.signalNumbering system
        let signals = system.Process.Signals
        let old = SignalState.maskOf thread signals

        // Measured by `docs/plans/2026-08-23-posix-kernel-extraction/sigprocmask-ops.c`
        // on Linux 6.18.5 (glibc 2.41) and Darwin 27.0.0, through every route
        // each has: with a NULL set, every `how` (the three named, -1, every
        // small number, 100, INT_MAX and INT_MIN) answered the old mask and
        // changed nothing; with a set, every unnamed `how` was EINVAL, left the
        // mask as it was, and wrote nothing to `oldset`.
        match set with
        | None -> SignalMaskAnswer.Completed old, system
        | Some set ->

        match decodeHow numbering how with
        | ValueNone -> SignalMaskAnswer.Failed UnixError.EINVAL, system
        | ValueSome change ->
            let set = SignalMask.without screened set

            let targets =
                match scope with
                | MaskScope.Caller -> [ thread ]
                | MaskScope.EveryThread -> UnixThreadTable.byName system.Threads |> Map.keys |> List.ofSeq

            let signals =
                (signals, targets)
                ||> List.fold (fun signals target -> SignalState.changeMask numbering change set target signals)

            // Only the caller's own signals become deliverable: another
            // thread's mask changes only under Darwin's `sigprocmask`, which
            // refuses to unblock a signal pending for it.
            SignalMaskAnswer.Completed old, UnixSystemState.withSignals signals system |> OwedReturns.markIfDue thread

    /// The signals Linux's C library takes out of every set its mask calls are
    /// handed: its own 32 and 33. Darwin's takes none.
    let private screenedByCLibrary (numbering : SignalNumbering) : Set<Signal> =
        match numbering with
        | SignalNumbering.Linux -> Set.ofList [ Signal.RealTime 0 ; Signal.RealTime 1 ]
        | SignalNumbering.Darwin -> Set.empty

    /// `pthreadSigmask` once `Entry` has admitted its caller.
    let private pthreadSigmaskIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (how : int32)
        (set : SignalMask option)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : SignalMaskAnswer * ProcessView<'Thread, 'Handler, 'Address>
        =
        // Measured by `sigprocmask-ops.c`: blocking every bit through glibc left
        // 0xfffffffe7ffbfeff (without 9, 19, 32 and 33), and through Darwin's
        // C library 0xfffefeff (without 9 and 17, with bit 31). Through glibc,
        // a SIG_SETMASK naming neither 32 nor 33 cleared both where the raw call
        // had set them, and a SIG_UNBLOCK naming only them left both set.
        let numbering = UnixSystemState.signalNumbering system
        changeMaskUnder MaskScope.Caller (screenedByCLibrary numbering) thread how set system

    /// `pthread_sigmask(3)`, called by `caller`: change its thread's own signal mask as
    /// `how` says, with `how` read under the process's own signal numbering
    /// (`SIG_BLOCK`, `SIG_UNBLOCK` and `SIG_SETMASK` are 0, 1 and 2 on Linux,
    /// and 1, 2 and 3 on Darwin). `set` is `None` for a NULL set, which asks for
    /// the mask and changes nothing, whatever `how` is. The answer is the mask
    /// before the call, with the system as the call leaves it; a failure's
    /// errno is what `pthread_sigmask` returns (`SignalMaskAnswer.Failed`).
    ///
    /// A set's SIGKILL and SIGSTOP are dropped silently, and on Linux so are
    /// the C library's own 32 and 33, before the kernel sees the set: blocking
    /// either does nothing, and `SIG_SETMASK` clears both from the mask, though
    /// the raw call can set them (`rtSigprocmask`). Every other bit is kept,
    /// Darwin's bit 31 included, which names no signal (see `SignalMask`).
    ///
    /// Unblocking can make a pending signal deliverable: to the thread as it
    /// returns from this call (`onReturnToUser`), which for several at once
    /// pushes a frame for each before any handler runs, and which the thread
    /// then owes.
    ///
    /// Darwin's raw `__pthread_sigmask` system call answered exactly as this on
    /// every row measured, so this serves it too.
    ///
    /// An unnamed `how` with a set is `EINVAL`, and changes nothing.
    ///
    /// Throws `InvalidOperationException` if `caller` names no thread, or is
    /// asleep in a syscall, and `ArgumentException` on a set made under another
    /// numbering, each of which is a bug in the client.
    let pthreadSigmask<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (how : int32)
        (set : SignalMask option)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : SignalMaskAnswer * UnixSystem<'Thread, 'Handler, 'Address>
        =
        Entry.call
            "UnixSignal.pthreadSigmask"
            CallerRequirement.Running
            caller
            Shape.withSystem
            (pthreadSigmaskIn (Caller.thread caller) how set)
            system

    /// The first thread of `before` other than `caller`, with the first signal
    /// pending where it would take it, that its mask in `before` blocks and
    /// its mask in `after` does not.
    let private unblockedForAnother<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : 'Thread)
        (before : ProcessView<'Thread, 'Handler, 'Address>)
        (after : ProcessView<'Thread, 'Handler, 'Address>)
        : ('Thread * Signal) option
        =
        let was = before.Process.Signals
        let now = after.Process.Signals

        UnixThreadTable.byName before.Threads
        |> Map.keys
        |> Seq.filter (fun other -> other <> caller)
        |> Seq.tryPick (fun other ->
            let blockedBefore = SignalState.maskOf other was
            let blockedAfter = SignalState.maskOf other now

            SignalState.pendingFor (UnixSystemState.signalNumbering before) before.Leader other was
            |> List.tryFind (fun entry ->
                SignalMask.contains entry.Signal blockedBefore
                && not (SignalMask.contains entry.Signal blockedAfter)
            )
            |> Option.map (fun entry -> other, entry.Signal)
        )

    /// `trySigprocmask` once `Entry` has admitted its caller.
    let private trySigprocmaskIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (how : int32)
        (set : SignalMask option)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<SignalMaskAnswer * ProcessView<'Thread, 'Handler, 'Address>, SigprocmaskRefusal<'Thread>>
        =
        let numbering = UnixSystemState.signalNumbering system

        match numbering with
        | SignalNumbering.Linux ->
            changeMaskUnder MaskScope.Caller (screenedByCLibrary numbering) thread how set system
            |> Ok
        | SignalNumbering.Darwin ->

        match changeMaskUnder MaskScope.EveryThread (screenedByCLibrary numbering) thread how set system with
        | SignalMaskAnswer.Failed _, _ as failed -> Ok failed
        | SignalMaskAnswer.Completed old, after ->
            // Measured by `docs/plans/2026-08-23-posix-kernel-extraction/unblock-wakes-sleeper.c`
            // on Darwin 27.0.0: a second thread's sigprocmask unblocked a signal
            // pending on a thread asleep in each of poll, kevent, read and write
            // of a pipe or a TCP socket, accept, flock, sigsuspend, pause and
            // nanosleep, and the sleeper slept on until its own condition ended
            // the call 500 ms later, whether the signal was caught or a TERM at
            // its default. Then read, write, accept and flock answered EINTR or
            // restarted, and sigsuspend and pause EINTR, each taking the signal;
            // poll, kevent and nanosleep answered as they would have, and took
            // it only if another thread had sent it, never one the sleeper had
            // sent itself before it slept. A thread running user code, with a
            // system call every 100 us, never took it at all.
            match unblockedForAnother thread system after with
            | Some (other, signal) -> Error (SigprocmaskRefusal.DarwinUnblockedForAnotherThread (other, signal))
            | None -> Ok (SignalMaskAnswer.Completed old, after)

    /// `sigprocmask`, with a refusal answered as the `Error` rather than raised.
    let internal trySigprocmask<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (how : int32)
        (set : SignalMask option)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<SignalMaskAnswer * UnixSystem<'Thread, 'Handler, 'Address>, SigprocmaskRefusal<'Thread>>
        =
        Entry.call
            "UnixSignal.sigprocmask"
            CallerRequirement.Running
            caller
            (Shape.result Shape.withSystem)
            (trySigprocmaskIn (Caller.thread caller) how set)
            system

    /// `sigprocmask(2)`, called by `caller`: on Linux exactly `pthreadSigmask`.
    ///
    /// On Darwin it changes **every** thread's mask, each as `how` says, and
    /// answers the calling thread's mask before the call: measured by
    /// `docs/plans/2026-08-23-posix-kernel-extraction/sigprocmask-ops.c` on
    /// Darwin 27.0.0, with the main thread blocking SIGHUP and a second thread
    /// SIGINT, the main thread's `SIG_BLOCK` of SIGTERM left the second
    /// blocking SIGINT and SIGTERM, its `SIG_UNBLOCK` of both left both
    /// threads blocking nothing, and its `SIG_SETMASK` of SIGTERM left both
    /// blocking SIGTERM alone; Darwin's raw `sigprocmask` system call did the
    /// same. Linux's changed the caller's alone, as `pthread_sigmask` did on
    /// both.
    ///
    /// Refuses, on Darwin, a call that would unblock a pending signal for a
    /// thread other than the caller, changing nothing.
    /// The caller's own pending signals it unblocks are deliverable to it as it
    /// returns from the call, as `pthreadSigmask` describes.
    ///
    /// Everything else is as `pthreadSigmask` answers.
    let sigprocmask<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (how : int32)
        (set : SignalMask option)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : SignalMaskAnswer * UnixSystem<'Thread, 'Handler, 'Address>
        =
        trySigprocmask caller how set system
        |> Refusal.orRaise "UnixSignal.sigprocmask" SigprocmaskRefusal.kind SigprocmaskRefusal.describe

    /// `rtSigprocmask` once `Entry` has admitted its caller.
    let private rtSigprocmaskIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (how : int32)
        (set : SignalMask option)
        (sigsetSize : uint64)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<SignalMaskAnswer * ProcessView<'Thread, 'Handler, 'Address>, RtSigprocmaskRefusal>
        =
        match UnixSystemState.signalNumbering system with
        | SignalNumbering.Darwin -> Error (RtSigprocmaskRefusal.NoSuchCall SimulatedUnixFlavour.Darwin)
        | SignalNumbering.Linux ->

        // Measured by `sigprocmask-ops.c` on Linux 6.18.5: every size from 0
        // to 16 but 8, and 128 (glibc's sizeof(sigset_t)), was EINVAL with a
        // set, with a NULL set, and with a NULL set and an unnamed `how`, and
        // wrote nothing to `oldset`. Blocking every bit left 0xfffffffffffbfeff.
        if sigsetSize <> 8UL then
            Ok (SignalMaskAnswer.Failed UnixError.EINVAL, system)
        else
            Ok (changeMaskUnder MaskScope.Caller Set.empty thread how set system)

    /// `rtSigprocmask`, with a refusal answered as the `Error` rather than
    /// raised.
    let internal tryRtSigprocmask<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (how : int32)
        (set : SignalMask option)
        (sigsetSize : uint64)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<SignalMaskAnswer * UnixSystem<'Thread, 'Handler, 'Address>, RtSigprocmaskRefusal>
        =
        Entry.call
            "UnixSignal.rtSigprocmask"
            CallerRequirement.Running
            caller
            (Shape.result Shape.withSystem)
            (rtSigprocmaskIn (Caller.thread caller) how set sigsetSize)
            system

    /// Linux's `rt_sigprocmask(2)`, made as a system call rather than through
    /// the C library, by `caller`: as `pthreadSigmask`, except that it takes
    /// `sigsetSize`, the size the caller says its sets are, and screens out
    /// only SIGKILL and SIGSTOP, so it can block the C library's own 32 and 33.
    ///
    /// A `sigsetSize` other than 8 is `EINVAL`, before anything else is
    /// looked at, a NULL set included.
    ///
    /// Throws `PlatformNotSupportedException` on a Darwin process, which has no
    /// such system call: its raw `sigprocmask` and `__pthread_sigmask` answered
    /// exactly as the C library's calls on every row measured, so `sigprocmask`
    /// and `pthreadSigmask` serve them.
    let rtSigprocmask<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (how : int32)
        (set : SignalMask option)
        (sigsetSize : uint64)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : SignalMaskAnswer * UnixSystem<'Thread, 'Handler, 'Address>
        =
        tryRtSigprocmask caller how set sigsetSize system
        |> Refusal.orRaise "UnixSignal.rtSigprocmask" RtSigprocmaskRefusal.kind RtSigprocmaskRefusal.describe

    /// `sigpending` once `Entry` has admitted its caller.
    let private sigpendingIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : SignalMask
        =
        SignalState.pendingBlocked (UnixSystemState.signalNumbering system) system.Leader thread system.Process.Signals

    /// `sigpending(2)`, called by `caller`: the signals pending that its thread
    /// sees and that its mask blocks (see `SignalState.pendingBlocked`).
    ///
    /// Fails loudly if `caller` names no thread, which is a bug in the client.
    let sigpending<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : SignalMask
        =
        Entry.call
            "UnixSignal.sigpending"
            CallerRequirement.Running
            caller
            Shape.answer
            (sigpendingIn (Caller.thread caller))
            system

    /// `sigsuspend` with `temporary`, made by `thread`.
    let private suspendWith<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (temporary : SignalState<'Thread, 'Handler> -> SignalMask)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<SigsuspendOutcome * ProcessView<'Thread, 'Handler, 'Address>, SigsuspendRefusal>
        =
        let signals =
            SignalState.suspend
                (UnixSystemState.signalNumbering system)
                thread
                (temporary system.Process.Signals)
                system.Process.Signals

        // A signal the temporary mask lets through ends the call as it is made,
        // without a sleep (the probe's "pending" and "two" rows answered within
        // 50 ms), as a `poll` with something to report answers at once.
        match SyscallInterruption.suspension thread (ProcessReading.ofView system) signals with
        | Error refusal -> Error refusal
        | Ok (SyscallInterruption.Suspension.Ends (delivery, signals)) ->
            let interruption =
                SyscallInterruption.interruptionOf
                    (SimulatedUnixPlatform.flavour system.Machine.UnixPlatform)
                    (ParkedSyscall.SigSuspend : ParkedSyscall<'Address>)
                    delivery

            Ok (
                SigsuspendOutcome.Interrupted,
                UnixSystemState.withSignals signals system
                |> OwedReturns.interrupt thread interruption
            )
        | Ok (SyscallInterruption.Suspension.Sleeps signals) ->
            Ok (
                SigsuspendOutcome.WouldBlock (WakeCondition.ofPark (ParkedSyscall.SigSuspend : ParkedSyscall<'Address>)),
                Parking.parkWaiting thread ParkedSyscall.SigSuspend (UnixSystemState.withSignals signals system)
            )

    /// `trySigsuspend` once `Entry` has admitted its caller.
    let private trySigsuspendIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (mask : SignalMask)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<SigsuspendOutcome * ProcessView<'Thread, 'Handler, 'Address>, SigsuspendRefusal>
        =
        suspendWith thread (fun _ -> mask) system

    /// `sigsuspend`, with a refusal answered as the `Error` rather than raised.
    let internal trySigsuspend<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (mask : SignalMask)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<SigsuspendOutcome * UnixSystem<'Thread, 'Handler, 'Address>, SigsuspendRefusal>
        =
        Entry.call
            "UnixSignal.sigsuspend"
            CallerRequirement.Running
            caller
            (Shape.result Shape.withSystem)
            (trySigsuspendIn (Caller.thread caller) mask)
            system

    /// `sigsuspend(2)`, called by `caller`: replace its thread's mask with `mask`
    /// until a signal it takes under that mask ends the call, and give it back
    /// the mask it had as it returns.
    ///
    /// `mask` is stored as a kernel stores any mask: without SIGKILL and
    /// SIGSTOP, which are dropped silently, and with every other bit, Linux's
    /// 32 and 33 included, which the C library does not screen out of this
    /// call as it does out of `pthreadSigmask`. Only the caller's mask changes, on
    /// both flavours.
    ///
    /// A signal ends the call (`SigsuspendOutcome.Interrupted`) once the thread
    /// would run a handler as it returned to user mode: at once if a signal
    /// `mask` lets through is already pending, and otherwise from the sleep it
    /// parks in (`WouldBlock`, finished by `finishSigsuspend`). The return to
    /// user mode then runs every handler due, and the call fails with `EINTR`
    /// whatever `SA_RESTART` says; the outermost frame saves the mask from
    /// before the call, so that its `sigreturn` restores it (see
    /// `onReturnToUser`). A signal at its default that terminates the process
    /// ends the call the same way, and the return to user mode then terminates
    /// the process.
    ///
    /// An ignored signal ends nothing, and nor does a SIGCONT at its default.
    /// One sent during the call that `mask` lets through is discarded as it is
    /// sent. Under Linux, one pending as the call is made, which `mask`
    /// unblocks, is discarded then, and the call sleeps on, as Linux's does
    /// after a stop and continue.
    ///
    /// Refuses: a signal whose default stops the
    /// process, which the thread would take; under Darwin, a SIGCONT the thread
    /// could take, ignored or at its default; and whatever `onReturnToUser`
    /// refuses. A refusal changes nothing.
    ///
    /// Measured by `docs/plans/2026-08-23-posix-kernel-extraction/sigsuspend-mask.c`
    /// on Linux 6.18.5 (glibc 2.41) and Darwin 27.0.0.
    ///
    /// Throws `InvalidOperationException` if `caller` names no thread, is
    /// asleep in a syscall, or has a mask to restore from an earlier call (it
    /// has not returned to user mode since), and `ArgumentException` on a mask
    /// made under another numbering, each of which is a bug in the client.
    let sigsuspend<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (mask : SignalMask)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : SigsuspendOutcome * UnixSystem<'Thread, 'Handler, 'Address>
        =
        trySigsuspend caller mask system
        |> Refusal.orRaise "UnixSignal.sigsuspend" SigsuspendRefusal.kind SigsuspendRefusal.describe

    /// `tryPause` once `Entry` has admitted its caller.
    let private tryPauseIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<SigsuspendOutcome * ProcessView<'Thread, 'Handler, 'Address>, SigsuspendRefusal>
        =
        suspendWith thread (SignalState.maskOf thread) system

    /// `pause`, with a refusal answered as the `Error` rather than raised.
    let internal tryPause<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<SigsuspendOutcome * UnixSystem<'Thread, 'Handler, 'Address>, SigsuspendRefusal>
        =
        Entry.call
            "UnixSignal.pause"
            CallerRequirement.Running
            caller
            (Shape.result Shape.withSystem)
            (tryPauseIn (Caller.thread caller))
            system

    /// `pause(2)`, called by `caller`: `sigsuspend` with the mask it already has,
    /// which is how Darwin's C library makes it.
    ///
    /// Linux's `pause` is a system call of its own that saves no mask, and
    /// answers the same, since nothing but the thread itself changes its mask on
    /// Linux. Darwin's restores the mask it was called with, undoing what a
    /// `sigprocmask` from another thread changed meanwhile, as `sigsuspend`
    /// does: measured by `sigsuspend-mask.c`'s "pause-spread" rows.
    let pause<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : SigsuspendOutcome * UnixSystem<'Thread, 'Handler, 'Address>
        =
        tryPause caller system
        |> Refusal.orRaise "UnixSignal.pause" SigsuspendRefusal.kind SigsuspendRefusal.describe

    /// `tryRtSigsuspend` once `Entry` has admitted its caller.
    let private tryRtSigsuspendIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (mask : SignalMask)
        (sigsetSize : uint64)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<SigsuspendOutcome * ProcessView<'Thread, 'Handler, 'Address>, RtSigsuspendRefusal>
        =
        match UnixSystemState.signalNumbering system with
        | SignalNumbering.Darwin -> Error (RtSigsuspendRefusal.NoSuchCall SimulatedUnixFlavour.Darwin)
        | SignalNumbering.Linux ->

        if sigsetSize <> 8UL then
            Ok (SigsuspendOutcome.Failed UnixError.EINVAL, system)
        else
            trySigsuspendIn thread mask system
            |> Result.mapError RtSigsuspendRefusal.Sigsuspend

    /// `rtSigsuspend`, with a refusal answered as the `Error` rather than raised.
    let internal tryRtSigsuspend<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (mask : SignalMask)
        (sigsetSize : uint64)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<SigsuspendOutcome * UnixSystem<'Thread, 'Handler, 'Address>, RtSigsuspendRefusal>
        =
        Entry.call
            "UnixSignal.rtSigsuspend"
            CallerRequirement.Running
            caller
            (Shape.result Shape.withSystem)
            (tryRtSigsuspendIn (Caller.thread caller) mask sigsetSize)
            system

    /// Linux's `rt_sigsuspend(2)`, made as a system call rather than through
    /// the C library, by `caller`: as `sigsuspend`, except that it takes
    /// `sigsetSize`, the size the caller says its set is.
    ///
    /// A `sigsetSize` other than 8 is `EINVAL`, before anything else is looked
    /// at, and changes nothing: measured by `sigsuspend-mask.c` with every size
    /// from 0 to 16 but 8, and 128.
    ///
    /// Throws `PlatformNotSupportedException` on a Darwin process, which has no
    /// such system call.
    let rtSigsuspend<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (mask : SignalMask)
        (sigsetSize : uint64)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : SigsuspendOutcome * UnixSystem<'Thread, 'Handler, 'Address>
        =
        tryRtSigsuspend caller mask sigsetSize system
        |> Refusal.orRaise "UnixSignal.rtSigsuspend" RtSigsuspendRefusal.kind RtSigsuspendRefusal.describe

    /// `tryFinishSigsuspend` once `Entry` has admitted its caller.
    let internal tryFinishSigsuspendIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<SigsuspendOutcome * ProcessView<'Thread, 'Handler, 'Address>, SigsuspendRefusal>
        =
        UnixThreadTable.expectParked
            "UnixSignal.finishSigsuspend"
            (fun parked ->
                match parked with
                | ParkedSyscall.SigSuspend -> Some ()
                | _ -> None
            )
            thread
            system.Threads

        match SyscallInterruption.suspension thread (ProcessReading.ofView system) system.Process.Signals with
        | Error refusal -> Error refusal
        | Ok (SyscallInterruption.Suspension.Ends (delivery, signals)) ->
            let interruption =
                SyscallInterruption.interruptionOf
                    (SimulatedUnixPlatform.flavour system.Machine.UnixPlatform)
                    (ParkedSyscall.SigSuspend : ParkedSyscall<'Address>)
                    delivery

            Ok (
                SigsuspendOutcome.Interrupted,
                UnixSystemState.withSignals signals (UnixParkState.unpark thread system)
                |> OwedReturns.interrupt thread interruption
            )
        | Ok (SyscallInterruption.Suspension.Sleeps signals) ->
            Ok (
                SigsuspendOutcome.WouldBlock (WakeCondition.ofPark (ParkedSyscall.SigSuspend : ParkedSyscall<'Address>)),
                Parking.parkWaiting thread ParkedSyscall.SigSuspend (UnixSystemState.withSignals signals system)
            )

    /// `finishSigsuspend`, with a refusal answered as the `Error` rather than raised.
    let internal tryFinishSigsuspend<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<SigsuspendOutcome * UnixSystem<'Thread, 'Handler, 'Address>, SigsuspendRefusal>
        =
        Entry.call
            "UnixSignal.finishSigsuspend"
            CallerRequirement.Woken
            caller
            (Shape.result Shape.withSystem)
            (tryFinishSigsuspendIn (Caller.thread caller))
            system

    /// Finish the `sigsuspend(2)` or `pause(2)` `caller` is parked in, once
    /// `UnixWait.wake` has woken it: `Interrupted` if a signal it takes under
    /// the temporary mask ends the call, as `sigsuspend` describes; and
    /// otherwise it parks again, as the call it was woken from, since what
    /// woke it has gone. Under Linux a SIGCONT at its default that woke it is
    /// discarded first.
    ///
    /// Until the thread returns to user mode its mask is the temporary one, with
    /// the mask to restore beside it: the client asks
    /// `UnixSignal.onReturnToUser` before anything else runs on the thread.
    ///
    /// Refuses as `sigsuspend` does, changing nothing. Fails loudly if `caller` is
    /// not parked in one of these calls, or has not been woken from it.
    let finishSigsuspend<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : SigsuspendOutcome * UnixSystem<'Thread, 'Handler, 'Address>
        =
        tryFinishSigsuspend caller system
        |> Refusal.orRaise "UnixSignal.finishSigsuspend" SigsuspendRefusal.kind SigsuspendRefusal.describe
