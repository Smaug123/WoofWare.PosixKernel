namespace WoofWare.PosixKernel.Test

open System
open FsCheck
open FsCheck.FSharp
open FsUnitTyped
open NUnit.Framework
open WoofWare.PosixKernel

/// `UnixSignal.sigprocmask`, `pthreadSigmask`, `rtSigprocmask` and
/// `sigpending`, held to the rows of
/// `docs/plans/2026-08-23-posix-kernel-extraction/sigprocmask-ops.c` and
/// `sigpending-scope.c` (measured 2026-10-08 on Linux 6.18.5 aarch64 with
/// glibc 2.41, and Darwin 27.0.0 arm64), and to a reference model of the mask
/// arithmetic written over raw words.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestSigprocmask =

    let private flavours : SimulatedUnixFlavour list =
        [ SimulatedUnixFlavour.Linux ; SimulatedUnixFlavour.Darwin ]

    let private systemOn (flavour : SimulatedUnixFlavour) : UnixSystem<int, string, unit> =
        UnixSystem.initial (HostPlatform.platformOf flavour)
        |> Launched.boot UnixSystem.pipedStandardStreams 0 (CpuId 0)

    /// `UnixSignal.sigprocmask`, failing the test on a refusal.
    let private sigprocmask
        (thread : int)
        (how : int)
        (set : SignalMask option)
        (system : UnixSystem<int, string, unit>)
        : SignalMaskAnswer * UnixSystem<int, string, unit>
        =
        match UnixSignal.trySigprocmask (Callers.thread thread system) how set system with
        | Ok answered -> answered
        | Error refusal -> failwith $"sigprocmask was refused: %s{SigprocmaskRefusal.describe refusal}"

    /// Which call a row makes: the probe's routes.
    type private Route =
        | Libc
        | Pthread
        /// Linux's `rt_sigprocmask` with a `sigsetsize` of 8.
        | Raw

    let private routesOf (flavour : SimulatedUnixFlavour) : Route list =
        match flavour with
        | SimulatedUnixFlavour.Linux -> [ Route.Libc ; Route.Pthread ; Route.Raw ]
        // Darwin's raw `sigprocmask` and `__pthread_sigmask` answered as the C
        // library's two on every row.
        | SimulatedUnixFlavour.Darwin -> [ Route.Libc ; Route.Pthread ]

    let private call
        (route : Route)
        (thread : int)
        (how : int)
        (set : SignalMask option)
        (system : UnixSystem<int, string, unit>)
        : SignalMaskAnswer * UnixSystem<int, string, unit>
        =
        match route with
        | Route.Libc -> sigprocmask thread how set system
        | Route.Pthread -> UnixSignal.pthreadSigmask (Callers.thread thread system) how set system
        | Route.Raw -> UnixSignal.rtSigprocmask (Callers.thread thread system) how set 8UL system

    let private maskOfWord (flavour : SimulatedUnixFlavour) (word : uint64) : SignalMask =
        match SignalMask.ofWord (HostPlatform.signalNumberingOf flavour) word with
        | Ok mask -> mask
        | Error refusal -> failwith (SignalMaskRefusal.describe refusal)

    let private wordOf (thread : int) (system : UnixSystem<int, string, unit>) : uint64 =
        SignalState.maskOf thread (Lone.proc system).Signals |> SignalMask.toWord

    let private orFail (answer : SignalMaskAnswer * UnixSystem<int, string, unit>) : UnixSystem<int, string, unit> =
        match answer with
        | SignalMaskAnswer.Completed _, system -> system
        | SignalMaskAnswer.Failed errno, _ -> failwith $"the mask call failed with %O{errno}"

    /// `thread` with exactly `word` blocked, set through `pthread_sigmask`.
    let private withMask
        (flavour : SimulatedUnixFlavour)
        (thread : int)
        (word : uint64)
        (system : UnixSystem<int, string, unit>)
        : UnixSystem<int, string, unit>
        =
        UnixSignal.pthreadSigmask
            (Callers.thread thread system)
            (MaskHow.setMask (HostPlatform.signalNumberingOf flavour))
            (Some (maskOfWord flavour word))
            system
        |> orFail

    // HUP, INT and TERM are 1, 2 and 15 under both numberings.
    let private hup : uint64 = 0x1UL
    let private int' : uint64 = 0x2UL
    let private term : uint64 = 0x4000UL

    [<Test>]
    let ``every how answers as measured, with a set and with a NULL set, through every route`` () : unit =
        // The probe's "how" rows: the thread starts with HUP|INT (3) blocked,
        // the set is INT|TERM (4002). With a NULL set every how answered
        // old=3 and left 3; with the set, BLOCK left 4003, UNBLOCK 1, SETMASK
        // 4002, and every other how was EINVAL, left 3 and wrote no old mask.
        let unnamed = [ -1 ; 0 ; 1 ; 2 ; 3 ; 4 ; 5 ; 100 ; Int32.MaxValue ; Int32.MinValue ]

        for flavour in flavours do
            let numbering = HostPlatform.signalNumberingOf flavour
            let start = systemOn flavour |> withMask flavour 0 (hup ||| int')

            for route in routesOf flavour do
                let named =
                    [
                        MaskHow.block numbering, 0x4003UL
                        MaskHow.unblock numbering, 0x1UL
                        MaskHow.setMask numbering, 0x4002UL
                    ]

                let rows =
                    named
                    @ (unnamed
                       |> List.filter (fun how -> not (List.exists (fun (n, _) -> n = how) named))
                       |> List.map (fun how -> how, 0UL))

                for how, after in rows do
                    let isNamed = after <> 0UL

                    match call route 0 how None start with
                    | SignalMaskAnswer.Completed old, system ->
                        (flavour, route, how, SignalMask.toWord old, wordOf 0 system)
                        |> shouldEqual (flavour, route, how, 0x3UL, 0x3UL)
                    | SignalMaskAnswer.Failed errno, _ -> failwith $"%O{flavour} %A{route} how=%d{how} NULL: %O{errno}"

                    match call route 0 how (Some (maskOfWord flavour (int' ||| term))) start with
                    | SignalMaskAnswer.Completed old, system ->
                        isNamed |> shouldEqual true

                        (flavour, route, how, SignalMask.toWord old, wordOf 0 system)
                        |> shouldEqual (flavour, route, how, 0x3UL, after)
                    | SignalMaskAnswer.Failed errno, system ->
                        (flavour, route, how, isNamed, errno)
                        |> shouldEqual (flavour, route, how, false, UnixError.EINVAL)

                        system |> shouldEqual start

    [<Test>]
    let ``blocking every bit leaves the mask measured, through every route`` () : unit =
        // The probe's "full" rows, for SIG_BLOCK and SIG_SETMASK alike.
        let measured (flavour : SimulatedUnixFlavour) (route : Route) : uint64 =
            match flavour, route with
            | SimulatedUnixFlavour.Linux, Route.Raw -> 0xfffffffffffbfeffUL
            | SimulatedUnixFlavour.Linux, _ -> 0xfffffffe7ffbfeffUL
            | SimulatedUnixFlavour.Darwin, _ -> 0xfffefeffUL

        for flavour in flavours do
            let numbering = HostPlatform.signalNumberingOf flavour

            let full =
                match flavour with
                | SimulatedUnixFlavour.Linux -> UInt64.MaxValue
                | SimulatedUnixFlavour.Darwin -> 0xffffffffUL

            for route in routesOf flavour do
                for how in [ MaskHow.block numbering ; MaskHow.setMask numbering ] do
                    match call route 0 how (Some (maskOfWord flavour full)) (systemOn flavour) with
                    | SignalMaskAnswer.Completed old, system ->
                        (flavour, route, how, SignalMask.toWord old, wordOf 0 system)
                        |> shouldEqual (flavour, route, how, 0UL, measured flavour route)

                        UnixSystem.checkInvariants system |> shouldEqual []
                    | SignalMaskAnswer.Failed errno, _ -> failwith $"%O{flavour} %A{route}: %O{errno}"

    [<Test>]
    let ``Linux: the raw call blocks 32 and 33, which glibc reads back and cannot set`` () : unit =
        // The probe's "rt" row: the raw call blocking 32, 33 and HUP left
        // 180000001, which glibc's query read back; glibc's SIG_SETMASK of HUP
        // then left 1; and from 180000001, glibc's SIG_UNBLOCK of 32 and 33
        // left 180000001.
        let flavour = SimulatedUnixFlavour.Linux
        let numbering = HostPlatform.signalNumberingOf flavour
        let rt = 0x180000000UL

        let blocked =
            let system = systemOn flavour

            UnixSignal.rtSigprocmask
                (Callers.thread 0 system)
                (MaskHow.block numbering)
                (Some (maskOfWord flavour (rt ||| hup)))
                8UL
                system
            |> orFail

        match sigprocmask 0 (MaskHow.block numbering) None blocked with
        | SignalMaskAnswer.Completed old, _ -> SignalMask.toWord old |> shouldEqual 0x180000001UL
        | SignalMaskAnswer.Failed errno, _ -> failwith $"%O{errno}"

        match UnixSignal.pthreadSigmask (Callers.thread 0 blocked) (MaskHow.block numbering) None blocked with
        | SignalMaskAnswer.Completed old, _ -> SignalMask.toWord old |> shouldEqual 0x180000001UL
        | SignalMaskAnswer.Failed errno, _ -> failwith $"%O{errno}"

        sigprocmask 0 (MaskHow.setMask numbering) (Some (maskOfWord flavour hup)) blocked
        |> orFail
        |> wordOf 0
        |> shouldEqual 0x1UL

        sigprocmask 0 (MaskHow.unblock numbering) (Some (maskOfWord flavour rt)) blocked
        |> orFail
        |> wordOf 0
        |> shouldEqual 0x180000001UL

    [<Test>]
    let ``Linux: rt_sigprocmask answers EINVAL for every sigsetsize but 8, before anything else`` () : unit =
        // The probe's "size" rows: every size but 8 was EINVAL with a set,
        // with a NULL set, and with a NULL set and an unnamed how, and left
        // the mask as it was.
        let flavour = SimulatedUnixFlavour.Linux
        let block = MaskHow.block (HostPlatform.signalNumberingOf flavour)
        let start = systemOn flavour |> withMask flavour 0 (hup ||| int')
        let set = Some (maskOfWord flavour (int' ||| term))

        for size in [ 0UL ; 1UL ; 4UL ; 7UL ; 9UL ; 16UL ; 128UL ] do
            for how, set in [ block, set ; block, None ; 100, None ; 100, set ] do
                UnixSignal.rtSigprocmask (Callers.thread 0 start) how set size start
                |> shouldEqual (SignalMaskAnswer.Failed UnixError.EINVAL, start)

        // At 8, the rows answered as every route does.
        match UnixSignal.rtSigprocmask (Callers.thread 0 start) 100 None 8UL start with
        | SignalMaskAnswer.Completed old, system ->
            (SignalMask.toWord old, wordOf 0 system) |> shouldEqual (0x3UL, 0x3UL)
        | SignalMaskAnswer.Failed errno, _ -> failwith $"rt_sigprocmask(100, NULL) failed with %O{errno}"

        UnixSignal.rtSigprocmask (Callers.thread 0 start) 100 set 8UL start
        |> shouldEqual (SignalMaskAnswer.Failed UnixError.EINVAL, start)

    [<Test>]
    let ``Darwin: rt_sigprocmask is not a system call there`` () : unit =
        let darwin = systemOn SimulatedUnixFlavour.Darwin

        Assert.Throws<System.PlatformNotSupportedException> (fun () ->
            UnixSignal.rtSigprocmask (Callers.thread 0 darwin) 1 None 8UL darwin
            |> ignore<SignalMaskAnswer * UnixSystem<int, string, unit>>
        )
        |> ignore

        Assert.Throws<System.PlatformNotSupportedException> (fun () ->
            UnixSystem.step (Callers.thread 0 darwin) (Syscall.RtSigProcMask (1, None, 8UL)) darwin
            |> ignore<SteppedCall<int, string, unit>>
        )
        |> ignore

    [<Test>]
    let ``a mask made under the other flavour's numbering is the client's mistake`` () : unit =
        for flavour in flavours do
            let system = systemOn flavour
            let numbering = HostPlatform.signalNumberingOf flavour

            let other =
                match numbering with
                | SignalNumbering.Linux -> SignalNumbering.Darwin
                | SignalNumbering.Darwin -> SignalNumbering.Linux

            let foreign = SignalMask.ofSignals other (Set.singleton Signal.SIGUSR1)

            for route in routesOf flavour do
                let exn =
                    Assert.Throws<ArgumentException> (fun () ->
                        call route 0 (MaskHow.block numbering) (Some foreign) system |> ignore
                    )

                exn.Message |> shouldContainText "numbering"

    [<Test>]
    let ``Darwin's sigprocmask changes every thread's mask, and every other call the caller's alone`` () : unit =
        // The probe's "spread" rows: the main thread blocks HUP (1) and a
        // second thread INT (2), then the main thread calls.
        let measured (flavour : SimulatedUnixFlavour) (route : Route) (how : int) : uint64 * uint64 =
            let everyThread = flavour = SimulatedUnixFlavour.Darwin && route = Route.Libc
            let numbering = HostPlatform.signalNumberingOf flavour

            if how = MaskHow.block numbering then
                0x4001UL, (if everyThread then 0x4002UL else 0x2UL)
            elif how = MaskHow.unblock numbering then
                0x0UL, (if everyThread then 0x0UL else 0x2UL)
            else
                0x4000UL, (if everyThread then 0x4000UL else 0x2UL)

        for flavour in flavours do
            let numbering = HostPlatform.signalNumberingOf flavour

            let start =
                systemOn flavour
                |> Threads.spawn 1
                |> withMask flavour 0 hup
                |> withMask flavour 1 int'

            let sets =
                [
                    MaskHow.block numbering, term
                    MaskHow.unblock numbering, hup ||| int'
                    MaskHow.setMask numbering, term
                ]

            for route in routesOf flavour do
                for how, set in sets do
                    match call route 0 how (Some (maskOfWord flavour set)) start with
                    | SignalMaskAnswer.Completed old, system ->
                        (flavour, route, how, SignalMask.toWord old, (wordOf 0 system, wordOf 1 system))
                        |> shouldEqual (flavour, route, how, hup, measured flavour route how)

                        UnixSystem.checkInvariants system |> shouldEqual []
                    | SignalMaskAnswer.Failed errno, _ -> failwith $"%O{flavour} %A{route}: %O{errno}"

    let private signo (flavour : SimulatedUnixFlavour) (signal : Signal) : int =
        Signal.toRawSignoUnder (HostPlatform.signalNumberingOf flavour) signal

    let private catching (flavour : SimulatedUnixFlavour) (signal : Signal) (system : UnixSystem<int, string, unit>) =
        match
            UnixSignal.sigaction
                (Callers.leader system)
                (signo flavour signal)
                (Some (SignalDisposition.Catch (SignalCatch.ofHandler (string<Signal> signal))))
                system
        with
        | SigactionAnswer.Completed _, system -> system
        | SigactionAnswer.Failed errno, _ -> failwith $"sigaction failed with %O{errno}"

    let private sent
        (result : Result<ProcessFate<KillAnswer, int, string, unit>, 'refusal>)
        : UnixSystem<int, string, unit>
        =
        match result with
        | Ok (ProcessFate.Continues (KillAnswer.Completed KillOutcome.ProcessRuns, system)) -> system
        | other -> failwith $"expected the process to carry on, got %A{other}"

    let private self (system : UnixSystem<int, string, unit>) : int = ProcessId.toInt32 (Lone.pid system)

    [<Test>]
    let ``unblocking three pending caught signals runs every handler before the call returns, last taken first``
        ()
        : unit
        =
        // The probe's "unblock" rows: handlers for ILL, USR1 and TERM, all
        // three blocked and sent (TERM, USR1, ILL), then one SIG_UNBLOCK of
        // the three. All three handlers had run when it returned, in the order
        // Linux TERM, USR1, ILL and Darwin USR1, TERM, ILL, sent to the
        // process or to the thread alike.
        let measured (flavour : SimulatedUnixFlavour) : Signal list =
            match flavour with
            | SimulatedUnixFlavour.Linux -> [ Signal.SIGTERM ; Signal.SIGUSR1 ; Signal.SIGILL ]
            | SimulatedUnixFlavour.Darwin -> [ Signal.SIGUSR1 ; Signal.SIGTERM ; Signal.SIGILL ]

        for flavour in flavours do
            let numbering = HostPlatform.signalNumberingOf flavour
            let three = [ Signal.SIGTERM ; Signal.SIGUSR1 ; Signal.SIGILL ]
            let mask = SignalMask.ofSignals numbering (Set.ofList three)

            for threadDirected in [ false ; true ] do
                let system =
                    (systemOn flavour, three)
                    ||> List.fold (fun system signal -> catching flavour signal system)
                    |> (fun system ->
                        UnixSignal.pthreadSigmask
                            (Callers.thread 0 system)
                            (MaskHow.setMask numbering)
                            (Some mask)
                            system
                    )
                    |> orFail

                let system =
                    (system, three)
                    ||> List.fold (fun system signal ->
                        if threadDirected then
                            UnixSignal.tryPthreadKill (Callers.leader system) 0 (signo flavour signal) system
                            |> sent
                        else
                            UnixSignal.tryKill (Callers.leader system) (self system) (signo flavour signal) system
                            |> sent
                    )

                match UnixSignal.tryOnReturnToUser (Callers.thread 0 system) system with
                | Ok (ProcessFate.Continues (ReturnToUserOutcome.Resumes None, _)) -> ()
                | other -> failwith $"%O{flavour}: expected nothing taken while blocked, got %A{other}"

                UnixSignal.sigpending (Callers.thread 0 system) system |> shouldEqual mask

                let unblocked =
                    sigprocmask 0 (MaskHow.unblock numbering) (Some mask) system |> orFail

                match UnixSignal.tryOnReturnToUser (Callers.thread 0 unblocked) unblocked with
                | Ok (ProcessFate.Continues (ReturnToUserOutcome.RunHandlers (frames, None), after)) ->
                    (flavour, threadDirected, frames |> List.map (fun frame -> frame.Entry.Signal))
                    |> shouldEqual (flavour, threadDirected, measured flavour)

                    UnixSignal.sigpending (Callers.thread 0 after) after
                    |> shouldEqual SignalMask.empty
                | other -> failwith $"%O{flavour}: expected three frames, got %A{other}"

    [<Test>]
    let ``sigpending sees the process's signals from every thread on Linux, and from the main thread alone on Darwin``
        ()
        : unit
        =
        // `sigpending-scope.c`, rows "proc" and "thread": the main thread and
        // a second both block the signal.
        for flavour in flavours do
            let numbering = HostPlatform.signalNumberingOf flavour

            let both (signal : Signal) =
                let mask = SignalMask.ofSignals numbering (Set.singleton signal)

                systemOn flavour
                |> Threads.spawn 1
                |> withMask flavour 0 (SignalMask.toWord mask)
                |> withMask flavour 1 (SignalMask.toWord mask)

            let usr1 = SignalMask.ofSignals numbering (Set.singleton Signal.SIGUSR1)
            let usr2 = SignalMask.ofSignals numbering (Set.singleton Signal.SIGUSR2)

            let proc =
                let system = both Signal.SIGUSR1

                UnixSignal.tryKill (Callers.leader system) (self system) (signo flavour Signal.SIGUSR1) system
                |> sent

            UnixSignal.sigpending (Callers.thread 0 proc) proc |> shouldEqual usr1

            UnixSignal.sigpending (Callers.thread 1 proc) proc
            |> shouldEqual (
                match flavour with
                | SimulatedUnixFlavour.Linux -> usr1
                | SimulatedUnixFlavour.Darwin -> SignalMask.empty
            )

            for target, other in [ 1, 0 ; 0, 1 ] do
                let thread =
                    let system = both Signal.SIGUSR2

                    UnixSignal.tryPthreadKill (Callers.leader system) target (signo flavour Signal.SIGUSR2) system
                    |> sent

                UnixSignal.sigpending (Callers.thread target thread) thread |> shouldEqual usr2

                UnixSignal.sigpending (Callers.thread other thread) thread
                |> shouldEqual SignalMask.empty

    [<Test>]
    let ``an ignored signal sent while blocked is pending as measured, and gone once unblocked`` () : unit =
        // `sigpending-scope.c`, rows "ignored" and "cont": Linux kept every
        // one pending; Darwin kept only SIGCONT. Unblocked and blocked again,
        // each was gone on both. SIGCONT at its default, blocked, was pending
        // on both.
        let rows =
            [
                Signal.SIGUSR1, SignalDisposition.Ignore, (true, false)
                Signal.SIGWINCH, SignalDisposition.Default, (true, false)
                Signal.SIGURG, SignalDisposition.Default, (true, false)
                Signal.SIGCONT, SignalDisposition.Ignore, (true, true)
                Signal.SIGCONT, SignalDisposition.Default, (true, true)
            ]

        for flavour in flavours do
            let numbering = HostPlatform.signalNumberingOf flavour

            for signal, disposition, (onLinux, onDarwin) in rows do
                let mask = SignalMask.ofSignals numbering (Set.singleton signal)

                let system =
                    let system = systemOn flavour

                    match
                        UnixSignal.sigaction (Callers.leader system) (signo flavour signal) (Some disposition) system
                    with
                    | SigactionAnswer.Completed _, system -> system
                    | SigactionAnswer.Failed errno, _ -> failwith $"%O{errno}"
                    |> withMask flavour 0 (SignalMask.toWord mask)

                let system =
                    UnixSignal.tryKill (Callers.leader system) (self system) (signo flavour signal) system
                    |> sent

                let system =
                    match UnixSignal.tryOnReturnToUser (Callers.thread 0 system) system with
                    | Ok (ProcessFate.Continues (ReturnToUserOutcome.Resumes None, system)) -> system
                    | other -> failwith $"%O{flavour} %O{signal}: expected nothing taken, got %A{other}"

                let expected =
                    match flavour with
                    | SimulatedUnixFlavour.Linux -> onLinux
                    | SimulatedUnixFlavour.Darwin -> onDarwin

                (flavour, signal, UnixSignal.sigpending (Callers.thread 0 system) system)
                |> shouldEqual (flavour, signal, (if expected then mask else SignalMask.empty))

                if disposition = SignalDisposition.Ignore then
                    let unblocked =
                        UnixSignal.pthreadSigmask
                            (Callers.thread 0 system)
                            (MaskHow.unblock numbering)
                            (Some mask)
                            system
                        |> orFail

                    let returned =
                        match UnixSignal.tryOnReturnToUser (Callers.thread 0 unblocked) unblocked with
                        | Ok (ProcessFate.Continues (ReturnToUserOutcome.Resumes None, system)) -> system
                        | other -> failwith $"%O{flavour} %O{signal}: expected nothing taken, got %A{other}"

                    let reblocked = withMask flavour 0 (SignalMask.toWord mask) returned

                    (flavour, signal, UnixSignal.sigpending (Callers.thread 0 reblocked) reblocked)
                    |> shouldEqual (flavour, signal, SignalMask.empty)

    [<Test>]
    let ``inside a handler, sigpending shows the signals its mask holds back`` () : unit =
        // `sigpending-scope.c`, row "handler": a handler for USR1 with sa_mask
        // TERM raises USR1 and kills the process with TERM. sigpending inside
        // it, and its mask, were both {USR1, TERM}; once it returned, USR1's
        // handler ran again and then TERM's, on both.
        for flavour in flavours do
            let numbering = HostPlatform.signalNumberingOf flavour

            let system =
                let system = systemOn flavour |> catching flavour Signal.SIGTERM

                match
                    UnixSignal.sigaction
                        (Callers.leader system)
                        (signo flavour Signal.SIGUSR1)
                        (Some (
                            SignalDisposition.Catch
                                { SignalCatch.ofHandler "USR1" with
                                    Mask = SignalMask.ofSignals numbering (Set.singleton Signal.SIGTERM)
                                }
                        ))
                        system
                with
                | SigactionAnswer.Completed _, system -> system
                | SigactionAnswer.Failed errno, _ -> failwith $"%O{errno}"

            let raised =
                UnixSignal.tryPthreadKill (Callers.leader system) 0 (signo flavour Signal.SIGUSR1) system
                |> sent

            let frame, inHandler =
                match UnixSignal.tryOnReturnToUser (Callers.thread 0 raised) raised with
                | Ok (ProcessFate.Continues (ReturnToUserOutcome.RunHandlers ([ frame ], None), system)) ->
                    frame, system
                | other -> failwith $"expected USR1's handler, got %A{other}"

            let inHandler =
                UnixSignal.tryPthreadKill (Callers.leader inHandler) 0 (signo flavour Signal.SIGUSR1) inHandler
                |> sent

            let inHandler =
                UnixSignal.tryKill (Callers.leader inHandler) (self inHandler) (signo flavour Signal.SIGTERM) inHandler
                |> sent

            let both =
                SignalMask.ofSignals numbering (Set.ofList [ Signal.SIGUSR1 ; Signal.SIGTERM ])

            UnixSignal.sigpending (Callers.thread 0 inHandler) inHandler |> shouldEqual both
            SignalState.maskOf 0 (Lone.proc inHandler).Signals |> shouldEqual both

            let rec run
                (ran : Signal list)
                (frames : HandlerFrame<int, string> list)
                (system : UnixSystem<int, string, unit>)
                =
                match frames with
                | [] -> ran, system
                | frame :: outer ->
                    let ran = ran @ [ frame.Entry.Signal ]
                    let system = UnixSignal.sigreturn (Callers.thread 0 system) frame.Id system

                    let ran, system =
                        match UnixSignal.tryOnReturnToUser (Callers.thread 0 system) system with
                        | Ok (ProcessFate.Continues (ReturnToUserOutcome.Resumes None, system)) -> ran, system
                        | Ok (ProcessFate.Continues (ReturnToUserOutcome.RunHandlers (frames, None), system)) ->
                            run ran frames system
                        | other -> failwith $"expected handlers, got %A{other}"

                    run ran outer system

            let ran, after = run [] [ frame ] inHandler

            (flavour, ran)
            |> shouldEqual (flavour, [ Signal.SIGUSR1 ; Signal.SIGUSR1 ; Signal.SIGTERM ])

            SignalState.maskOf 0 (Lone.proc after).Signals |> shouldEqual SignalMask.empty

            UnixSignal.sigpending (Callers.thread 0 after) after
            |> shouldEqual SignalMask.empty

    [<Test>]
    let ``a caught signal the leader blocks and another thread does not is refused, with no handler involved``
        ()
        : unit
        =
        // Which thread takes it is the receiver rule this library does not
        // model (`SignalReceiverRefusal.LeaderBlocks`).
        for flavour in flavours do
            let usr1 =
                SignalMask.ofSignals (HostPlatform.signalNumberingOf flavour) (Set.singleton Signal.SIGUSR1)
                |> SignalMask.toWord

            let system =
                systemOn flavour
                |> catching flavour Signal.SIGUSR1
                |> Threads.spawn 1
                |> withMask flavour 0 usr1

            SignalState.framesOf 0 (Lone.proc system).Signals |> shouldEqual []

            UnixSignal.tryKill (Callers.leader system) (self system) (signo flavour Signal.SIGUSR1) system
            |> Result.map (fun _ -> ())
            |> shouldEqual (Error (KillRefusal.Receiver (SignalReceiverRefusal.LeaderBlocks Signal.SIGUSR1)))

            // Once the other thread blocks it too, it is simply pending.
            let both = system |> withMask flavour 1 usr1

            let pending =
                UnixSignal.tryKill (Callers.leader both) (self both) (signo flavour Signal.SIGUSR1) both
                |> sent

            UnixSignal.sigpending (Callers.thread 0 pending) pending
            |> SignalMask.toWord
            |> shouldEqual usr1

    [<Test>]
    let ``a sigprocmask that unblocks a signal pending for a thread asleep in poll is refused on Darwin, and wakes nothing on Linux``
        ()
        : unit
        =
        // `unblock-wakes-sleeper.c`: on Darwin the sleeper slept on until its
        // own condition ended the call, which this library cannot express
        // (`TestUnblockForAnotherThread` searches every call and signal).
        for flavour in flavours do
            let numbering = HostPlatform.signalNumberingOf flavour
            let usr1 = SignalMask.ofSignals numbering (Set.singleton Signal.SIGUSR1)

            let system =
                systemOn flavour
                |> catching flavour Signal.SIGUSR1
                |> Threads.spawn 1
                |> withMask flavour 1 (SignalMask.toWord usr1)

            let system =
                UnixSignal.tryPthreadKill (Callers.leader system) 1 (signo flavour Signal.SIGUSR1) system
                |> sent

            // A poll of nothing, with no deadline, sleeps until a signal ends
            // it.
            let parked =
                match PollCall.tryPoll (Callers.thread 1 system) [] -1 system with
                | Ok (_, system) when Lone.parkOf 1 system |> Option.isSome -> system
                | other -> failwith $"expected the poll to park, got %A{other}"

            Lone.wakes parked |> shouldEqual []

            match
                flavour,
                UnixSignal.trySigprocmask (Callers.thread 0 parked) (MaskHow.unblock numbering) (Some usr1) parked
            with
            | SimulatedUnixFlavour.Darwin, Error refusal ->
                refusal
                |> shouldEqual (SigprocmaskRefusal.DarwinUnblockedForAnotherThread (1, Signal.SIGUSR1))
            | SimulatedUnixFlavour.Linux, Ok (SignalMaskAnswer.Completed _, unblocked) ->
                Lone.wakes unblocked |> shouldEqual []
            | _, other -> failwith $"%O{flavour}: the sigprocmask answered %A{other}"

    /// The route a mask call of the property's sequences takes, with its
    /// `how`, its set as a word, and its `sigsetsize`, which is 8 for a route
    /// that takes none.
    let private routeOf (call : Syscall<int, string, unit>) : Route * int * uint64 option * uint64 =
        match call with
        | Syscall.SigProcMask (how, set) -> Route.Libc, how, Option.map SignalMask.toWord set, 8UL
        | Syscall.PthreadSigMask (how, set) -> Route.Pthread, how, Option.map SignalMask.toWord set, 8UL
        | Syscall.RtSigProcMask (how, set, size) -> Route.Raw, how, Option.map SignalMask.toWord set, size
        | other -> failwith $"%s{UnionCaseName.ofValue other} is not generated by TestSigprocmask's sequences"

    /// The reference: each thread's mask as a word, and the mask calls' rules
    /// written out from the probe's rows rather than read from the library.
    let private referenceCall
        (flavour : SimulatedUnixFlavour)
        (masks : Map<int, uint64>)
        (thread : int, call : Syscall<int, string, unit>)
        : Result<uint64 * Map<int, uint64>, UnixError>
        =
        let numbering = HostPlatform.signalNumberingOf flavour
        let route, how, set, size = routeOf call
        let old = Map.find thread masks

        let killStop =
            match flavour with
            | SimulatedUnixFlavour.Linux -> (1UL <<< 8) ||| (1UL <<< 18)
            | SimulatedUnixFlavour.Darwin -> (1UL <<< 8) ||| (1UL <<< 16)

        if route = Route.Raw && size <> 8UL then
            Error UnixError.EINVAL
        else

        match set with
        | None -> Ok (old, masks)
        | Some set ->
            if
                how <> MaskHow.block numbering
                && how <> MaskHow.unblock numbering
                && how <> MaskHow.setMask numbering
            then
                Error UnixError.EINVAL
            else
                // glibc takes 32 and 33 out of the set; the raw call does not.
                let screened =
                    match flavour, route with
                    | SimulatedUnixFlavour.Linux, (Route.Libc | Route.Pthread) -> 0x180000000UL
                    | _ -> 0UL

                let set = set &&& ~~~screened

                let change (m : uint64) : uint64 =
                    let changed =
                        if how = MaskHow.setMask numbering then set
                        elif how = MaskHow.block numbering then m ||| set
                        else m &&& ~~~set

                    changed &&& ~~~killStop

                let targets =
                    if flavour = SimulatedUnixFlavour.Darwin && route = Route.Libc then
                        masks |> Map.keys |> List.ofSeq
                    else
                        [ thread ]

                let masks =
                    (masks, targets)
                    ||> List.fold (fun masks thread -> Map.add thread (change (Map.find thread masks)) masks)

                Ok (old, masks)

    [<Test>]
    let ``the mask calls agree with a reference over raw words, and store no SIGKILL, SIGSTOP or empty mask``
        ()
        : unit
        =
        let gen =
            gen {
                let! flavour = Gen.elements flavours
                let numbering = HostPlatform.signalNumberingOf flavour

                let bits =
                    match flavour with
                    | SimulatedUnixFlavour.Linux -> 64
                    | SimulatedUnixFlavour.Darwin -> 32

                let word =
                    Gen.oneof
                        [
                            ArbMap.defaults |> ArbMap.generate<uint64>
                            // A few low signals, SIGKILL's and SIGSTOP's bits, and
                            // the bits only one route can set: Linux's 32 and 33,
                            // Darwin's bit 31.
                            Gen.subListOf [ 0 ; 1 ; 8 ; 9 ; 14 ; 16 ; 18 ; 29 ; 30 ; 31 ; 32 ]
                            |> Gen.map (List.fold (fun w bit -> w ||| (1UL <<< bit)) 0UL)
                        ]
                    |> Gen.map (fun w -> if bits = 64 then w else w &&& 0xffffffffUL)

                let callGen =
                    gen {
                        let! route = Gen.elements (routesOf flavour)
                        let! thread = Gen.elements [ 0 ; 1 ]

                        let! how =
                            Gen.frequency
                                [
                                    6,
                                    Gen.elements
                                        [
                                            MaskHow.block numbering
                                            MaskHow.unblock numbering
                                            MaskHow.setMask numbering
                                        ]
                                    1, Gen.elements [ -1 ; 0 ; 3 ; 4 ; 100 ; Int32.MinValue ]
                                ]

                        let! set = Gen.frequency [ 5, word |> Gen.map Some ; 1, Gen.constant None ]
                        let! size = Gen.frequency [ 8, Gen.constant 8UL ; 1, Gen.elements [ 0UL ; 4UL ; 128UL ] ]
                        let set = set |> Option.map (maskOfWord flavour)

                        let syscall =
                            match route with
                            | Route.Libc -> Syscall.SigProcMask (how, set)
                            | Route.Pthread -> Syscall.PthreadSigMask (how, set)
                            | Route.Raw -> Syscall.RtSigProcMask (how, set, size)

                        return thread, syscall
                    }

                let! calls = Gen.listOf callGen
                return flavour, List.truncate 40 calls
            }

        let property (flavour : SimulatedUnixFlavour, calls : (int * Syscall<int, string, unit>) list) : unit =
            let start = systemOn flavour |> Threads.spawn 1

            ((start, Map.ofList [ 0, 0UL ; 1, 0UL ]), calls)
            ||> List.fold (fun (system, masks) c ->
                let thread, syscall = c

                let actual =
                    match UnixSystem.tryStep (Callers.thread thread system) syscall system with
                    | Ok (SteppedCall.SigProcMask (answer, after))
                    | Ok (SteppedCall.PthreadSigMask (answer, after))
                    | Ok (SteppedCall.RtSigProcMask (answer, after)) -> answer, after
                    | Ok other -> failwith $"%A{c}: not a mask call's answer: %A{Stepped.view other}"
                    | Error refusal -> failwith $"%A{c} was refused: %s{SyscallRefusal.describe refusal}"

                let expected = referenceCall flavour masks c

                match actual, expected with
                | (SignalMaskAnswer.Completed old, system'), Ok (expectedOld, masks') ->
                    (c, SignalMask.toWord old) |> shouldEqual (c, expectedOld)

                    for thread in [ 0 ; 1 ] do
                        (c, thread, wordOf thread system')
                        |> shouldEqual (c, thread, Map.find thread masks')

                    SignalState.threadsWithMasks (Lone.proc system').Signals
                    |> shouldEqual (masks' |> Map.filter (fun _ w -> w <> 0UL) |> Map.keys |> Set.ofSeq)

                    UnixSystem.checkInvariants system' |> shouldEqual []
                    system', masks'
                | (SignalMaskAnswer.Failed a, system'), Error b ->
                    (c, a) |> shouldEqual (c, b)
                    system' |> shouldEqual system
                    system, masks
                | _ -> failwith $"%A{c}: the library answered %A{actual}, the reference %A{expected}"
            )
            |> ignore

        Check.One (Config.QuickThrowOnFailure.WithMaxTest 500, Prop.forAll (Arb.fromGen gen) property)

    [<Test>]
    let ``sigreturn restores the mask at delivery, whatever the handler did to the mask`` () : unit =
        // The signals research's `sigaction_flags.c`: a handler that unblocked
        // SIGHUP and blocked SIGTERM returned to exactly the mask at delivery.
        let gen =
            gen {
                let! flavour = Gen.elements flavours
                let numbering = HostPlatform.signalNumberingOf flavour

                let signals =
                    [
                        Signal.SIGHUP
                        Signal.SIGINT
                        Signal.SIGTERM
                        Signal.SIGUSR2
                        Signal.SIGWINCH
                    ]

                let! before = Gen.subListOf signals
                let! saMask = Gen.subListOf signals
                let! noDefer = ArbMap.defaults |> ArbMap.generate<bool>

                let! inside =
                    Gen.listOf (
                        Gen.zip
                            (Gen.elements
                                [
                                    MaskHow.block numbering
                                    MaskHow.unblock numbering
                                    MaskHow.setMask numbering
                                ])
                            (Gen.subListOf (Signal.SIGUSR1 :: signals))
                    )

                return flavour, before, saMask, noDefer, List.truncate 10 inside
            }

        let property
            (flavour : SimulatedUnixFlavour, before : Signal list, saMask : Signal list, noDefer : bool, inside)
            : unit
            =
            let numbering = HostPlatform.signalNumberingOf flavour

            let ofList (signals : Signal list) =
                SignalMask.ofSignals numbering (Set.ofList signals)

            let system =
                let system = systemOn flavour

                match
                    UnixSignal.sigaction
                        (Callers.leader system)
                        (signo flavour Signal.SIGUSR1)
                        (Some (
                            SignalDisposition.Catch
                                { SignalCatch.ofHandler "h" with
                                    Mask = ofList saMask
                                    NoDefer = noDefer
                                }
                        ))
                        system
                with
                | SigactionAnswer.Completed _, system -> system
                | SigactionAnswer.Failed errno, _ -> failwith $"%O{errno}"
                |> withMask flavour 0 (SignalMask.toWord (ofList before))

            let system =
                UnixSignal.tryPthreadKill (Callers.leader system) 0 (signo flavour Signal.SIGUSR1) system
                |> sent

            let frame, inHandler =
                match UnixSignal.tryOnReturnToUser (Callers.thread 0 system) system with
                | Ok (ProcessFate.Continues (ReturnToUserOutcome.RunHandlers ([ frame ], None), system)) ->
                    frame, system
                | other -> failwith $"expected one frame, got %A{other}"

            frame.SavedMask |> shouldEqual (ofList before)

            SignalState.maskOf 0 (Lone.proc inHandler).Signals
            |> SignalMask.signals
            |> shouldEqual (
                Set.unionMany
                    [
                        Set.ofList before
                        Set.ofList saMask
                        (if noDefer then Set.empty else Set.singleton Signal.SIGUSR1)
                    ]
            )

            let changed =
                (inHandler, inside)
                ||> List.fold (fun system (how, set) ->
                    UnixSignal.pthreadSigmask (Callers.thread 0 system) how (Some (ofList set)) system
                    |> orFail
                )

            let returned = UnixSignal.sigreturn (Callers.thread 0 changed) frame.Id changed
            SignalState.maskOf 0 (Lone.proc returned).Signals |> shouldEqual (ofList before)
            UnixSystem.checkInvariants returned |> shouldEqual []

        Check.One (Config.QuickThrowOnFailure.WithMaxTest 500, Prop.forAll (Arb.fromGen gen) property)
