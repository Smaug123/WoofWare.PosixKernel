namespace WoofWare.PosixKernel.Test

open System.Collections.Immutable
open WoofWare.PosixKernel

/// `UnixWait.finish` held to the finishing function of each woken call's own
/// family, which it must answer exactly as.
[<RequireQualifiedAccess>]
module internal FinishOracle =

    /// `progress`, its paused call wrapped as `wrap` says.
    let private pausedAs<'Paused, 'Wrapped, 'Answer>
        (wrap : 'Paused -> 'Wrapped)
        (progress : CallProgress<'Paused, 'Answer>)
        : CallProgress<'Wrapped, 'Answer>
        =
        match progress with
        | CallProgress.Answered answer -> CallProgress.Answered answer
        | CallProgress.NeedsCopyIn paused -> CallProgress.NeedsCopyIn (wrap paused)

    /// What a woken write stopped to copy: the buffer and range of a write or
    /// send, to a pipe or a connection, or each iovec's base and range of a
    /// `sendmsg`.
    type private WriteCopied =
        | Buffer of buffer : UserBuffer<unit> * range : CopyRange
        | Vectors of ranges : (UserBuffer<unit> * CopyRange) list

    /// A woken write's progress as a value to compare: what it stopped to
    /// copy, if it did, and what it came to once resumed with the bytes
    /// `ParkedCall.resume` gives, or that resumption's refusal. A write to a
    /// pipe stops as a write to a connection does (`ConnectionWriteCopy.Write`).
    let private writeSeen<'Thread, 'Handler when 'Thread : comparison and 'Handler : equality>
        (progress :
            CallProgress<
                ConnectionWriteCopy<'Thread, 'Handler, unit>,
                ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, unit>
             >)
        : WriteCopied option * Result<ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, unit>, string>
        =
        match progress with
        | CallProgress.Answered fate -> None, Ok fate
        | CallProgress.NeedsCopyIn copy ->
            let copied =
                match copy with
                | ConnectionWriteCopy.Write paused ->
                    WriteCopied.Buffer (PausedWrite.buffer paused, PausedWrite.copyRange paused)
                | ConnectionWriteCopy.SendMsg paused ->
                    WriteCopied.Vectors (List.ofSeq (PausedSendMsgBytes.copyRanges paused))

            Some copied, ParkedCall.resume copy

    /// A finish of a write as `writeSeen` sees it, or its refusal. Fails the
    /// test for an answer of a case that is not a write's.
    let private writeFinished<'Thread, 'Handler when 'Thread : comparison and 'Handler : equality>
        (finished : Result<FinishedCall<'Thread, 'Handler, unit>, FinishRefusal<unit>>)
        : Result<
              WriteCopied option * Result<ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, unit>, string>,
              FinishRefusal<unit>
           >
        =
        match finished with
        | Ok (FinishedCall.ConnectionWrite progress) -> Ok (writeSeen progress)
        | Ok (FinishedCall.PipeWrite progress) -> Ok (writeSeen (pausedAs ConnectionWriteCopy.Write progress))
        | Ok other -> failwith $"finishing a write answered FinishedCall.%s{UnionCaseName.ofValue other}"
        | Error refusal -> Error refusal

    /// What a woken `recvfrom` stopped for: the bytes it had put in the
    /// buffer, the buffer, and the length cell.
    type private RecvFromStop =
        {
            Received : byte list
            Buffer : UserBuffer<unit>
            Cell : UserBuffer<unit>
        }

    /// A woken `recvfrom`'s progress as a value to compare: what it stopped
    /// for, if it did, and what it came to once resumed with the cell
    /// `ParkedCall.resumeRecvFrom` gives, or that resumption's refusal.
    let private recvFromSeen<'Thread, 'Handler when 'Thread : comparison and 'Handler : equality>
        (progress :
            CallProgress<PausedRecvFrom<'Thread, 'Handler, unit>, RecvFromOutcome * UnixSystem<'Thread, 'Handler, unit>>)
        : RecvFromStop option * Result<RecvFromOutcome * UnixSystem<'Thread, 'Handler, unit>, string>
        =
        match progress with
        | CallProgress.Answered answer -> None, Ok answer
        | CallProgress.NeedsCopyIn paused ->
            let stop =
                {
                    Received = List.ofSeq (PausedRecvFrom.received paused)
                    Buffer = PausedRecvFrom.buffer paused
                    Cell = PausedRecvFrom.lengthCell paused
                }

            Some stop, ParkedCall.resumeRecvFrom paused

    /// A finish of a `recvfrom` as `recvFromSeen` sees it, or its refusal.
    /// Fails the test for an answer of another case.
    let private recvFromFinished<'Thread, 'Handler when 'Thread : comparison and 'Handler : equality>
        (finished : Result<FinishedCall<'Thread, 'Handler, unit>, FinishRefusal<unit>>)
        : Result<
              RecvFromStop option * Result<RecvFromOutcome * UnixSystem<'Thread, 'Handler, unit>, string>,
              FinishRefusal<unit>
           >
        =
        match finished with
        | Ok (FinishedCall.DatagramReceive (FinishedDatagramReceive.RecvFrom progress)) -> Ok (recvFromSeen progress)
        | Ok other -> failwith $"finishing a recvfrom answered FinishedCall.%s{UnionCaseName.ofValue other}"
        | Error refusal -> Error refusal

    /// The system a finish left the caller's process in, if the process
    /// carries on.
    let private systemOf<'Thread, 'Handler when 'Thread : comparison and 'Handler : equality>
        (finished : FinishedCall<'Thread, 'Handler, unit>)
        : UnixSystem<'Thread, 'Handler, unit> option
        =
        match finished with
        | FinishedCall.EpollWait (_, system)
        | FinishedCall.Kevent (_, system)
        | FinishedCall.Flock (_, system)
        | FinishedCall.Poll (_, system)
        | FinishedCall.KqueuePoll (_, system)
        | FinishedCall.Accept (_, system)
        | FinishedCall.PipeRead (_, system)
        | FinishedCall.ConnectionRead (_, system)
        | FinishedCall.SigSuspend (_, system)
        | FinishedCall.InotifyRead (_, system)
        | FinishedCall.DatagramReceive (FinishedDatagramReceive.Read (_, system))
        | FinishedCall.Futex (_, system) -> Some system
        | FinishedCall.DatagramReceive (FinishedDatagramReceive.RecvFrom progress) ->
            match recvFromSeen progress with
            | _, Ok (_, system) -> Some system
            | _, Error _ -> None
        | FinishedCall.PipeWrite _
        | FinishedCall.ConnectionWrite _ ->
            match writeFinished (Ok finished) with
            | Ok (_, Ok (ProcessFate.Continues (_, system))) -> Some system
            | Ok (_, Ok (ProcessFate.ProcessEnded _))
            | Ok (_, Error _)
            | Error _ -> None
        | FinishedCall.Sleep _
        | FinishedCall.FifoOpen _
        | FinishedCall.Select _
        | FinishedCall.SignalWait _
        | FinishedCall.DatagramSend _
        | FinishedCall.Connect _ -> None

    /// `UnixWait.tryFinish` of `caller` in `system`, held to `family`, what the
    /// finishing function of the family of the call `caller` is parked in
    /// answered of the same: `finish` must answer the case `carried` reads,
    /// holding what `family` holds (`agrees`), or refuse with the family's own
    /// refusal, which `refused` reads. Fails the test otherwise. Answers what
    /// `label` makes of the answer, or "refused".
    let private held<'Thread, 'Handler, 'Answer, 'Refusal
        when 'Thread : comparison and 'Handler : equality and 'Refusal : equality>
        (caller : Caller<'Thread>)
        (kind : string)
        (finished : Result<FinishedCall<'Thread, 'Handler, unit>, FinishRefusal<unit>>)
        (carried : FinishedCall<'Thread, 'Handler, unit> -> 'Answer option)
        (refused : FinishRefusal<unit> -> 'Refusal option)
        (family : Result<'Answer, 'Refusal>)
        (agrees : 'Answer -> 'Answer -> string option)
        (label : 'Answer -> string)
        : string
        =
        let fail (what : string) : string =
            failwith $"UnixWait.finish of %O{caller}, parked in %s{kind}: %s{what}"

        match finished, family with
        | Ok finished, Ok family ->
            match carried finished with
            | None ->
                fail
                    $"answered FinishedCall.%s{UnionCaseName.ofValue finished}, not the case of the park, FinishedCall.%s{kind}"
            | Some answer ->
                match agrees answer family with
                | Some difference -> fail difference
                | None -> label answer
        | Error refusal, Error familyRefusal ->
            match refused refusal with
            | Some refusal when refusal = familyRefusal -> "refused"
            | _ -> fail $"refused with %A{refusal}, where the family's function refused with %A{familyRefusal}"
        | Ok finished, Error familyRefusal ->
            fail
                $"answered FinishedCall.%s{UnionCaseName.ofValue finished}, where the family's function refused with %A{familyRefusal}"
        | Error refusal, Ok _ -> fail $"refused with %A{refusal}, where the family's function answered"

    /// Where an outcome and the system beside it differ from the family's.
    let private sameOutcome<'Outcome, 'Thread, 'Handler
        when 'Outcome : equality and 'Thread : comparison and 'Handler : equality>
        (outcome : 'Outcome, system : UnixSystem<'Thread, 'Handler, unit>)
        (familyOutcome : 'Outcome, familySystem : UnixSystem<'Thread, 'Handler, unit>)
        : string option
        =
        if outcome <> familyOutcome then
            Some $"answered %A{outcome}, where the family's function answered %A{familyOutcome}"
        elif system <> familySystem then
            Some $"answered %A{outcome} as the family's function did, but left another system"
        else
            None

    /// Where a write's progress, as `writeSeen` sees it, differs from the
    /// family's.
    let private sameWrite<'Thread, 'Handler when 'Thread : comparison and 'Handler : equality>
        (copied : WriteCopied option, fate : Result<ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, unit>, string>)
        (
            familyCopied : WriteCopied option,
            familyFate : Result<ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, unit>, string>
        )
        : string option
        =
        if copied <> familyCopied then
            Some $"stopped to copy %A{copied}, where the family's function stopped to copy %A{familyCopied}"
        elif fate <> familyFate then
            Some $"came to %A{fate} once resumed, where the family's function came to %A{familyFate}"
        else
            None

    /// What a woken write came to, as a label: "NeedsCopyIn" first where it
    /// stopped at its copy, then the case of its outcome, or "ProcessEnded";
    /// or "NeedsCopyIn refused" for a resumption refused.
    let private writeLabel<'Thread, 'Handler when 'Thread : comparison and 'Handler : equality>
        (copied : WriteCopied option, fate : Result<ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, unit>, string>)
        : string
        =
        match fate with
        | Ok fate ->
            let outcome =
                match fate with
                | ProcessFate.ProcessEnded _ -> "ProcessEnded"
                | ProcessFate.Continues (outcome, _) -> UnionCaseName.ofValue outcome

            if copied.IsSome then
                $"NeedsCopyIn %s{outcome}"
            else
                outcome
        | Error _ -> "NeedsCopyIn refused"

    /// Where a `recvfrom`'s progress, as `recvFromSeen` sees it, differs from
    /// the family's.
    let private sameRecvFrom<'Thread, 'Handler when 'Thread : comparison and 'Handler : equality>
        (stop : RecvFromStop option, outcome : Result<RecvFromOutcome * UnixSystem<'Thread, 'Handler, unit>, string>)
        (
            familyStop : RecvFromStop option,
            familyOutcome : Result<RecvFromOutcome * UnixSystem<'Thread, 'Handler, unit>, string>
        )
        : string option
        =
        if stop <> familyStop then
            Some $"stopped for %A{stop}, where the family's function stopped for %A{familyStop}"
        else
            match outcome, familyOutcome with
            | Ok answer, Ok familyAnswer -> sameOutcome answer familyAnswer
            | Error refusal, Error familyRefusal when refusal = familyRefusal -> None
            | _ -> Some $"came to %A{outcome} once resumed, where the family's function came to %A{familyOutcome}"

    /// What a woken `recvfrom` came to, as a label: "NeedsCopyIn" first where
    /// it stopped for its length cell, then the case of its outcome; or
    /// "NeedsCopyIn refused" for a resumption refused.
    let private recvFromLabel<'Thread, 'Handler when 'Thread : comparison and 'Handler : equality>
        (stop : RecvFromStop option, outcome : Result<RecvFromOutcome * UnixSystem<'Thread, 'Handler, unit>, string>)
        : string
        =
        match outcome with
        | Ok (outcome, _) ->
            let outcome = UnionCaseName.ofValue outcome
            if stop.IsSome then $"NeedsCopyIn %s{outcome}" else outcome
        | Error _ -> "NeedsCopyIn refused"

    /// `UnixWait.tryFinish` of `caller` in `system`, given the `Syscall`
    /// `ParkedCall.ofPark` makes of its park, held to the finishing function of
    /// the family of the call `caller` is woken in, made of the same `system`:
    /// `finish` must answer the case named as the park's `ParkedSyscall` case
    /// is, holding exactly what that function answers, the system included,
    /// and so whether the thread owes a return to user mode; or refuse with
    /// that function's own refusal. For a write that stops at its copy, that
    /// function is its resumption (`writeWithBytes`) after it, given the bytes
    /// of the `Syscall`'s buffer it names. Fails the test otherwise.
    ///
    /// Answers a label of what the finish came to: the park's kind, then the
    /// case of its outcome or "refused", then, for a thread whose process
    /// carries on owing a return to user mode, which return it owes.
    let agree<'Thread, 'Handler when 'Thread : comparison and 'Handler : equality>
        (caller : Caller<'Thread>)
        (system : UnixSystem<'Thread, 'Handler, unit>)
        : string
        =
        let parked =
            match Proc.parkOf caller system with
            | Some {
                       Syscall = parked
                       State = ParkState.Woken _
                   } -> parked
            | other -> failwith $"FinishOracle.agree: %O{caller} is not woken in a call: %A{other}"

        let kind = UnionCaseName.ofValue parked
        let finished = UnixWait.tryFinish caller (ParkedCall.ofPark parked) system

        let outcome =
            match parked with
            | ParkedSyscall.EpollWait _ ->
                held
                    caller
                    kind
                    finished
                    (fun finished ->
                        match finished with
                        | FinishedCall.EpollWait (outcome, system) -> Some (outcome, system)
                        | _ -> None
                    )
                    (fun refusal ->
                        match refusal with
                        | FinishRefusal.EpollWait refusal -> Some refusal
                        | _ -> None
                    )
                    (UnixPoll.tryFinishEpollWait caller system)
                    sameOutcome
                    (fst >> UnionCaseName.ofValue)
            | ParkedSyscall.Kevent _ ->
                held
                    caller
                    kind
                    finished
                    (fun finished ->
                        match finished with
                        | FinishedCall.Kevent (outcome, system) -> Some (outcome, system)
                        | _ -> None
                    )
                    (fun refusal ->
                        match refusal with
                        | FinishRefusal.Kevent refusal -> Some refusal
                        | _ -> None
                    )
                    (UnixKqueue.tryFinishKevent caller system)
                    sameOutcome
                    (fst >> UnionCaseName.ofValue)
            | ParkedSyscall.Flock _ ->
                held
                    caller
                    kind
                    finished
                    (fun finished ->
                        match finished with
                        | FinishedCall.Flock (outcome, system) -> Some (outcome, system)
                        | _ -> None
                    )
                    (fun refusal ->
                        match refusal with
                        | FinishRefusal.Flock refusal -> Some refusal
                        | _ -> None
                    )
                    (UnixDescriptor.tryFlockAcquire caller system)
                    sameOutcome
                    (fst >> UnionCaseName.ofValue)
            | ParkedSyscall.Poll _ ->
                held
                    caller
                    kind
                    finished
                    (fun finished ->
                        match finished with
                        | FinishedCall.Poll (outcome, system) -> Some (outcome, system)
                        | _ -> None
                    )
                    (fun refusal ->
                        match refusal with
                        | FinishRefusal.Poll refusal -> Some refusal
                        | _ -> None
                    )
                    (UnixPoll.tryFinishPoll caller system)
                    sameOutcome
                    (fst >> UnionCaseName.ofValue)
            | ParkedSyscall.KqueuePoll _ ->
                held
                    caller
                    kind
                    finished
                    (fun finished ->
                        match finished with
                        | FinishedCall.KqueuePoll (outcome, system) -> Some (outcome, system)
                        | _ -> None
                    )
                    (fun refusal ->
                        match refusal with
                        | FinishRefusal.Poll refusal -> Some refusal
                        | _ -> None
                    )
                    (UnixPoll.tryFinishPoll caller system)
                    sameOutcome
                    (fst >> UnionCaseName.ofValue)
            | ParkedSyscall.Accept _ ->
                held
                    caller
                    kind
                    finished
                    (fun finished ->
                        match finished with
                        | FinishedCall.Accept (outcome, system) -> Some (outcome, system)
                        | _ -> None
                    )
                    (fun refusal ->
                        match refusal with
                        | FinishRefusal.Accept refusal -> Some refusal
                        | _ -> None
                    )
                    (UnixConnection.tryFinishAccept caller system)
                    sameOutcome
                    (fst >> UnionCaseName.ofValue)
            | ParkedSyscall.PipeRead _ ->
                held
                    caller
                    kind
                    finished
                    (fun finished ->
                        match finished with
                        | FinishedCall.PipeRead (outcome, system) -> Some (outcome, system)
                        | _ -> None
                    )
                    (fun refusal ->
                        match refusal with
                        | FinishRefusal.Read refusal -> Some refusal
                        | _ -> None
                    )
                    (UnixReadWrite.tryFinishRead caller system)
                    sameOutcome
                    (fst >> UnionCaseName.ofValue)
            | ParkedSyscall.ConnectionRead _ ->
                held
                    caller
                    kind
                    finished
                    (fun finished ->
                        match finished with
                        | FinishedCall.ConnectionRead (outcome, system) -> Some (outcome, system)
                        | _ -> None
                    )
                    (fun refusal ->
                        match refusal with
                        | FinishRefusal.Read refusal -> Some refusal
                        | _ -> None
                    )
                    (UnixReadWrite.tryFinishRead caller system)
                    sameOutcome
                    (fst >> UnionCaseName.ofValue)
            | ParkedSyscall.InotifyRead _ ->
                held
                    caller
                    kind
                    finished
                    (fun finished ->
                        match finished with
                        | FinishedCall.InotifyRead (outcome, system) -> Some (outcome, system)
                        | _ -> None
                    )
                    (fun refusal ->
                        match refusal with
                        | FinishRefusal.Read refusal -> Some refusal
                        | _ -> None
                    )
                    (UnixReadWrite.tryFinishRead caller system)
                    sameOutcome
                    (fst >> UnionCaseName.ofValue)
            | ParkedSyscall.Futex _ ->
                held
                    caller
                    kind
                    finished
                    (fun finished ->
                        match finished with
                        | FinishedCall.Futex (outcome, system) -> Some (outcome, system)
                        | _ -> None
                    )
                    (fun refusal ->
                        match refusal with
                        | FinishRefusal.Futex refusal -> Some refusal
                        | _ -> None
                    )
                    (UnixFutex.tryFinishFutexWait caller system)
                    sameOutcome
                    (fst >> UnionCaseName.ofValue)
            | ParkedSyscall.PipeWrite _ ->
                held
                    caller
                    kind
                    finished
                    (fun finished ->
                        match finished with
                        | FinishedCall.PipeWrite progress ->
                            Some (writeSeen (pausedAs ConnectionWriteCopy.Write progress))
                        | _ -> None
                    )
                    (fun refusal ->
                        match refusal with
                        | FinishRefusal.Write refusal -> Some refusal
                        | _ -> None
                    )
                    (UnixReadWrite.tryFinishWrite caller system
                     |> Result.map (pausedAs ConnectionWriteCopy.Write >> writeSeen))
                    sameWrite
                    writeLabel
            | ParkedSyscall.ConnectionWrite write ->
                // The family's own finishing function: `finishSendMsg` for a
                // `sendmsg`, and `finishWrite` for a write or send.
                let family =
                    match write.Call with
                    | TcpSendCall.SendMsg _ ->
                        UnixReadWrite.tryFinishSendMsg caller system
                        |> Result.map (pausedAs ConnectionWriteCopy.SendMsg)
                        |> Result.mapError FinishRefusal.SendMsg
                    | TcpSendCall.Write
                    | TcpSendCall.Send _ ->
                        UnixReadWrite.tryFinishWrite caller system
                        |> Result.map (pausedAs ConnectionWriteCopy.Write)
                        |> Result.mapError FinishRefusal.Write

                held
                    caller
                    kind
                    finished
                    (fun finished ->
                        match finished with
                        | FinishedCall.ConnectionWrite progress -> Some (writeSeen progress)
                        | _ -> None
                    )
                    Some
                    (family |> Result.map writeSeen)
                    sameWrite
                    writeLabel
            | ParkedSyscall.SigSuspend ->
                held
                    caller
                    kind
                    finished
                    (fun finished ->
                        match finished with
                        | FinishedCall.SigSuspend (outcome, system) -> Some (outcome, system)
                        | _ -> None
                    )
                    (fun refusal ->
                        match refusal with
                        | FinishRefusal.Sigsuspend refusal -> Some refusal
                        | _ -> None
                    )
                    (UnixSignal.tryFinishSigsuspend caller system)
                    sameOutcome
                    (fst >> UnionCaseName.ofValue)
            | ParkedSyscall.DatagramReceive receive ->
                match receive.Call with
                | ParkedDatagramReceiveCall.Read
                | ParkedDatagramReceiveCall.Receive _ ->
                    held
                        caller
                        kind
                        finished
                        (fun finished ->
                            match finished with
                            | FinishedCall.DatagramReceive (FinishedDatagramReceive.Read (outcome, system)) ->
                                Some (outcome, system)
                            | _ -> None
                        )
                        (fun refusal ->
                            match refusal with
                            | FinishRefusal.Read refusal -> Some refusal
                            | _ -> None
                        )
                        (UnixReadWrite.tryFinishRead caller system)
                        sameOutcome
                        (fst >> UnionCaseName.ofValue)
                | ParkedDatagramReceiveCall.ReceiveFrom _ ->
                    held
                        caller
                        kind
                        finished
                        (fun finished ->
                            match finished with
                            | FinishedCall.DatagramReceive (FinishedDatagramReceive.RecvFrom progress) ->
                                Some (recvFromSeen progress)
                            | _ -> None
                        )
                        (fun refusal ->
                            match refusal with
                            | FinishRefusal.Receive refusal -> Some refusal
                            | _ -> None
                        )
                        (UnixReadWrite.tryFinishRecvFrom caller system |> Result.map recvFromSeen)
                        sameRecvFrom
                        recvFromLabel
            | ParkedSyscall.Sleep _
            | ParkedSyscall.FifoOpen _
            | ParkedSyscall.Select _
            | ParkedSyscall.SignalWait _
            | ParkedSyscall.DatagramSend _
            | ParkedSyscall.Connect _ ->
                match finished with
                | Error (FinishRefusal.Reserved reserved) when reserved = parked -> "refused"
                | Error refusal ->
                    failwith $"UnixWait.finish of %O{caller}, parked in %s{kind}: refused with %A{refusal}"
                | Ok finished ->
                    failwith
                        $"UnixWait.finish of %O{caller}, parked in %s{kind}: answered FinishedCall.%s{UnionCaseName.ofValue finished}, where nothing finishes a reserved park"

        let owes =
            match finished with
            | Ok finished ->
                systemOf finished
                |> Option.bind (fun system ->
                    if Set.contains (Caller.processId caller) (UnixSystem.processIds system) then
                        Proc.owedBy caller system
                    else
                        None
                )
            | Error _ -> None

        match owes with
        | None -> $"%s{kind} %s{outcome}"
        | Some owed -> $"%s{kind} %s{outcome}, owing %s{UnionCaseName.ofValue owed}"

    /// A `Syscall` of every case that parks a thread somewhere, and of one
    /// that parks none, each with placeholder arguments.
    let private probes<'Thread, 'Handler when 'Thread : comparison and 'Handler : equality>
        : Syscall<'Thread, 'Handler, unit> list =
        [
            Syscall.EpollWait (0, UserBuffer.Mapped (), 1, -1)
            Syscall.Kevent (0, [], 0, UserBuffer.Mapped (), 1, TimespecArgument.Null)
            Syscall.FLock (0, 0)
            Syscall.Poll (CopiedArgument.Readable ((), []), 0u, -1)
            Syscall.Accept (0, UserBuffer.Mapped (), Some 16u, 0)
            Syscall.Read (0, UserBuffer.Mapped (), 0UL)
            Syscall.Recv (0, UserBuffer.Mapped (), 0UL, 0)
            Syscall.Write (0, CopiedArgument.Readable ((), ParkedCall.buffer 0), 0UL)
            Syscall.Send (0, CopiedArgument.Readable ((), ParkedCall.buffer 0), 0UL, 0)
            Syscall.SendMsg (0, CopiedArgument.Readable ((), ParkedCall.sentMessage [] ImmutableArray.Empty), 0)
            Syscall.SendTo (
                0,
                CopiedArgument.Readable ((), ParkedCall.buffer 0),
                0UL,
                0,
                CopiedArgument.Unmapped 0UL,
                0u
            )
            Syscall.SendTo (
                0,
                CopiedArgument.Readable ((), ParkedCall.buffer 0),
                0UL,
                0,
                CopiedArgument.Readable ((), ParkedCall.buffer 16),
                16u
            )
            Syscall.RecvFrom (0, UserBuffer.Mapped (), 0UL, 0, UserBuffer.Unmapped 0UL, CopiedArgument.Unmapped 0UL)
            Syscall.SigSuspend SignalMask.Empty
            Syscall.RtSigSuspend (SignalMask.Empty, 8UL)
            Syscall.Pause
            Syscall.Futex (0UL, 0, 0, CopiedArgument.Readable ((), 0u), TimespecArgument.Null, 0u)
            Syscall.GetProcessId
        ]

    /// The `Syscall` cases whose call parks a thread in `parked`, by name.
    let private parkingCases (parked : ParkedSyscall<unit>) : string list =
        match parked with
        | ParkedSyscall.EpollWait _ -> [ "EpollWait" ]
        | ParkedSyscall.Kevent _ -> [ "Kevent" ]
        | ParkedSyscall.Flock _ -> [ "FLock" ]
        | ParkedSyscall.Poll _
        | ParkedSyscall.KqueuePoll _ -> [ "Poll" ]
        | ParkedSyscall.Accept _ -> [ "Accept" ]
        | ParkedSyscall.PipeRead _
        | ParkedSyscall.InotifyRead _ -> [ "Read" ]
        | ParkedSyscall.ConnectionRead read ->
            match read.Call with
            | TcpReceiveCall.Read -> [ "Read" ]
            | TcpReceiveCall.Receive
            | TcpReceiveCall.Peek -> [ "Recv" ]
        | ParkedSyscall.PipeWrite _ -> [ "Write" ]
        | ParkedSyscall.ConnectionWrite write ->
            match write.Call with
            | TcpSendCall.Write -> [ "Write" ]
            | TcpSendCall.Send _ -> [ "Send" ; "SendTo" ]
            | TcpSendCall.SendMsg _ -> [ "SendMsg" ]
        | ParkedSyscall.SigSuspend -> [ "SigSuspend" ; "RtSigSuspend" ; "Pause" ]
        | ParkedSyscall.Futex _ -> [ "Futex" ]
        | ParkedSyscall.DatagramReceive receive ->
            match receive.Call with
            | ParkedDatagramReceiveCall.Read -> [ "Read" ]
            | ParkedDatagramReceiveCall.Receive _ -> [ "Recv" ]
            | ParkedDatagramReceiveCall.ReceiveFrom _ -> [ "RecvFrom" ]
        | ParkedSyscall.Sleep _
        | ParkedSyscall.FifoOpen _
        | ParkedSyscall.Select _
        | ParkedSyscall.SignalWait _
        | ParkedSyscall.DatagramSend _
        | ParkedSyscall.Connect _ -> []

    /// `ParkedCall.ofPark parked`, a write, with `buffer` as its buffer.
    let private writeWith<'Thread, 'Handler when 'Thread : comparison and 'Handler : equality>
        (parked : ParkedSyscall<unit>)
        (buffer : CopiedArgument<unit, ImmutableArray<byte>>)
        : Syscall<'Thread, 'Handler, unit>
        =
        match (ParkedCall.ofPark parked : Syscall<'Thread, 'Handler, unit>) with
        | Syscall.Write (fd, _, count) -> Syscall.Write (fd, buffer, count)
        | Syscall.Send (fd, _, count, flags) -> Syscall.Send (fd, buffer, count, flags)
        | other -> failwith $"FinishOracle.writeWith: %A{parked} is not a write, but %A{other}"

    /// What `UnixWait.finish` of the woken thread `caller` does with a `Syscall`
    /// that does not describe its call, failing the test unless: it refuses
    /// every `Syscall` of a case that parks no thread where `caller` is parked,
    /// `ArgumentException` naming `call`; and a write, send or `sendmsg`, to
    /// a pipe or a connection, and a `recvfrom`, answer the same whatever
    /// their arguments hold. Answers a label of each of those it reached.
    let refusesMisuse<'Thread, 'Handler when 'Thread : comparison and 'Handler : equality>
        (caller : Caller<'Thread>)
        (system : UnixSystem<'Thread, 'Handler, unit>)
        : string list
        =
        let parked =
            match Proc.parkOf caller system with
            | Some {
                       Syscall = parked
                       State = ParkState.Woken _
                   } -> parked
            | other -> failwith $"FinishOracle.refusesMisuse: %O{caller} is not woken in a call: %A{other}"

        let fail (what : string) : 'a =
            failwith $"UnixWait.finish of %O{caller}, parked in %s{UnionCaseName.ofValue parked}: %s{what}"

        let cases = parkingCases parked

        // A `sendto` with no destination is a `send`, and parks as one; with a
        // destination it is a datagram's, which parks in no connection.
        let fits (call : Syscall<'Thread, 'Handler, unit>) : bool =
            List.contains (UnionCaseName.ofValue call) cases
            && (
                match call with
                | Syscall.SendTo (_, _, _, _, destination, _) -> destination = CopiedArgument.Unmapped 0UL
                | _ -> true
            )

        if List.isEmpty cases then
            []
        else

        let mismatches = probes |> List.filter (fits >> not)

        for call in mismatches do
            match UnixWait.tryFinish caller call system with
            | Error (FinishRefusal.NotTheParkedCall refused) when refused = parked -> ()
            | other -> fail $"given %A{call}, answered %A{other}, not NotTheParkedCall"

        match mismatches with
        | [] -> ()
        | call :: _ ->
            try
                UnixWait.finish caller call system
                |> ignore<FinishedCall<'Thread, 'Handler, unit>>

                fail $"given %A{call}, did not throw"
            with :? System.ArgumentException as e when e.ParamName = "call" ->
                ()

        let mismatched = $"misuse: %s{UnionCaseName.ofValue parked} given another call"

        // A woken call reads none of the `Syscall`'s arguments: given each of
        // `calls`, it answers as `whole`, given them opaque, did, as `seen`
        // sees each.
        let readsNoArguments
            (seen : Result<FinishedCall<'Thread, 'Handler, unit>, FinishRefusal<unit>> -> 'Seen)
            (whole : Result<FinishedCall<'Thread, 'Handler, unit>, FinishRefusal<unit>>)
            (calls : (string * Syscall<'Thread, 'Handler, unit>) list)
            : unit
            =
            let expected = seen whole

            for what, call in calls do
                let answered = seen (UnixWait.tryFinish caller call system)

                if answered <> expected then
                    fail $"answered %A{answered} given %s{what}, and %A{expected} given its arguments opaque"

        // `finishWrite`, which finishes a write or a send, refuses a
        // `sendmsg`; and `finishSendMsg` refuses a write or a send.
        let refusesOtherFamily () : string =
            match parked with
            | ParkedSyscall.ConnectionWrite {
                                                Call = TcpSendCall.SendMsg _
                                            } ->
                try
                    UnixReadWrite.finishWrite caller system
                    |> ignore<
                        CallProgress<
                            PausedWrite<'Thread, 'Handler, unit>,
                            ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, unit>
                         >
                        >

                    fail "finishWrite of a sendmsg did not throw"
                with :? System.InvalidOperationException as e when e.Message.Contains "finishSendMsg" ->
                    ()

                "misuse: finishWrite of a sendmsg"
            | _ ->
                try
                    UnixReadWrite.finishSendMsg caller system
                    |> ignore<
                        CallProgress<
                            PausedSendMsgBytes<'Thread, 'Handler, unit>,
                            ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, unit>
                         >
                        >

                    fail "finishSendMsg of a write did not throw"
                with :? System.InvalidOperationException as e when e.Message.Contains "finishWrite" ->
                    ()

                "misuse: finishSendMsg of a write"

        let unreadable () =
            [
                CopiedArgument.Unmapped 0x1000UL
                CopiedArgument.Opaque
                CopiedArgument.Addressless
            ]

        match parked with
        | ParkedSyscall.ConnectionWrite {
                                            Call = TcpSendCall.SendMsg _
                                        } ->
            let whole = UnixWait.tryFinish caller (ParkedCall.ofPark parked) system
            let otherFamily = refusesOtherFamily ()

            readsNoArguments
                writeFinished
                whole
                [
                    for message in unreadable () do
                        $"the header %A{message}", Syscall.SendMsg (0, message, 0)
                    "a readable header naming other iovecs",
                    Syscall.SendMsg (
                        0,
                        CopiedArgument.Readable ((), ParkedCall.sentMessage [ 3 ; 4 ] (ParkedCall.buffer 7)),
                        0
                    )
                ]

            [
                mismatched
                otherFamily
                "misuse: a sendmsg to a connection given a message it never reads"
            ]
        | ParkedSyscall.ConnectionWrite _ ->
            let whole = UnixWait.tryFinish caller (ParkedCall.ofPark parked) system
            let otherFamily = refusesOtherFamily ()

            readsNoArguments
                writeFinished
                whole
                [
                    for buffer in CopiedArgument.Readable ((), ParkedCall.buffer 3) :: unreadable () do
                        $"the buffer %A{buffer}", writeWith parked buffer
                ]

            // A `send` finishes as the `sendto` with no destination that is
            // the same call would.
            let sendto =
                match (ParkedCall.ofPark parked : Syscall<'Thread, 'Handler, unit>) with
                | Syscall.Send (fd, buffer, count, flags) ->
                    readsNoArguments
                        writeFinished
                        whole
                        [
                            "the sendto with no destination it is",
                            Syscall.SendTo (fd, buffer, count, flags, CopiedArgument.Unmapped 0UL, 0u)
                        ]

                    [ "a send finished as a sendto with no destination" ]
                | _ -> []

            [
                mismatched
                otherFamily
                "misuse: a write to a connection given a buffer it never reads"
                yield! sendto
            ]
        | ParkedSyscall.PipeWrite _ ->
            let whole = UnixWait.tryFinish caller (ParkedCall.ofPark parked) system
            let otherFamily = refusesOtherFamily ()

            // The bytes of a write that copies come from the buffer its park
            // names, as that storage holds them now: a `Syscall` holding
            // other bytes, too few of them or none changes nothing.
            readsNoArguments
                writeFinished
                whole
                [
                    for buffer in
                        CopiedArgument.Readable ((), ImmutableArray.Create<byte> (Array.create 70000 0xEEuy))
                        :: CopiedArgument.Readable ((), ParkedCall.buffer 3)
                        :: unreadable () do
                        $"the buffer %A{buffer}", writeWith parked buffer
                ]

            [
                mismatched
                otherFamily
                "misuse: a write to a pipe given a buffer it never reads"
            ]
        | ParkedSyscall.DatagramReceive {
                                            Call = ParkedDatagramReceiveCall.ReceiveFrom _
                                        } ->
            let whole = UnixWait.tryFinish caller (ParkedCall.ofPark parked) system

            let withCell (cell : CopiedArgument<unit, uint32>) : Syscall<'Thread, 'Handler, unit> =
                match (ParkedCall.ofPark parked : Syscall<'Thread, 'Handler, unit>) with
                | Syscall.RecvFrom (fd, buffer, count, flags, source, _) ->
                    Syscall.RecvFrom (fd, buffer, count, flags, source, cell)
                | other -> failwith $"FinishOracle.refusesMisuse: %A{parked} is not a recvfrom, but %A{other}"

            // A Linux call that stops for its length cell names the cell its
            // park holds, and the client reads it then: a `Syscall` holding a
            // cell of any value or kind changes nothing.
            readsNoArguments
                recvFromFinished
                whole
                [
                    for cell in
                        [
                            CopiedArgument.Readable ((), 0u)
                            CopiedArgument.Readable ((), 16u)
                            CopiedArgument.Readable ((), System.UInt32.MaxValue)
                            CopiedArgument.Unmapped 0UL
                            yield! unreadable ()
                        ] do
                        $"the length cell %A{cell}", withCell cell
                ]

            [ mismatched ; "misuse: a recvfrom given a length cell it never reads" ]
        | _ -> [ mismatched ]
