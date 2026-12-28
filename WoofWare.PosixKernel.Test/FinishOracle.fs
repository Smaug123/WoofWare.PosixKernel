namespace WoofWare.PosixKernel.Test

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
    /// `sendmsg` or a `writev`.
    type private WriteCopied =
        | Buffer of buffer : UserBuffer<unit> * range : CopyRange
        | Vectors of ranges : (UserBuffer<unit> * CopyRange) list

    /// A woken write's progress as a value to compare: what it stopped to
    /// copy, if it did, and what it came to once resumed with the bytes
    /// `ParkedCall.resume` gives, or that resumption's refusal. A write to a
    /// pipe stops as a write to a connection does (`ParkedCall.ofPipe`).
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
                | ConnectionWriteCopy.WriteV paused ->
                    WriteCopied.Vectors (List.ofSeq (PausedWriteVBytes.copyRanges paused))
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
        | Ok (FinishedCall.PipeWrite progress) -> Ok (writeSeen (pausedAs ParkedCall.ofPipe progress))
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

    /// A woken `recvmsg`'s progress as a value to compare: what it had stored
    /// when it stopped for its name's length, if it did, and what it came to once
    /// resumed with the length `ParkedCall.resumeRecvMsg` gives, or that
    /// resumption's refusal.
    let private recvMsgSeen<'Thread, 'Handler when 'Thread : comparison and 'Handler : equality>
        (progress :
            CallProgress<
                PausedRecvMsgNameLength<'Thread, 'Handler, unit>,
                RecvMsgOutcome<unit> * UnixSystem<'Thread, 'Handler, unit>
             >)
        : (UserBuffer<unit> * byte list) list option *
          Result<RecvMsgOutcome<unit> * UnixSystem<'Thread, 'Handler, unit>, string>
        =
        match progress with
        | CallProgress.Answered answer -> None, Ok answer
        | CallProgress.NeedsCopyIn paused ->
            let stored =
                PausedRecvMsgNameLength.received paused
                |> Seq.map (fun (at, bytes) -> at, List.ofSeq bytes)
                |> List.ofSeq

            Some stored, ParkedCall.resumeRecvMsg paused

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
        | FinishedCall.ConnectionRead (FinishedConnectionRead.Read (_, system))
        | FinishedCall.SigSuspend (_, system)
        | FinishedCall.InotifyRead (_, system)
        | FinishedCall.DatagramReceive (FinishedDatagramReceive.Read (_, system))
        | FinishedCall.Futex (_, system) -> Some system
        | FinishedCall.DatagramReceive (FinishedDatagramReceive.RecvFrom progress) ->
            match recvFromSeen progress with
            | _, Ok (_, system) -> Some system
            | _, Error _ -> None
        | FinishedCall.DatagramReceive (FinishedDatagramReceive.RecvMsg progress)
        | FinishedCall.ConnectionRead (FinishedConnectionRead.RecvMsg progress) ->
            match recvMsgSeen progress with
            | _, Ok (_, system) -> Some system
            | _, Error _ -> None
        | FinishedCall.PipeWrite _
        | FinishedCall.ConnectionWrite _ ->
            match writeFinished (Ok finished) with
            | Ok (_, Ok (ProcessFate.Continues (_, system))) -> Some system
            | Ok (_, Ok (ProcessFate.ProcessEnded _))
            | Ok (_, Error _)
            | Error _ -> None
        | FinishedCall.SendFile (ProcessFate.Continues (_, system)) -> Some system
        | FinishedCall.Select finished -> Some finished.SelectSystem
        | FinishedCall.SendFile (ProcessFate.ProcessEnded _)
        | FinishedCall.Sleep _
        | FinishedCall.FifoOpen _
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

    /// Where the progress of a receive that may stop for a length, as
    /// `recvFromSeen` or `recvMsgSeen` sees it, differs from the family's.
    let private sameResumed<'Stop, 'Outcome, 'Thread, 'Handler
        when 'Stop : equality and 'Outcome : equality and 'Thread : comparison and 'Handler : equality>
        (stop : 'Stop option, outcome : Result<'Outcome * UnixSystem<'Thread, 'Handler, unit>, string>)
        (familyStop : 'Stop option, familyOutcome : Result<'Outcome * UnixSystem<'Thread, 'Handler, unit>, string>)
        : string option
        =
        if stop <> familyStop then
            Some $"stopped for %A{stop}, where the family's function stopped for %A{familyStop}"
        else
            match outcome, familyOutcome with
            | Ok answer, Ok familyAnswer -> sameOutcome answer familyAnswer
            | Error refusal, Error familyRefusal when refusal = familyRefusal -> None
            | _ -> Some $"came to %A{outcome} once resumed, where the family's function came to %A{familyOutcome}"

    /// What such a receive came to, as a label: "NeedsCopyIn" first where it
    /// stopped for the length, then the case of its outcome; or
    /// "NeedsCopyIn refused" for a resumption refused.
    let private resumedLabel<'Stop, 'Outcome, 'Thread, 'Handler when 'Thread : comparison and 'Handler : equality>
        (stop : 'Stop option, outcome : Result<'Outcome * UnixSystem<'Thread, 'Handler, unit>, string>)
        : string
        =
        match outcome with
        | Ok (outcome, _) ->
            let outcome = UnionCaseName.ofValue outcome
            if stop.IsSome then $"NeedsCopyIn %s{outcome}" else outcome
        | Error _ -> "NeedsCopyIn refused"

    /// `UnixWait.tryFinish` of `caller` in `system`, held to the finishing
    /// function of the family of the call `caller` is woken in, made of the
    /// same `system`: `finish` must answer the case named as the park's
    /// `ParkedSyscall` case is, holding exactly what that function answers, the
    /// system included, and so whether the thread owes a return to user mode;
    /// or refuse with that function's own refusal. For a write that stops at
    /// its copy, that function is its resumption (`writeWithBytes`) after it,
    /// given the bytes `ParkedCall.resume` gives. Fails the test otherwise.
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
        let finished = UnixWait.tryFinish caller system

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
            | ParkedSyscall.Select _ ->
                held
                    caller
                    kind
                    finished
                    (fun finished ->
                        match finished with
                        | FinishedCall.Select finished -> Some (finished.SelectOutcome, finished.SelectSystem)
                        | _ -> None
                    )
                    (fun refusal ->
                        match refusal with
                        | FinishRefusal.Select refusal -> Some refusal
                        | _ -> None
                    )
                    (UnixSelect.tryFinishSelect caller system)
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
            | ParkedSyscall.ConnectionRead {
                                               Message = Some _
                                           } ->
                held
                    caller
                    kind
                    finished
                    (fun finished ->
                        match finished with
                        | FinishedCall.ConnectionRead (FinishedConnectionRead.RecvMsg progress) ->
                            Some (recvMsgSeen progress)
                        | _ -> None
                    )
                    (fun refusal ->
                        match refusal with
                        | FinishRefusal.Receive refusal -> Some refusal
                        | _ -> None
                    )
                    (UnixReadWrite.tryFinishRecvMsg caller system |> Result.map recvMsgSeen)
                    sameResumed
                    resumedLabel
            | ParkedSyscall.ConnectionRead _ ->
                held
                    caller
                    kind
                    finished
                    (fun finished ->
                        match finished with
                        | FinishedCall.ConnectionRead (FinishedConnectionRead.Read (outcome, system)) ->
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
            | ParkedSyscall.PipeWrite write ->
                let family =
                    match write.Buffer with
                    | TransferBuffer.Vectors _ ->
                        UnixReadWrite.tryFinishWriteV caller system
                        |> Result.map (pausedAs ConnectionWriteCopy.WriteV)
                    | TransferBuffer.Single _ ->
                        UnixReadWrite.tryFinishWrite caller system
                        |> Result.map (pausedAs ConnectionWriteCopy.Write)

                held
                    caller
                    kind
                    finished
                    (fun finished ->
                        match finished with
                        | FinishedCall.PipeWrite progress -> Some (writeSeen (pausedAs ParkedCall.ofPipe progress))
                        | _ -> None
                    )
                    (fun refusal ->
                        match refusal with
                        | FinishRefusal.Write refusal -> Some refusal
                        | _ -> None
                    )
                    (family |> Result.map writeSeen)
                    sameWrite
                    writeLabel
            | ParkedSyscall.ConnectionWrite write ->
                // The family's own finishing function: `finishSendMsg` for a
                // `sendmsg`, `finishWriteV` for a `writev`, and `finishWrite`
                // for a write or send.
                let family =
                    match write.Call, write.Buffer with
                    | TcpSendCall.SendMsg _, _ ->
                        UnixReadWrite.tryFinishSendMsg caller system
                        |> Result.map (pausedAs ConnectionWriteCopy.SendMsg)
                        |> Result.mapError FinishRefusal.SendMsg
                    | TcpSendCall.Write, TransferBuffer.Vectors _ ->
                        UnixReadWrite.tryFinishWriteV caller system
                        |> Result.map (pausedAs ConnectionWriteCopy.WriteV)
                        |> Result.mapError FinishRefusal.Write
                    | TcpSendCall.Write, TransferBuffer.Single _
                    | TcpSendCall.Send _, _ ->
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
            | ParkedSyscall.SendFile _ ->
                held
                    caller
                    kind
                    finished
                    (fun finished ->
                        match finished with
                        | FinishedCall.SendFile fate -> Some fate
                        | _ -> None
                    )
                    (fun refusal ->
                        match refusal with
                        | FinishRefusal.SendFile refusal -> Some refusal
                        | _ -> None
                    )
                    (UnixReadWrite.tryFinishSendFile caller system)
                    (fun fate familyFate ->
                        if fate = familyFate then
                            None
                        else
                            Some $"came to %A{fate}, where the family's function came to %A{familyFate}"
                    )
                    (fun fate ->
                        match fate with
                        | ProcessFate.ProcessEnded _ -> "ProcessEnded"
                        | ProcessFate.Continues (outcome, _) -> UnionCaseName.ofValue outcome
                    )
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
                        sameResumed
                        resumedLabel
                | ParkedDatagramReceiveCall.ReceiveMessage _ ->
                    held
                        caller
                        kind
                        finished
                        (fun finished ->
                            match finished with
                            | FinishedCall.DatagramReceive (FinishedDatagramReceive.RecvMsg progress) ->
                                Some (recvMsgSeen progress)
                            | _ -> None
                        )
                        (fun refusal ->
                            match refusal with
                            | FinishRefusal.Receive refusal -> Some refusal
                            | _ -> None
                        )
                        (UnixReadWrite.tryFinishRecvMsg caller system |> Result.map recvMsgSeen)
                        sameResumed
                        resumedLabel
            | ParkedSyscall.Sleep _
            | ParkedSyscall.FifoOpen _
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

    /// What the finishing functions of a write do with the woken thread
    /// `caller`, parked in a write, `writev`, send or `sendmsg`, to a pipe or a
    /// connection, failing the test unless each that finishes another family
    /// refuses it, naming the one to call: `finishWrite`, which finishes a write
    /// or a send, `finishWriteV` a `writev` and `finishSendMsg` a `sendmsg`.
    /// Answers a label of the refusal it reached, and none for a thread parked
    /// in any other call.
    let refusesOtherFamily<'Thread, 'Handler when 'Thread : comparison and 'Handler : equality>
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
            | other -> failwith $"FinishOracle.refusesOtherFamily: %O{caller} is not woken in a call: %A{other}"

        let fail (what : string) : 'a =
            failwith $"finishing %O{caller}, parked in %s{UnionCaseName.ofValue parked}: %s{what}"

        let refuses (name : string) (instead : string) (what : string) (finish : unit -> unit) : string =
            try
                finish ()
                fail $"%s{name} of a %s{what} did not throw"
            with :? System.InvalidOperationException as e when e.Message.Contains instead ->
                $"misuse: %s{name} of a %s{what}"

        let finishWrite () =
            UnixReadWrite.finishWrite caller system |> ignore

        let finishWriteV () =
            UnixReadWrite.finishWriteV caller system |> ignore

        let finishSendMsg () =
            UnixReadWrite.finishSendMsg caller system |> ignore

        match parked with
        | ParkedSyscall.ConnectionWrite {
                                            Call = TcpSendCall.SendMsg _
                                        } ->
            [
                refuses "finishWrite" "finishSendMsg" "sendmsg" finishWrite
                refuses "finishWriteV" "finishSendMsg" "sendmsg" finishWriteV
            ]
        | ParkedSyscall.ConnectionWrite {
                                            Buffer = TransferBuffer.Vectors _
                                        }
        | ParkedSyscall.PipeWrite {
                                      Buffer = TransferBuffer.Vectors _
                                  } ->
            [
                refuses "finishWrite" "finishWriteV" "writev" finishWrite
                refuses "finishSendMsg" "finishWriteV" "writev" finishSendMsg
            ]
        | ParkedSyscall.ConnectionWrite _
        | ParkedSyscall.PipeWrite _ ->
            [
                refuses "finishSendMsg" "finishWrite" "write" finishSendMsg
                refuses "finishWriteV" "finishWrite" "write" finishWriteV
            ]
        | _ -> []
