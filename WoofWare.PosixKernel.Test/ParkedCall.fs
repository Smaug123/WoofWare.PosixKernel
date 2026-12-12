namespace WoofWare.PosixKernel.Test

open System.Collections.Immutable
open WoofWare.PosixKernel

/// The `Syscall` a test hands `UnixWait.finish` for a thread it parked through
/// a call's own function rather than through `UnixSystem.step`.
[<RequireQualifiedAccess>]
module internal ParkedCall =

    /// A buffer of `count` bytes, each its offset into the buffer, so that the
    /// same range of it gives the same bytes to every resumption.
    let buffer (count : int) : ImmutableArray<byte> =
        ImmutableArray.Create<byte> (Array.init count byte)

    /// A `struct msghdr` with no name and no control data, whose iovecs, of
    /// `lengths` bytes, hold `bytes` gathered in order: the iovec at offset
    /// `start` of the gathered bytes holds the next of them.
    let sentMessage (lengths : int list) (bytes : ImmutableArray<byte>) : SentMessage<unit> =
        if List.sum lengths <> bytes.Length then
            failwith $"ParkedCall.sentMessage: iovecs of %A{lengths} bytes cannot hold %d{bytes.Length}"

        let vectors =
            lengths
            |> List.mapFold
                (fun start length ->
                    {
                        SentBase = CopiedArgument.Readable ((), ImmutableArray.Create (bytes, start, length))
                        SentLength = uint64 length
                    },
                    start + length
                )
                0
            |> fst

        {
            SentName = CopiedArgument.Unmapped 0UL
            SentNameLength = 0u
            SentVectors = CopiedArgument.Readable ((), ImmutableArray.CreateRange vectors)
            SentVectorCount = uint64 vectors.Length
            SentControl = CopiedArgument.Unmapped 0UL
            SentControlLength = 0UL
        }

    /// A `Syscall` of a case that parks a thread in `parked`, or, for a reserved
    /// park, of the reserved case naming the same call. Only its case is
    /// meant: its arguments are placeholders. A write, send or `sendmsg`
    /// holds its buffer or message as `CopiedArgument.Opaque`, and a
    /// `recvfrom` its length cell: `UnixWait.finish` reads none of them, but
    /// stops the woken call to copy from the storage it slept naming
    /// (`resume`, `resumeRecvFrom`).
    let ofPark<'Thread, 'Handler when 'Thread : comparison and 'Handler : equality>
        (parked : ParkedSyscall<unit>)
        : Syscall<'Thread, 'Handler, unit>
        =
        match parked with
        | ParkedSyscall.EpollWait _ -> Syscall.EpollWait (0, UserBuffer.Mapped (), 1, -1)
        | ParkedSyscall.Kevent _ -> Syscall.Kevent (0, [], 0, UserBuffer.Mapped (), 1, TimespecArgument.Null)
        | ParkedSyscall.Flock _ -> Syscall.FLock (0, 0)
        | ParkedSyscall.Poll _
        | ParkedSyscall.KqueuePoll _ -> Syscall.Poll (CopiedArgument.Readable ((), []), 0u, -1)
        | ParkedSyscall.Accept _ -> Syscall.Accept (0, UserBuffer.Mapped (), Some 16u, 0)
        | ParkedSyscall.PipeRead _
        | ParkedSyscall.InotifyRead _ -> Syscall.Read (0, UserBuffer.Mapped (), 0UL)
        | ParkedSyscall.ConnectionRead read ->
            match read.Call with
            | TcpReceiveCall.Read -> Syscall.Read (0, UserBuffer.Mapped (), 0UL)
            | TcpReceiveCall.Receive
            | TcpReceiveCall.Peek -> Syscall.Recv (0, UserBuffer.Mapped (), 0UL, 0)
        | ParkedSyscall.PipeWrite write -> Syscall.Write (0, CopiedArgument.Opaque, uint64 write.Count)
        | ParkedSyscall.ConnectionWrite write ->
            match write.Call with
            | TcpSendCall.Write -> Syscall.Write (0, CopiedArgument.Opaque, uint64 write.Count)
            | TcpSendCall.Send _ -> Syscall.Send (0, CopiedArgument.Opaque, uint64 write.Count, 0)
            | TcpSendCall.SendMsg _ -> Syscall.SendMsg (0, CopiedArgument.Opaque, 0)
        | ParkedSyscall.SigSuspend -> Syscall.Pause
        | ParkedSyscall.Futex _ ->
            Syscall.Futex (0UL, 0, 0, CopiedArgument.Readable ((), 0u), TimespecArgument.Null, 0u)
        | ParkedSyscall.Sleep _ -> Syscall.Nanosleep NanosleepArguments.NanosleepArguments
        | ParkedSyscall.FifoOpen _ -> Syscall.Open (PathArgumentBytes.Unreadable, 0, 0)
        | ParkedSyscall.Select _ -> Syscall.Select SelectArguments.SelectArguments
        | ParkedSyscall.SignalWait _ -> Syscall.SigWait SigWaitArguments.SigWaitArguments
        | ParkedSyscall.DatagramReceive receive ->
            match receive.Call with
            | ParkedDatagramReceiveCall.Read -> Syscall.Read (0, UserBuffer.Mapped (), 0UL)
            | ParkedDatagramReceiveCall.Receive _ -> Syscall.Recv (0, UserBuffer.Mapped (), 0UL, 0)
            | ParkedDatagramReceiveCall.ReceiveFrom (_, _, source, _, _) ->
                Syscall.RecvFrom (0, UserBuffer.Mapped (), 0UL, 0, source, CopiedArgument.Opaque)
        | ParkedSyscall.DatagramSend _ ->
            Syscall.SendTo (0, CopiedArgument.Readable ((), buffer 0), 0UL, 0, CopiedArgument.Unmapped 0UL, 0u)
        | ParkedSyscall.Connect _ -> Syscall.Connect (0, CopiedArgument.Addressless, 0u)

    /// `ofPark` of the park the thread `caller` names is in, or `None` if the
    /// system holds no such thread or it is not parked.
    let tryOfThread<'Thread, 'Handler when 'Thread : comparison and 'Handler : equality>
        (caller : Caller<'Thread>)
        (system : UnixSystem<'Thread, 'Handler, unit>)
        : Syscall<'Thread, 'Handler, unit> option
        =
        let pid = Caller.processId caller

        if Set.contains pid (UnixSystem.processIds system) then
            Map.tryFind (Caller.thread caller) (UnixSystem.threads pid system)
            |> Option.bind UnixThreadState.parkedIn
            |> Option.map ofPark
        else
            None

    /// `ofPark` of the park the thread `caller` names is in. Fails loudly unless
    /// it is parked.
    let ofThread<'Thread, 'Handler when 'Thread : comparison and 'Handler : equality>
        (caller : Caller<'Thread>)
        (system : UnixSystem<'Thread, 'Handler, unit>)
        : Syscall<'Thread, 'Handler, unit>
        =
        match tryOfThread caller system with
        | Some call -> call
        | None -> failwith $"ParkedCall.ofThread: %O{caller} is not parked"

    /// The bytes of a buffer, each its offset into the buffer, that `range`
    /// names: of `buffer`, the same range of it.
    let bytesOf (range : CopyRange) : ImmutableArray<byte> =
        ImmutableArray.Create<byte> (Array.init range.ByteCount (fun i -> byte (range.FirstByte + i)))

    /// The woken write to a pipe or a connection `paused` stopped, resumed
    /// with the bytes it names of the buffer it names, which holds its offsets
    /// (`bytesOf`): the call's fate, or the resumption's refusal, described.
    /// Fails the test if the resumption delivers bytes out of the machine,
    /// which no woken write does.
    let resumeWrite<'Thread, 'Handler when 'Thread : comparison and 'Handler : equality>
        (paused : PausedWrite<'Thread, 'Handler, unit>)
        : Result<ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, unit>, string>
        =
        match UnixReadWrite.tryWriteWithBytes (bytesOf (PausedWrite.copyRange paused)) paused with
        | Ok (fate, None) -> Ok fate
        | Ok (_, Some delivery) -> failwith $"ParkedCall.resumeWrite: a woken write delivered %A{delivery}"
        | Error refusal -> Error $"%A{refusal}"

    /// The woken write, send or `sendmsg` to a connection `copy` stopped,
    /// resumed with the bytes it names of each buffer it names, each of which
    /// holds its offsets (`bytesOf`): the call's fate, or the resumption's
    /// refusal, described. Fails the test if the resumption delivers bytes out
    /// of the machine, which no write to a connection does.
    let resume<'Thread, 'Handler when 'Thread : comparison and 'Handler : equality>
        (copy : ConnectionWriteCopy<'Thread, 'Handler, unit>)
        : Result<ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, unit>, string>
        =
        match copy with
        | ConnectionWriteCopy.Write paused -> resumeWrite paused
        | ConnectionWriteCopy.SendMsg paused ->
            let bytes =
                PausedSendMsgBytes.copyRanges paused
                |> Seq.map (snd >> bytesOf)
                |> ImmutableArray.CreateRange

            UnixReadWrite.trySendMsgWithBytes bytes paused
            |> Result.mapError (fun refusal -> $"%A{refusal}")

    /// The woken `recvfrom` `paused` stopped for its length cell, resumed with
    /// a cell holding 16: the call's outcome, or the resumption's refusal,
    /// described.
    let resumeRecvFrom<'Thread, 'Handler when 'Thread : comparison and 'Handler : equality>
        (paused : PausedRecvFrom<'Thread, 'Handler, unit>)
        : Result<RecvFromOutcome * UnixSystem<'Thread, 'Handler, unit>, string>
        =
        UnixReadWrite.tryRecvFromWithLength 16u paused
        |> Result.mapError (fun refusal -> $"%A{refusal}")
