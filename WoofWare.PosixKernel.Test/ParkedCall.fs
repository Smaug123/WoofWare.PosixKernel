namespace WoofWare.PosixKernel.Test

open System.Collections.Immutable
open WoofWare.PosixKernel

/// The memory a test's client holds for a call that copies from it, and the
/// resumption of a woken call that stopped to copy, with bytes of that memory.
[<RequireQualifiedAccess>]
module internal ParkedCall =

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

    /// The woken `writev` to a pipe or a connection `paused` stopped, resumed as
    /// `resumeWrite` resumes a write, each iovec's storage holding its own
    /// offsets.
    let resumeWriteV<'Thread, 'Handler when 'Thread : comparison and 'Handler : equality>
        (paused : PausedWriteVBytes<'Thread, 'Handler, unit>)
        : Result<ProcessFate<WriteOutcome<'Thread>, 'Thread, 'Handler, unit>, string>
        =
        let bytes =
            PausedWriteVBytes.copyRanges paused
            |> Seq.map (snd >> bytesOf)
            |> ImmutableArray.CreateRange

        match UnixReadWrite.tryWritevWithBytes bytes paused with
        | Ok (fate, None) -> Ok fate
        | Ok (_, Some delivery) -> failwith $"ParkedCall.resumeWriteV: a woken writev delivered %A{delivery}"
        | Error refusal -> Error $"%A{refusal}"

    /// Where a woken write to a pipe stops, as one to a connection does.
    let ofPipe<'Thread, 'Handler when 'Thread : comparison and 'Handler : equality>
        (copy : PipeWriteCopy<'Thread, 'Handler, unit>)
        : ConnectionWriteCopy<'Thread, 'Handler, unit>
        =
        match copy with
        | PipeWriteCopy.Write paused -> ConnectionWriteCopy.Write paused
        | PipeWriteCopy.WriteV paused -> ConnectionWriteCopy.WriteV paused

    /// The woken write, `writev`, send or `sendmsg` to a connection `copy` stopped,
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
        | ConnectionWriteCopy.WriteV paused -> resumeWriteV paused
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

    /// The woken `recvmsg` `paused` stopped for its name's length, resumed with
    /// 16: the call's outcome, or the resumption's refusal, described.
    let resumeRecvMsg<'Thread, 'Handler when 'Thread : comparison and 'Handler : equality>
        (paused : PausedRecvMsgNameLength<'Thread, 'Handler, unit>)
        : Result<RecvMsgOutcome<unit> * UnixSystem<'Thread, 'Handler, unit>, string>
        =
        UnixReadWrite.tryRecvMsgWithNameLength 16u paused
        |> Result.mapError (fun refusal -> $"%A{refusal}")
