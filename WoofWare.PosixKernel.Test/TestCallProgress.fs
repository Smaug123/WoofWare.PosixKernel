namespace WoofWare.PosixKernel.Test

open System
open System.Collections.Immutable
open FsCheck
open FsCheck.FSharp
open FsUnitTyped
open NUnit.Framework
open WoofWare.PosixKernel

/// The paused-call protocol as a client meets it: which bytes a paused call
/// asks for, what resuming it with the wrong bytes does, and the calls that
/// answer without stopping because they copy nothing.
///
/// What each call answers is held to the internal steps it is made of by the
/// helpers every other test writes through (`WriteOutcomes`, `CopyIn`,
/// `SockOptCalls`); this fixture is about the protocol's own promises.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestCallProgress =

    /// What a write under the property below came to.
    [<RequireQualifiedAccess>]
    type private Reached =
        /// Answered before the copy.
        | Answered
        /// Stopped at the copy, asking for every byte.
        | PausedWhole
        /// Stopped at the copy, asking for fewer bytes than the write was of.
        | PausedShort

    let private platforms : SimulatedUnixPlatform list =
        [
            SimulatedUnixPlatform.linuxX64
            SimulatedUnixPlatform.linuxArm64
            SimulatedUnixPlatform.macOsArm64
        ]

    let private systemOn (platform : SimulatedUnixPlatform) : UnixSystem<int, string, unit> =
        UnixSystem.initial platform
        |> Launched.boot UnixSystem.pipedStandardStreams 0 (CpuId 0)

    let private payload (count : int) : ImmutableArray<byte> =
        ImmutableArray.Create<byte> (Array.init count (fun i -> byte (i % 251)))

    let private nonBlocking
        (fd : int)
        (value : bool)
        (system : UnixSystem<int, string, unit>)
        : UnixSystem<int, string, unit>
        =
        snd (UnixDescriptor.setNonBlocking (Callers.leader system) fd value system)

    /// A pipe on `platform`, `prefill` bytes into it as far as it takes them
    /// without blocking, and its write end blocking or not as `writeNonBlocking`
    /// says: the write end and the system.
    let private pipeWith
        (platform : SimulatedUnixPlatform)
        (prefill : int)
        (writeNonBlocking : bool)
        : int * UnixSystem<int, string, unit>
        =
        let writeFd, system =
            let system = systemOn platform

            match UnixPipe.tryPipe2 (Callers.leader system) 0 (UserBuffer.Mapped ()) system with
            | Ok (Pipe2Answer.Created (_, writeFd), system) -> writeFd, system
            | other -> failwith $"pipe2 did not make a pipe: %A{other}"

        let filled =
            match
                WriteOutcomes.admitThenWrite
                    0
                    writeFd
                    (UserBuffer.Mapped ())
                    (payload prefill)
                    (nonBlocking writeFd true system)
            with
            | Ok (WriteStep.Returns (_, system)) -> system
            | other -> failwith $"filling the pipe with %d{prefill} bytes answered %A{other}"

        writeFd, nonBlocking writeFd writeNonBlocking filled

    [<Test>]
    let ``a paused write asks for bytes from the start of its buffer, never more than it was given, and resumes as a value``
        ()
        : unit
        =
        let gen =
            gen {
                let! platform = Gen.elements platforms
                let! prefill = Gen.frequency [ 2, Gen.constant 0 ; 3, Gen.choose (0, 80000) ]
                let! writeNonBlocking = Gen.elements [ true ; false ]

                let! count = Gen.frequency [ 1, Gen.constant 0 ; 3, Gen.choose (1, 100) ; 3, Gen.choose (1, 140000) ]

                return platform, prefill, writeNonBlocking, count
            }

        let property
            (cover : Reached -> unit)
            ((platform, prefill, writeNonBlocking, count) : SimulatedUnixPlatform * int * bool * int)
            : unit
            =
            let writeFd, system = pipeWith platform prefill writeNonBlocking

            match
                UnixReadWrite.write (Callers.thread 0 system) writeFd (UserBuffer.Mapped ()) (uint64 count) system
            with
            | CallProgress.Answered _ -> cover Reached.Answered
            | CallProgress.NeedsCopyIn paused ->
                let range = PausedWrite.copyRange paused
                range.FirstByte |> shouldEqual 0
                (range.ByteCount > 0 && range.ByteCount <= count) |> shouldEqual true

                cover (
                    if range.ByteCount < count then
                        Reached.PausedShort
                    else
                        Reached.PausedWhole
                )

                for wrong in [ range.ByteCount - 1 ; range.ByteCount + 1 ] do
                    Assert.Throws<InvalidOperationException> (fun () ->
                        UnixReadWrite.writeWithBytes (payload wrong) paused |> ignore
                    )
                    |> ignore

                let bytes = payload range.ByteCount
                let first = UnixReadWrite.writeWithBytes bytes paused
                let second = UnixReadWrite.writeWithBytes bytes paused

                match first, second with
                | (ProcessFate.Continues (outcome, after), delivery),
                  (ProcessFate.Continues (outcome', after'), delivery') ->
                    outcome' |> shouldEqual outcome
                    delivery' |> shouldEqual delivery
                    (after' = after) |> shouldEqual true
                | first, second -> failwith $"a write into a pipe ended the process: %A{first}, %A{second}"

            // And the whole write, against the internal steps it is made of.
            WriteOutcomes.admitThenWrite 0 writeFd (UserBuffer.Mapped ()) (payload count) system
            |> ignore

        let coverage =
            CoverageSample.check (Config.QuickThrowOnFailure.WithMaxTest 300) (Arb.fromGen gen) property

        for reached in [ Reached.Answered ; Reached.PausedWhole ; Reached.PausedShort ] do
            (coverage.Count reached >= 20) |> shouldEqual true

    let private socketOn (platform : SimulatedUnixPlatform) : int * UnixSystem<int, string, unit> =
        let system = systemOn platform

        // AF_INET and SOCK_STREAM are 2 and 1 under both flavours.
        match UnixSocket.socket (Callers.leader system) SimulatedUnixPlatform.internetAddressFamily 1 0 system with
        | DescriptorAnswer.Returned fd, system -> fd, system
        | DescriptorAnswer.Failed error, _ -> failwith $"socket failed with %O{error}"

    [<Test>]
    let ``a bind that copies no bytes of its sockaddr answers without stopping`` () : unit =
        let fd, system = socketOn SimulatedUnixPlatform.linuxX64

        match UnixSocket.bind (Callers.leader system) fd (UserBuffer.Mapped ()) 0u system with
        | CallProgress.Answered (BindAnswer.Failed _, after) -> (after = system) |> shouldEqual true
        | other -> failwith $"a bind of a zero-length sockaddr answered %A{other}"

    [<Test>]
    let ``a bind resumed with other than the bytes it asked for fails loudly`` () : unit =
        let fd, system = socketOn SimulatedUnixPlatform.linuxX64

        match UnixSocket.bind (Callers.leader system) fd (UserBuffer.Mapped ()) 16u system with
        | CallProgress.NeedsCopyIn paused ->
            let range = PausedBind.copyRange paused

            range
            |> shouldEqual
                {
                    FirstByte = 0
                    ByteCount = 16
                }

            for wrong in [ 0 ; 15 ; 17 ] do
                Assert.Throws<InvalidOperationException> (fun () ->
                    UnixSocket.bindWithAddress (payload wrong) paused |> ignore
                )
                |> ignore
        | other -> failwith $"a bind of a 16-byte sockaddr answered %A{other} before the copy"

    /// Each public function that resumes a paused call, by name, applied to the
    /// null paused value that `Unchecked.defaultof` or C# `default` makes.
    let private resumesOfNull : (string * (unit -> unit)) list =
        let path = PathArg.ofText "/a"
        let bytes = ImmutableArray<byte>.Empty

        [
            "UnixPathResolution.accessWithPath",
            fun () ->
                UnixPathResolution.accessWithPath path Unchecked.defaultof<PausedAccess<int, string, unit>>
                |> ignore<SyscallAnswer>
            "UnixInotify.inotifyAddWatchWithPath",
            fun () ->
                UnixInotify.inotifyAddWatchWithPath path Unchecked.defaultof<PausedInotifyAddWatch<int, string, unit>>
                |> ignore<SyscallAnswer * UnixSystem<int, string, unit>>
            "UnixNamespace.renameWithDestination",
            fun () ->
                UnixNamespace.renameWithDestination path Unchecked.defaultof<PausedRename<int, string, unit>>
                |> ignore<SyscallAnswer * UnixSystem<int, string, unit>>
            "UnixNamespace.cloneFileWithSource",
            fun () ->
                UnixNamespace.cloneFileWithSource path Unchecked.defaultof<PausedCloneFileSource<int, string, unit>>
                |> ignore<
                    CallProgress<PausedCloneFile<int, string, unit>, SyscallAnswer * UnixSystem<int, string, unit>>
                    >
            "UnixNamespace.cloneFileWithDestination",
            fun () ->
                UnixNamespace.cloneFileWithDestination path Unchecked.defaultof<PausedCloneFile<int, string, unit>>
                |> ignore<SyscallAnswer * UnixSystem<int, string, unit>>
            "UnixNamespace.symlinkWithPath",
            fun () ->
                UnixNamespace.symlinkWithPath path Unchecked.defaultof<PausedSymlink<int, string, unit>>
                |> ignore<SyscallAnswer * UnixSystem<int, string, unit>>
            "UnixNamespace.linkWithDestination",
            fun () ->
                UnixNamespace.linkWithDestination path Unchecked.defaultof<PausedLink<int, string, unit>>
                |> ignore<SyscallAnswer * UnixSystem<int, string, unit>>
            "UnixFutex.futexWithWord",
            fun () ->
                UnixFutex.futexWithWord 0u Unchecked.defaultof<PausedFutexWait<int, string, unit>>
                |> ignore<SyscallOutcome * UnixSystem<int, string, unit>>
            "UnixReadWrite.writeWithBytes",
            fun () ->
                UnixReadWrite.writeWithBytes bytes Unchecked.defaultof<PausedWrite<int, string, unit>>
                |> ignore<ProcessFate<WriteOutcome<int>, int, string, unit> * Delivery option>
            "UnixReadWrite.sendWithBytes",
            fun () ->
                UnixReadWrite.sendWithBytes bytes Unchecked.defaultof<PausedSend<int, string, unit>>
                |> ignore<ProcessFate<WriteOutcome<int>, int, string, unit>>
            "UnixReadWrite.sendtoWithAddress",
            fun () ->
                UnixReadWrite.sendtoWithAddress bytes Unchecked.defaultof<PausedSendToAddress<int, string, unit>>
                |> ignore<CallProgress<PausedSend<int, string, unit>, ProcessFate<WriteOutcome<int>, int, string, unit>>>
            "UnixReadWrite.sendmsgWithHeader",
            fun () ->
                UnixReadWrite.sendmsgWithHeader
                    {
                        MessageName = UserBuffer.Unmapped 0UL
                        MessageNameLength = 0u
                        MessageVectors = UserBuffer.Unmapped 0UL
                        MessageVectorCount = 0UL
                        MessageControl = UserBuffer.Unmapped 0UL
                        MessageControlLength = 0UL
                    }
                    Unchecked.defaultof<PausedSendMsgHeader<int, string, unit>>
                |> ignore<
                    CallProgress<SendMsgCopy<int, string, unit>, ProcessFate<WriteOutcome<int>, int, string, unit>>
                    >
            "UnixReadWrite.sendmsgWithName",
            fun () ->
                UnixReadWrite.sendmsgWithName bytes Unchecked.defaultof<PausedSendMsgName<int, string, unit>>
                |> ignore<
                    CallProgress<SendMsgCopy<int, string, unit>, ProcessFate<WriteOutcome<int>, int, string, unit>>
                    >
            "UnixReadWrite.sendmsgWithVectors",
            fun () ->
                UnixReadWrite.sendmsgWithVectors
                    ImmutableArray.Empty
                    Unchecked.defaultof<PausedSendMsgVectors<int, string, unit>>
                |> ignore<
                    CallProgress<SendMsgCopy<int, string, unit>, ProcessFate<WriteOutcome<int>, int, string, unit>>
                    >
            "UnixReadWrite.sendmsgWithBytes",
            fun () ->
                UnixReadWrite.sendmsgWithBytes
                    ImmutableArray.Empty
                    Unchecked.defaultof<PausedSendMsgBytes<int, string, unit>>
                |> ignore<ProcessFate<WriteOutcome<int>, int, string, unit>>
            "UnixReadWrite.recvfromWithLength",
            fun () ->
                UnixReadWrite.recvfromWithLength 16u Unchecked.defaultof<PausedRecvFrom<int, string, unit>>
                |> ignore<RecvFromOutcome * UnixSystem<int, string, unit>>
            "UnixReadWrite.recvmsgWithHeader",
            fun () ->
                UnixReadWrite.recvmsgWithHeader
                    {
                        MessageName = UserBuffer.Unmapped 0UL
                        MessageNameLength = 0u
                        MessageVectors = UserBuffer.Unmapped 0UL
                        MessageVectorCount = 0UL
                        MessageControl = UserBuffer.Unmapped 0UL
                        MessageControlLength = 0UL
                    }
                    Unchecked.defaultof<PausedRecvMsgHeader<int, string, unit>>
                |> ignore<
                    CallProgress<RecvMsgCopy<int, string, unit>, RecvMsgOutcome<unit> * UnixSystem<int, string, unit>>
                    >
            "UnixReadWrite.recvmsgWithVectors",
            fun () ->
                UnixReadWrite.recvmsgWithVectors
                    ImmutableArray.Empty
                    Unchecked.defaultof<PausedRecvMsgVectors<int, string, unit>>
                |> ignore<
                    CallProgress<
                        PausedRecvMsgNameLength<int, string, unit>,
                        RecvMsgOutcome<unit> * UnixSystem<int, string, unit>
                     >
                    >
            "UnixReadWrite.recvmsgWithNameLength",
            fun () ->
                UnixReadWrite.recvmsgWithNameLength 16u Unchecked.defaultof<PausedRecvMsgNameLength<int, string, unit>>
                |> ignore<RecvMsgOutcome<unit> * UnixSystem<int, string, unit>>
            "UnixReadWrite.pwriteWithBytes",
            fun () ->
                UnixReadWrite.pwriteWithBytes bytes Unchecked.defaultof<PausedPWrite<int, string, unit>>
                |> ignore<WriteAnswer * UnixSystem<int, string, unit>>
            "UnixReadWrite.readvWithVectors",
            fun () ->
                UnixReadWrite.readvWithVectors ImmutableArray.Empty Unchecked.defaultof<PausedReadV<int, string, unit>>
                |> ignore<ReadOutcome * UnixSystem<int, string, unit>>
            "UnixReadWrite.writevWithVectors",
            fun () ->
                UnixReadWrite.writevWithVectors
                    ImmutableArray.Empty
                    Unchecked.defaultof<PausedWriteV<int, string, unit>>
                |> ignore<
                    CallProgress<PausedWriteVBytes<int, string, unit>, ProcessFate<WriteOutcome<int>, int, string, unit>>
                    >
            "UnixReadWrite.writevWithBytes",
            fun () ->
                UnixReadWrite.writevWithBytes
                    ImmutableArray.Empty
                    Unchecked.defaultof<PausedWriteVBytes<int, string, unit>>
                |> ignore<ProcessFate<WriteOutcome<int>, int, string, unit> * Delivery option>
            "UnixReadWrite.preadvWithVectors",
            fun () ->
                UnixReadWrite.preadvWithVectors
                    ImmutableArray.Empty
                    Unchecked.defaultof<PausedPReadV<int, string, unit>>
                |> ignore<ReadAnswer * UnixSystem<int, string, unit>>
            "UnixReadWrite.pwritevWithVectors",
            fun () ->
                UnixReadWrite.pwritevWithVectors
                    ImmutableArray.Empty
                    Unchecked.defaultof<PausedPWriteV<int, string, unit>>
                |> ignore<
                    CallProgress<PausedPWriteVBytes<int, string, unit>, WriteAnswer * UnixSystem<int, string, unit>>
                    >
            "UnixReadWrite.pwritevWithBytes",
            fun () ->
                UnixReadWrite.pwritevWithBytes
                    ImmutableArray.Empty
                    Unchecked.defaultof<PausedPWriteVBytes<int, string, unit>>
                |> ignore<WriteAnswer * UnixSystem<int, string, unit>>
            "UnixSocket.bindWithAddress",
            fun () ->
                UnixSocket.bindWithAddress bytes Unchecked.defaultof<PausedBind<int, string, unit>>
                |> ignore<BindAnswer * UnixSystem<int, string, unit>>
            "UnixSocket.setsockoptWithValue",
            fun () ->
                UnixSocket.setsockoptWithValue bytes Unchecked.defaultof<PausedSetSockOpt<int, string, unit>>
                |> ignore<SetSockOptAnswer * UnixSystem<int, string, unit>>
            "UnixSocket.getsockoptWithLength",
            fun () ->
                UnixSocket.getsockoptWithLength 4u Unchecked.defaultof<PausedGetSockOpt<int, string, unit>>
                |> ignore<GetSockOptAnswer * UnixSystem<int, string, unit>>
            "UnixConnection.connectWithAddress",
            fun () ->
                UnixConnection.connectWithAddress bytes Unchecked.defaultof<PausedConnect<int, string, unit>>
                |> ignore<SyscallOutcome * UnixSystem<int, string, unit>>
            "UnixPoll.pollWithEntries",
            fun () ->
                UnixPoll.pollWithEntries [] Unchecked.defaultof<PausedPoll<int, string, unit>>
                |> ignore<PollOutcome * UnixSystem<int, string, unit>>
            "UnixSelect.selectWithSets",
            fun () ->
                UnixSelect.selectWithSets
                    {
                        ReadSet = bytes
                        WriteSet = bytes
                        ErrorSet = bytes
                    }
                    Unchecked.defaultof<PausedSelect<int, string, unit>>
                |> ignore<SelectOutcome * UnixSystem<int, string, unit>>
            "UnixConnectx.connectxWithArguments",
            fun () ->
                UnixConnectx.connectxWithArguments
                    bytes
                    ImmutableArray.Empty
                    Unchecked.defaultof<PausedConnectxArguments<int, string, unit>>
                |> ignore<
                    CallProgress<PausedConnectxData<int, string, unit>, ConnectxAnswer * UnixSystem<int, string, unit>>
                    >
            "UnixConnectx.connectxWithBytes",
            fun () ->
                UnixConnectx.connectxWithBytes
                    ImmutableArray.Empty
                    Unchecked.defaultof<PausedConnectxData<int, string, unit>>
                |> ignore<ConnectxAnswer * UnixSystem<int, string, unit>>
        ]

    let private resumeOfNullCases () : TestCaseData seq =
        resumesOfNull
        |> Seq.map (fun (name : string, _) -> TestCaseData(name).SetName $"%s{name} fails loudly on a null paused call")

    /// A null paused call is a bug in the client, which every resume reports the
    /// same way, naming itself, rather than as a NullReferenceException from
    /// inside the call.
    [<TestCaseSource(nameof resumeOfNullCases)>]
    let ``a resume fails loudly on a null paused call`` (name : string) : unit =
        let resume =
            resumesOfNull
            |> List.find (fun (candidate : string, _) -> candidate = name)
            |> snd

        let exn = Assert.Throws<ArgumentNullException> (fun () -> resume ())
        exn.ParamName |> shouldEqual "paused"
        exn.Message |> shouldContainText name
        exn.Message |> shouldContainText "Unchecked.defaultof"

    [<Test>]
    let ``every public resume is in the null-paused-call cases`` () : unit =
        // A resume is a public function that takes a paused call: one of the
        // `Paused*` types, generic in the thread and the handler.
        let isPaused (t : Type) : bool =
            t.IsGenericType
            && t.Namespace = "WoofWare.PosixKernel"
            && t.Name.StartsWith ("Paused", StringComparison.Ordinal)

        let resumes =
            typeof<CopyRange>.Assembly.GetExportedTypes ()
            |> Seq.collect (fun (t : Type) ->
                t.GetMethods (Reflection.BindingFlags.Public ||| Reflection.BindingFlags.Static)
                |> Seq.filter (fun (m : Reflection.MethodInfo) ->
                    m.GetParameters ()
                    |> Array.exists (fun (p : Reflection.ParameterInfo) -> isPaused p.ParameterType)
                )
                |> Seq.map (fun (m : Reflection.MethodInfo) -> $"%s{t.Name}.%s{m.Name}")
            )
            // What a paused call says of itself resumes nothing, and nor does
            // a case of the unions of the copies a `sendmsg` or `recvmsg` stops
            // at next, or of the unions of a woken connection or pipe write's.
            |> Seq.filter (fun (name : string) ->
                not (name.Contains ".copyRange")
                && name <> "PausedWrite.buffer"
                && name <> "PausedRecvFrom.received"
                && name <> "PausedRecvFrom.buffer"
                && name <> "PausedRecvFrom.lengthCell"
                && name <> "PausedSendMsgVectors.count"
                && name <> "PausedRecvMsgVectors.count"
                && name <> "PausedRecvMsgNameLength.received"
                && name <> "PausedRecvMsgNameLength.message"
                && name <> "PausedPReadV.count"
                && name <> "PausedReadV.count"
                && name <> "PausedWriteV.count"
                && name <> "PausedPWriteV.count"
                && name <> "PausedPoll.count"
                && name <> "PausedSelect.setBytes"
                && name <> "PausedConnectxArguments.addressRange"
                && name <> "PausedConnectxArguments.vectorCount"
                && not (name.StartsWith ("SendMsgCopy", StringComparison.Ordinal))
                && not (name.StartsWith ("RecvMsgCopy", StringComparison.Ordinal))
                && not (name.StartsWith ("ConnectionWriteCopy", StringComparison.Ordinal))
                && not (name.StartsWith ("PipeWriteCopy", StringComparison.Ordinal))
            )
            |> Set.ofSeq

        resumes |> shouldEqual (resumesOfNull |> List.map fst |> Set.ofList)

    [<Test>]
    let ``a Darwin getsockopt through a null value buffer answers without reading the length cell`` () : unit =
        let platform = SimulatedUnixPlatform.macOsArm64
        let fd, system = socketOn platform

        match
            UnixSocket.getsockopt
                (Callers.leader system)
                fd
                (SimulatedUnixPlatform.socketOptionLevel platform)
                (SimulatedUnixPlatform.reuseAddressOption platform)
                (UserBuffer.Unmapped 0UL)
                (UserBuffer.Mapped ())
                system
        with
        | CallProgress.Answered _ -> ()
        | CallProgress.NeedsCopyIn _ -> failwith "Darwin's getsockopt stopped to read a length cell it never reads"
