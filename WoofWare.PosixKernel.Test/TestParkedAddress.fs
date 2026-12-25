namespace WoofWare.PosixKernel.Test

open System
open System.Collections.Immutable
open FsCheck
open FsCheck.FSharp
open FsUnitTyped
open NUnit.Framework
open WoofWare.PosixKernel

/// A call that sleeps keeps the client's own address for each buffer it holds
/// (`UserBuffer.Mapped`), exactly as the client gave it, so that a woken call
/// can name the storage it reads or writes without the client remembering it.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestParkedAddress =

    type internal World = UnixSystem<int, string, string>

    let private config : Config = Config.QuickThrowOnFailure.WithMaxTest 50

    let private port : uint16 = 6400us

    /// A connected TCP pair on a `platform` system, both ends blocking: the
    /// client's descriptor, then the accepted one. Every address the setup
    /// passes is `setup`.
    let private connectedWithOn<'Address when 'Address : equality>
        (platform : SimulatedUnixPlatform)
        (setup : 'Address)
        : int * int * UnixSystem<int, string, 'Address>
        =
        let system =
            UnixSystem.initial platform
            |> Launched.bootAny UnixSystem.pipedStandardStreams 0 (CpuId 0)
            |> Threads.ensure 1

        let leader = Callers.leader system
        let platform = UnixSystem.platform system
        let endpoint = Ipv4Endpoint.ofParts Ipv4Address.loopback port

        let listener, system =
            NewSocket.createAs leader SocketDomain.Inet SocketKind.Stream SocketProtocol.Tcp system

        let system =
            match
                CopyIn.bindAs leader listener (UserBuffer.Mapped setup) 16u (CopyIn.inet platform endpoint) system
            with
            | Ok (BindAnswer.Bound _, system) -> system
            | other -> failwith $"bind: %A{other}"

        let system =
            match UnixSocket.tryListen leader listener 8 system with
            | Ok (ListenAnswer.Listening _, system) -> system
            | other -> failwith $"listen: %A{other}"

        let client, system =
            NewSocket.createAs leader SocketDomain.Inet SocketKind.Stream SocketProtocol.Tcp system

        let system =
            match
                CopyIn.connectAs leader client (UserBuffer.Mapped setup) 16u (CopyIn.inet platform endpoint) system
            with
            | Ok (SyscallAnswer.Completed 0L, system) -> system
            | other -> failwith $"connect: %A{other}"

        match UnixConnection.tryAccept leader listener (UserBuffer.Mapped setup) (Some 16u) 0 system with
        | Ok (AcceptOutcome.Accepted (accepted, _), system) -> client, accepted, system
        | other -> failwith $"accept: %A{other}"

    /// `connectedWithOn` a Linux system.
    let private connectedWith<'Address when 'Address : equality>
        (setup : 'Address)
        : int * int * UnixSystem<int, string, 'Address>
        =
        connectedWithOn SimulatedUnixPlatform.linuxArm64 setup

    /// `connectedWithOn` `platform` the address "setup".
    let internal connectedOn (platform : SimulatedUnixPlatform) : int * int * World = connectedWithOn platform "setup"

    /// `connectedOn` a Linux system.
    let private connected () : int * int * World = connectedWith "setup"

    [<Test>]
    let ``a blocking read that sleeps holds the address it was given`` () : unit =
        let property (NonNull (token : string)) =
            let client, _, system = connected ()

            match UnixReadWrite.tryRead (Callers.leader system) client (UserBuffer.Mapped token) 100UL system with
            | Ok (ReadOutcome.WouldBlock _, system) ->
                match Lone.parkedIn 0 system with
                | Some (ParkedSyscall.ConnectionRead read) ->
                    read.Buffer = TransferBuffer.Single (UserBuffer.Mapped token)
                | other -> failwith $"the read is parked as %A{other}"
            | other -> failwith $"the read did not sleep: %A{other}"

        Check.One (config, Prop.forAll (ArbMap.defaults |> ArbMap.arbitrary<NonNull<string>>) property)

    [<Test>]
    let ``a blocking write made through step that sleeps holds the address it was given`` () : unit =
        // More than the model's buffers hold on both sides, so the write
        // sleeps having sent some.
        let count = 16 * 1024 * 1024
        let bytes = ImmutableArray.Create<byte> (Array.zeroCreate<byte> count)

        let property (NonNull (token : string)) =
            let client, _, system = connected ()

            let call =
                Syscall.Write (client, CopiedArgument.Readable (token, bytes), uint64 count)

            match UnixSystem.tryStep (Callers.leader system) call system with
            | Ok (SteppedCall.Write (ProcessFate.Continues (WriteOutcome.WouldBlock _, system), _)) ->
                match Lone.parkedIn 0 system with
                | Some (ParkedSyscall.ConnectionWrite write) ->
                    write.Buffer = TransferBuffer.Single (UserBuffer.Mapped token)
                | other -> failwith $"the write is parked as %A{other}"
            | other -> failwith $"the write did not sleep: %A{other}"

        Check.One (config.WithMaxTest 10, Prop.forAll (ArbMap.defaults |> ArbMap.arbitrary<NonNull<string>>) property)

    /// Every byte the accepted end `accepted` can take without waiting, taken
    /// by thread 1.
    let private drained (accepted : int) (system : World) : byte array * World =
        let dontWait =
            MessageFlag.number (SimulatedUnixPlatform.flavour (UnixSystem.platform system)) MessageFlag.DontWait
            |> Option.get

        let taken = ResizeArray<byte> ()

        let rec drain (system : World) =
            match
                UnixReadWrite.tryRecv
                    (Callers.thread 1 system)
                    accepted
                    (UserBuffer.Mapped "drain")
                    70000UL
                    dontWait
                    system
            with
            | Ok (ReadOutcome.Answered (ReadAnswer.Completed bytes), system) when bytes.Length > 0 ->
                taken.AddRange (CopyOutBytes.bytes bytes)
                drain system
            | Ok (ReadOutcome.Answered _, system) -> system
            | other -> failwith $"recv: %A{other}"

        let system = drain system
        taken.ToArray (), system

    /// `drained`, and then the threads that can go on woken.
    let private drainedAndWoken (accepted : int) (system : World) : World =
        match Lone.wake (snd (drained accepted system)) with
        | [], _ -> failwith "draining the peer woke nothing"
        | _, system -> system

    [<Test>]
    let ``a woken write or send asks for its bytes by the address it slept with, not from the call`` () : unit =
        let count = 16 * 1024 * 1024
        let bytes = ImmutableArray.Create<byte> (Array.zeroCreate<byte> count)

        let property (NonNull (token : string)) (isSend : bool) =
            let client, accepted, system = connected ()

            let made =
                if isSend then
                    Syscall.Send (client, CopiedArgument.Readable (token, bytes), uint64 count, 0)
                else
                    Syscall.Write (client, CopiedArgument.Readable (token, bytes), uint64 count)

            let system =
                match UnixSystem.tryStep (Callers.leader system) made system with
                | Ok (SteppedCall.Write (ProcessFate.Continues (WriteOutcome.WouldBlock _, system), _))
                | Ok (SteppedCall.Send (ProcessFate.Continues (WriteOutcome.WouldBlock _, system))) -> system
                | other -> failwith $"the call did not sleep: %A{other}"

            let system = drainedAndWoken accepted system

            match UnixWait.finish (Callers.leader system) system with
            | FinishedCall.ConnectionWrite (CallProgress.NeedsCopyIn (ConnectionWriteCopy.Write paused)) ->
                PausedWrite.buffer paused |> shouldEqual (UserBuffer.Mapped token)
                let range = PausedWrite.copyRange paused

                match
                    UnixReadWrite.writeWithBytes
                        (ImmutableArray.Create (bytes, range.FirstByte, range.ByteCount))
                        paused
                with
                | ProcessFate.Continues ((WriteOutcome.Returns _ | WriteOutcome.WouldBlock _), _), None -> ()
                | other -> failwith $"resuming the woken call: %A{other}"
            | other -> failwith $"finishing the woken call: %A{other}"

        Check.One (
            config.WithMaxTest 6,
            Prop.forAll
                (Arb.zip (
                    ArbMap.defaults |> ArbMap.arbitrary<NonNull<string>>,
                    ArbMap.defaults |> ArbMap.arbitrary<bool>
                ))
                (fun (token, isSend) -> property token isSend)
        )

    [<Test>]
    let ``a woken sendmsg asks for each iovec's bytes by the address that iovec named, not from the call`` () : unit =
        let chunk = ImmutableArray.Create<byte> (Array.zeroCreate<byte> (8 * 1024 * 1024))

        let property (NonNull (prefix : string)) (iovecs : int) =
            let client, accepted, system = connected ()
            let tokens = List.init iovecs (fun i -> $"%s{prefix} %d{i}")

            let vector (token : string) : SentVector<string> =
                {
                    SentBase = CopiedArgument.Readable (token, chunk)
                    SentLength = uint64 chunk.Length
                }

            let message : SentMessage<string> =
                {
                    SentName = CopiedArgument.Unmapped 0UL
                    SentNameLength = 0u
                    SentVectors =
                        CopiedArgument.Readable ("iovecs", ImmutableArray.CreateRange (List.map vector tokens))
                    SentVectorCount = uint64 iovecs
                    SentControl = CopiedArgument.Unmapped 0UL
                    SentControlLength = 0UL
                }

            let system =
                match
                    UnixSystem.tryStep
                        (Callers.leader system)
                        (Syscall.SendMsg (client, CopiedArgument.Readable ("header", message), 0))
                        system
                with
                | Ok (SteppedCall.SendMsg (ProcessFate.Continues (WriteOutcome.WouldBlock _, system))) -> system
                | other -> failwith $"the sendmsg did not sleep: %A{other}"

            let system = drainedAndWoken accepted system

            match UnixWait.finish (Callers.leader system) system with
            | FinishedCall.ConnectionWrite (CallProgress.NeedsCopyIn (ConnectionWriteCopy.SendMsg paused)) ->
                PausedSendMsgBytes.copyRanges paused
                |> Seq.map fst
                |> List.ofSeq
                |> shouldEqual (List.map UserBuffer.Mapped tokens)
            | other -> failwith $"finishing the woken sendmsg: %A{other}"

        Check.One (
            config.WithMaxTest 6,
            Prop.forAll
                (Arb.zip (ArbMap.defaults |> ArbMap.arbitrary<NonNull<string>>, Arb.fromGen (Gen.choose (2, 4))))
                (fun (prefix, iovecs) -> property prefix iovecs)
        )

    /// A Linux `sendmsg` sends one call's worth of its iovecs' bytes at most,
    /// so an iovec wholly past that is never read: its storage, opaque here,
    /// does not stop the copy, and the call sleeps holding none of its bytes.
    [<Test>]
    let ``a sendmsg past one call's worth reads nothing of the iovecs beyond it`` () : unit =
        let client, _, system = connected ()
        let leader = Callers.leader system

        let header : MessageHeader<string> =
            {
                MessageName = UserBuffer.Unmapped 0UL
                MessageNameLength = 0u
                MessageVectors = UserBuffer.Mapped "iovecs"
                MessageVectorCount = 2UL
                MessageControl = UserBuffer.Unmapped 0UL
                MessageControlLength = 0UL
            }

        let vectors =
            ImmutableArray.Create<IoVector<string>> (
                {
                    VectorBase = UserBuffer.Mapped "big"
                    VectorLength = 0x80000000UL
                },
                {
                    VectorBase = UserBuffer.Opaque
                    VectorLength = 1UL
                }
            )

        let rec copied (progress : CallProgress<SendMsgCopy<int, string, string>, _>) =
            match progress with
            | CallProgress.NeedsCopyIn (SendMsgCopy.Vectors paused) ->
                copied (UnixReadWrite.sendmsgWithVectors vectors paused)
            | CallProgress.NeedsCopyIn (SendMsgCopy.Bytes paused) -> paused
            | other -> failwith $"the sendmsg answered %A{other}"

        let paused =
            match UnixReadWrite.sendmsg leader client (UserBuffer.Mapped "header") 0 system with
            | CallProgress.NeedsCopyIn paused -> copied (UnixReadWrite.sendmsgWithHeader header paused)
            | other -> failwith $"the sendmsg answered %A{other}"

        let ranges = PausedSendMsgBytes.copyRanges paused
        fst ranges.[0] |> shouldEqual (UserBuffer.Mapped "big")
        (snd ranges.[1]).ByteCount |> shouldEqual 0

        let bytes =
            ranges
            |> Seq.map (fun (_, range) -> ImmutableArray.Create<byte> (Array.zeroCreate<byte> range.ByteCount))
            |> ImmutableArray.CreateRange

        match UnixReadWrite.sendmsgWithBytes bytes paused with
        | ProcessFate.Continues (WriteOutcome.WouldBlock _, system) ->
            match Lone.parkedIn 0 system with
            | Some (ParkedSyscall.ConnectionWrite write) ->
                write.Buffer
                |> shouldEqual (
                    TransferBuffer.Vectors
                        [
                            {
                                VectorBase = UserBuffer.Mapped "big"
                                VectorLength = uint64 write.Count
                            }
                            {
                                VectorBase = UserBuffer.Opaque
                                VectorLength = 0UL
                            }
                        ]
                )
            | other -> failwith $"the sendmsg is parked as %A{other}"

            UnixSystem.checkInvariants system |> shouldEqual []
        | other -> failwith $"the sendmsg did not sleep: %A{other}"

    /// The rows of `docs/probes/tcp-sendmsg/past-room.c` for `call`: whether the
    /// call was blocking, whether it slept, and what it answered and the peer
    /// read.
    let internal pastRoomRows (platformName : string) (call : string) : (bool * bool * string * string) list =
        use stream =
            System.Reflection.Assembly.GetExecutingAssembly().GetManifestResourceStream
                $"WoofWare.PosixKernel.Test.pastRoom.%s{platformName}.txt"

        use reader = new System.IO.StreamReader (stream)

        reader.ReadToEnd().Split ('\n', System.StringSplitOptions.RemoveEmptyEntries)
        |> List.ofArray
        |> List.filter (fun line -> line.StartsWith ($"call=%s{call} ", System.StringComparison.Ordinal))
        |> List.map (fun line ->
            let fields =
                line.Replace(":", "").Split ' '
                |> Array.map (fun field ->
                    let parts = field.Split '='
                    parts.[0], parts.[1]
                )
                |> Map.ofArray

            (fields.["before"], fields.["prefix"]) |> shouldEqual ("part", "ok")
            fields.["blocking"] = "yes", fields.["slept"] = "yes", fields.["answer"], fields.["received"]
        )

    /// A `sendmsg` reads an iovec only once there is room for its bytes: one
    /// that is not mapped, past those, leaves the call to send the bytes before
    /// it, as measured, and sleep if it is blocking. Woken, it goes on as a
    /// `sendmsg` whose every iovec is mapped does, and is refused once the bytes
    /// that one copies next reach the unmapped iovec: Linux then answers a count
    /// and Darwin `EFAULT`.
    [<TestCase("linux", true)>]
    [<TestCase("linux", false)>]
    [<TestCase("darwin", true)>]
    [<TestCase("darwin", false)>]
    let ``a sendmsg with no room for an unmapped iovec sends those before it``
        (platformName : string, blocking : bool)
        : unit
        =
        let platform =
            match platformName with
            | "linux" -> SimulatedUnixPlatform.linuxArm64
            | "darwin" -> SimulatedUnixPlatform.macOsArm64
            | other -> failwith other

        let slept, answer, received =
            match
                pastRoomRows platformName "sendmsg"
                |> List.filter (fun (row, _, _, _) -> row = blocking)
            with
            | [ _, slept, answer, received ] -> slept, answer, received
            | rows -> failwith $"%A{rows}"

        slept |> shouldEqual blocking
        received |> shouldEqual "part"

        // Larger than the probe's, so that it takes several wakes to send.
        let chunk =
            ImmutableArray.Create<byte> (Array.init (24 * 1024 * 1024) (fun i -> byte (i % 251)))

        // The peer reads what it holds, which must be the mapped iovec's bytes from
        // the `before`th: how many it has read by then, and the system after.
        let received (accepted : int) (before : int) (system : World) : int * World =
            let bytes, system = drained accepted system

            if not (bytes.AsSpan().SequenceEqual (chunk.AsSpan (before, bytes.Length))) then
                failwith $"%d{bytes.Length} bytes from byte %d{before} are not the iovec's"

            before + bytes.Length, system

        let one = ImmutableArray.Create<byte> 0uy

        /// The two iovecs' bytes, the second's storage `last`.
        let made (last : CopiedArgument<string, ImmutableArray<byte>>) =
            let client, accepted, system = connectedOn platform

            let system =
                if blocking then
                    system
                else
                    snd (UnixDescriptor.setNonBlocking (Callers.leader system) client true system)

            let message : SentMessage<string> =
                {
                    SentName = CopiedArgument.Unmapped 0UL
                    SentNameLength = 0u
                    SentVectors =
                        CopiedArgument.Readable (
                            "iovecs",
                            ImmutableArray.Create (
                                {
                                    SentBase = CopiedArgument.Readable ("mapped", chunk)
                                    SentLength = uint64 chunk.Length
                                },
                                {
                                    SentBase = last
                                    SentLength = 1UL
                                }
                            )
                        )
                    SentVectorCount = 2UL
                    SentControl = CopiedArgument.Unmapped 0UL
                    SentControlLength = 0UL
                }

            match
                UnixSystem.tryStep
                    (Callers.leader system)
                    (Syscall.SendMsg (client, CopiedArgument.Readable ("header", message), 0))
                    system
            with
            | Ok (SteppedCall.SendMsg (ProcessFate.Continues (outcome, system))) -> accepted, outcome, system
            | other -> failwith $"the sendmsg: %A{other}"

        let accepted, outcome, system = made (CopiedArgument.Unmapped 0UL)
        let _, mappedOutcome, mappedSystem = made (CopiedArgument.Readable ("last", one))
        outcome |> shouldEqual mappedOutcome
        UnixSystem.checkInvariants system |> shouldEqual []

        match outcome with
        | WriteOutcome.Returns (WriteAnswer.Completed sent) when not blocking ->
            answer |> shouldEqual "part"
            (sent > 0L && sent < int64 chunk.Length) |> shouldEqual true
            received accepted 0 system |> fst |> shouldEqual (int sent)
        | WriteOutcome.WouldBlock _ when blocking ->

            // The ranges the call copies next, and the call resumed with them.
            let next (system : UnixSystem<int, string, string>) =
                UnixReadWrite.tryFinishSendMsg (Callers.leader system) system
                |> Result.map (fun progress ->
                    match progress with
                    | CallProgress.Answered fate -> failwith $"finishing the sendmsg: %A{fate}"
                    | CallProgress.NeedsCopyIn paused ->
                        let ranges = PausedSendMsgBytes.copyRanges paused |> Seq.map snd |> List.ofSeq

                        ranges,
                        (fun () ->
                            let bytes =
                                List.zip [ chunk ; one ] ranges
                                |> List.map (fun (contents, range) ->
                                    ImmutableArray.Create (contents, range.FirstByte, range.ByteCount)
                                )
                                |> ImmutableArray.CreateRange

                            match UnixReadWrite.sendmsgWithBytes bytes paused with
                            | ProcessFate.Continues (WriteOutcome.WouldBlock _, system) -> system
                            | other -> failwith $"resuming the sendmsg: %A{other}"
                        )
                )

            let rec finish (wakes : int) (read : int) (system : World) (mappedSystem : World) : int =
                let written =
                    match Lone.parkedIn 0 system with
                    | Some (ParkedSyscall.ConnectionWrite write) -> write.Written
                    | other -> failwith $"the sendmsg is parked as %A{other}"

                // Every byte it has written so far, and no other.
                let read, system = received accepted read system
                read |> shouldEqual written

                let system =
                    match Lone.wake system with
                    | [], _ -> failwith "draining the peer woke nothing"
                    | _, system -> system

                let mappedSystem = drainedAndWoken accepted mappedSystem

                match next system, next mappedSystem with
                | Ok (ranges, resume), Ok (mappedRanges, resumeMapped) ->
                    ranges |> shouldEqual mappedRanges
                    ranges.[1].ByteCount |> shouldEqual 0
                    finish (wakes + 1) read (resume ()) (resumeMapped ())
                | Error (SendRefusal.Resumed (WriteRefusal.ConnectionFault _)), Ok (mappedRanges, _) ->
                    mappedRanges.[1].ByteCount |> shouldEqual 1
                    wakes
                | other -> failwith $"finishing the sendmsg: %A{other}"

            finish 0 0 system mappedSystem |> shouldBeGreaterThan 0
        | other -> failwith $"the sendmsg answered %A{other}"

    /// A token unequal to itself, a NaN, is still the one a sleeping
    /// `sendmsg` holds: the park is no defect.
    [<Test>]
    let ``a sendmsg that sleeps holding a NaN token is no defect`` () : unit =
        let client, _, system = connectedWith nan
        let chunk = ImmutableArray.Create<byte> (Array.zeroCreate<byte> (16 * 1024 * 1024))

        let message : SentMessage<float> =
            {
                SentName = CopiedArgument.Unmapped 0UL
                SentNameLength = 0u
                SentVectors =
                    CopiedArgument.Readable (
                        nan,
                        ImmutableArray.Create
                            {
                                SentBase = CopiedArgument.Readable (nan, chunk)
                                SentLength = uint64 chunk.Length
                            }
                    )
                SentVectorCount = 1UL
                SentControl = CopiedArgument.Unmapped 0UL
                SentControlLength = 0UL
            }

        match
            UnixSystem.tryStep
                (Callers.leader system)
                (Syscall.SendMsg (client, CopiedArgument.Readable (nan, message), 0))
                system
        with
        | Ok (SteppedCall.SendMsg (ProcessFate.Continues (WriteOutcome.WouldBlock _, system))) ->
            UnixSystem.checkInvariants system |> shouldEqual []
        | other -> failwith $"the sendmsg did not sleep: %A{other}"
