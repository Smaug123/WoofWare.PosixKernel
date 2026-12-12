namespace WoofWare.PosixKernel.Test

open System
open System.Buffers.Binary
open System.Collections.Immutable
open FsCheck
open FsCheck.FSharp
open FsUnitTyped
open NUnit.Framework
open WoofWare.PosixKernel

/// `UnixWait.finish` finishes a woken write to a pipe, and a woken
/// `recvfrom`, from what its park holds, never from the `Syscall` it is
/// given: where the call copies from the process's memory, `finish` stops it,
/// naming the storage by the address the call was made with, and the client
/// reads that storage as it holds then, and only then.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestFinishFromPark =

    let private flavours : SimulatedUnixFlavour list =
        [ SimulatedUnixFlavour.Linux ; SimulatedUnixFlavour.Darwin ]

    /// The thread that sleeps in each test's call; the leader, thread 0, makes
    /// the rest.
    let private sleeper : int = 1

    /// A machine of `flavour` with one process of two threads.
    let private booted<'Address when 'Address : equality>
        (flavour : SimulatedUnixFlavour)
        : UnixSystem<int, string, 'Address>
        =
        UnixSystem.initial<int, string, 'Address> (HostPlatform.platformOf flavour)
        |> Launched.boot UnixSystem.pipedStandardStreams 0 (CpuId 0)
        |> Threads.ensure 1

    /// `system` after `UnixWait.wake`, which must wake the sleeper alone.
    let private sleeperWoken<'Address when 'Address : equality>
        (system : UnixSystem<int, string, 'Address>)
        : UnixSystem<int, string, 'Address>
        =
        match Lone.wake system with
        | [ woken, _ ], system when woken = sleeper -> system
        | woken, _ -> failwith $"expected the sleeper alone to wake, but %A{woken} woke"

    /// `disposition` installed for SIGUSR1 by the leader, and SIGUSR1 sent to
    /// the sleeper.
    let private signalled<'Address when 'Address : equality>
        (system : UnixSystem<int, string, 'Address>)
        : UnixSystem<int, string, 'Address>
        =
        let leader = Callers.leader system

        let usr1 =
            Signal.toRawSignoUnder (SimulatedUnixPlatform.signalNumbering (UnixSystem.platform system)) Signal.SIGUSR1

        let system =
            match
                UnixSignal.sigaction leader usr1 (Some (SignalDisposition.Catch (SignalCatch.ofHandler "h"))) system
            with
            | SigactionAnswer.Completed _, system -> ReturnsToUser.untilResumed leader system
            | other, _ -> failwith $"sigaction: %A{other}"

        match UnixSignal.pthreadKill leader sleeper usr1 system with
        | ProcessFate.Continues (KillAnswer.Completed _, system) -> ReturnsToUser.untilResumed leader system
        | other -> failwith $"pthread_kill: %A{other}"

    // ------------------------------------------------------------ pipes

    /// What the process's memory holds at the writer's buffer the `version`th
    /// time the client reads it: each byte depends on both its offset and the
    /// version, so a copy from another version, or from another offset, shows.
    let private memoryAt (version : int) (count : int) : byte[] =
        Array.init count (fun i -> byte ((i * 7 + version * 13 + version * i) % 251))

    /// A pipe made by the leader: its read end, non-blocking, then its write
    /// end.
    let private pipeIn (system : UnixSystem<int, string, string>) : int * int * UnixSystem<int, string, string> =
        let leader = Callers.leader system

        match UnixPipe.pipe2 leader 0 (UserBuffer.Mapped "fds") system with
        | Pipe2Answer.Created (r, w), system ->
            match UnixDescriptor.setNonBlocking leader r true system with
            | SetNonBlockingAnswer.Set, system -> r, w, system
            | other, _ -> failwith $"fcntl: %A{other}"
        | other, _ -> failwith $"pipe2: %A{other}"

    /// The leader's read of up to `count` bytes of the non-blocking read end
    /// `fd`: what it read, none if the pipe held none.
    let private leaderRead
        (fd : int)
        (count : int)
        (system : UnixSystem<int, string, string>)
        : ImmutableArray<byte> * UnixSystem<int, string, string>
        =
        match UnixReadWrite.read (Callers.leader system) fd (UserBuffer.Mapped "reader") (uint64 count) system with
        | ReadOutcome.Answered (ReadAnswer.Completed bytes), system -> bytes, system
        | ReadOutcome.Answered (ReadAnswer.Failed UnixError.EAGAIN), system -> ImmutableArray.Empty, system
        | other -> failwith $"the leader's read: %A{other}"

    /// The sleeper's write of `count` bytes of the buffer `token` names, which
    /// holds `memoryAt 0`, made through `step`, which sleeps.
    let private sleepingWrite
        (w : int)
        (token : string)
        (count : int)
        (system : UnixSystem<int, string, string>)
        : UnixSystem<int, string, string>
        =
        let call =
            Syscall.Write (
                w,
                CopiedArgument.Readable (token, ImmutableArray.Create<byte> (memoryAt 0 count)),
                uint64 count
            )

        match UnixSystem.tryStep (Callers.thread sleeper system) call system with
        | Ok (SteppedCall.Write (ProcessFate.Continues (WriteOutcome.WouldBlock _, system), None)) -> system
        | other -> failwith $"the write did not sleep: %A{other}"

    /// The client finishing the sleeper's woken write to a pipe: `finish`,
    /// given `call`, and where it stops at the copy, the bytes `readMemory`
    /// reads of the storage and range it names, handed to `writeWithBytes`.
    let private finishPipeWrite<'Address when 'Address : equality>
        (readMemory : UserBuffer<'Address> -> CopyRange -> ImmutableArray<byte>)
        (call : Syscall<int, string, 'Address>)
        (system : UnixSystem<int, string, 'Address>)
        : ProcessFate<WriteOutcome<int>, int, string, 'Address>
        =
        match UnixWait.finish (Callers.thread sleeper system) call system with
        | FinishedCall.PipeWrite (CallProgress.Answered fate) -> fate
        | FinishedCall.PipeWrite (CallProgress.NeedsCopyIn paused) ->
            let bytes = readMemory (PausedWrite.buffer paused) (PausedWrite.copyRange paused)

            match UnixReadWrite.writeWithBytes bytes paused with
            | fate, None -> fate
            | _, Some delivery -> failwith $"a woken write delivered %A{delivery}"
        | other -> failwith $"finishing the write answered %A{other}"

    /// One copy a woken write made: the version of the memory it read, and the
    /// range it named.
    type private Copy =
        {
            Version : int
            Range : CopyRange
        }

    /// A large write to a pipe, which sleeps, is woken again and again as the
    /// leader drains the pipe by each of `drains` in turn, and is finished
    /// through `UnixWait.finish` given a `Syscall` whose buffer holds what it
    /// held when the call was made. Between wakes the process rewrites the
    /// buffer. Each copy must name the buffer by the token the call was made
    /// with, at the offset past every byte the pipe has taken of it, and the
    /// bytes the reader gets must be, for each copy, those of the buffer as it
    /// stood at that copy.
    [<Test>]
    let ``a woken pipe write copies from the storage it slept naming, past the bytes taken, as that storage holds them now``
        ()
        : unit
        =
        let severalCopies = ref 0
        let takenBeforeSleeping = ref 0

        let property (flavour : SimulatedUnixFlavour) (NonNull (token : string)) (count : int) (drains : int list) =
            let r, w, system = pipeIn (booted flavour)
            let system = sleepingWrite w token count system
            let stale = ImmutableArray.Create<byte> (memoryAt 0 count)

            let finishedWith =
                Syscall.Write (w, CopiedArgument.Readable (token, stale), uint64 count)

            let drains = Array.ofList drains

            let rec run
                (round : int)
                (version : int)
                (read : ImmutableArray<byte> list)
                (copies : Copy list)
                (finished : bool)
                (system : UnixSystem<int, string, string>)
                : ImmutableArray<byte> list * Copy list
                =
                if round > 100000 then
                    failwith "the write never finished"

                let bytes, system = leaderRead r drains.[round % drains.Length] system
                let read = bytes :: read

                if finished then
                    if bytes.IsEmpty then
                        List.rev read, List.rev copies
                    else
                        run (round + 1) version read copies finished system
                else

                match Lone.wake system with
                | [], system -> run (round + 1) version read copies finished system
                | [ woken, _ ], system when woken = sleeper ->
                    let version = version + 1
                    let memory = memoryAt version count
                    let mutable copied = None

                    let readMemory (buffer : UserBuffer<string>) (range : CopyRange) : ImmutableArray<byte> =
                        buffer |> shouldEqual (UserBuffer.Mapped token)
                        range.ByteCount |> shouldBeGreaterThan 0

                        copied <-
                            Some
                                {
                                    Version = version
                                    Range = range
                                }

                        ImmutableArray.Create (memory, range.FirstByte, range.ByteCount)

                    match finishPipeWrite readMemory finishedWith system with
                    | ProcessFate.Continues (WriteOutcome.WouldBlock _, system) ->
                        run (round + 1) version read (Option.toList copied @ copies) false system
                    | ProcessFate.Continues (WriteOutcome.Returns (WriteAnswer.Completed n), system) ->
                        n |> shouldEqual (int64 count)
                        run (round + 1) version read (Option.toList copied @ copies) true system
                    | other -> failwith $"the woken write came to %A{other}"
                | woken, _ -> failwith $"expected the writer alone to wake, but %A{woken} woke"

            let read, copies = run 0 0 [] [] false system
            let read = read |> Seq.concat |> Array.ofSeq

            match copies with
            | [] -> failwith "the write never copied after it slept"
            | first :: _ ->

            // The copies follow one another through the buffer, from where
            // the write's first copy, made with the call, stopped to its end.
            let ends =
                copies
                |> List.fold
                    (fun (next : int) (copy : Copy) ->
                        copy.Range.FirstByte |> shouldEqual next
                        copy.Range.FirstByte + copy.Range.ByteCount
                    )
                    first.Range.FirstByte

            ends |> shouldEqual count

            let expected =
                [
                    yield! Array.sub (memoryAt 0 count) 0 first.Range.FirstByte

                    for copy in copies do
                        yield! Array.sub (memoryAt copy.Version count) copy.Range.FirstByte copy.Range.ByteCount
                ]

            read |> shouldEqual (Array.ofList expected)

            if copies.Length > 1 then
                severalCopies.Value <- severalCopies.Value + 1

            if first.Range.FirstByte > 0 then
                takenBeforeSleeping.Value <- takenBeforeSleeping.Value + 1

        let gen =
            gen {
                let! flavour = Gen.elements flavours
                let! token = ArbMap.defaults |> ArbMap.generate<NonNull<string>>
                let! count = Gen.choose (65537, 300000)
                let! drains = Gen.nonEmptyListOf (Gen.choose (512, 70000))
                return flavour, token, count, drains
            }

        Check.One (
            Config.QuickThrowOnFailure.WithMaxTest 30,
            Prop.forAll (Arb.fromGen gen) (fun (flavour, token, count, drains) -> property flavour token count drains)
        )

        // The sample must hold writes the pipe takes in several copies after
        // the sleep, each from a different version of the buffer.
        severalCopies.Value |> shouldBeGreaterThan 5
        // And writes of which the pipe took some bytes before they slept, so
        // that the first copy after the sleep starts past them.
        takenBeforeSleeping.Value |> shouldBeGreaterThan 5

    // ------------------------------------------------------------ recvfrom

    /// The process's memory, as the client models it: `'Address` is an
    /// offset into it.
    let private memorySize : int = 2048

    /// Where the receive buffer starts in the memory.
    let private bufferAt : int = 0

    /// Where the source's address buffer starts in the memory.
    let private sourceAt : int = 1024

    /// A UDP socket bound to loopback by the leader, and its port.
    let private udpBound (system : UnixSystem<int, string, int>) : int * uint16 * UnixSystem<int, string, int> =
        let leader = Callers.leader system

        let fd, system =
            match
                UnixSystem.step leader (Syscall.Socket (SimulatedUnixPlatform.internetAddressFamily, 2, 0)) system
            with
            | SteppedCall.Socket (DescriptorAnswer.Returned fd, system) -> fd, system
            | other -> failwith $"socket: %A{other}"

        let blob (port : uint16) : CopiedArgument<int, ImmutableArray<byte>> =
            CopyIn.blob
                (UnixSystem.platform system)
                SimulatedUnixPlatform.internetAddressFamily
                (Ipv4Endpoint.ofParts Ipv4Address.loopback port)
            |> ImmutableArray.Create<byte>
            |> fun bytes -> CopiedArgument.Readable (-1, bytes)

        let system =
            match UnixSystem.step leader (Syscall.Bind (fd, blob 0us, 16u)) system with
            | SteppedCall.Bind (BindAnswer.Bound _, system) -> system
            | other -> failwith $"bind: %A{other}"

        match UnixSystem.step leader (Syscall.GetSockName (fd, UserBuffer.Mapped -1, 16u)) system with
        | SteppedCall.GetSockName (GetSockNameAnswer.Reported (copied, _)) -> fd, (CopyOut.endpoint copied).Port, system
        | other -> failwith $"getsockname: %A{other}"

    /// The leader's send of `payload` from a UDP socket of its own to the
    /// loopback port `port`.
    let private sendTo
        (sender : int)
        (port : uint16)
        (payload : byte[])
        (system : UnixSystem<int, string, int>)
        : UnixSystem<int, string, int>
        =
        let destination =
            CopyIn.blob
                (UnixSystem.platform system)
                SimulatedUnixPlatform.internetAddressFamily
                (Ipv4Endpoint.ofParts Ipv4Address.loopback port)

        let call =
            Syscall.SendTo (
                sender,
                CopiedArgument.Readable (-1, ImmutableArray.Create<byte> payload),
                uint64 payload.Length,
                0,
                CopiedArgument.Readable (-1, ImmutableArray.Create<byte> destination),
                16u
            )

        match UnixSystem.step (Callers.leader system) call system with
        | SteppedCall.SendTo (ProcessFate.Continues (WriteOutcome.Returns (WriteAnswer.Completed _), system)) -> system
        | other -> failwith $"sendto: %A{other}"

    /// What the client did to the process's memory, in order.
    [<RequireQualifiedAccess>]
    type private Access =
        /// Stored these bytes at this offset.
        | Stored of at : int * bytes : byte list
        /// Read a length cell at this offset, which held this.
        | ReadCell of at : int * value : uint32

    /// The client's model of the process's memory, recording each access.
    type private Memory (initial : byte[]) =
        let bytes = Array.copy initial
        let mutable accesses : Access list = []

        member _.Store (at : UserBuffer<int>) (stored : ImmutableArray<byte>) : unit =
            match at with
            | UserBuffer.Mapped offset ->
                stored.CopyTo (bytes, offset)
                accesses <- Access.Stored (offset, List.ofSeq stored) :: accesses
            | other -> failwith $"the client was told to store at %A{other}"

        member _.ReadCell (at : UserBuffer<int>) : uint32 =
            match at with
            | UserBuffer.Mapped offset ->
                let value =
                    BinaryPrimitives.ReadUInt32LittleEndian (ReadOnlySpan<byte> (bytes, offset, 4))

                accesses <- Access.ReadCell (offset, value) :: accesses
                value
            | other -> failwith $"the client was told to read a cell at %A{other}"

        member _.Bytes : byte list = List.ofArray bytes

        member _.Accesses : Access list = List.rev accesses

    /// A `recvfrom` stopped for its length cell: what it named.
    type private Stop =
        {
            Received : byte list
            Buffer : UserBuffer<int>
            Cell : UserBuffer<int>
        }

    /// The client driving `progress`, a `recvfrom` or its finish, to an
    /// outcome against `memory`: where it stops for its length cell, the
    /// client stores the bytes it names at the start of the buffer it names,
    /// then reads the cell it names, and resumes it with that.
    let private driven
        (memory : Memory)
        (progress : CallProgress<PausedRecvFrom<int, string, int>, RecvFromOutcome * UnixSystem<int, string, int>>)
        : Stop option * RecvFromOutcome * UnixSystem<int, string, int>
        =
        match progress with
        | CallProgress.Answered (outcome, system) -> None, outcome, system
        | CallProgress.NeedsCopyIn paused ->
            let stop =
                {
                    Received = List.ofSeq (PausedRecvFrom.received paused)
                    Buffer = PausedRecvFrom.buffer paused
                    Cell = PausedRecvFrom.lengthCell paused
                }

            memory.Store stop.Buffer (PausedRecvFrom.received paused)

            let outcome, system =
                UnixReadWrite.recvfromWithLength (memory.ReadCell stop.Cell) paused

            Some stop, outcome, system

    /// The client storing what `answer` says: the datagram's bytes past the
    /// `already` of them that the stop before the answer named, which the
    /// answer's must begin with, then the source and its length.
    let private store
        (memory : Memory)
        (cell : UserBuffer<int>)
        (already : byte list)
        (answer : RecvFromAnswer)
        : unit
        =
        let storeBytes (bytes : ImmutableArray<byte>) =
            let bytes = List.ofSeq bytes
            List.truncate already.Length bytes |> shouldEqual already

            match List.skip already.Length bytes with
            | [] -> ()
            | rest -> memory.Store (UserBuffer.Mapped (bufferAt + already.Length)) (ImmutableArray.CreateRange rest)

        let storeLength (length : uint32) =
            let bytes = Array.zeroCreate<byte> 4
            BinaryPrimitives.WriteUInt32LittleEndian (Span<byte> bytes, length)
            memory.Store cell (ImmutableArray.Create<byte> bytes)

        match answer with
        | RecvFromAnswer.Received (bytes, _, copy) ->
            storeBytes bytes

            match copy with
            | PeerAddressCopy.Written (copiedOut, reported) ->
                if not copiedOut.IsEmpty then
                    memory.Store (UserBuffer.Mapped sourceAt) copiedOut

                storeLength (uint32 reported)
            | PeerAddressCopy.NotRequested -> ()
        | RecvFromAnswer.Failed _ -> ()
        | RecvFromAnswer.FailedAfterReceiving (_, bytes, overwritten) ->
            storeBytes bytes
            Option.iter storeLength overwritten

    /// What a whole `recvfrom` came to, as the client saw it.
    type private Received =
        {
            /// Where the call as made stopped for its cell, if it did.
            StoppedMade : Stop option
            /// Where its finish stopped for its cell, if it did.
            StoppedWoken : Stop option
            Answer : RecvFromAnswer
            Accesses : Access list
            /// The memory once the client has stored the answer.
            Memory : byte list
        }

    /// One `recvfrom` case: the flavour, the datagram, the call's count, where
    /// its length cell lies (inside the receive buffer or past it), and what
    /// the memory holds before the call.
    type private RecvFromCase =
        {
            Flavour : SimulatedUnixFlavour
            Payload : byte[]
            Count : int
            CellAt : int
            Initial : byte[]
        }

    /// A receiver and a sender, UDP sockets bound to loopback by the leader,
    /// and the receiver's port.
    let private receiverAndSender (flavour : SimulatedUnixFlavour) : int * int * uint16 * UnixSystem<int, string, int> =
        let system = booted<int> flavour
        let r, port, system = udpBound system
        let t, _, system = udpBound system
        r, t, port, system

    /// `case`'s `recvfrom` made by the sleeper before the datagram comes, so
    /// that it sleeps, then finished through `UnixWait.finish`, given a
    /// `Syscall` whose length cell holds what the cell held when the call was
    /// made.
    let private receivedWoken (case : RecvFromCase) : Received =
        let r, t, port, system = receiverAndSender case.Flavour
        let memory = Memory case.Initial
        let cell = UserBuffer.Mapped case.CellAt

        let stoppedMade, outcome, system =
            UnixReadWrite.recvfrom
                (Callers.thread sleeper system)
                r
                (UserBuffer.Mapped bufferAt)
                (uint64 case.Count)
                0
                (UserBuffer.Mapped sourceAt)
                cell
                system
            |> driven memory

        let system =
            match outcome with
            | RecvFromOutcome.WouldBlock _ -> system
            | other -> failwith $"the recvfrom did not sleep: %A{other}"

        let system = sendTo t port case.Payload system |> sleeperWoken

        let stale =
            BinaryPrimitives.ReadUInt32LittleEndian (ReadOnlySpan<byte> (case.Initial, case.CellAt, 4))

        let call =
            Syscall.RecvFrom (
                r,
                UserBuffer.Mapped bufferAt,
                uint64 case.Count,
                0,
                UserBuffer.Mapped sourceAt,
                CopiedArgument.Readable (case.CellAt, stale)
            )

        match UnixWait.finish (Callers.thread sleeper system) call system with
        | FinishedCall.DatagramReceive (FinishedDatagramReceive.RecvFrom progress) ->
            match driven memory progress with
            | stoppedWoken, RecvFromOutcome.Answered answer, _ ->
                let already =
                    stoppedWoken |> Option.map (fun stop -> stop.Received) |> Option.defaultValue []

                store memory cell already answer

                {
                    StoppedMade = stoppedMade
                    StoppedWoken = stoppedWoken
                    Answer = answer
                    Accesses = memory.Accesses
                    Memory = memory.Bytes
                }
            | _, other, _ -> failwith $"the woken recvfrom came to %A{other}"
        | other -> failwith $"finishing the recvfrom answered %A{other}"

    /// `case`'s `recvfrom` made by the sleeper once the datagram has come, so
    /// that it never sleeps.
    let private receivedAtOnce (case : RecvFromCase) : Received =
        let r, t, port, system = receiverAndSender case.Flavour
        let memory = Memory case.Initial
        let cell = UserBuffer.Mapped case.CellAt
        let system = sendTo t port case.Payload system

        let stoppedMade, outcome, _ =
            UnixReadWrite.recvfrom
                (Callers.thread sleeper system)
                r
                (UserBuffer.Mapped bufferAt)
                (uint64 case.Count)
                0
                (UserBuffer.Mapped sourceAt)
                cell
                system
            |> driven memory

        match outcome with
        | RecvFromOutcome.Answered answer ->
            let already =
                stoppedMade |> Option.map (fun stop -> stop.Received) |> Option.defaultValue []

            store memory cell already answer

            {
                StoppedMade = stoppedMade
                StoppedWoken = None
                Answer = answer
                Accesses = memory.Accesses
                Memory = memory.Bytes
            }
        | other -> failwith $"the recvfrom came to %A{other}"

    let private recvFromCaseGen : Gen<RecvFromCase> =
        // Bytes that make a length cell overlapping the datagram hold a
        // length of every kind: none, less than an address, more, and more
        // than an `int`.
        let byteGen =
            Gen.elements [ 0uy ; 1uy ; 4uy ; 16uy ; 20uy ; 0x7Fuy ; 0x80uy ; 0xFFuy ]

        gen {
            let! flavour = Gen.elements flavours
            let! length = Gen.frequency [ 1, Gen.constant 0 ; 4, Gen.choose (1, 40) ]
            let! payload = Gen.arrayOfLength length byteGen
            // Darwin answers a receive of no bytes at once, without sleeping.
            let! count =
                match flavour with
                | SimulatedUnixFlavour.Linux -> Gen.frequency [ 1, Gen.constant 0 ; 6, Gen.choose (1, 48) ]
                | SimulatedUnixFlavour.Darwin -> Gen.choose (1, 48)

            // Mostly among the first bytes, where the datagram overlaps it.
            let! cellAt = Gen.frequency [ 3, Gen.choose (0, 12) ; 1, Gen.choose (13, 60) ]
            let! initial = Gen.arrayOfLength memorySize byteGen

            return
                {
                    Flavour = flavour
                    Payload = payload
                    Count = count
                    CellAt = cellAt
                    Initial = initial
                }
        }

    /// A `recvfrom` that slept is finished from its park: under Linux, which
    /// reads the length cell once the datagram has come, `finish` stops for
    /// the cell, naming the receive buffer and the cell the call was made
    /// with, whatever the `Syscall` it is given says the cell holds; the
    /// client stores the datagram's bytes once, then reads the cell, which,
    /// lying inside the buffer, holds what the datagram put there; and the
    /// answer's bytes begin with those, which the client does not store again.
    /// Under Darwin, which read the cell before it slept, `finish` does not
    /// stop. Either way the call answers, and leaves the memory, exactly as
    /// the same call made once the datagram had come does.
    [<Test>]
    let ``a woken recvfrom stops for the length cell it slept naming, after its datagram, and answers as one made at once``
        ()
        : unit
        =
        let nothingReceived = ref 0
        let cellAmongReceived = ref 0

        let property (case : RecvFromCase) =
            let woken = receivedWoken case
            let atOnce = receivedAtOnce case

            woken.Answer |> shouldEqual atOnce.Answer
            woken.Memory |> shouldEqual atOnce.Memory

            let named (received : byte list) : Stop =
                {
                    Received = received
                    Buffer = UserBuffer.Mapped bufferAt
                    Cell = UserBuffer.Mapped case.CellAt
                }

            match case.Flavour with
            | SimulatedUnixFlavour.Darwin ->
                woken.StoppedMade |> shouldEqual (Some (named []))
                woken.StoppedWoken |> shouldEqual None
            | SimulatedUnixFlavour.Linux ->
                let received = List.ofArray case.Payload |> List.truncate case.Count

                woken.StoppedMade |> shouldEqual None
                woken.StoppedWoken |> shouldEqual (Some (named received))

                if received.IsEmpty then
                    nothingReceived.Value <- nothingReceived.Value + 1
                elif case.CellAt < received.Length then
                    cellAmongReceived.Value <- cellAmongReceived.Value + 1

                // The datagram's bytes stored once, then the cell read, as
                // they then stand.
                let afterReceived = Array.copy case.Initial
                Array.blit (Array.ofList received) 0 afterReceived bufferAt received.Length

                let cell =
                    BinaryPrimitives.ReadUInt32LittleEndian (ReadOnlySpan<byte> (afterReceived, case.CellAt, 4))

                List.truncate 2 woken.Accesses
                |> shouldEqual [ Access.Stored (bufferAt, received) ; Access.ReadCell (case.CellAt, cell) ]

                // After the cell is read, the client stores the source and,
                // at most once, its length in the cell (a negative length is
                // refused, and nothing is stored), and stores nothing of the
                // datagram again.
                let lengthStores =
                    List.skip 2 woken.Accesses
                    |> List.sumBy (fun access ->
                        match access with
                        | Access.Stored (at, _) when at = sourceAt -> 0
                        | Access.Stored (at, bytes) when at = case.CellAt && bytes.Length = 4 -> 1
                        | other -> failwith $"after reading the cell, the client made %A{other}"
                    )

                lengthStores |> shouldBeSmallerThan 2

        Check.One (Config.QuickThrowOnFailure.WithMaxTest 300, Prop.forAll (Arb.fromGen recvFromCaseGen) property)

        // The sample must hold Linux receives of no bytes (an empty datagram,
        // or a count of zero), and ones whose cell lies among the bytes the
        // datagram put in the buffer.
        nothingReceived.Value |> shouldBeGreaterThan 5
        cellAmongReceived.Value |> shouldBeGreaterThan 5

    // ------------------------------------------------------------ early answers

    /// A client's read of the process's memory that fails the test: the call
    /// answers before it copies anything.
    let private neverRead<'Address, 'a> (what : string) (buffer : UserBuffer<'Address>) : 'a =
        failwith $"%s{what}: the client was asked to read %A{buffer}, though the call answers without reading memory"

    /// How the call the sleeper makes is ended before it copies anything.
    [<RequireQualifiedAccess>]
    type private Early =
        /// The leader closes the descriptor the call was made through.
        | Close
        /// The leader closes the pipe's read end, for a write.
        | ReaderGone
        /// A signal with a handler, sent to the sleeper.
        | Signal

    /// A woken write to a pipe that answers without copying never asks the
    /// client for bytes: its reader gone (`EPIPE`, or its count), a Darwin
    /// close of its descriptor (`EPIPE`), or a signal (its count, the write
    /// having put some in). `finish` is given a `Syscall` whose buffer the
    /// client never read.
    [<Test>]
    let ``a woken pipe write that answers before its copy never asks for bytes`` () : unit =
        let cases =
            [
                for flavour in flavours do
                    (flavour, Early.ReaderGone)
                    (flavour, Early.Signal)

                (SimulatedUnixFlavour.Darwin, Early.Close)
            ]

        for flavour, early in cases do
            let r, w, system = pipeIn (booted flavour)
            let system = sleepingWrite w "buffer" 100000 system
            let leader = Callers.leader system

            let system =
                match early with
                | Early.Close ->
                    // SIGPIPE ignored, so that the write's EPIPE does not
                    // end the process before the close returns.
                    let sigpipe =
                        Signal.toRawSignoUnder
                            (SimulatedUnixPlatform.signalNumbering (UnixSystem.platform system))
                            Signal.SIGPIPE

                    match UnixSignal.sigaction leader sigpipe (Some SignalDisposition.Ignore) system with
                    | SigactionAnswer.Completed _, system ->
                        ReturnsToUser.untilResumed leader system |> UnixDescriptor.close leader w |> snd
                    | other, _ -> failwith $"sigaction: %A{other}"
                | Early.ReaderGone -> UnixDescriptor.close leader r system |> snd
                | Early.Signal -> signalled system

            let system = sleeperWoken system

            match
                finishPipeWrite
                    (fun buffer _ -> neverRead $"%O{flavour}, %A{early}" buffer)
                    (Syscall.Write (w, CopiedArgument.Opaque, 100000UL))
                    system
            with
            | ProcessFate.Continues ((WriteOutcome.Returns _ | WriteOutcome.ReturnsRaising _), _)
            | ProcessFate.ProcessEnded _ -> ()
            | other -> failwith $"%O{flavour}, %A{early}: the woken write came to %A{other}"

    /// The leader's writes of 4 KiB through the blocking write end `w`, made
    /// non-blocking meanwhile, until `EAGAIN`: the pipe full.
    let private filled (w : int) (system : UnixSystem<int, string, string>) : UnixSystem<int, string, string> =
        let leader = Callers.leader system
        let chunk = ImmutableArray.Create<byte> (Array.zeroCreate<byte> 4096)

        let rec fill (system : UnixSystem<int, string, string>) =
            match
                UnixSystem.step leader (Syscall.Write (w, CopiedArgument.Readable ("fill", chunk), 4096UL)) system
            with
            | SteppedCall.Write (ProcessFate.Continues (WriteOutcome.Returns (WriteAnswer.Completed _), system), _) ->
                fill system
            | SteppedCall.Write (ProcessFate.Continues (WriteOutcome.Returns (WriteAnswer.Failed UnixError.EAGAIN),
                                                        system),
                                 _) -> system
            | other -> failwith $"filling the pipe: %A{other}"

        match UnixDescriptor.setNonBlocking leader w true system with
        | SetNonBlockingAnswer.Set, system ->
            match UnixDescriptor.setNonBlocking leader w false (fill system) with
            | SetNonBlockingAnswer.Set, system -> system
            | other, _ -> failwith $"fcntl: %A{other}"
        | other, _ -> failwith $"fcntl: %A{other}"

    /// A woken write to a pipe holding a buffer that names no storage answers
    /// `EFAULT`, having put nothing in, and never asks the client for bytes.
    [<Test>]
    let ``a woken pipe write through an unmapped buffer answers EFAULT without asking for bytes`` () : unit =
        for flavour in flavours do
            let r, w, system = pipeIn (booted flavour)
            let system = filled w system
            let call = Syscall.Write (w, CopiedArgument.Unmapped 0x10000UL, 10UL)

            let system =
                match UnixSystem.tryStep (Callers.thread sleeper system) call system with
                | Ok (SteppedCall.Write (ProcessFate.Continues (WriteOutcome.WouldBlock _, system), None)) -> system
                | other -> failwith $"%O{flavour}: the write did not sleep: %A{other}"

            let system =
                leaderRead r 65536 system |> snd |> leaderRead r 65536 |> snd |> sleeperWoken

            match
                finishPipeWrite
                    (fun buffer _ -> neverRead $"%O{flavour}" buffer)
                    (Syscall.Write (w, CopiedArgument.Opaque, 10UL))
                    system
            with
            | ProcessFate.Continues (WriteOutcome.Returns (WriteAnswer.Failed UnixError.EFAULT), _) -> ()
            | other -> failwith $"%O{flavour}: the woken write came to %A{other}"

    /// A woken `recvfrom` that answers before its datagram never asks the
    /// client for its length cell: a Darwin close of its descriptor
    /// (`EBADF`), or a signal (`Interrupted`). `finish` is given a `Syscall`
    /// whose cell the client never read.
    [<Test>]
    let ``a woken recvfrom that answers before its datagram never asks for its length cell`` () : unit =
        let cases =
            [
                for flavour in flavours do
                    (flavour, Early.Signal)

                (SimulatedUnixFlavour.Darwin, Early.Close)
            ]

        for flavour, early in cases do
            let r, _, _, system = receiverAndSender flavour

            let made =
                UnixReadWrite.recvfrom
                    (Callers.thread sleeper system)
                    r
                    (UserBuffer.Mapped bufferAt)
                    16UL
                    0
                    (UserBuffer.Mapped sourceAt)
                    (UserBuffer.Mapped 64)
                    system

            // Darwin reads the cell before it sleeps.
            let system =
                match made with
                | CallProgress.Answered (RecvFromOutcome.WouldBlock _, system) -> system
                | CallProgress.NeedsCopyIn paused ->
                    match UnixReadWrite.recvfromWithLength 16u paused with
                    | RecvFromOutcome.WouldBlock _, system -> system
                    | other -> failwith $"%O{flavour}: the recvfrom did not sleep: %A{other}"
                | other -> failwith $"%O{flavour}: the recvfrom did not sleep: %A{other}"

            let system =
                match early with
                | Early.Close -> UnixDescriptor.close (Callers.leader system) r system |> snd
                | Early.Signal
                | Early.ReaderGone -> signalled system
                |> sleeperWoken

            let call =
                Syscall.RecvFrom (
                    r,
                    UserBuffer.Mapped bufferAt,
                    16UL,
                    0,
                    UserBuffer.Mapped sourceAt,
                    CopiedArgument.Opaque
                )

            match UnixWait.finish (Callers.thread sleeper system) call system with
            | FinishedCall.DatagramReceive (FinishedDatagramReceive.RecvFrom (CallProgress.Answered (outcome, _))) ->
                match early, outcome with
                | Early.Close, RecvFromOutcome.Answered (RecvFromAnswer.Failed UnixError.EBADF)
                | Early.Signal, RecvFromOutcome.Interrupted -> ()
                | _ -> failwith $"%O{flavour}, %A{early}: the woken recvfrom came to %A{outcome}"
            | FinishedCall.DatagramReceive (FinishedDatagramReceive.RecvFrom (CallProgress.NeedsCopyIn paused)) ->
                neverRead $"%O{flavour}, %A{early}" (PausedRecvFrom.lengthCell paused)
            | other -> failwith $"%O{flavour}, %A{early}: finishing the recvfrom answered %A{other}"
