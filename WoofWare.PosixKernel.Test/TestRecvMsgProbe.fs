namespace WoofWare.PosixKernel.Test

open System
open System.Buffers.Binary
open System.Collections.Immutable
open System.IO
open System.Reflection
open System.Text.RegularExpressions
open FsUnitTyped
open NUnit.Framework
open WoofWare.PosixKernel

/// `recvmsg(2)` as `tcp-recvmsg.c` (docs/probes/tcp-recvmsg) and `udp-msg.c`
/// (docs/plans/2026-10-18-udp-data-path, plan section 2.17) made it on each
/// kernel they ran on: every call they recorded is made again in this kernel,
/// from the same state, by a client whose process has the same structures in a
/// memory of its own, and must answer and leave in that memory what it did there.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestRecvMsgProbe =

    // ------------------------------------------------------------ recordings

    /// One line of a probe: its section, the inputs before the colon, and what it
    /// saw after it.
    type private Row =
        {
            Section : string
            Inputs : Map<string, string>
            Seen : Map<string, string>
            Line : string
        }

    let private pairs (text : string) : Map<string, string> =
        Regex.Matches (text, @"([\w-]+)=(-1 \w+|\S+)")
        |> Seq.map (fun m -> m.Groups.[1].Value, m.Groups.[2].Value)
        |> Map.ofSeq

    let private rows (resource : string) (sections : string list) : Row list =
        use stream =
            match Assembly.GetExecutingAssembly().GetManifestResourceStream resource with
            | null -> failwith $"embedded resource %s{resource} not found"
            | stream -> stream

        use reader = new StreamReader (stream)

        reader.ReadToEnd().Split '\n'
        |> Array.map (fun line -> line.TrimEnd '\r')
        |> Array.filter (fun line -> sections |> List.exists (fun section -> line.StartsWith (section + " ")))
        |> Array.map (fun line ->
            let colon = line.IndexOf ':'

            {
                Section = line.Substring (0, 2)
                Inputs = pairs (line.Substring (3, colon - 3))
                Seen = pairs (line.Substring (colon + 1))
                Line = line
            }
        )
        |> List.ofArray

    let private linux = SimulatedUnixPlatform.linuxArm64
    let private darwin = SimulatedUnixPlatform.macOsArm64

    let private platformOf (flavour : string) : SimulatedUnixPlatform =
        match flavour with
        | "linux" -> linux
        | "darwin" -> darwin
        | other -> failwith $"unknown flavour %s{other}"

    let private isLinux (platform : SimulatedUnixPlatform) : bool =
        SimulatedUnixPlatform.flavour platform = SimulatedUnixFlavour.Linux

    // ------------------------------------------------------------ the process

    type private World = UnixSystem<int, string, int>

    /// The process's memory, in which an address is an index: 0 is NULL, and 1 is
    /// the address nothing maps.
    [<RequireQualifiedAccess>]
    module private Memory =
        let header = 0x900
        let name = 0x200
        let control = 0x400
        let first = 0x500
        let second = 0x540
        let otherFirst = 0x580
        let otherSecond = 0x5C0
        let vectors = 0x1000

        let fresh () : byte[] = Array.zeroCreate 0xA000

        let classify (address : uint64) : UserBuffer<int> =
            if address < 2UL then
                UserBuffer.Unmapped address
            else
                UserBuffer.Mapped (int address)

        let address (buffer : UserBuffer<int>) : uint64 =
            match buffer with
            | UserBuffer.Mapped address -> uint64 address
            | UserBuffer.Unmapped address -> address
            | other -> failwith $"%A{other} has no address"

    /// Where each field of a `struct msghdr` lies, and how wide the counts are.
    type private Layout =
        {
            Wide : bool
            Name : int
            NameLength : int
            Vectors : int
            VectorCount : int
            Control : int
            ControlLength : int
            Flags : int
        }

    let private layout (platform : SimulatedUnixPlatform) : Layout =
        if isLinux platform then
            {
                Wide = true
                Name = 0
                NameLength = 8
                Vectors = 16
                VectorCount = 24
                Control = 32
                ControlLength = 40
                Flags = 48
            }
        else
            {
                Wide = false
                Name = 0
                NameLength = 8
                Vectors = 16
                VectorCount = 24
                Control = 32
                ControlLength = 40
                Flags = 44
            }

    let private read32 (memory : byte[]) (at : int) : uint32 =
        BinaryPrimitives.ReadUInt32LittleEndian (ReadOnlySpan (memory, at, 4))

    let private read64 (memory : byte[]) (at : int) : uint64 =
        BinaryPrimitives.ReadUInt64LittleEndian (ReadOnlySpan (memory, at, 8))

    let private write32 (memory : byte[]) (at : int) (value : uint32) : unit =
        BinaryPrimitives.WriteUInt32LittleEndian (Span (memory, at, 4), value)

    let private write64 (memory : byte[]) (at : int) (value : uint64) : unit =
        BinaryPrimitives.WriteUInt64LittleEndian (Span (memory, at, 8), value)

    let private readCount (layout : Layout) (memory : byte[]) (at : int) : uint64 =
        if layout.Wide then
            read64 memory at
        else
            uint64 (read32 memory at)

    let private writeCount (layout : Layout) (memory : byte[]) (at : int) (value : uint64) : unit =
        if layout.Wide then
            write64 memory at value
        else
            write32 memory at (uint32 value)

    let private readHeader (layout : Layout) (memory : byte[]) (at : int) : MessageHeader<int> =
        {
            MessageName = Memory.classify (read64 memory (at + layout.Name))
            MessageNameLength = read32 memory (at + layout.NameLength)
            MessageVectors = Memory.classify (read64 memory (at + layout.Vectors))
            MessageVectorCount = readCount layout memory (at + layout.VectorCount)
            MessageControl = Memory.classify (read64 memory (at + layout.Control))
            MessageControlLength = readCount layout memory (at + layout.ControlLength)
        }

    let private writeHeader (layout : Layout) (memory : byte[]) (at : int) (header : MessageHeader<int>) : unit =
        write64 memory (at + layout.Name) (Memory.address header.MessageName)
        write32 memory (at + layout.NameLength) header.MessageNameLength
        write64 memory (at + layout.Vectors) (Memory.address header.MessageVectors)
        writeCount layout memory (at + layout.VectorCount) header.MessageVectorCount
        write64 memory (at + layout.Control) (Memory.address header.MessageControl)
        writeCount layout memory (at + layout.ControlLength) header.MessageControlLength

    let private readVectors (memory : byte[]) (at : UserBuffer<int>) (count : int) : ImmutableArray<IoVector<int>> =
        let at = int (Memory.address at)

        Seq.init
            count
            (fun i ->
                {
                    VectorBase = Memory.classify (read64 memory (at + 16 * i))
                    VectorLength = read64 memory (at + 16 * i + 8)
                }
            )
        |> ImmutableArray.CreateRange

    let private store (memory : byte[]) (at : UserBuffer<int>) (bytes : ImmutableArray<byte>) : unit =
        if not bytes.IsEmpty then
            bytes.CopyTo (memory, int (Memory.address at))

    // ------------------------------------------------------------ the call

    /// What became of a call, as its process sees it.
    [<RequireQualifiedAccess>]
    type private Ended =
        | Returned of string
        /// Asleep, holding the iovecs with these bases.
        | Asleep of UserBuffer<int> list
        | Interrupted
        | Refused of string

    let private refused (system : World) (refusal : ReceiveRefusal) : Ended * World =
        Ended.Refused (ReceiveRefusal.describe refusal), system

    /// The client's part of `outcome`: what it stores, into `bases` for the
    /// received bytes, and what the process sees. `stored` is what a call that
    /// stopped for its name's length has had stored already, which its answer
    /// must repeat, and which is not stored again.
    let private carryOut
        (layout : Layout)
        (memory : byte[])
        (named : UserBuffer<int>)
        (controlAt : UserBuffer<int>)
        (bases : UserBuffer<int> list)
        (stored : byte list list option)
        (outcome : RecvMsgOutcome<int>, system : World)
        : Ended * World
        =
        let storeBytes (vectors : ImmutableArray<ImmutableArray<byte>>) =
            vectors.Length |> shouldEqual bases.Length

            match stored with
            | Some stored ->
                vectors
                |> Seq.map List.ofSeq
                |> List.ofSeq
                |> shouldEqual (List.truncate bases.Length stored)
            | None -> Seq.iter2 (store memory) bases vectors

        // A call that stopped has had it stored too, last.
        let storeControl (control : ImmutableArray<byte>) =
            match stored with
            | Some _ -> ()
            | None -> store memory controlAt control

        let storeLength (length : uint32) =
            write32 memory (Memory.header + layout.NameLength) length

        match outcome with
        | RecvMsgOutcome.WouldBlock _ -> Ended.Asleep bases, system
        | RecvMsgOutcome.Interrupted -> Ended.Interrupted, system
        | RecvMsgOutcome.Answered (RecvMsgAnswer.Failed error) -> Ended.Returned $"%O{error}", system
        | RecvMsgOutcome.Answered (RecvMsgAnswer.FailedAfterReceiving (error, vectors, control, overwritten)) ->
            storeBytes vectors
            storeControl control
            overwritten |> Option.iter storeLength
            Ended.Returned $"%O{error}", system
        | RecvMsgOutcome.Answered (RecvMsgAnswer.Received (vectors, returned, header)) ->
            storeBytes vectors

            match header.Name, header.Restored with
            | PeerAddressCopy.NotRequested, restored ->
                storeControl header.Control
                restored |> Option.iter (writeHeader layout memory Memory.header)
            | PeerAddressCopy.Written (copiedOut, length), Some restored ->
                store memory named copiedOut
                storeControl header.Control
                writeHeader layout memory Memory.header restored
                storeLength (uint32 length)
            // The recording is of a Linux that stores the length first.
            | PeerAddressCopy.Written (copiedOut, length), None ->
                storeControl header.Control
                storeLength (uint32 length)
                store memory named copiedOut

            header.ControlLength
            |> Option.iter (writeCount layout memory (Memory.header + layout.ControlLength))

            write32 memory (Memory.header + layout.Flags) (uint32 header.Flags)
            Ended.Returned $"%d{returned}", system

    /// The rest of a call stopped for its name's length.
    let private afterNameLength
        (layout : Layout)
        (memory : byte[])
        (named : UserBuffer<int>)
        (controlAt : UserBuffer<int>)
        (bases : UserBuffer<int> list)
        (system : World)
        (paused : PausedRecvMsgNameLength<int, string, int>)
        : Ended * World
        =
        let received = PausedRecvMsgNameLength.received paused

        received
        |> Seq.map fst
        |> List.ofSeq
        |> shouldEqual (bases @ (if received.Length > bases.Length then [ controlAt ] else []))

        received |> Seq.iter (fun (at, bytes) -> store memory at bytes)

        let message = int (Memory.address (PausedRecvMsgNameLength.message paused))

        match UnixReadWrite.tryRecvMsgWithNameLength (read32 memory (message + layout.NameLength)) paused with
        | Error refusal -> refused system refusal
        | Ok answered ->
            let stored = received |> Seq.map (snd >> List.ofSeq) |> List.ofSeq
            carryOut layout memory named controlAt bases (Some stored) answered

    /// `recvmsg(fd, message, flags)` by the leader, whose memory is `memory`.
    let private recvmsg (memory : byte[]) (fd : int) (message : uint64) (flags : int) (system : World) : Ended * World =
        let layout = layout (UnixSystem.platform system)

        match UnixReadWrite.tryRecvMsg (Callers.leader system) fd (Memory.classify message) flags system with
        | Error refusal -> refused system refusal
        | Ok (CallProgress.Answered answered) ->
            carryOut layout memory (UserBuffer.Unmapped 0UL) (UserBuffer.Unmapped 0UL) [] None answered
        | Ok (CallProgress.NeedsCopyIn paused) ->

        let header = readHeader layout memory (int message)
        let named = header.MessageName
        let controlAt = header.MessageControl

        match UnixReadWrite.tryRecvMsgWithHeader header paused with
        | Error refusal -> refused system refusal
        | Ok (CallProgress.Answered answered) -> carryOut layout memory named controlAt [] None answered
        | Ok (CallProgress.NeedsCopyIn (RecvMsgCopy.NameLength paused)) ->
            afterNameLength layout memory named controlAt [] system paused
        | Ok (CallProgress.NeedsCopyIn (RecvMsgCopy.Vectors paused)) ->

        let vectors =
            readVectors memory header.MessageVectors (PausedRecvMsgVectors.count paused)

        let bases = vectors |> Seq.map (fun vector -> vector.VectorBase) |> List.ofSeq

        match UnixReadWrite.tryRecvMsgWithVectors vectors paused with
        | Error refusal -> refused system refusal
        | Ok (CallProgress.Answered answered) -> carryOut layout memory named controlAt bases None answered
        | Ok (CallProgress.NeedsCopyIn paused) -> afterNameLength layout memory named controlAt bases system paused

    /// The woken leader's call finished, through `UnixWait.finish`, by a client
    /// that knows of the call only what its park says.
    let private finish (memory : byte[]) (system : World) : Ended * World =
        let layout = layout (UnixSystem.platform system)

        let buffer, message =
            match Proc.parkOf (Callers.leader system) system with
            | Some {
                       Syscall = ParkedSyscall.ConnectionRead read
                   } -> read.Buffer, read.Message
            | Some {
                       Syscall = ParkedSyscall.DatagramReceive receive
                   } -> ParkedDatagramReceive.buffer receive, ParkedDatagramReceive.message receive
            | other -> failwith $"not asleep in a receive: %A{other}"

        let bases =
            match buffer with
            | TransferBuffer.Vectors vectors -> vectors |> List.map (fun vector -> vector.VectorBase)
            | other -> failwith $"a recvmsg holding %A{other}"

        let message = Option.get message

        ParkedReceiveMessage.message message
        |> shouldEqual (UserBuffer.Mapped Memory.header)

        let named = ParkedReceiveMessage.name message
        let controlAt = ParkedReceiveMessage.control message

        let progress =
            match UnixWait.tryFinish (Callers.leader system) system with
            | Ok (FinishedCall.ConnectionRead (FinishedConnectionRead.RecvMsg progress))
            | Ok (FinishedCall.DatagramReceive (FinishedDatagramReceive.RecvMsg progress)) -> Ok progress
            | Error (FinishRefusal.Receive refusal) -> Error refusal
            | other -> failwith $"finishing a recvmsg: %A{other}"

        match progress with
        | Error refusal -> refused system refusal
        | Ok (CallProgress.Answered answered) -> carryOut layout memory named controlAt bases None answered
        | Ok (CallProgress.NeedsCopyIn paused) -> afterNameLength layout memory named controlAt bases system paused

    // ------------------------------------------------------------ sockets

    let private stepped (call : Syscall<int, string, int>) (system : World) : SteppedCall<int, string, int> =
        match UnixSystem.tryStep (Callers.leader system) call system with
        | Ok stepped -> stepped
        | Error refusal -> failwith $"%A{call} was refused: %s{SyscallRefusal.describe refusal}"

    /// `stepped` by a thread other than the leader, which may be asleep.
    let private steppedByOther (call : Syscall<int, string, int>) (system : World) : SteppedCall<int, string, int> =
        match UnixSystem.tryStep (Callers.thread 1 system) call system with
        | Ok stepped -> stepped
        | Error refusal -> failwith $"%A{call} was refused: %s{SyscallRefusal.describe refusal}"

    let private boot (platform : SimulatedUnixPlatform) : World =
        UnixSystem.initial platform
        |> Launched.bootAny UnixSystem.pipedStandardStreams 0 (CpuId 0)
        |> Threads.ensure 1

    let private socket (kind : int) (system : World) : int * World =
        match stepped (Syscall.Socket (SimulatedUnixPlatform.internetAddressFamily, kind, 0)) system with
        | SteppedCall.Socket (DescriptorAnswer.Returned fd, system) -> fd, system
        | other -> failwith $"socket: %A{other}"

    let private endpointOf (fd : int) (system : World) : Ipv4Endpoint =
        match stepped (Syscall.GetSockName (fd, UserBuffer.Mapped 2, 16u)) system with
        | SteppedCall.GetSockName (GetSockNameAnswer.Reported (copied, _)) -> CopyOut.endpoint copied
        | other -> failwith $"getsockname: %A{other}"

    let private sockaddr (system : World) (endpoint : Ipv4Endpoint) : CopiedArgument<int, ImmutableArray<byte>> =
        CopyIn.blob (UnixSystem.platform system) SimulatedUnixPlatform.internetAddressFamily endpoint
        |> fun bytes -> CopiedArgument.Readable (2, ImmutableArray.Create<byte> bytes)

    let private bindToLoopback (fd : int) (system : World) : World =
        let address = sockaddr system (Ipv4Endpoint.ofParts Ipv4Address.loopback 0us)

        match stepped (Syscall.Bind (fd, address, 16u)) system with
        | SteppedCall.Bind (BindAnswer.Bound _, system) -> system
        | other -> failwith $"bind: %A{other}"

    let private connect (fd : int) (endpoint : Ipv4Endpoint) (system : World) : World =
        match stepped (Syscall.Connect (fd, sockaddr system endpoint, 16u)) system with
        | SteppedCall.Connect (SyscallOutcome.Answered (SyscallAnswer.Completed 0L), system) -> system
        | other -> failwith $"connect: %A{other}"

    let private close (fd : int) (system : World) : World =
        match steppedByOther (Syscall.Close fd) system with
        | SteppedCall.Close (SyscallAnswer.Completed _, system) -> system
        | other -> failwith $"close: %A{other}"

    let private listener (system : World) : int * World =
        let fd, system = socket 1 system
        let system = bindToLoopback fd system

        match stepped (Syscall.Listen (fd, 8)) system with
        | SteppedCall.Listen (ListenAnswer.Listening _, system) -> fd, system
        | other -> failwith $"listen: %A{other}"

    /// The socket a row receives from, and the one its bytes come from.
    let private openPair (sock : string) (system : World) : int * int * World =
        match sock with
        | "tcp" ->
            let listening, system = listener system
            let client, system = socket 1 system
            let system = connect client (endpointOf listening system) system

            match
                UnixConnection.tryAccept (Callers.leader system) listening (UserBuffer.Mapped 2) (Some 16u) 0 system
            with
            | Ok (AcceptOutcome.Accepted (server, _), system) -> client, server, close listening system
            | other -> failwith $"accept: %A{other}"
        | "udp" ->
            let one, system = socket 2 system
            let system = bindToLoopback one system
            let other, system = socket 2 system
            let system = bindToLoopback other system
            let system = connect one (endpointOf other system) system
            let system = connect other (endpointOf one system) system
            one, other, system
        | other -> failwith $"unknown socket %s{other}"

    let private send (fd : int) (bytes : byte list) (system : World) : World =
        let bytes = ImmutableArray.CreateRange bytes

        match steppedByOther (Syscall.Send (fd, CopiedArgument.Readable (2, bytes), uint64 bytes.Length, 0)) system with
        | SteppedCall.Send (ProcessFate.Continues (WriteOutcome.Returns (WriteAnswer.Completed _), system)) -> system
        | other -> failwith $"send: %A{other}"

    let private five : byte list = [ 1uy ; 2uy ; 3uy ; 4uy ; 5uy ]

    /// The peer resets the connection: it closes with a byte unread.
    let private reset (socket : int) (peer : int) (system : World) : World =
        system |> send socket [ 0uy ] |> close peer

    let private number (platform : SimulatedUnixPlatform) (flag : MessageFlag) : int =
        MessageFlag.number (SimulatedUnixPlatform.flavour platform) flag |> Option.get

    /// What `recv(fd, 64, MSG_DONTWAIT)` answers.
    let private receiveMore (fd : int) (system : World) : string * World =
        let dontWait = number (UnixSystem.platform system) MessageFlag.DontWait

        match stepped (Syscall.Recv (fd, UserBuffer.Mapped 2, 64UL, dontWait)) system with
        | SteppedCall.Recv (ReadOutcome.Answered (ReadAnswer.Completed bytes), system) -> $"%d{bytes.Length}", system
        | SteppedCall.Recv (ReadOutcome.Answered (ReadAnswer.Failed error), system) -> $"%O{error}", system
        | other -> failwith $"recv: %A{other}"

    let private socketError (fd : int) (system : World) : int * World =
        let platform = UnixSystem.platform system

        let call =
            Syscall.GetSockOpt (
                fd,
                SimulatedUnixPlatform.socketOptionLevel platform,
                SimulatedUnixPlatform.socketErrorOption platform,
                UserBuffer.Mapped 2,
                CopiedArgument.Readable (2, 4u)
            )

        match stepped call system with
        | SteppedCall.GetSockOpt (answer, system) -> OptionValue.readInt answer, system
        | other -> failwith $"SO_ERROR: %A{other}"

    let private usr1 (system : World) : int =
        Signal.toRawSignoUnder (SimulatedUnixPlatform.signalNumbering (UnixSystem.platform system)) Signal.SIGUSR1

    /// `system` with a handler for SIGUSR1, installed with `SA_RESTART` or not.
    let private catching (restart : bool) (system : World) : World =
        let disposition =
            SignalDisposition.Catch
                { SignalCatch.ofHandler "handler" with
                    Restart = restart
                }

        match UnixSignal.sigaction (Callers.leader system) (usr1 system) (Some disposition) system with
        | SigactionAnswer.Completed _, system -> ReturnsToUser.untilResumed (Callers.leader system) system
        | SigactionAnswer.Failed error, _ -> failwith $"sigaction: %O{error}"

    /// The other thread sends the sleeping leader SIGUSR1.
    let private signalLeader (system : World) : World =
        let sender = Callers.thread 1 system

        match UnixSignal.pthreadKill sender 0 (usr1 system) system with
        | ProcessFate.Continues (KillAnswer.Completed _, system) ->
            ReturnsToUser.untilResumed (Callers.thread 1 system) system
        | other -> failwith $"pthread_kill: %A{other}"

    /// The leader's return to user mode from a call a signal interrupted: how the
    /// call ends, once the handler has run and returned.
    let private returnFromInterruption (system : World) : InterruptedCall * World =
        let leader = Callers.leader system

        match UnixSignal.tryOnReturnToUser leader system with
        | Ok (ProcessFate.Continues (ReturnToUserOutcome.RunHandlers (frames, Some interrupted), system)) ->
            interrupted, ReturnsToUser.handlersReturn leader frames system
        | other -> failwith $"returning to user mode: %A{other}"

    // ------------------------------------------------------------ tcp-recvmsg.c

    let private flagsBefore : uint32 = 0x5A5A0000u

    let private defaults : Map<string, string> =
        [
            "header", "ok"
            "count", "2"
            "array", "ok"
            "base", "ok"
            "len", "2,4"
            "name", "null"
            "namelen", "0"
            "control", "null"
            "controllen", "0"
            "flags", "0"
        ]
        |> Map.ofList

    let private parseUInt32 (text : string) : uint32 =
        if text.StartsWith "0x" then
            Convert.ToUInt32 (text, 16)
        else
            uint32 text

    /// The probe's `fill`: its structures, as `inputs` says.
    let private fill (platform : SimulatedUnixPlatform) (inputs : Map<string, string>) (memory : byte[]) : unit =
        let layout = layout platform

        let inputs =
            (defaults, inputs) ||> Map.fold (fun all key value -> Map.add key value all)

        for at, length in
            [
                Memory.first, 16
                Memory.second, 16
                Memory.otherFirst, 16
                Memory.otherSecond, 16
                Memory.name, 128
                Memory.control, 64
            ] do
            Array.fill memory at length 0xEEuy

        let vector (i : int) (at : int) (length : uint64) =
            write64 memory (Memory.vectors + 16 * i) (uint64 at)
            write64 memory (Memory.vectors + 16 * i + 8) length

        for i in 0..1099 do
            vector i Memory.second 0UL

        let lengths =
            match inputs.["len"] with
            | "2,4" -> 2UL, 4UL
            | "0,4" -> 0UL, 4UL
            | "1,2" -> 1UL, 2UL
            | "0,0" -> 0UL, 0UL
            | "neg" -> UInt64.MaxValue, 4UL
            | "intmax" -> 0x7fffffffUL, 4UL
            | "pair" -> 0x7fffffffUL, 0x7fffffffUL
            | other -> failwith $"unknown lengths %s{other}"

        vector 0 (if inputs.["base"] = "first" then 1 else Memory.first) (fst lengths)
        vector 1 (if inputs.["base"] = "second" then 1 else Memory.second) (snd lengths)

        let pointer (what : string) (at : int) : UserBuffer<int> =
            match inputs.[what] with
            | "null" -> UserBuffer.Unmapped 0UL
            | "faults" -> UserBuffer.Unmapped 1UL
            | _ -> UserBuffer.Mapped at

        writeHeader
            layout
            memory
            Memory.header
            {
                MessageName = pointer "name" Memory.name
                MessageNameLength = parseUInt32 inputs.["namelen"]
                MessageVectors = pointer "array" Memory.vectors
                MessageVectorCount =
                    match inputs.["count"] with
                    | "neg" when layout.Wide -> UInt64.MaxValue
                    | "neg" -> uint64 UInt32.MaxValue
                    | count -> uint64 count
                MessageControl = pointer "control" Memory.control
                MessageControlLength = uint64 inputs.["controllen"]
            }

        write32 memory (Memory.header + layout.Flags) flagsBefore

    let private changed (memory : byte[]) (at : int) (length : int) : int =
        Seq.init length id
        |> Seq.filter (fun i -> memory.[at + i] <> 0xEEuy)
        |> Seq.tryLast
        |> Option.map ((+) 1)
        |> Option.defaultValue 0

    /// What the probe prints of the structures after a call.
    let private structuresSeen (platform : SimulatedUnixPlatform) (memory : byte[]) : (string * string) list =
        let layout = layout platform
        let first = changed memory Memory.first 16
        let second = changed memory Memory.second 16

        let stream =
            Array.append
                memory.[Memory.first .. Memory.first + first - 1]
                memory.[Memory.second .. Memory.second + second - 1]

        let inOrder = stream = Array.init (first + second) (fun i -> byte (i + 1))
        let flags = read32 memory (Memory.header + layout.Flags)

        [
            "v0", string first
            "v1", string second
            "order", (if inOrder then "ok" else "bad")
            "name", string (changed memory Memory.name 128)
            "control", string (changed memory Memory.control 64)
            "namelen", $"0x%x{read32 memory (Memory.header + layout.NameLength)}"
            "controllen", $"0x%x{readCount layout memory (Memory.header + layout.ControlLength)}"
            "flags", (if flags = flagsBefore then "kept" else $"0x%x{flags}")
        ]

    /// `seen`, of a header at an address nothing maps.
    let private withoutHeader (seen : (string * string) list) : (string * string) list =
        seen
        |> List.map (fun (key, value) ->
            match key with
            | "namelen"
            | "controllen"
            | "flags" -> key, "-"
            | _ -> key, value
        )

    let private after (socket : int) (system : World) : (string * string) list =
        let left, system = receiveMore socket system
        let error, _ = socketError socket system
        error |> shouldEqual 0
        [ "left", left ; "soerr", "0" ]

    /// Holds `seen` to `row`, or a refusal to being one of the cases this kernel
    /// refuses, which `mayRefuse` says of the row. Answers whether it was refused.
    let private hold (row : Row) (mayRefuse : bool) (ended : Ended) (seen : unit -> (string * string) list) : bool =
        match ended with
        | Ended.Refused refusal ->
            if not mayRefuse then
                failwith $"%s{row.Line}\nwas refused: %s{refusal}"

            true
        | Ended.Returned returned ->
            if mayRefuse then
                failwith $"%s{row.Line}\nshould have been refused, and returned %s{returned}"

            let seen = Map.ofList (("r", returned) :: seen ())

            if seen <> row.Seen then
                failwith $"%s{row.Line}\nanswered instead %A{Map.toList seen}"

            false
        | Ended.Asleep _
        | Ended.Interrupted -> failwith $"%s{row.Line}\nended as %A{ended}"

    let private tcpRows (flavour : string) (section : string) : Row list =
        rows $"WoofWare.PosixKernel.Test.tcpRecvMsg.%s{flavour}.txt" [ section ]

    [<TestCase "linux">]
    [<TestCase "darwin">]
    let ``a recvmsg of a connection answers and writes what it did when measured`` (flavour : string) : unit =
        let platform = platformOf flavour

        // A read-only header is not modelled: `recvmsg` says so.
        let rows =
            tcpRows flavour "R1"
            |> List.filter (fun row -> row.Inputs.["header"] <> "readonly")

        let answered =
            rows
            |> List.filter (fun row ->
                let input (key : string) = row.Inputs.[key]
                let socket, peer, system = boot platform |> openPair "tcp"

                let system =
                    match input "state" with
                    | "empty" -> system
                    | "data" -> send peer five system
                    | "fin" -> close peer system
                    | "datafin" -> system |> send peer five |> close peer
                    | "reset" -> reset socket peer system
                    | other -> failwith $"unknown state %s{other}"

                let _, system =
                    UnixDescriptor.setNonBlocking (Callers.leader system) socket true system

                let memory = Memory.fresh ()
                fill platform row.Inputs memory

                let flags =
                    (input "flags").Split '|'
                    |> Array.sumBy (fun flag ->
                        match flag with
                        | "0" -> 0
                        | "PEEK" -> number platform MessageFlag.Peek
                        | "DONTWAIT" -> number platform MessageFlag.DontWait
                        | "TRUNC" -> number platform MessageFlag.Truncate
                        | "NOSIGNAL" -> number platform MessageFlag.NoSignal
                        | other -> failwith $"unknown flag %s{other}"
                    )

                let message =
                    if input "header" = "faults" then
                        1UL
                    else
                        uint64 Memory.header

                let ended, system = recvmsg memory socket message flags system

                // The rungs above the receive, which come first.
                let received =
                    input "header" = "ok"
                    && input "array" = "ok"
                    && (row.Seen.["r"] <> "EMSGSIZE" && row.Seen.["r"] <> "EINVAL")

                let discards = isLinux platform && input "flags" = "TRUNC"
                let faults = input "base" <> "ok" && row.Seen.["r"] = "EFAULT"

                hold
                    row
                    (received && (discards || faults))
                    ended
                    (fun () ->
                        let seen = structuresSeen platform memory

                        (if input "header" = "faults" then
                             withoutHeader seen
                         else
                             seen)
                        @ after socket system
                    )
                |> not
            )

        rows.Length |> shouldEqual 1960
        // Refusals are the exception.
        answered.Length |> shouldBeGreaterThan (rows.Length * 9 / 10)

    [<TestCase "linux">]
    [<TestCase "darwin">]
    let ``a recvmsg that slept answers and writes what it did when measured`` (flavour : string) : unit =
        let platform = platformOf flavour
        let layout = layout platform

        let rows = tcpRows flavour "R3"
        rows.Length |> shouldEqual 40

        for row in rows do
            let wake = row.Inputs.["wake"]

            let socket, peer, system =
                boot platform |> catching (wake = "restart") |> openPair row.Inputs.["sock"]

            let memory = Memory.fresh ()

            fill
                platform
                (Map.ofList
                    [
                        "name", "buffer"
                        "namelen", "16"
                        "control", "buffer"
                        "controllen", "64"
                    ])
                memory

            let ended, system = recvmsg memory socket (uint64 Memory.header) 0 system

            match ended with
            | Ended.Asleep _ -> ()
            | other -> failwith $"%s{row.Line}\ndid not sleep, but ended as %A{other}"

            match row.Inputs.["mutate"] with
            | "none" -> ()
            | "bases" ->
                write64 memory Memory.vectors (uint64 Memory.otherFirst)
                write64 memory (Memory.vectors + 16) (uint64 Memory.otherSecond)
            | "header" ->
                write64 memory (Memory.header + layout.Name) 0UL
                write32 memory (Memory.header + layout.NameLength) 7u
                writeCount layout memory (Memory.header + layout.VectorCount) 1UL
            | "namelen8" -> write32 memory (Memory.header + layout.NameLength) 8u
            | "namelenneg" -> write32 memory (Memory.header + layout.NameLength) UInt32.MaxValue
            | other -> failwith $"unknown change %s{other}"

            let woken (system : World) : Ended * World =
                let _, system = UnixWait.wake system
                UnixSystem.checkInvariants system |> shouldEqual []
                finish memory system

            let ended, system =
                match wake with
                | "data" -> send peer five system |> woken
                | "fin" -> close peer system |> woken
                // The peer has a byte unread, sent by another thread.
                | "reset" -> reset socket peer system |> woken
                | "signal"
                | "restart" ->
                    match signalLeader system |> woken with
                    | Ended.Interrupted, system ->
                        match returnFromInterruption system with
                        | InterruptedCall.FailsWithEintr, system -> Ended.Returned "EINTR", system
                        | InterruptedCall.Restarts, system ->
                            // The same arguments, and whatever the memory holds now.
                            match recvmsg memory socket (uint64 Memory.header) 0 system with
                            | Ended.Asleep _, system -> send peer five system |> woken
                            | ended, system -> ended, system
                    | other, _ -> failwith $"%s{row.Line}\nthe signal left the call %A{other}"
                | other -> failwith $"unknown wake %s{other}"

            hold
                row
                false
                ended
                (fun () ->
                    let moved = changed memory Memory.otherFirst 16 <> 0

                    // As the probe does, the iovecs' bytes are those of the
                    // buffers that received any.
                    if moved then
                        Array.blit memory Memory.otherFirst memory Memory.first 16
                        Array.blit memory Memory.otherSecond memory Memory.second 16

                    structuresSeen platform memory
                    @ [
                        "into",
                        (if moved then "new"
                         elif changed memory Memory.first 16 <> 0 then "old"
                         else "none")
                        "iovlen", string (readCount layout memory (Memory.header + layout.VectorCount))
                        "namenull",
                        (if read64 memory (Memory.header + layout.Name) = 0UL then
                             "1"
                         else
                             "0")
                    ]
                    @ after socket system
                )
            |> shouldEqual false

    [<TestCase "linux">]
    [<TestCase "darwin">]
    let ``recvmsg reads its header, its iovecs and its descriptor in the measured order`` (flavour : string) : unit =
        let platform = platformOf flavour
        let rows = tcpRows flavour "R4"
        rows.Length |> shouldEqual 28

        for row in rows do
            let system = boot platform

            let fd, system =
                match row.Inputs.["through"] with
                | "closed" -> 77, system
                | "pipe" ->
                    match stepped (Syscall.Pipe2 (UserBuffer.Mapped 2, 0)) system with
                    | SteppedCall.Pipe2 (Pipe2Answer.Created (readFd, _), system) -> readFd, system
                    | other -> failwith $"pipe: %A{other}"
                | "listener" -> listener system
                | "unconnected" -> socket 1 system
                | other -> failwith $"unknown descriptor %s{other}"

            let fault = row.Inputs.["fault"]

            let inputs =
                match fault with
                | "none"
                | "header" -> []
                | "count0" -> [ "count", "0" ]
                | "count1025" -> [ "count", "1025" ]
                | "array" -> [ "array", "faults" ]
                | "neg" -> [ "len", "neg" ]
                | "namelen" -> [ "name", "buffer" ; "namelen", "0xffffffff" ]
                | other -> failwith $"unknown fault %s{other}"

            let memory = Memory.fresh ()
            fill platform (Map.ofList inputs) memory

            let ended, _ =
                recvmsg
                    memory
                    fd
                    (if fault = "header" then 1UL else uint64 Memory.header)
                    (number platform MessageFlag.DontWait)
                    system

            // Linux finds a socket that is no end of a connection first of all.
            let mayRefuse =
                match row.Inputs.["through"] with
                | "listener"
                | "unconnected" -> isLinux platform || row.Seen.["r"] = "ENOTCONN"
                | _ -> false

            hold
                row
                mayRefuse
                ended
                (fun () ->
                    let seen = structuresSeen platform memory
                    if fault = "header" then withoutHeader seen else seen
                )
            |> ignore<bool>

    [<TestCase "linux">]
    [<TestCase "darwin">]
    let ``a recvmsg whose bytes overwrite its header answers what it did when measured`` (flavour : string) : unit =
        let platform = platformOf flavour
        let rows = tcpRows flavour "R5"
        rows.Length |> shouldEqual 8

        for row in rows do
            let socket, peer, system = boot platform |> openPair row.Inputs.["sock"]
            let memory = Memory.fresh ()

            fill
                platform
                (Map.ofList
                    [
                        "name", row.Inputs.["name"]
                        "namelen", "16"
                        "control", "buffer"
                        "controllen", "64"
                    ])
                memory

            write64 memory Memory.vectors (uint64 (Memory.header + (layout platform).NameLength))
            write64 memory (Memory.vectors + 8) 4UL

            let sent =
                match row.Inputs.["value"] with
                | "8" -> [ 8uy ; 0uy ; 0uy ; 0uy ]
                | "neg" -> List.replicate 4 0xFFuy
                | other -> failwith $"unknown value %s{other}"

            let ended, system =
                send peer sent system
                |> recvmsg memory socket (uint64 Memory.header) (number platform MessageFlag.DontWait)

            // The probe's two buffers are not the iovecs here.
            let structures () =
                structuresSeen platform memory
                |> List.filter (fun (key, _) -> key <> "v0" && key <> "v1" && key <> "order")

            hold row false ended (fun () -> structures () @ after socket system)
            |> shouldEqual false

    [<TestCase "linux">]
    [<TestCase "darwin">]
    let ``a recvmsg whose name faults answers what it did when measured`` (flavour : string) : unit =
        let platform = platformOf flavour
        let rows = tcpRows flavour "R6"
        rows.Length |> shouldEqual 2

        for row in rows do
            let socket, peer, system = boot platform |> openPair row.Inputs.["sock"]
            let memory = Memory.fresh ()

            fill
                platform
                (Map.ofList [ "name", "faults" ; "namelen", "8" ; "control", "buffer" ; "controllen", "64" ])
                memory

            let ended, system =
                send peer five system
                |> recvmsg memory socket (uint64 Memory.header) (number platform MessageFlag.DontWait)

            hold row false ended (fun () -> structuresSeen platform memory @ after socket system)
            |> shouldEqual false

    [<TestCase "linux">]
    [<TestCase "darwin">]
    let ``a recvmsg whose name lies in its header writes what it did when measured`` (flavour : string) : unit =
        let platform = platformOf flavour
        let layout = layout platform
        let rows = tcpRows flavour "R8"
        rows.Length |> shouldEqual 2

        for row in rows do
            let socket, peer, system = boot platform |> openPair "udp"
            let memory = Memory.fresh ()
            fill platform (Map.ofList [ "control", "buffer" ; "controllen", "64" ]) memory

            let at =
                match row.Inputs.["at"] with
                | "name" -> Memory.header + layout.Name
                | "iov" -> Memory.header + layout.Vectors
                | other -> failwith $"unknown place %s{other}"

            write64 memory (Memory.header + layout.Name) (uint64 at)
            write32 memory (Memory.header + layout.NameLength) 16u
            let before = Array.copy memory

            let source =
                CopyIn.blob platform SimulatedUnixPlatform.internetAddressFamily (endpointOf peer system)

            let ended, _ =
                send peer five system
                |> recvmsg memory socket (uint64 Memory.header) (number platform MessageFlag.DontWait)

            let held (offset : int) (length : int) : string =
                let now = memory.[at + offset .. at + offset + length - 1]

                if now = source.[offset .. offset + length - 1] then
                    "source"
                elif now = before.[at + offset .. at + offset + length - 1] then
                    "kept"
                else
                    "other"

            hold
                row
                false
                ended
                (fun () ->
                    [
                        "first", held 0 8
                        "second", held 8 4
                        "namelen", $"0x%x{read32 memory (Memory.header + layout.NameLength)}"
                        "controllen", $"0x%x{readCount layout memory (Memory.header + layout.ControlLength)}"
                    ]
                )
            |> shouldEqual false

    // ------------------------------------------------------------ udp-msg.c

    /// `n` bytes at `at` as the probe prints them, with the port `port` at its
    /// place in a `struct sockaddr_in` as `pppp`.
    let private hex (memory : byte[]) (at : int) (n : int) (port : uint16 option) : string =
        let bytes = memory.[at .. at + n - 1]
        let text = bytes |> Array.map (fun b -> $"%02x{b}") |> String.concat ""

        match port with
        | Some port when BinaryPrimitives.ReadUInt16BigEndian (ReadOnlySpan (bytes, 2, 2)) = port ->
            text.Substring (0, 4) + "pppp" + text.Substring 8
        | _ -> text

    [<TestCase "linux">]
    [<TestCase "darwin">]
    let ``a recvmsg of a UDP socket answers and writes what it did when measured`` (flavour : string) : unit =
        let platform = platformOf flavour
        let layout = layout platform

        let rows =
            rows $"WoofWare.PosixKernel.Test.udpMsg.%s{flavour}.txt" [ "Y2" ]
            |> List.filter (fun row -> row.Inputs.["header"] <> "readonly")

        rows.Length |> shouldBeGreaterThan 900

        let mutable refusals = 0

        for row in rows do
            let input (key : string) = row.Inputs.[key]
            let system = boot platform
            let receiver, system = socket 2 system
            let system = bindToLoopback receiver system
            let sender, system = socket 2 system
            let system = bindToLoopback sender system

            let _, system =
                UnixDescriptor.setNonBlocking (Callers.leader system) receiver true system

            let system =
                match input "queue" with
                | "empty" -> system
                | "ten" ->
                    system
                    |> connect sender (endpointOf receiver system)
                    |> send sender (List.map byte [ 'a' .. 'j' ])
                | "zero" -> system |> connect sender (endpointOf receiver system) |> send sender []
                | "erred" ->
                    // Port 1 is nobody's.
                    system
                    |> connect receiver (Ipv4Endpoint.ofParts Ipv4Address.loopback 1us)
                    |> send receiver [ 0uy ]
                | other -> failwith $"unknown queue %s{other}"

            let memory = Memory.fresh ()
            Array.fill memory Memory.first 16 0xBBuy
            Array.fill memory Memory.second 16 0xBBuy
            Array.fill memory Memory.name 32 0xAAuy
            Array.fill memory Memory.control 64 0xCCuy

            let vector (i : int) (at : int) (length : uint64) =
                write64 memory (Memory.vectors + 16 * i) (uint64 at)
                write64 memory (Memory.vectors + 16 * i + 8) length

            let huge = UInt64.MaxValue >>> 1

            match input "iov" with
            | "good" ->
                vector 0 Memory.first 4UL
                vector 1 Memory.second 4UL
            | "base0" ->
                vector 0 1 4UL
                vector 1 Memory.second 4UL
            | "base1" ->
                vector 0 Memory.first 4UL
                vector 1 1 4UL
            | "neg0" ->
                vector 0 Memory.first (1UL <<< 63)
                vector 1 Memory.second 4UL
            | "huge" ->
                vector 0 Memory.first huge
                vector 1 Memory.second huge
            | "zeros" ->
                vector 0 Memory.first 0UL
                vector 1 Memory.second 0UL
            | other -> failwith $"unknown iovecs %s{other}"

            let buffer = UserBuffer.Mapped Memory.name

            let name, nameLength =
                match input "name" with
                | "mapped16" -> buffer, 16u
                | "null" -> UserBuffer.Unmapped 0UL, 0u
                | "nulllen16" -> UserBuffer.Unmapped 0UL, 16u
                | "unmapped" -> UserBuffer.Unmapped 1UL, 16u
                | "len0" -> buffer, 0u
                | "len8" -> buffer, 8u
                | "len7fffffff" -> buffer, 0x7fffffffu
                | "lenffffffff" -> buffer, 0xffffffffu
                | other -> failwith $"unknown name %s{other}"

            let control, controlLength =
                match input "control" with
                | "none" -> UserBuffer.Unmapped 0UL, 0UL
                | "mapped8" -> UserBuffer.Mapped Memory.control, 8UL
                | "mapped64" -> UserBuffer.Mapped Memory.control, 64UL
                | "unmapped64" -> UserBuffer.Unmapped 1UL, 64UL
                | "nulllen64" -> UserBuffer.Unmapped 0UL, 64UL
                | other -> failwith $"unknown control %s{other}"

            writeHeader
                layout
                memory
                Memory.header
                {
                    MessageName = name
                    MessageNameLength = nameLength
                    MessageVectors =
                        if input "array" = "unmapped" then
                            UserBuffer.Unmapped 1UL
                        else
                            UserBuffer.Mapped Memory.vectors
                    MessageVectorCount =
                        match input "iovlen" with
                        | "neg" when layout.Wide -> UInt64.MaxValue
                        | "neg" -> uint64 UInt32.MaxValue
                        | count -> uint64 count
                    MessageControl = control
                    MessageControlLength = controlLength
                }

            write32 memory (Memory.header + layout.Flags) 0x7fffffffu

            let flags =
                match input "flags" with
                | "0" -> 0
                | "peek" -> number platform MessageFlag.Peek
                | "trunc" -> number platform MessageFlag.Truncate
                | "oob" -> number platform MessageFlag.OutOfBand
                | other -> failwith $"unknown flag %s{other}"

            let headerFaults = input "header" = "unmapped"
            let sourcePort = (endpointOf sender system).Port

            let ended, system =
                recvmsg memory receiver (if headerFaults then 1UL else uint64 Memory.header) flags system

            // `MSG_OOB`; and a copy of some bytes that faults, once the header and the iovecs are
            // read, with bytes moved before it, or in a Darwin receive that takes
            // its datagram, which it strips.
            let mayRefuse =
                input "flags" = "oob"
                || (input "header" = "mapped"
                    && input "array" = "mapped"
                    && input "queue" = "ten"
                    && row.Seen.["answer"] = "-1 EFAULT"
                    && (input "iov" = "base1"
                        || (input "iov" = "base0" && not (isLinux platform) && input "flags" <> "peek")))

            match ended with
            | Ended.Refused refusal ->
                refusals <- refusals + 1

                if not mayRefuse then
                    failwith $"%s{row.Line}\nwas refused: %s{refusal}"
            | Ended.Returned returned when mayRefuse ->
                failwith $"%s{row.Line}\nshould have been refused, and returned %s{returned}"
            | Ended.Returned returned ->
                let error, system = socketError receiver system

                let left =
                    match receiveMore receiver system with
                    | "EAGAIN", _ -> "0"
                    | length, _ -> $"1:%s{length}"

                let answer =
                    if Char.IsLetter returned.[0] then
                        $"-1 %s{returned}"
                    else
                        returned

                let field (value : string) = if headerFaults then "-" else value

                let seen =
                    [
                        "answer", answer
                        "iov0", hex memory Memory.first 12 None
                        "iov1", hex memory Memory.second 12 None
                        "name", hex memory Memory.name 20 (Some sourcePort)
                        "namelen", field $"%d{read32 memory (Memory.header + layout.NameLength)}"
                        "controllen", field $"%d{readCount layout memory (Memory.header + layout.ControlLength)}"
                        "msgflags", field $"0x%x{read32 memory (Memory.header + layout.Flags)}"
                        "control", hex memory Memory.control 8 None
                        "error", string error
                        "left", left
                    ]
                    |> Map.ofList

                if seen <> row.Seen then
                    failwith $"%s{row.Line}\nanswered instead %A{Map.toList seen}"
            | other -> failwith $"%s{row.Line}\nended as %A{other}"

        // Refusals are the exception.
        refusals |> shouldBeSmallerThan (rows.Length / 5)

    [<TestCase "linux">]
    [<TestCase "darwin">]
    let ``a blocking recvmsg of a UDP socket meets each fault when it did when measured`` (flavour : string) : unit =
        let platform = platformOf flavour
        let layout = layout platform
        let rows = rows $"WoofWare.PosixKernel.Test.udpMsg.%s{flavour}.txt" [ "Y3" ]
        rows.Length |> shouldEqual 18

        for row in rows do
            let fault = row.Inputs.["fault"]
            let system = boot platform
            let receiver, system = socket 2 system
            let system = bindToLoopback receiver system
            let sender, system = socket 2 system
            let system = bindToLoopback sender system
            let system = connect sender (endpointOf receiver system) system
            let memory = Memory.fresh ()

            let vector (i : int) (at : int) =
                write64 memory (Memory.vectors + 16 * i) (uint64 at)
                write64 memory (Memory.vectors + 16 * i + 8) 4UL

            vector 0 (if fault = "base0" then 1 else Memory.first)
            vector 1 Memory.second

            let faulting (what : string) (at : int) : UserBuffer<int> =
                if fault = what then
                    UserBuffer.Unmapped 1UL
                else
                    UserBuffer.Mapped at

            writeHeader
                layout
                memory
                Memory.header
                {
                    MessageName = faulting "name" Memory.name
                    MessageNameLength = if fault = "namelenffffffff" then 0xffffffffu else 16u
                    MessageVectors = faulting "array" Memory.vectors
                    MessageVectorCount =
                        match fault with
                        | "iovlen0" -> 0UL
                        | "iovlen1025" -> 1025UL
                        | _ -> 2UL
                    MessageControl =
                        if fault = "control" then
                            UserBuffer.Unmapped 1UL
                        else
                            UserBuffer.Unmapped 0UL
                    MessageControlLength = if fault = "control" then 64UL else 0UL
                }

            let ended, system =
                recvmsg memory receiver (if fault = "header" then 1UL else uint64 Memory.header) 0 system

            let slept =
                match ended with
                | Ended.Asleep _ -> true
                | _ -> false

            if slept <> (row.Seen.["slept"] = "yes") then
                failwith $"%s{row.Line}\nended at first as %A{ended}"

            // With nothing to arrive, the probe's sleeping call ran into its
            // SO_RCVTIMEO, which this kernel does not model.
            let arrives = row.Inputs.["arrives"] <> "never"

            if arrives || not slept then
                let system =
                    if arrives then
                        send sender (List.map byte [ 'a' .. 'j' ]) system
                    else
                        system

                let ended, system =
                    if slept then
                        let _, system = UnixWait.wake system
                        finish memory system
                    else
                        ended, system

                match ended with
                | Ended.Refused refusal ->
                    // A Darwin receive whose copy faults strips its datagram.
                    if isLinux platform || fault <> "base0" then
                        failwith $"%s{row.Line}\nwas refused: %s{refusal}"
                | Ended.Returned returned ->
                    let answer =
                        if Char.IsLetter returned.[0] then
                            $"-1 %s{returned}"
                        else
                            returned

                    let left =
                        match receiveMore receiver system with
                        | "EAGAIN", _ -> "0"
                        | length, _ -> $"1:%s{length}"

                    if (answer, left) <> (row.Seen.["answer"], row.Seen.["left"]) then
                        failwith $"%s{row.Line}\nanswered instead %s{answer}, leaving %s{left}"
                | other -> failwith $"%s{row.Line}\nended as %A{other}"

    // ------------------------------------------------------------ refusals

    /// Darwin writes back every pointer of the header it read, and
    /// `UserBuffer.Opaque` does not say what pointer it is.
    [<Test>]
    let ``only a Darwin recvmsg that would write back a pointer it was not told is refused`` () : unit =
        let received (platform : SimulatedUnixPlatform) (sock : string) (sends : bool) (header : MessageHeader<int>) =
            let socket, peer, system = boot platform |> openPair sock
            let system = if sends then send peer five system else system
            let dontWait = number platform MessageFlag.DontWait

            match UnixReadWrite.tryRecvMsg (Callers.leader system) socket (UserBuffer.Mapped 2) dontWait system with
            | Ok (CallProgress.NeedsCopyIn paused) ->
                match UnixReadWrite.tryRecvMsgWithHeader header paused with
                | Ok (CallProgress.NeedsCopyIn (RecvMsgCopy.Vectors paused)) ->
                    let vector =
                        {
                            VectorBase = UserBuffer.Mapped 2
                            VectorLength = 8UL
                        }

                    match UnixReadWrite.tryRecvMsgWithVectors (ImmutableArray.Create vector) paused with
                    | Ok (CallProgress.NeedsCopyIn paused) ->
                        UnixReadWrite.tryRecvMsgWithNameLength 16u paused |> Result.map fst
                    | Ok (CallProgress.Answered (outcome, _)) -> Ok outcome
                    | Error refusal -> Error refusal
                | other -> failwith $"%A{other}"
            | other -> failwith $"%A{other}"

        let header (name : UserBuffer<int>) (control : UserBuffer<int>) : MessageHeader<int> =
            {
                MessageName = name
                MessageNameLength = 16u
                MessageVectors = UserBuffer.Mapped 2
                MessageVectorCount = 1UL
                MessageControl = control
                MessageControlLength = 0UL
            }

        let nowhere = UserBuffer.Unmapped 0UL

        for sock, opaque in
            [
                "tcp", header UserBuffer.Opaque nowhere
                "tcp", header nowhere UserBuffer.Opaque
                "udp", header nowhere UserBuffer.Opaque
            ] do
            match received darwin sock true opaque with
            | Error (ReceiveRefusal.HeaderBuffer BufferRefusal.OpaqueAtTransfer) -> ()
            | other -> failwith $"Darwin, %s{sock}, %A{opaque}: %A{other}"

            // A call that receives nothing writes nothing back.
            match received darwin sock false opaque with
            | Ok (RecvMsgOutcome.Answered (RecvMsgAnswer.Failed UnixError.EAGAIN)) -> ()
            | other -> failwith $"Darwin, %s{sock}, empty, %A{opaque}: %A{other}"

            match received linux sock true opaque with
            | Ok (RecvMsgOutcome.Answered (RecvMsgAnswer.Received (_, 5L, _))) -> ()
            | other -> failwith $"Linux, %s{sock}, %A{opaque}: %A{other}"

    // ------------------------------------------------------------ control messages

    /// The rows of `docs/probes/packet-info` section V: a `recvmsg` whose buffers
    /// overlap, as the offset of each into one buffer that holds the header at 256,
    /// with what it left there.
    let private overlaps (flavour : string) : ((int * int * int) * string) list =
        use stream =
            Assembly.GetExecutingAssembly().GetManifestResourceStream
                $"WoofWare.PosixKernel.Test.packet-info.%s{flavour}.txt"

        use reader = new StreamReader (stream)

        reader.ReadToEnd().Split '\n'
        |> Array.choose (fun line ->
            let m =
                Regex.Match (line.TrimEnd '\r', @"^V\tdata at (\d+), name at (\d+), control at (\d+)\t(.*)$")

            if m.Success then
                let at (group : int) : int = int m.Groups.[group].Value
                Some ((at 1, at 2, at 3), m.Groups.[4].Value)
            else
                None
        )
        |> List.ofArray

    /// Turns `IP_PKTINFO` on.
    let private askInformation (fd : int) (system : World) : World =
        let platform = UnixSystem.platform system

        match
            SockOptCalls.set
                fd
                (SimulatedUnixPlatform.ipv4OptionLevel platform)
                (SimulatedUnixPlatform.packetInformationOption platform)
                (UserBuffer.Mapped 2)
                4u
                (fun _ -> OptionValue.ofInt 1)
                system
        with
        | Ok (SetSockOptAnswer.Set, system) -> system
        | other -> failwith $"IP_PKTINFO: %A{other}"

    [<TestCase "linux">]
    [<TestCase "darwin">]
    let ``overlapping buffers are left as the probe found them, by a call that sleeps too`` (flavour : string) : unit =
        let platform = platformOf flavour
        let layout = layout platform
        let rows = overlaps flavour
        rows.Length |> shouldEqual 9

        // Where the probe's buffer starts.
        let origin = Memory.header - 256

        for (data, name, control), expected in rows do
            for sleeps in [ false ; true ] do
                let memory = Memory.fresh ()
                Array.fill memory origin 512 0xeeuy
                Array.fill memory Memory.header 56 0uy

                writeHeader
                    layout
                    memory
                    Memory.header
                    {
                        MessageName = UserBuffer.Mapped (origin + name)
                        MessageNameLength = 16u
                        MessageVectors = UserBuffer.Mapped Memory.vectors
                        MessageVectorCount = 1UL
                        MessageControl = UserBuffer.Mapped (origin + control)
                        MessageControlLength = 64UL
                    }

                write64 memory Memory.vectors (uint64 (origin + data))
                write64 memory (Memory.vectors + 8) 4UL

                let receiver, system = socket 2 (boot platform)
                let system = system |> bindToLoopback receiver |> askInformation receiver
                let sender, system = socket 2 system

                let system =
                    system |> bindToLoopback sender |> connect sender (endpointOf receiver system)

                let port = (endpointOf sender system).Port
                let bytes = [ 'a' ; 'b' ; 'c' ] |> List.map byte

                let ended =
                    if sleeps then
                        match recvmsg memory receiver (uint64 Memory.header) 0 system with
                        | Ended.Asleep _, system ->
                            // What the header's pointers hold when the call wakes is
                            // not where it stores anything.
                            let kept = Array.sub memory Memory.header 56
                            Array.fill memory (Memory.header + layout.Control) 8 0x11uy
                            Array.fill memory (Memory.header + layout.Name) 8 0x11uy
                            let woken = system |> send sender bytes |> UnixWait.wake |> snd

                            let ended = fst (finish memory woken)

                            // Darwin writes the pointers back as it read them. Linux
                            // leaves them, unless the control message landed there; the
                            // row's own call found them unchanged.
                            for offset in [ layout.Name ; layout.Control ] do
                                let at = Memory.header + offset

                                if read64 memory at = 0x1111111111111111UL then
                                    flavour |> shouldEqual "linux"
                                    Array.blit kept offset memory at 8

                            ended
                        | other, _ -> failwith $"expected the call to sleep, got %A{other}"
                    else
                        system
                        |> send sender bytes
                        |> recvmsg memory receiver (uint64 Memory.header) (number platform MessageFlag.DontWait)
                        |> fst

                ended |> shouldEqual (Ended.Returned "3")

                let portAt = origin + name + 2

                if
                    memory.[portAt] = byte (port >>> 8)
                    && memory.[portAt + 1] = byte (port &&& 255us)
                then
                    memory.[portAt] <- 0xaauy
                    memory.[portAt + 1] <- 0xaauy

                let place (offset : int) : string =
                    let at = read64 memory (Memory.header + offset)

                    if at >= uint64 origin && at < uint64 (origin + 512) then
                        string<uint64> (at - uint64 origin)
                    else
                        $"0x%x{at}"

                let flags =
                    read32 memory (Memory.header + layout.Flags)
                    // The sleeping call was made without the flag, which Darwin gives
                    // back.
                    ||| (if sleeps && flavour = "darwin" then
                             uint32 (number platform MessageFlag.DontWait)
                         else
                             0u)

                let buffer = Convert.ToHexString(memory, origin, 112).ToLowerInvariant ()

                let actual =
                    $"rv=3 - name=%s{place layout.Name},%d{read32 memory (Memory.header + layout.NameLength)} control=%s{place layout.Control},%d{readCount layout memory (Memory.header + layout.ControlLength)} flags=0x%x{flags} buffer=%s{buffer}"

                if actual <> expected then
                    failwith
                        $"data at %d{data}, name at %d{name}, control at %d{control}, asleep %b{sleeps}: measured\n%s{expected}, got\n%s{actual}"
