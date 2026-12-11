namespace WoofWare.PosixKernel.Test

open System.Collections.Immutable
open System.IO
open System.Reflection
open System.Text.RegularExpressions
open FsUnitTyped
open NUnit.Framework
open WoofWare.PosixKernel

/// `sendmsg(2)` on a connected TCP socket, as `tcp-sendmsg.c`
/// (docs/probes/tcp-sendmsg) measured it on each kernel it ran on: every
/// `sendmsg` of its sections T1, T4 and T8 is made again in this kernel,
/// through `UnixSystem.step`, from the same state, and must answer and leave
/// behind what it did there, or be refused where this kernel models no answer.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestTcpSendMsgProbe =

    /// A kernel the probe ran on, as this library models it, and the embedded
    /// resource holding what the probe printed there.
    type private Recording =
        {
            Platform : SimulatedUnixPlatform
            Resource : string
        }

    let private recordings : Map<string, Recording> =
        [
            "darwin 27.2",
            {
                Platform = SimulatedUnixPlatform.macOsArm64
                Resource = "WoofWare.PosixKernel.Test.tcpSendMsg.darwin.txt"
            }
            "6.18.5 container",
            {
                Platform = SimulatedUnixPlatform.linuxArm64
                Resource = "WoofWare.PosixKernel.Test.tcpSendMsg.linux.txt"
            }
        ]
        |> Map.ofList

    let private recordingNames : string list = recordings |> Map.keys |> List.ofSeq

    /// One line of the probe: its section, the inputs before the colon, and
    /// what it saw after it.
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

    let private rows (recording : Recording) : Row list =
        use stream =
            match Assembly.GetExecutingAssembly().GetManifestResourceStream recording.Resource with
            | null -> failwith $"embedded resource %s{recording.Resource} not found"
            | stream -> stream

        use reader = new StreamReader (stream)

        reader.ReadToEnd().Split '\n'
        |> Array.map (fun line -> line.TrimEnd '\r')
        |> Array.filter (fun line -> line.StartsWith "T")
        |> Array.map (fun line ->
            let colon = line.IndexOf ": "

            {
                Section = line.Substring (0, 2)
                Inputs = pairs (line.Substring (3, colon - 3))
                Seen = pairs (line.Substring (colon + 2))
                Line = line
            }
        )
        |> List.ofArray

    // ------------------------------------------------------------ calls

    type private World = UnixSystem<int, string, int>

    let private step
        (call : Syscall<int, string, int>)
        (system : World)
        : Result<SteppedCall<int, string, int>, string>
        =
        UnixSystem.tryStep (Callers.leader system) call system
        |> Result.mapError SyscallRefusal.describe

    let private stepped (call : Syscall<int, string, int>) (system : World) : SteppedCall<int, string, int> =
        match step call system with
        | Ok stepped -> stepped
        | Error refusal -> failwith $"%A{call} was refused: %s{refusal}"

    /// `stepped` by the thread `thread`, for a call the leader cannot make
    /// because it sleeps in another.
    let private steppedBy
        (thread : int)
        (call : Syscall<int, string, int>)
        (system : World)
        : SteppedCall<int, string, int>
        =
        match UnixSystem.tryStep (Callers.thread thread system) call system with
        | Ok stepped -> stepped
        | Error refusal -> failwith $"%A{call} was refused: %s{SyscallRefusal.describe refusal}"

    let private writeShown (answer : WriteAnswer) : string =
        match answer with
        | WriteAnswer.Completed value -> $"%d{value}"
        | WriteAnswer.Failed error -> $"-1 %O{error}"

    let private port : uint16 = 6300us

    /// A system on `platform` with `SIGPIPE` caught, as the probe has it.
    let private boot (platform : SimulatedUnixPlatform) : World =
        let system =
            UnixSystem.initial<int, string, int> platform
            |> Launched.boot UnixSystem.pipedStandardStreams 0 (CpuId 0)
            |> Threads.ensure 1

        system
        |> Lone.mapProc (fun proc ->
            { proc with
                Signals =
                    proc.Signals
                    |> SignalState.setDisposition
                        (Kernel.signalNumbering system)
                        Signal.SIGPIPE
                        (SignalDisposition.Catch (SignalCatch.ofHandler "pipe"))
            }
        )

    /// A connected pair on `system`, both blocking: the sender's descriptor,
    /// then the peer's.
    let private pair (system : World) : int * int * World =
        let leader = Callers.leader system
        let endpoint = CopyIn.inet (UnixSystem.platform system) (KeventWorld.loopback port)

        let listener, system =
            NewSocket.createAs leader SocketDomain.Inet SocketKind.Stream SocketProtocol.Tcp system

        let system =
            match CopyIn.bindAs leader listener (UserBuffer.Mapped 0) 16u endpoint system with
            | Ok (BindAnswer.Bound _, system) -> system
            | other -> failwith $"bind: %A{other}"

        let system =
            match UnixSocket.tryListen leader listener 8 system with
            | Ok (ListenAnswer.Listening _, system) -> system
            | other -> failwith $"listen: %A{other}"

        let client, system =
            NewSocket.createAs leader SocketDomain.Inet SocketKind.Stream SocketProtocol.Tcp system

        let system =
            match CopyIn.connectAs leader client (UserBuffer.Mapped 0) 16u endpoint system with
            | Ok (SyscallAnswer.Completed 0L, system) -> system
            | other -> failwith $"connect: %A{other}"

        let server, system =
            match UnixConnection.tryAccept leader listener (UserBuffer.Mapped 0) (Some 16u) 0 system with
            | Ok (AcceptOutcome.Accepted (accepted, _), system) -> accepted, system
            | other -> failwith $"accept: %A{other}"

        let system =
            match UnixDescriptor.tryClose leader listener system with
            | Ok (SyscallAnswer.Completed 0L, system) -> system
            | other -> failwith $"close: %A{other}"

        let _, system =
            UnixDescriptor.setNonBlocking (Callers.leader system) server false system

        client, server, system

    let private shutWrite (fd : int) (system : World) : World =
        match UnixConnection.tryShutdown (Callers.leader system) fd 1 system with
        | Ok (ShutdownAnswer.Shut, after) -> after
        | other -> failwith $"shutdown(%d{fd}, SHUT_WR): %A{other}"

    let private soError (fd : int) (system : World) : int =
        let platform = UnixSystem.platform system

        let call =
            Syscall.GetSockOpt (
                fd,
                SimulatedUnixPlatform.socketOptionLevel platform,
                SimulatedUnixPlatform.socketErrorOption platform,
                UserBuffer.Mapped 0,
                CopiedArgument.Readable (0, 4u)
            )

        match stepped call system with
        | SteppedCall.GetSockOpt (answer, _) -> OptionValue.readInt answer
        | other -> failwith $"SO_ERROR: %A{other}"

    /// Every byte the peer `fd` can take without waiting, taken by the
    /// thread `thread`.
    let private drainBy (thread : int) (fd : int) (system : World) : byte list * World =
        let dontWait =
            MessageFlag.number (SimulatedUnixPlatform.flavour (UnixSystem.platform system)) MessageFlag.DontWait
            |> Option.get

        // The chunks are kept newest first, and joined once.
        let rec go (chunks : ImmutableArray<byte> list) (system : World) =
            match steppedBy thread (Syscall.Recv (fd, UserBuffer.Mapped 0, 70000UL, dontWait)) system with
            | SteppedCall.Recv (ReadOutcome.Answered (ReadAnswer.Completed bytes), system) when bytes.Length > 0 ->
                go (bytes :: chunks) system
            | SteppedCall.Recv (ReadOutcome.Answered _, system) -> List.rev chunks |> Seq.concat |> List.ofSeq, system
            | other -> failwith $"recv: %A{other}"

        go [] system

    /// Every byte the peer `fd` can take without waiting, taken by the
    /// leader.
    let private drain (fd : int) (system : World) : byte list * World = drainBy 0 fd system

    /// The leader returned to user mode: every handler it takes runs and
    /// returns, as the probe's caught `SIGPIPE` does.
    let rec private returnToUser (system : World) : World =
        match UnixSignal.tryOnReturnToUser (Callers.leader system) system with
        | Ok (ProcessFate.Continues (ReturnToUserOutcome.Resumes None, system)) -> system
        | Ok (ProcessFate.Continues (ReturnToUserOutcome.RunHandlers (frames, None), system)) ->
            (system, frames)
            ||> List.fold (fun system frame -> UnixSignal.sigreturn (Callers.leader system) frame.Id system)
            |> returnToUser
        | other -> failwith $"returning to user mode: %A{other}"

    /// The `sendmsg`'s answer as the probe prints it, and the `SIGPIPE`s it
    /// raised, the leader having returned to user mode; or the refusal.
    let private sendmsg
        (fd : int)
        (message : CopiedArgument<int, SentMessage<int>>)
        (flags : int)
        (system : World)
        : Result<string * int * World, string>
        =
        match step (Syscall.SendMsg (fd, message, flags)) system with
        | Error refusal -> Error refusal
        | Ok (SteppedCall.SendMsg (ProcessFate.Continues (WriteOutcome.Returns answer, system))) ->
            Ok (writeShown answer, 0, system)
        | Ok (SteppedCall.SendMsg (ProcessFate.Continues (WriteOutcome.ReturnsRaising (answer, signal), system))) when
            signal.Signal = Signal.SIGPIPE
            ->
            Ok (writeShown answer, 1, returnToUser system)
        | Ok other -> failwith $"sendmsg: %A{other}"

    // ------------------------------------------------------------ T1

    /// A `size_t` with only its top bit set: negative as an `ssize_t`.
    let private negative : uint64 = 1UL <<< 63

    /// `SIZE_MAX >> 1`, which the probe's `huge` iovecs are.
    let private huge : uint64 = System.UInt64.MaxValue >>> 1

    /// The probe's payload from `start`: byte i of it is i % 251.
    let private pattern (start : int) (length : int) : ImmutableArray<byte> =
        ImmutableArray.CreateRange (Seq.init length (fun i -> byte ((start + i) % 251)))

    /// The probe's iovec array of 2000, of which the first two are what a T1
    /// row's `iov` says and the rest NULL and empty.
    let private vectorsOf (iov : string) : SentVector<int> list =
        let vector (start : int) (length : int) =
            {
                SentBase = CopiedArgument.Readable (0, pattern start length)
                SentLength = uint64 length
            }

        let unmapped (length : uint64) =
            {
                SentBase = CopiedArgument.Unmapped 1UL
                SentLength = length
            }

        let first, second =
            match iov with
            | "good" -> vector 10 2, vector 100 1
            | "base0" -> unmapped 2UL, vector 100 1
            | "base1" -> vector 10 2, unmapped 1UL
            | "neg0" ->
                {
                    SentBase = CopiedArgument.Readable (0, ImmutableArray.Empty)
                    SentLength = negative
                },
                vector 100 1
            | "huge" ->
                {
                    SentBase = CopiedArgument.Readable (0, ImmutableArray.Empty)
                    SentLength = huge
                },
                {
                    SentBase = CopiedArgument.Readable (0, ImmutableArray.Empty)
                    SentLength = huge
                }
            | "empty" -> vector 10 0, vector 100 0
            | "firstempty" -> vector 10 0, vector 100 1
            | other -> failwith $"unknown iovecs %s{other}"

        first
        :: second
        :: List.replicate
            1998
            {
                SentBase = CopiedArgument.Unmapped 0UL
                SentLength = 0UL
            }

    /// The bytes a peer receiving all of `count` iovecs of `vectors` reads:
    /// those of every iovec that holds them, gathered in order.
    let private gathered (vectors : SentVector<int> list) (count : int) : byte list =
        vectors
        |> List.truncate count
        |> List.collect (fun vector ->
            match vector.SentBase with
            | CopiedArgument.Readable (_, bytes) ->
                bytes |> Seq.truncate (int (min vector.SentLength 1000UL)) |> List.ofSeq
            | _ -> []
        )

    /// How the probe prints what the peer received: its count, and whether
    /// it is the gathered bytes' prefix of that length.
    let private receivedShown (received : byte list) (expected : byte list) : string =
        let prefix =
            received.Length <= expected.Length
            && List.truncate received.Length expected = received

        let verdict = if prefix then "ok" else "bad"
        $"%d{received.Length}/%s{verdict}"

    /// The message of a T1 row, on a connection whose sender's peer is at
    /// `peer`.
    let private message
        (system : World)
        (inputs : Map<string, string>)
        (peer : Ipv4Endpoint)
        : CopiedArgument<int, SentMessage<int>>
        =
        let flavour = SimulatedUnixPlatform.flavour (UnixSystem.platform system)
        let vectors = vectorsOf inputs.["iov"]

        let count =
            match inputs.["iovlen"] with
            | "neg" ->
                match flavour with
                | SimulatedUnixFlavour.Linux -> System.UInt64.MaxValue
                | SimulatedUnixFlavour.Darwin -> 0xFFFFFFFFUL
            | count -> uint64 count

        // The probe's name buffer is 512 bytes, the address at its start.
        let named (blob : byte[]) (length : uint32) =
            let buffer = Array.zeroCreate<byte> 512
            blob.CopyTo (buffer, 0)
            CopiedArgument.Readable (0, ImmutableArray.Create<byte> buffer), length

        let platform = UnixSystem.platform system
        let inet (family : int) (endpoint : Ipv4Endpoint) = CopyIn.blob platform family endpoint
        let inetFamily = SimulatedUnixPlatform.internetAddressFamily

        let name, nameLength =
            match inputs.["name"] with
            | "null" -> CopiedArgument.Unmapped 0UL, 0u
            | "peer" -> named (inet inetFamily peer) 16u
            | "other" -> named (inet inetFamily (Ipv4Endpoint.ofParts Ipv4Address.loopback 1us)) 16u
            | "nulllen16" -> CopiedArgument.Unmapped 0UL, 16u
            | "len0" -> named (inet inetFamily peer) 0u
            | "len8" -> named (inet inetFamily peer) 8u
            | "len129" -> named (inet inetFamily peer) 129u
            | "unmapped" -> CopiedArgument.Unmapped 1UL, 16u
            | "family99" -> named (inet 99 peer) 16u
            // A `struct sockaddr_in6` towards the peer's port at `::1`.
            | "inet6" ->
                let loopback6 = Array.init 16 (fun i -> if i = 15 then 1uy else 0uy)

                let blob =
                    CopyIn.blob6 platform (SimulatedUnixPlatform.internetV6AddressFamily platform) loopback6 peer.Port

                named blob 28u
            | other -> failwith $"unknown name %s{other}"

        let zeros =
            CopiedArgument.Readable (0, ImmutableArray.Create<byte> (Array.zeroCreate<byte> 64))

        let control, controlLength =
            match inputs.["control"] with
            | "none" -> CopiedArgument.Unmapped 0UL, 0UL
            | "nulllen16" -> CopiedArgument.Unmapped 0UL, 16UL
            | "unmapped16" -> CopiedArgument.Unmapped 1UL, 16UL
            | "zero16" -> zeros, 16UL
            | other -> failwith $"unknown control %s{other}"

        let sent =
            {
                SentName = name
                SentNameLength = nameLength
                SentVectors =
                    if inputs.["array"] = "unmapped" then
                        CopiedArgument.Unmapped 1UL
                    else
                        CopiedArgument.Readable (0, ImmutableArray.CreateRange vectors)
                SentVectorCount = count
                SentControl = control
                SentControlLength = controlLength
            }

        match inputs.["header"] with
        | "unmapped" -> CopiedArgument.Unmapped 1UL
        // A read-only header is real storage, which `sendmsg` only reads.
        | _ -> CopiedArgument.Readable (0, sent)

    let private flagsOf (platform : SimulatedUnixPlatform) (flags : string) : int =
        let flavour = SimulatedUnixPlatform.flavour platform

        let number (flag : MessageFlag) =
            MessageFlag.number flavour flag |> Option.get

        match flags with
        | "0" -> 0
        | "nosignal" -> number MessageFlag.NoSignal
        | "dontwait" -> number MessageFlag.DontWait
        | "oob" -> number MessageFlag.OutOfBand
        | other -> failwith $"unknown flags %s{other}"

    /// What the model saw of a T1 row, as the probe prints it, or `refused`.
    let private t1 (platform : SimulatedUnixPlatform) (inputs : Map<string, string>) : Map<string, string> =
        let system = boot platform
        let s, p, system = pair system

        let system =
            match inputs.["state"] with
            | "open" -> system
            | "shutwr" -> shutWrite s system
            | other -> failwith $"unknown state %s{other}"

        let peer = Ipv4Endpoint.ofParts Ipv4Address.loopback port

        match sendmsg s (message system inputs peer) (flagsOf platform inputs.["flags"]) system with
        | Error _ -> Map.ofList [ "refused", "" ]
        | Ok (answer, raised, system) ->
            let count =
                match inputs.["iovlen"] with
                | "1024" -> 1024
                | "1" -> 1
                | _ -> 2

            let received, system = drain p system

            Map.ofList
                [
                    "answer", answer
                    "sigpipe", string raised
                    "received", receivedShown received (gathered (vectorsOf inputs.["iov"]) count)
                    "error", string (soError s system)
                ]

    // ------------------------------------------------------------ T4, T8

    /// What the model saw of a T4 row.
    let private t4 (platform : SimulatedUnixPlatform) (inputs : Map<string, string>) : Map<string, string> =
        let system = boot platform

        let fd, peer, system =
            match inputs.["fd"] with
            | "closed" -> 77, None, system
            | "pipe" ->
                match stepped (Syscall.Pipe2 (UserBuffer.Mapped 0, 0)) system with
                | SteppedCall.Pipe2 (Pipe2Answer.Created (readFd, _), system) -> readFd, None, system
                | other -> failwith $"pipe: %A{other}"
            | "tcp" ->
                let s, p, system = pair system
                s, Some p, system
            | other -> failwith $"unknown descriptor %s{other}"

        let platformOf = UnixSystem.platform system

        let name =
            CopyIn.blob
                platformOf
                SimulatedUnixPlatform.internetAddressFamily
                (Ipv4Endpoint.ofParts Ipv4Address.loopback 1us)

        let vector (length : uint64) =
            {
                SentBase = CopiedArgument.Readable (0, pattern 0 16)
                SentLength = length
            }

        let good =
            {
                SentName = CopiedArgument.Readable (0, ImmutableArray.Create<byte> name)
                SentNameLength = 16u
                SentVectors = CopiedArgument.Readable (0, ImmutableArray.Create (vector 16UL))
                SentVectorCount = 1UL
                SentControl = CopiedArgument.Unmapped 0UL
                SentControlLength = 0UL
            }

        let message =
            match inputs.["fault"] with
            | "header" -> CopiedArgument.Unmapped 1UL
            | "array" ->
                CopiedArgument.Readable (
                    0,
                    { good with
                        SentVectors = CopiedArgument.Unmapped 1UL
                    }
                )
            | "name" ->
                CopiedArgument.Readable (
                    0,
                    { good with
                        SentName = CopiedArgument.Unmapped 1UL
                    }
                )
            | "iovlen1025" ->
                CopiedArgument.Readable (
                    0,
                    { good with
                        SentVectorCount = 1025UL
                    }
                )
            | "neg0" ->
                CopiedArgument.Readable (
                    0,
                    { good with
                        SentVectors = CopiedArgument.Readable (0, ImmutableArray.Create (vector negative))
                    }
                )
            | "namelenffffffff" ->
                CopiedArgument.Readable (
                    0,
                    { good with
                        SentNameLength = 0xFFFFFFFFu
                    }
                )
            | "base0" ->
                CopiedArgument.Readable (
                    0,
                    { good with
                        SentVectors =
                            CopiedArgument.Readable (
                                0,
                                ImmutableArray.Create
                                    {
                                        SentBase = CopiedArgument.Unmapped 1UL
                                        SentLength = 16UL
                                    }
                            )
                    }
                )
            | other -> failwith $"unknown fault %s{other}"

        match sendmsg fd message 0 system with
        | Error _ -> Map.ofList [ "refused", "" ]
        | Ok (answer, _, system) ->
            let received =
                match peer with
                | Some p -> (fst (drain p system)).Length
                | None -> 0

            Map.ofList [ "answer", answer ; "received", string received ]

    /// What the model saw of the T8 row: `F_GETFL` before and after a
    /// `sendmsg` of three bytes, and after a `write` of three.
    let private t8 (platform : SimulatedUnixPlatform) (_ : Map<string, string>) : Map<string, string> =
        let system = boot platform
        let s, _, system = pair system

        let getfl (system : World) : string =
            match FcntlWorld.fcntl s FcntlWorld.GetFl 0 system with
            | SyscallAnswer.Completed flags, _ -> $"0x%x{flags}"
            | other, _ -> failwith $"F_GETFL: %A{other}"

        let before = getfl system

        let message =
            {
                SentName = CopiedArgument.Unmapped 0UL
                SentNameLength = 0u
                SentVectors =
                    CopiedArgument.Readable (
                        0,
                        ImmutableArray.Create (
                            {
                                SentBase = CopiedArgument.Readable (0, pattern 10 2)
                                SentLength = 2UL
                            },
                            {
                                SentBase = CopiedArgument.Readable (0, pattern 100 1)
                                SentLength = 1UL
                            }
                        )
                    )
                SentVectorCount = 2UL
                SentControl = CopiedArgument.Unmapped 0UL
                SentControlLength = 0UL
            }

        match sendmsg s (CopiedArgument.Readable (0, message)) 0 system with
        | Error refusal -> failwith $"sendmsg was refused: %s{refusal}"
        | Ok (answer, _, system) ->
            let after = getfl system

            let wrote, system =
                match stepped (Syscall.Write (s, CopiedArgument.Readable (0, pattern 0 3), 3UL)) system with
                | SteppedCall.Write (ProcessFate.Continues (WriteOutcome.Returns answer, system), _) ->
                    writeShown answer, system
                | other -> failwith $"write: %A{other}"

            Map.ofList
                [
                    "answer", answer
                    "before", before
                    "after", after
                    "write", wrote
                    "afterwrite", getfl system
                ]

    // ------------------------------------------------------------ T6, T7, T9

    /// What a T6 or T7 call came to, in the terms that hold whatever room the
    /// kernel's buffers had: what it returned (a count, or an errno's name),
    /// whether it slept, how many of its bytes the peer received, and whether
    /// those were the prefix of its iovecs' bytes gathered.
    type private Sent =
        {
            Returned : Result<int, string>
            Slept : bool
            Received : int
            Prefix : bool
        }

    let private sentOf (seen : Map<string, string>) : Sent =
        let received = seen.["received"].Split '/'

        {
            Returned =
                match seen.["answer"] with
                | answer when answer.StartsWith "-1 " -> Error (answer.Substring 3)
                | answer -> Ok (int answer)
            Slept = seen.["slept"] = "yes"
            Received = int received.[0]
            Prefix = received.[1] = "ok"
        }

    /// What a T6 row's `sendmsg` may come to under `flavour`, as this kernel
    /// models it, whatever room a drain made: it sends the gathered prefix,
    /// and the peer receives what it returned; it sleeps only as a Darwin
    /// `MSG_DONTWAIT` call, which Darwin makes blocking, and such a call that
    /// does not sleep sends all of it; any other sends something, or answers
    /// `EAGAIN`, which is also what a sleeping one that sent nothing answers
    /// at its `SO_SNDTIMEO`.
    let private t6Holds (flavour : SimulatedUnixFlavour) (inputs : Map<string, string>) (sent : Sent) : bool =
        let whole = 3 * int inputs.["each"]

        let mayBlock = flavour = SimulatedUnixFlavour.Darwin && inputs.["mode"] = "dontwait"

        sent.Prefix
        && (
            match sent.Returned with
            | Ok count -> sent.Received = count
            | Error errno -> errno = "EAGAIN" && sent.Received = 0
        )
        && (if sent.Slept then
                mayBlock
            elif mayBlock then
                sent.Returned = Ok whole
            else
                match sent.Returned with
                | Ok count -> 0 < count && count <= whole
                | Error _ -> true)

    /// The model's T6 row: the sender's buffers filled by `send` until
    /// `EAGAIN`, the peer taking `drained` of the filler (or all of it, if
    /// that is less), then a `sendmsg` of three iovecs of `each` bytes; and
    /// what that came to, the peer having taken the rest of the filler and
    /// then everything the call sent. A call that sleeps is taken as a
    /// real one is at its `SO_SNDTIMEO`: what its park counts as sent, or
    /// `EAGAIN` if that is nothing.
    let private t6 (platform : SimulatedUnixPlatform) (inputs : Map<string, string>) : Sent =
        let system = boot platform
        let flavour = SimulatedUnixPlatform.flavour platform
        let s, p, system = pair system

        let dontWait = MessageFlag.number flavour MessageFlag.DontWait |> Option.get

        let system =
            if inputs.["mode"] = "nonblock" then
                snd (UnixDescriptor.setNonBlocking (Callers.leader system) s true system)
            else
                system

        let chunk = pattern 0 65536

        let rec fill (filler : int) (system : World) =
            match stepped (Syscall.Send (s, CopiedArgument.Readable (0, chunk), 65536UL, dontWait)) system with
            | SteppedCall.Send (ProcessFate.Continues (WriteOutcome.Returns (WriteAnswer.Completed count), system)) ->
                fill (filler + int count) system
            | SteppedCall.Send (ProcessFate.Continues (WriteOutcome.Returns (WriteAnswer.Failed UnixError.EAGAIN),
                                                       system)) -> filler, system
            // Darwin's `send` ignores MSG_DONTWAIT; a blocking one sleeps
            // once the buffers are full.
            | SteppedCall.Send (ProcessFate.Continues (WriteOutcome.WouldBlock _, _)) ->
                failwith "the filler's send slept: the sender must be non-blocking to fill"
            | other -> failwith $"filling: %A{other}"

        let filler, system =
            if inputs.["mode"] = "nonblock" then
                fill 0 system
            else
                let system =
                    snd (UnixDescriptor.setNonBlocking (Callers.leader system) s true system)

                let filler, system = fill 0 system
                filler, snd (UnixDescriptor.setNonBlocking (Callers.leader system) s false system)

        // The peer's reads are thread 1's, since the leader may sleep in
        // the sendmsg.
        let rec take (wanted : int) (taken : int) (system : World) =
            if taken >= wanted then
                taken, system
            else
                match steppedBy 1 (Syscall.Recv (p, UserBuffer.Mapped 0, uint64 (wanted - taken), dontWait)) system with
                | SteppedCall.Recv (ReadOutcome.Answered (ReadAnswer.Completed bytes), system) when bytes.Length > 0 ->
                    take wanted (taken + bytes.Length) system
                | SteppedCall.Recv (ReadOutcome.Answered _, system) -> taken, system
                | other -> failwith $"recv: %A{other}"

        let drained, system = take (min (int inputs.["drained"]) filler) 0 system

        let each = int inputs.["each"]
        let starts = [ 1000003 ; 7 ; 5000011 ]

        let vectors =
            starts
            |> List.map (fun start ->
                {
                    SentBase = CopiedArgument.Readable (0, pattern start each)
                    SentLength = uint64 each
                }
            )

        let message =
            {
                SentName = CopiedArgument.Unmapped 0UL
                SentNameLength = 0u
                SentVectors = CopiedArgument.Readable (0, ImmutableArray.CreateRange vectors)
                SentVectorCount = 3UL
                SentControl = CopiedArgument.Unmapped 0UL
                SentControlLength = 0UL
            }

        let flags = if inputs.["mode"] = "dontwait" then dontWait else 0

        let returned, slept, system =
            match stepped (Syscall.SendMsg (s, CopiedArgument.Readable (0, message), flags)) system with
            | SteppedCall.SendMsg (ProcessFate.Continues (WriteOutcome.Returns (WriteAnswer.Completed count), system)) ->
                Ok (int count), false, system
            | SteppedCall.SendMsg (ProcessFate.Continues (WriteOutcome.Returns (WriteAnswer.Failed errno), system)) ->
                Error $"%O{errno}", false, system
            | SteppedCall.SendMsg (ProcessFate.Continues (WriteOutcome.WouldBlock _, system)) ->
                let written =
                    match Proc.parkedIn (Callers.leader system) system with
                    | Some (ParkedSyscall.ConnectionWrite write) -> write.Written
                    | other -> failwith $"the sendmsg slept parked as %A{other}"

                (if written > 0 then Ok written else Error "EAGAIN"), true, system
            | other -> failwith $"sendmsg: %A{other}"

        let _, system = take (filler - drained) 0 system
        let received, _ = drainBy 1 p system

        let expected =
            vectors
            |> List.collect (fun vector ->
                match vector.SentBase with
                | CopiedArgument.Readable (_, bytes) -> List.ofSeq bytes
                | _ -> []
            )

        {
            Returned = returned
            Slept = slept
            Received = received.Length
            Prefix =
                received.Length <= expected.Length
                && List.truncate received.Length expected = received
        }

    /// What a T7 row's `sendmsg` may come to: it sends the gathered prefix,
    /// and the peer receives what it returned; a call that does not sleep,
    /// or that no signal interrupts, sends all of it; and a sleeping call a
    /// signal interrupts returns what it has sent, which is some of it, and
    /// not all unless its peer read everything, which may outrun the
    /// signal. `TestBlockingConnection` holds the model to the same: a
    /// sleeping send that a signal interrupts once it has taken some
    /// returns that count.
    let private t7Holds (inputs : Map<string, string>) (sent : Sent) : bool =
        let whole = 3 * int inputs.["each"]

        sent.Prefix
        && sent.Returned = Ok sent.Received
        && (if not sent.Slept || inputs.["signal"] = "no" then
                sent.Returned = Ok whole
            elif inputs.["reader"] = "all" then
                0 < sent.Received && sent.Received <= whole
            else
                0 < sent.Received && sent.Received < whole)

    /// The model's T9 row: a blocking `sendmsg` of iovecs of 8 MiB, 8 MiB and
    /// 1 MiB at the probe's offsets, the storage of each named 1, 2 and 3,
    /// which sleeps short of the third; storage 3 then overwritten with 0xFE
    /// (where the probe also points the iovec elsewhere, which the woken call
    /// never learns); then the peer, thread 1, reading, and each time the
    /// call is woken, each copy it asks for answered from the storage it
    /// names, as that storage now holds it. Seen as the probe prints it.
    let private t9 (platform : SimulatedUnixPlatform) (_ : Map<string, string>) : Map<string, string> =
        let system = boot platform
        let s, p, system = pair system
        let big = 8 * 1024 * 1024
        let last = 1024 * 1024
        let oldBase = 50000017

        let messageOf (third : ImmutableArray<byte>) =
            let vector (storage : int) (contents : ImmutableArray<byte>) =
                {
                    SentBase = CopiedArgument.Readable (storage, contents)
                    SentLength = uint64 contents.Length
                }

            {
                SentName = CopiedArgument.Unmapped 0UL
                SentNameLength = 0u
                SentVectors =
                    CopiedArgument.Readable (
                        0,
                        ImmutableArray.Create (
                            vector 1 (pattern 3 big),
                            vector 2 (pattern 20000003 big),
                            vector 3 third
                        )
                    )
                SentVectorCount = 3UL
                SentControl = CopiedArgument.Unmapped 0UL
                SentControlLength = 0UL
            }

        let system =
            match
                stepped (Syscall.SendMsg (s, CopiedArgument.Readable (0, messageOf (pattern oldBase last)), 0)) system
            with
            | SteppedCall.SendMsg (ProcessFate.Continues (WriteOutcome.WouldBlock _, system)) -> system
            | other -> failwith $"the sendmsg did not sleep: %A{other}"

        // What each storage holds once the call sleeps.
        let now : Map<int, ImmutableArray<byte>> =
            Map.ofList
                [
                    1, pattern 3 big
                    2, pattern 20000003 big
                    3, ImmutableArray.CreateRange (Seq.replicate last 0xFEuy)
                ]

        let bytesOf (buffer : UserBuffer<int>, range : CopyRange) : ImmutableArray<byte> =
            match buffer with
            | UserBuffer.Mapped storage -> ImmutableArray.Create (now.[storage], range.FirstByte, range.ByteCount)
            | other -> failwith $"the woken sendmsg asks to copy from %A{other}"

        // What the peer has received, kept as counts: in all, and of the
        // third iovec's bytes, those as its storage now holds them and those
        // as the call found them at its entry.
        let tally (received : int, current : int, copied : int) (taken : byte list) =
            taken
            |> List.fold
                (fun (offset, current, copied) b ->
                    let third = offset - 2 * big

                    if third < 0 then
                        offset + 1, current, copied
                    elif b = 0xFEuy then
                        offset + 1, current + 1, copied
                    elif b = byte ((oldBase + third) % 251) then
                        offset + 1, current, copied + 1
                    else
                        offset + 1, current, copied
                )
                (received, current, copied)

        let rec finish (counts : int * int * int) (system : World) =
            let taken, system = drainBy 1 p system
            let counts = tally counts taken

            match Lone.wake system with
            | [], _ -> failwith $"the peer took %d{taken.Length} bytes and woke nothing"
            | _, system ->
                // The call `finish` is given holds no message: the woken call
                // asks for each iovec's bytes by the storage the iovec named.
                let fate =
                    match
                        UnixWait.finish (Callers.leader system) (Syscall.SendMsg (s, CopiedArgument.Opaque, 0)) system
                    with
                    | FinishedCall.ConnectionWrite (CallProgress.NeedsCopyIn (ConnectionWriteCopy.SendMsg paused)) ->
                        let bytes =
                            PausedSendMsgBytes.copyRanges paused
                            |> Seq.map bytesOf
                            |> ImmutableArray.CreateRange

                        UnixReadWrite.sendmsgWithBytes bytes paused
                    | FinishedCall.ConnectionWrite (CallProgress.Answered fate) -> fate
                    | other -> failwith $"finishing the sendmsg: %A{other}"

                match fate with
                | ProcessFate.Continues (WriteOutcome.Returns answer, system) ->
                    answer, tally counts (fst (drainBy 1 p system))
                | ProcessFate.Continues (WriteOutcome.WouldBlock _, system) -> finish counts system
                | other -> failwith $"finishing the sendmsg: %A{other}"

        let answer, (received, current, copied) = finish (0, 0, 0) system
        let third = max 0 (received - 2 * big)

        Map.ofList
            [
                "answer", writeShown answer
                "received", string received
                "current", string current
                "copied", string copied
                "other", string (third - current - copied)
            ]

    // ------------------------------------------------------------ huge-iovec.c

    /// The embedded resource holding what `huge-iovec.c` printed on each
    /// kernel of `recordings`.
    let private hugeIovecResources : Map<string, string> =
        [
            "darwin 27.2", "WoofWare.PosixKernel.Test.hugeIovec.darwin.txt"
            "6.18.5 container", "WoofWare.PosixKernel.Test.hugeIovec.linux.txt"
        ]
        |> Map.ofList

    /// One `sendmsg` of `huge-iovec.c`: the address its payload began at,
    /// whether the sender had shut its side, how it was made (`blocking`,
    /// `dontwait` or `nonblock`), its iovec's length, what it answered (a
    /// count, or `strerror`'s text), and whether it slept.
    type private HugeRow =
        {
            Payload : uint64
            Shut : bool
            Mode : string
            Length : uint64
            Answer : string
            Slept : bool
            Line : string
        }

    let private hugeRows (resource : string) : HugeRow list =
        use stream =
            match Assembly.GetExecutingAssembly().GetManifestResourceStream resource with
            | null -> failwith $"embedded resource %s{resource} not found"
            | stream -> stream

        use reader = new StreamReader (stream)

        let payloadAt = Regex @"^payload at 0x([0-9a-f]+)$"

        let row =
            Regex @"^shut=([01]) mode=(\w+) len=0x([0-9a-f]+): sendmsg=(.*?)\s+slept=(yes|no)$"

        let hex (text : string) = System.Convert.ToUInt64 (text, 16)

        reader.ReadToEnd().Split '\n'
        |> Array.map (fun line -> line.TrimEnd '\r')
        |> Array.fold
            (fun (payload : uint64 option, rows : HugeRow list) (line : string) ->
                let at = payloadAt.Match line
                let m = row.Match line

                if at.Success then
                    Some (hex at.Groups.[1].Value), rows
                elif m.Success then
                    match payload with
                    | None -> failwith $"%s{resource}: a row before any payload address: %s{line}"
                    | Some address ->
                        let row =
                            {
                                Payload = address
                                Shut = m.Groups.[1].Value = "1"
                                Mode = m.Groups.[2].Value
                                Length = hex m.Groups.[3].Value
                                Answer = m.Groups.[4].Value
                                Slept = m.Groups.[5].Value = "yes"
                                Line = line
                            }

                        payload, row :: rows
                elif line.StartsWith "shut=" then
                    failwith $"%s{resource}: an unparsed row: %s{line}"
                else
                    payload, rows
            )
            (None, [])
        |> snd
        |> List.rev

    /// Whether Linux faults a `huge-iovec.c` row for where its payload lay:
    /// the range it screens, the iovec's length cut to one call's worth from
    /// 10 bytes into the payload, ends past the top of a 48-bit user address
    /// space (aarch64 with 4 KiB pages, as the container's kernel is).
    let private faultsForPlacement (platform : SimulatedUnixPlatform) (row : HugeRow) : bool =
        match SimulatedUnixPlatform.flavour platform with
        | SimulatedUnixFlavour.Darwin -> false
        | SimulatedUnixFlavour.Linux ->
            let maxTransfer =
                uint64 (TransferCountLimit.maxTransfer (SimulatedUnixPlatform.transferCountLimit platform))

            row.Payload + 10UL + min row.Length maxTransfer > (1UL <<< 48)

    /// The model's payload from byte 10, as far as the probe's 64 MiB of it
    /// goes: byte i of the payload is i % 251. The probe leaves its payload
    /// as it found it and its peer reads nothing, so this pattern is the
    /// model's own, chosen so that bytes sent from the wrong place show.
    let private hugePayload : Lazy<ImmutableArray<byte>> =
        lazy (ImmutableArray.Create<byte> (Array.init (64 * 1024 * 1024 - 10) (fun i -> byte ((10 + i) % 251))))

    /// A call of `hugeIovec`'s: `huge-iovec.c`'s `sendmsg` of one iovec of
    /// this many bytes, or a `send` of this many, to compare it with.
    [<RequireQualifiedAccess>]
    type private HugeCall =
        | SendMsg of length : uint64
        /// The `sendmsg` of a row whose range faults from where its payload
        /// lay, made from that address. The model screens only an unmapped
        /// buffer's address, and a range that faults there is refused before
        /// any byte is copied, so that the storage is real does not matter.
        | SendMsgFaulting of address : uint64 * length : uint64
        | Send of count : uint64

    /// What a call made as `huge-iovec.c` makes its `sendmsg`, on a fresh
    /// connection whose peer reads nothing, came to in the model: `sent n`
    /// (it returned n, and the peer received n bytes, the payload's prefix),
    /// `slept n` (it slept, the peer having received n bytes, a nonempty
    /// prefix), or the errno it answered.
    let private hugeIovec (platform : SimulatedUnixPlatform) (shut : bool) (mode : string) (call : HugeCall) : string =
        let system = boot platform
        let s, p, system = pair system
        let system = if shut then shutWrite s system else system

        let dontWait =
            MessageFlag.number (SimulatedUnixPlatform.flavour platform) MessageFlag.DontWait
            |> Option.get

        let system =
            match mode with
            | "nonblock" -> snd (UnixDescriptor.setNonBlocking (Callers.leader system) s true system)
            | "blocking"
            | "dontwait" -> system
            | other -> failwith $"unknown mode %s{other}"

        let payload = hugePayload.Force ()

        let message (iovBase : CopiedArgument<int, ImmutableArray<byte>>) (length : uint64) : SentMessage<int> =
            {
                SentName = CopiedArgument.Unmapped 0UL
                SentNameLength = 0u
                SentVectors =
                    CopiedArgument.Readable (
                        0,
                        ImmutableArray.Create
                            {
                                SentBase = iovBase
                                SentLength = length
                            }
                    )
                SentVectorCount = 1UL
                SentControl = CopiedArgument.Unmapped 0UL
                SentControlLength = 0UL
            }

        let flags = if mode = "dontwait" then dontWait else 0

        // How many bytes the peer can take without waiting, and whether they
        // are the payload's prefix of that length, each chunk compared as it
        // arrives. The peer's reads are thread 1's, since the leader may
        // sleep in the sendmsg.
        let rec received (offset : int) (prefix : bool) (system : World) : int * bool =
            match steppedBy 1 (Syscall.Recv (p, UserBuffer.Mapped 0, 70000UL, dontWait)) system with
            | SteppedCall.Recv (ReadOutcome.Answered (ReadAnswer.Completed bytes), system) when bytes.Length > 0 ->
                let matches =
                    offset + bytes.Length <= payload.Length
                    && System.MemoryExtensions.SequenceEqual (bytes.AsSpan (), payload.AsSpan (offset, bytes.Length))

                received (offset + bytes.Length) (prefix && matches) system
            | SteppedCall.Recv (ReadOutcome.Answered _, _) -> offset, prefix
            | other -> failwith $"recv: %A{other}"

        let fate =
            match call with
            | HugeCall.SendMsg length ->
                let sent = message (CopiedArgument.Readable (0, payload)) length

                match stepped (Syscall.SendMsg (s, CopiedArgument.Readable (0, sent), flags)) system with
                | SteppedCall.SendMsg fate -> fate
                | other -> failwith $"sendmsg: %A{other}"
            | HugeCall.SendMsgFaulting (address, length) ->
                let sent = message (CopiedArgument.Unmapped address) length

                match stepped (Syscall.SendMsg (s, CopiedArgument.Readable (0, sent), flags)) system with
                | SteppedCall.SendMsg fate -> fate
                | other -> failwith $"sendmsg: %A{other}"
            | HugeCall.Send count ->
                match stepped (Syscall.Send (s, CopiedArgument.Readable (0, payload), count, flags)) system with
                | SteppedCall.Send fate -> fate
                | other -> failwith $"send: %A{other}"

        match fate with
        | ProcessFate.Continues (WriteOutcome.Returns (WriteAnswer.Completed count), system) ->
            match received 0 true system with
            | taken, true when taken > 0 && int64 taken = count -> $"sent %d{taken}"
            | taken, prefix -> $"returned %d{count}, the peer receiving %d{taken} (prefix: %b{prefix})"
        | ProcessFate.Continues (WriteOutcome.WouldBlock _, system) ->
            // A sleeping call is parked for all it asked for, after the
            // platform's limit on one call's transfer, having written what
            // the peer receives.
            let maxTransfer =
                uint64 (TransferCountLimit.maxTransfer (SimulatedUnixPlatform.transferCountLimit platform))

            let wanted =
                match call with
                | HugeCall.SendMsg length
                | HugeCall.SendMsgFaulting (_, length) -> min length maxTransfer
                | HugeCall.Send count -> min count maxTransfer

            match Lone.parkedIn 0 system with
            | Some (ParkedSyscall.ConnectionWrite parked) when uint64 parked.Count = wanted ->
                match received 0 true system with
                | taken, true when taken > 0 && taken = parked.Written -> $"slept %d{taken}"
                | taken, prefix ->
                    $"slept having written %d{parked.Written}, the peer receiving %d{taken} (prefix: %b{prefix})"
            | parked -> $"slept, parked as %A{parked}, not as a write of %d{wanted}"
        | ProcessFate.Continues (WriteOutcome.Returns (WriteAnswer.Failed errno), _)
        | ProcessFate.Continues (WriteOutcome.ReturnsRaising (WriteAnswer.Failed errno, _), _) -> $"-1 %O{errno}"
        | other -> $"%A{other}"

    // ------------------------------------------------------------ the tests

    /// Whether a T1 row's arguments fail the call before it reaches its
    /// control buffer: the rungs the UDP measurement placed ahead of it
    /// (`udp-msg.c`, docs/plans/2026-10-18-udp-data-path), which T1 measures
    /// again on a connection.
    let private failsBeforeControl (platform : SimulatedUnixPlatform) (row : Row) : bool =
        let changed (dimension : string) (values : string list) =
            List.contains row.Inputs.[dimension] values

        match SimulatedUnixPlatform.flavour platform with
        | SimulatedUnixFlavour.Linux ->
            changed "name" [ "unmapped" ]
            || changed "iovlen" [ "1025" ; "neg" ]
            || changed "array" [ "unmapped" ]
            || changed "iov" [ "neg0" ; "huge" ]
        | SimulatedUnixFlavour.Darwin ->
            changed "name" [ "len0" ; "unmapped" ]
            || changed "iovlen" [ "0" ; "1025" ; "neg" ]
            || changed "array" [ "unmapped" ]
            || changed "iov" [ "neg0" ; "huge" ]

    /// Whether a T1 row's call copies from an iovec that faults: one of the
    /// iovecs it sends is unmapped, and nothing ends it first. Under Darwin
    /// an `EPIPE` ends it first, and under Linux too.
    let private copiesAFault (platform : SimulatedUnixPlatform) (row : Row) : bool =
        let reached =
            match row.Inputs.["iov"], row.Inputs.["iovlen"] with
            | "base0", ("1" | "2" | "1024") -> true
            | "base1", ("2" | "1024") -> true
            | _ -> false

        reached
        && row.Inputs.["state"] = "open"
        && row.Inputs.["header"] <> "unmapped"
        && not (failsBeforeControl platform row)

    /// Whether a T1 row's call is one this kernel cannot make as the probe
    /// made it: a Linux `sendmsg` of one `huge` iovec, which Linux screens on
    /// its length cut to one call's worth from the iovec's own address. The
    /// probe's payload is a 64 MiB `malloc`, which Linux places near the top
    /// of the address space, so the range faults there; this kernel never
    /// learns where mapped memory is, and screens it as though it began at
    /// address 0, where the same call sends what fits. `huge-iovec.c`
    /// measured both placements, and the model is held to it in
    /// `a sendmsg of one huge iovec answers as its kernel did`.
    let private unplaced (platform : SimulatedUnixPlatform) (row : Row) : bool =
        SimulatedUnixPlatform.flavour platform = SimulatedUnixFlavour.Linux
        && row.Section = "T1"
        && row.Inputs.["iov"] = "huge"
        && row.Inputs.["iovlen"] = "1"
        && row.Inputs.["header"] <> "unmapped"
        && row.Inputs.["array"] <> "unmapped"
        && row.Inputs.["name"] <> "unmapped"

    /// Whether the model must refuse the row's call rather than answer it:
    /// `MSG_OOB`, which no send models; control data, which `sendmsg`
    /// refuses where it reaches it; and a copy from an iovec that faults,
    /// which a send to a connection refuses as a `send` does.
    let private refuses (platform : SimulatedUnixPlatform) (row : Row) : bool =
        match row.Section with
        | "T1" ->
            row.Inputs.["flags"] = "oob"
            || row.Inputs.["control"] <> "none" && not (failsBeforeControl platform row)
            || copiesAFault platform row
        | "T4" -> row.Inputs.["fd"] = "tcp" && row.Inputs.["fault"] = "base0"
        | _ -> false

    let private replay
        (observe : SimulatedUnixPlatform -> Map<string, string> -> Map<string, string>)
        (section : string)
        (name : string)
        : unit
        =
        let recording = recordings.[name]
        let platform = recording.Platform

        let rows = rows recording |> List.filter (fun row -> row.Section = section)

        if rows.IsEmpty then
            failwith $"%s{name} recorded no %s{section} rows"

        // Each row set aside faulted for its payload's placement, as
        // `unplaced` says.
        for row in rows |> List.filter (unplaced platform) do
            if row.Seen.["answer"] <> "-1 EFAULT" then
                failwith
                    $"%s{name}: a row set aside as faulting for its payload's placement did not fault: %s{row.Line}"

        let rows = rows |> List.filter (unplaced platform >> not)

        let wrong =
            rows
            |> List.choose (fun row ->
                let seen = observe platform row.Inputs

                let expected =
                    if refuses platform row then
                        Map.ofList [ "refused", "" ]
                    else
                        row.Seen

                if seen = expected then
                    None
                else
                    Some $"%s{row.Line}\n    model: %A{Map.toList seen}"
            )

        if not wrong.IsEmpty then
            let shown = wrong |> List.truncate 20 |> String.concat "\n"
            failwith $"%d{wrong.Length} of %d{rows.Length} rows differ on %s{name}:\n%s{shown}"

    [<TestCaseSource(nameof recordingNames)>]
    let ``every sendmsg on a connection of tcp-sendmsg.c answers as its kernel did`` (name : string) : unit =
        replay t1 "T1" name

    [<TestCaseSource(nameof recordingNames)>]
    let ``a sendmsg on a connection looks the descriptor up where its kernel did`` (name : string) : unit =
        replay t4 "T4" name

    [<TestCaseSource(nameof recordingNames)>]
    let ``a sendmsg on a connection marks its description as its kernel did`` (name : string) : unit =
        replay t8 "T8" name

    [<TestCaseSource(nameof recordingNames)>]
    let ``a non-blocking sendmsg short of room answers as its kernel did, and as the model does``
        (name : string)
        : unit
        =
        let recording = recordings.[name]
        let flavour = SimulatedUnixPlatform.flavour recording.Platform

        let rows = rows recording |> List.filter (fun row -> row.Section = "T6")

        if rows.Length <> 30 then
            failwith $"%s{name} recorded %d{rows.Length} T6 rows, not 30"

        let wrong =
            rows
            |> List.collect (fun row ->
                let recorded = sentOf row.Seen
                let model = t6 recording.Platform row.Inputs

                [
                    if not (t6Holds flavour row.Inputs recorded) then
                        $"%s{row.Line}\n    the recording breaks the rule"
                    if not (t6Holds flavour row.Inputs model) then
                        $"%s{row.Line}\n    the model breaks the rule: %A{model}"
                ]
            )

        if not wrong.IsEmpty then
            failwith (String.concat "\n" (List.truncate 20 wrong))

    [<TestCaseSource(nameof recordingNames)>]
    let ``a blocking sendmsg woken, interrupted or both sends the gathered prefix`` (name : string) : unit =
        let recording = recordings.[name]
        let rows = rows recording |> List.filter (fun row -> row.Section = "T7")

        if rows.Length <> 14 then
            failwith $"%s{name} recorded %d{rows.Length} T7 rows, not 14"

        let wrong =
            rows |> List.filter (fun row -> not (t7Holds row.Inputs (sentOf row.Seen)))

        if not wrong.IsEmpty then
            failwith (wrong |> List.map (fun row -> row.Line) |> String.concat "\n")

        // `reader=part` with a signal: a call the read woke, that took more
        // than the same call with no read took before the same signal, and
        // so took it after the read, and slept again before the signal came.
        for row in rows do
            if
                row.Inputs.["reader"] = "part"
                && row.Inputs.["signal"] = "yes"
                && row.Inputs.["each"] <> "1000"
            then
                let unread =
                    rows
                    |> List.find (fun other ->
                        other.Inputs.["reader"] = "none"
                        && other.Inputs.["signal"] = "yes"
                        && other.Inputs.["each"] = row.Inputs.["each"]
                    )

                let sent = sentOf row.Seen
                sent.Slept |> shouldEqual true

                if sent.Received <= (sentOf unread.Seen).Received then
                    failwith $"%s{row.Line}\n    took no more than with no read:\n%s{unread.Line}"

    /// A woken `sendmsg` reads its third iovec where the iovec array said it
    /// was when the call was made, and as that storage is when it reads it,
    /// which is what `UnixReadWrite.finishSendMsg` asks the client for; and
    /// the model, so finished, sends what the kernel did.
    [<TestCaseSource(nameof recordingNames)>]
    let ``a woken sendmsg reads its iovecs' storage as it is now, where they were when it was made``
        (name : string)
        : unit
        =
        let recording = recordings.[name]

        match rows recording |> List.filter (fun row -> row.Section = "T9") with
        | [ row ] ->
            let last = 1024 * 1024
            row.Seen.["slept"] |> shouldEqual "yes"
            row.Seen.["answer"] |> shouldEqual (string (16 * 1024 * 1024 + last))
            row.Seen.["received"] |> shouldEqual (string (16 * 1024 * 1024 + last))
            row.Seen.["current"] |> shouldEqual (string last)
            row.Seen.["copied"] |> shouldEqual "0"
            row.Seen.["redirected"] |> shouldEqual "0"
            row.Seen.["other"] |> shouldEqual "0"

            let model = t9 recording.Platform row.Inputs

            for key in [ "answer" ; "received" ; "current" ; "copied" ; "other" ] do
                (key, model.[key]) |> shouldEqual (key, row.Seen.[key])
        | rows -> failwith $"%s{name} recorded %d{rows.Length} T9 rows, not 1"

    /// A `sendmsg` of one iovec longer than the probe's payload, as
    /// `huge-iovec.c` measured it. Linux cuts the iovec to one call's worth
    /// and sends what fits, or answers `EPIPE` once the sender has shut its
    /// side; but it screens that cut range from the iovec's own address, and
    /// answers `EFAULT` where the range passes the top of the address space,
    /// which this kernel, screening mapped memory as though it began at
    /// address 0, does not model. Darwin answers `EINVAL` for a length past
    /// `INT_MAX`, ahead of `EPIPE`, and otherwise sends what fits, or answers
    /// `EPIPE` once shut. (A length negative as an `ssize_t` is T1's `neg0`.)
    /// The kernels' buffers differ from the model's, so a call that sent
    /// some (never all) is held to a `send` of 16 MiB, more than fits, made
    /// the same way in the model: it must send as much, and sleep where the
    /// probe's did, parked for the whole of its count after the platform's
    /// limit.
    [<TestCaseSource(nameof recordingNames)>]
    let ``a sendmsg of one huge iovec answers as its kernel did`` (name : string) : unit =
        let platform = recordings.[name].Platform
        let rows = hugeRows hugeIovecResources.[name]

        if rows.Length <> 84 then
            failwith $"%s{name} recorded %d{rows.Length} huge-iovec.c rows, not 84"

        let unplaced, placed = rows |> List.partition (faultsForPlacement platform)

        // The Linux recording must show the contrast that sets its faulting
        // rows aside: each made again from the low payload, and not faulting.
        if SimulatedUnixPlatform.flavour platform = SimulatedUnixFlavour.Linux then
            if unplaced.IsEmpty then
                failwith $"%s{name}: no row's payload lay high enough to fault"

            for row in unplaced do
                let twin =
                    placed
                    |> List.tryFind (fun other ->
                        other.Shut = row.Shut && other.Mode = row.Mode && other.Length = row.Length
                    )

                match twin with
                | Some twin when twin.Answer <> "-1 Bad address" -> ()
                | _ -> failwith $"%s{name}: no row from a low payload, not faulting, matches %s{row.Line}"

        let wrong =
            [
                for row in unplaced do
                    if row.Answer <> "-1 Bad address" || row.Slept then
                        $"%s{row.Line}\n    should have faulted for where its payload lay"
                    else
                        let model =
                            hugeIovec
                                platform
                                row.Shut
                                row.Mode
                                (HugeCall.SendMsgFaulting (row.Payload + 10UL, row.Length))

                        if model <> "-1 EFAULT" then
                            $"%s{row.Line}\n    expected: -1 EFAULT\n    model: %s{model}"

                for row in placed do
                    let expected =
                        match row.Answer with
                        | "-1 Broken pipe" -> "-1 EPIPE"
                        | "-1 Invalid argument" -> "-1 EINVAL"
                        | answer ->
                            match System.Int64.TryParse answer with
                            | true, count when count > 0L && uint64 count >= row.Length ->
                                $"a recording of a write of all %d{row.Length} bytes, which every row is too long for"
                            | true, count when count > 0L ->
                                let control = hugeIovec platform row.Shut row.Mode (HugeCall.Send 0x1000000UL)
                                let kind = if row.Slept then "slept " else "sent "

                                // The control must itself have come to a count:
                                // anything else is the model failing it too.
                                if Regex.IsMatch (control, "^" + kind + "[0-9]+$") then
                                    control
                                else
                                    $"%s{kind}as a send does, which came to: %s{control}"
                            | _ -> $"unrecognised answer %s{answer}"

                    if expected.StartsWith "-1 " && row.Slept then
                        $"%s{row.Line}\n    slept, then answered an error"
                    else
                        let model = hugeIovec platform row.Shut row.Mode (HugeCall.SendMsg row.Length)

                        if model <> expected then
                            $"%s{row.Line}\n    expected: %s{expected}\n    model: %s{model}"
            ]

        if not wrong.IsEmpty then
            let shown = String.concat "\n" wrong
            failwith $"%d{wrong.Length} of %d{rows.Length} rows differ on %s{name}:\n%s{shown}"
