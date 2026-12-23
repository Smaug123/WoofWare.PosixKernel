namespace WoofWare.PosixKernel.Test

open System
open System.IO
open System.Reflection
open FsUnitTyped
open NUnit.Framework
open WoofWare.PosixKernel

/// What a socket says it is, through `getsockopt(2)` of `SO_TYPE`, `SO_ACCEPTCONN` and Linux's
/// `SO_DOMAIN` and `SO_PROTOCOL`, and through Darwin's `proc_pidfdinfo`: the rows
/// `docs/probes/socket-type` measured, replayed.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestSocketType =

    let private platforms : (string * SimulatedUnixPlatform) list =
        [
            "linux", SimulatedUnixPlatform.linuxArm64
            "darwin", SimulatedUnixPlatform.macOsArm64
        ]

    let private lines (platform : string) : string list =
        use stream =
            Assembly.GetExecutingAssembly().GetManifestResourceStream
                $"WoofWare.PosixKernel.Test.socket-type.%s{platform}.txt"

        use reader = new StreamReader (stream)

        reader.ReadToEnd().Split ('\n', StringSplitOptions.RemoveEmptyEntries)
        |> Array.toList

    /// The fields after the tag of each row tagged `tag`.
    let private rows (tag : string) (platform : string) : string list list =
        lines platform
        |> List.map (fun line -> line.Split ' ' |> Array.toList)
        |> List.choose (fun fields -> if fields.Head = tag then Some fields.Tail else None)

    let private fresh (platform : SimulatedUnixPlatform) : UnixSystem<int, string, unit> =
        UnixSystem.initial platform
        |> Launched.boot UnixSystem.pipedStandardStreams 0 (CpuId 0)

    /// The number the probe's header gave `option`.
    let private number (platform : SimulatedUnixPlatform) (option : string) : int =
        let label =
            platforms
            |> List.pick (fun (label, model) -> if model = platform then Some label else None)

        lines label
        |> List.pick (fun line ->
            match line.Split ' ' with
            | [| "#" ; name ; number |] when name = option -> Some (Convert.ToInt32 (number, 16))
            | _ -> None
        )

    let private get
        (fd : int)
        (option : string)
        (value : UserBuffer<unit>)
        (length : UserBuffer<unit>)
        (declared : uint32)
        (system : UnixSystem<int, string, unit>)
        : GetSockOptAnswer
        =
        let platform = UnixSystem.platform system

        match
            SockOptCalls.get
                fd
                (SimulatedUnixPlatform.socketOptionLevel platform)
                (number platform option)
                value
                length
                declared
                system
        with
        | Ok (answer, _) -> answer
        | Error refusal -> failwith $"%s{option}: %s{SocketOptionRefusal.describe refusal}"

    /// The answer, the bytes stored, and the length then in the cell, which held `declared`.
    let private outcome (declared : uint32) (answer : GetSockOptAnswer) : string * byte list * uint32 =
        match answer with
        | GetSockOptAnswer.Reported (GetSockOptStores.ValueThenLength copied)
        | GetSockOptAnswer.Reported (GetSockOptStores.LengthThenValue copied) ->
            "0", Seq.toList copied, uint32 copied.Length
        | GetSockOptAnswer.Failed (error, stored) -> $"%O{error}", [], Option.defaultValue declared stored

    /// The socket a row names, in the state it names, or `None` for a connection over IPv6, which this
    /// kernel makes none of.
    let private socketIn
        (platform : SimulatedUnixPlatform)
        (name : string)
        (state : string)
        : (int * UnixSystem<int, string, unit>) option
        =
        let domain, kind, protocol =
            match name.Split '-' with
            | [| domain ; kind ; protocol |] ->
                (match domain with
                 | "inet" -> 2
                 | "inet6" -> SimulatedUnixPlatform.internetV6AddressFamily platform
                 | "unix" -> 1
                 | other -> failwith other),
                (match kind with
                 | "stream" -> 1
                 | "dgram" -> 2
                 | "raw" -> 3
                 | "seqpacket" -> 5
                 | other -> failwith other),
                (match protocol with
                 | "0" -> 0
                 | "1" -> 1
                 | "tcp" -> 6
                 | "udp" -> 17
                 | other -> failwith other)
            | _ -> failwith name

        let system = fresh platform

        let made (system : UnixSystem<int, string, unit>) : int * UnixSystem<int, string, unit> =
            match UnixSocket.trySocket (Callers.leader system) domain kind protocol system with
            | Ok (DescriptorAnswer.Returned fd, system) -> fd, system
            | other -> failwith $"%s{name}: %A{other}"

        let set (level : int) (option : int) (value : int list) =
            let fd, system = made system

            let bytes =
                value
                |> List.collect (SimulatedUnixPlatform.encodeCInt platform >> List.ofArray)
                |> Collections.Immutable.ImmutableArray.CreateRange

            match
                SockOptCalls.set fd level option (UserBuffer.Mapped ()) (uint32 bytes.Length) (fun _ -> bytes) system
            with
            | Ok (SetSockOptAnswer.Set, system) -> Some (fd, system)
            | other -> failwith $"%s{state}: %A{other}"

        let port = 5000us

        match name.StartsWith ("inet6", StringComparison.Ordinal), state with
        | _, "idle" -> Some (made system)
        | true, _ -> None
        | false, "bound" ->
            let fd, system = made system
            Some (fd, KeventWorld.bind fd port system)
        | false, "listening" -> Some (KeventWorld.listenerAt port system)
        | false, ("connected" | "accepted") when kind = 1 ->
            let listener, system = KeventWorld.listenerAt port system
            let client, system = KeventWorld.client port system
            let accepted, system = KeventWorld.acceptAs (Callers.leader system) listener system
            Some ((if state = "connected" then client else accepted), system)
        | false, ("connected" | "refused") ->
            let fd, system = made system

            match KeventWorld.connectIn (Lone.pid system) fd port system, state with
            | (SyscallAnswer.Completed _, system), "connected" -> Some (fd, system)
            | (SyscallAnswer.Failed UnixError.ECONNREFUSED, system), "refused" -> Some (fd, system)
            | (other, _), _ -> failwith $"%s{state}: %A{other}"
        | false, "reuseaddr" ->
            set
                (SimulatedUnixPlatform.socketOptionLevel platform)
                (SimulatedUnixPlatform.reuseAddressOption platform)
                [ 1 ]
        | false, "linger" ->
            set
                (SimulatedUnixPlatform.socketOptionLevel platform)
                (SimulatedUnixPlatform.lingerOption platform)
                [ 1 ; 5 ]
        | false, "nodelay" ->
            set (SimulatedUnixPlatform.tcpOptionLevel platform) (SimulatedUnixPlatform.noDelayOption platform) [ 1 ]
        | _ -> failwith state

    [<Test>]
    let ``every socket reports itself as measured, in every state`` () : unit =
        for platform, model in platforms do
            let mutable unmade = 0

            for row in rows "G" platform do
                match row with
                | [ name ; state ; option ; answer ; value ; length ] ->
                    match socketIn model name state with
                    | None -> unmade <- unmade + 1
                    | Some (fd, system) ->
                        let actual, bytes, stored =
                            get fd option (UserBuffer.Mapped ()) (UserBuffer.Mapped ()) 8u system
                            |> outcome 8u

                        let actualValue =
                            match bytes with
                            | [] -> -1
                            | bytes -> BitConverter.ToInt32 (List.toArray bytes, 0)

                        (name, state, option, actual, actualValue, stored)
                        |> shouldEqual (name, state, option, answer, int value, uint32 length)
                | _ -> failwith $"%A{row}"

            // Six states of an IPv6 socket, for each option.
            unmade |> shouldEqual (6 * (if platform = "linux" then 4 else 2))

        for row in rows "I" "darwin" do
            let system = fresh SimulatedUnixPlatform.macOsArm64

            match row with
            | [ name ; state ; "all" ; family ; kind ; protocol ; options ] ->
                match socketIn SimulatedUnixPlatform.macOsArm64 name state with
                | None -> ()
                | Some (fd, system) ->
                    let expected : ProcSocketInfo =
                        {
                            SoiFamily = int family
                            SoiType = int kind
                            SoiProtocol = int protocol
                            SoiOptions = (if options = "0" then 0 else Convert.ToInt32 (options, 16))
                        }

                    (name, state, UnixSocket.tryProcPidFdSocketInfo (Callers.leader system) fd system)
                    |> shouldEqual (name, state, Ok (ProcSocketInfoAnswer.Reported expected))
            | [ name ; "other" ; "0" ; error ] ->
                let fd =
                    match name with
                    | "closed" -> Some 999
                    | "minus-one" -> Some -1
                    // The standard streams are pipes.
                    | "pipe" -> Some 0
                    | "null"
                    | "directory"
                    | "queue" -> None
                    | other -> failwith other

                match fd with
                | None -> ()
                | Some fd ->
                    match UnixSocket.tryProcPidFdSocketInfo (Callers.leader system) fd system with
                    | Ok (ProcSocketInfoAnswer.Failed actual) -> $"%O{actual}" |> shouldEqual error
                    | other -> failwith $"%s{name}: %A{other}"
            | _ -> failwith $"%A{row}"

    [<Test>]
    let ``lengths, null buffers and other descriptors answer as measured`` () : unit =
        for platform, model in platforms do
            let listener, system = KeventWorld.listenerAt 5000us (fresh model)
            let lengths = rows "T" platform
            lengths.Length |> shouldEqual (9 * (if platform = "linux" then 4 else 2))

            let hex (text : string) : uint32 =
                if text = "0" then 0u else Convert.ToUInt32 (text, 16)

            for row in lengths do
                match row with
                | [ option ; declared ; answer ; bytes ; stored ] ->
                    let actual, copied, length =
                        get listener option (UserBuffer.Mapped ()) (UserBuffer.Mapped ()) (hex declared) system
                        |> outcome (hex declared)

                    let buffer =
                        copied @ List.replicate (8 - copied.Length) 0x55uy
                        |> List.toArray
                        |> Convert.ToHexString

                    (option, declared, actual, buffer.ToLowerInvariant (), length)
                    |> shouldEqual (option, declared, answer, bytes, hex stored)
                | _ -> failwith $"%A{row}"

            for row in rows "Z" platform do
                match row with
                | [ option ; nullBuffer ; answer ; after ] ->
                    let buffer (isNull : bool) : UserBuffer<unit> =
                        if isNull then
                            UserBuffer.Unmapped 0UL
                        else
                            UserBuffer.Mapped ()

                    let actual, _, length =
                        get listener option (buffer (nullBuffer <> "length")) (buffer (nullBuffer <> "value")) 4u system
                        |> outcome 4u

                    (option, nullBuffer, actual) |> shouldEqual (option, nullBuffer, answer)

                    if nullBuffer = "value" then
                        length |> shouldEqual (uint32 after)
                | _ -> failwith $"%A{row}"

            for row in rows "N" platform do
                match row with
                | [ name ; option ; answer ; length ] ->
                    let fd =
                        match name with
                        | "closed" -> Some 999
                        | "minus-one" -> Some -1
                        | "pipe" -> Some 0
                        | _ -> None

                    match fd with
                    | None -> ()
                    | Some fd ->
                        let actual, _, stored =
                            get fd option (UserBuffer.Mapped ()) (UserBuffer.Mapped ()) 4u system
                            |> outcome 4u

                        (name, option, actual, stored)
                        |> shouldEqual (name, option, answer, uint32 length)
                | _ -> failwith $"%A{row}"

    [<Test>]
    let ``each option is numbered as the probe's headers number it`` () : unit =
        for _, model in platforms do
            SimulatedUnixPlatform.socketTypeOption model
            |> shouldEqual (number model "SO_TYPE")

            SimulatedUnixPlatform.acceptsConnectionsOption model
            |> shouldEqual (number model "SO_ACCEPTCONN")

        let linux, darwin =
            SimulatedUnixPlatform.linuxArm64, SimulatedUnixPlatform.macOsArm64

        SimulatedUnixPlatform.socketDomainOption linux
        |> shouldEqual (Some (number linux "SO_DOMAIN"))

        SimulatedUnixPlatform.socketProtocolOption linux
        |> shouldEqual (Some (number linux "SO_PROTOCOL"))

        SimulatedUnixPlatform.socketDomainOption darwin |> shouldEqual None
        SimulatedUnixPlatform.socketProtocolOption darwin |> shouldEqual None

    [<Test>]
    let ``the value and the length are stored in the order measured`` () : unit =
        for platform, model in platforms do
            let listener, system = KeventWorld.listenerAt 5000us (fresh model)
            let measured = rows "O" platform
            measured.Length |> shouldEqual (if platform = "linux" then 4 else 2)

            for row in measured do
                match row with
                | [ option ; answer ; bytes ] ->
                    let result =
                        get listener option (UserBuffer.Mapped ()) (UserBuffer.Mapped ()) 4u system

                    let actual, _, _ = outcome 4u result

                    // What four bytes that are both the value and the length are left holding.
                    let last =
                        match result with
                        | GetSockOptAnswer.Reported (GetSockOptStores.LengthThenValue copied) -> Seq.toArray copied
                        | GetSockOptAnswer.Reported (GetSockOptStores.ValueThenLength copied) ->
                            BitConverter.GetBytes copied.Length
                        | GetSockOptAnswer.Failed _ -> BitConverter.GetBytes 4

                    (option, actual, (Convert.ToHexString last).ToLowerInvariant ())
                    |> shouldEqual (option, answer, bytes)
                | _ -> failwith $"%A{row}"

    [<Test>]
    let ``setting any of them is refused, and Linux has no proc_pidfdinfo`` () : unit =
        for platform, model in platforms do
            let fd, system =
                NewSocket.create SocketDomain.Inet SocketKind.Stream SocketProtocol.Default (fresh model)

            let measured = rows "S" platform
            measured.Length |> shouldEqual (if platform = "linux" then 4 else 2)

            for row in measured do
                let option = row.Head
                List.item 1 row |> shouldEqual "ENOPROTOOPT"

                match
                    UnixSocket.trySetsockopt
                        (Callers.leader system)
                        fd
                        (SimulatedUnixPlatform.socketOptionLevel model)
                        (number model option)
                        (UserBuffer.Mapped ())
                        4u
                        system
                with
                | Error (SocketOptionRefusal.SetOfFixedOption _) -> ()
                | other -> failwith $"%s{option}: %A{other}"

        let system = fresh SimulatedUnixPlatform.linuxArm64

        UnixSocket.tryProcPidFdSocketInfo (Callers.leader system) 0 system
        |> shouldEqual (Error (ProcSocketInfoRefusal.NoSuchCall SimulatedUnixFlavour.Linux))
