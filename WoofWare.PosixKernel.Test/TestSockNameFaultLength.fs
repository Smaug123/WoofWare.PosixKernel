namespace WoofWare.PosixKernel.Test

open System
open System.IO
open System.Reflection
open System.Runtime.InteropServices
open System.Text.RegularExpressions
open FsUnitTyped
open NUnit.Framework
open WoofWare.PosixKernel

/// What a `getsockname(2)` whose address copy faults leaves in the caller's
/// length cell, which changed between Linux 6.17 and 6.18.
///
/// Every row of `docs/probes/sockname-fault-length` is replayed against a
/// platform running the kernel that measured it, so the version boundary is
/// held by measurements on both sides of it, on both architectures.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestSockNameFaultLength =

    /// One row of a probe output.
    type private Row =
        {
            Call : string
            /// `null` or `unmapped`.
            Destination : string
            Declared : uint32
            Errno : int
            Cell : uint32
        }

    /// One probe output: the kernel it ran on, and its rows.
    type private Measurement =
        {
            Resource : string
            Platform : SimulatedUnixPlatform
            Rows : Row list
        }

    let private resources : string list =
        [
            "darwin-27.0.0-arm64.txt"
            "linux-6.12.111-x86_64.txt"
            "linux-6.17.13-x86_64.txt"
            "linux-6.18.5-x86_64.txt"
            "linux-6.18.5-aarch64.txt"
        ]

    let private platformOf (resource : string) (header : string) : SimulatedUnixPlatform =
        match header.Split ' ' |> List.ofArray with
        | [ "uname:" ; "Darwin" ; release ; "arm64" ] ->
            let version =
                match DarwinRelease.version release with
                | Some version -> version
                | None -> failwith $"%s{resource}: release %s{release} names no version"

            SimulatedUnixPlatform.createOrFail
                resource
                (SimulatedUnixKernel.Darwin version)
                SimulatedUnixArchitecture.Arm64
                SimulatedPageSize.SixteenKiB
                release
        | [ "uname:" ; "Linux" ; release ; machine ] ->
            let architecture =
                match machine with
                | "x86_64" -> SimulatedUnixArchitecture.X64
                | "aarch64" -> SimulatedUnixArchitecture.Arm64
                | other -> failwith $"%s{resource}: unexpected machine %s{other}"

            let version =
                match LinuxRelease.version release with
                | Some version -> version
                | None -> failwith $"%s{resource}: release %s{release} names no version"

            SimulatedUnixPlatform.createOrFail
                resource
                // The build reaches no rule getsockname follows.
                (SimulatedUnixKernel.Linux (
                    version,
                    {
                        DatagramCharge = LinuxDatagramCharge.SmallBuffer832
                        FileGoesForInotify = LinuxFileGoesForInotify.WithAnyName
                    }
                ))
                architecture
                SimulatedPageSize.FourKiB
                release
        | _ -> failwith $"%s{resource}: unexpected header %s{header}"

    let private rowPattern : Regex =
        Regex
            @"^(getsockname|getpeername)\s+(null|unmapped)\s+declared=([0-9]+)\s+->\s+r=-1\s+errno=([0-9]+)\s+cell=([0-9]+)$"

    let private measurement (resource : string) : Measurement =
        let name = $"WoofWare.PosixKernel.Test.sockname-fault-length.%s{resource}"

        use stream =
            match Assembly.GetExecutingAssembly().GetManifestResourceStream name with
            | null -> failwith $"no embedded resource %s{name}"
            | stream -> stream

        use reader = new StreamReader (stream)

        let lines =
            reader.ReadToEnd().Split ('\n', StringSplitOptions.RemoveEmptyEntries)
            |> List.ofArray

        match lines with
        | [] -> failwith $"%s{resource} is empty"
        | header :: rows ->
            {
                Resource = resource
                Platform = platformOf resource header
                Rows =
                    rows
                    |> List.map (fun line ->
                        let m = rowPattern.Match line

                        if not m.Success then
                            failwith $"%s{resource}: unparsed row %s{line}"

                        {
                            Call = m.Groups.[1].Value
                            Destination = m.Groups.[2].Value
                            Declared = UInt32.Parse m.Groups.[3].Value
                            Errno = Int32.Parse m.Groups.[4].Value
                            Cell = UInt32.Parse m.Groups.[5].Value
                        }
                    )
            }

    let private measurements : Lazy<Measurement list> =
        lazy (resources |> List.map measurement)

    /// A socket bound to loopback on `platform`, and its descriptor.
    let private boundSocket (platform : SimulatedUnixPlatform) : int * UnixSystem<int, string, unit> =
        let system =
            UnixSystem.initial platform
            |> Launched.boot UnixSystem.pipedStandardStreams 0 (CpuId 0)

        let fd, system =
            NewSocket.create SocketDomain.Inet SocketKind.Stream SocketProtocol.Tcp system

        let endpoint = Ipv4Endpoint.ofParts Ipv4Address.loopback 6000us

        match CopyIn.bind fd (UserBuffer.Mapped ()) 16u (CopyIn.inet platform endpoint) system with
        | Ok (BindAnswer.Bound _, system) -> fd, system
        | other -> failwith $"binding: %A{other}"

    [<Test>]
    let ``getsockname leaves the length cell as each measured kernel did`` () : unit =
        for m in measurements.Force () do
            let fd, system = boundSocket m.Platform

            let rows = m.Rows |> List.filter (fun row -> row.Call = "getsockname")
            rows |> shouldNotEqual []

            for row in rows do
                let destination =
                    match row.Destination with
                    | "null" -> UserBuffer.Unmapped 0UL
                    | _ -> UserBuffer.Unmapped 0x1000UL

                match UnixSocket.tryGetsockname (Callers.leader system) fd destination row.Declared system with
                | Ok (GetSockNameAnswer.Failed (error, overwritten)) ->
                    let errno =
                        UnixError.toRawErrnoUnder (SimulatedUnixPlatform.rawErrnoNumbering m.Platform) error

                    let cell =
                        match overwritten with
                        | Some length -> uint32 length
                        | None -> row.Declared

                    if (errno, cell) <> (row.Errno, row.Cell) then
                        failwith $"%s{m.Resource} %A{row}: the model answered errno %d{errno}, cell %d{cell}"
                | other -> failwith $"%s{m.Resource} %A{row}: the model answered %A{other}"

    /// A client connected to a listener on loopback on `platform`, and the
    /// client's descriptor.
    let private connectedClient (platform : SimulatedUnixPlatform) : int * UnixSystem<int, string, unit> =
        let listener, system = boundSocket platform

        let system =
            match UnixSocket.tryListen (Callers.leader system) listener 8 system with
            | Ok (ListenAnswer.Listening _, system) -> system
            | other -> failwith $"listening: %A{other}"

        let client, system =
            NewSocket.create SocketDomain.Inet SocketKind.Stream SocketProtocol.Tcp system

        let endpoint = Ipv4Endpoint.ofParts Ipv4Address.loopback 6000us

        match CopyIn.connect client (UserBuffer.Mapped ()) 16u (CopyIn.inet platform endpoint) system with
        | Ok (SyscallAnswer.Completed 0L, system) -> client, system
        | other -> failwith $"connecting: %A{other}"

    [<Test>]
    let ``getpeername leaves the length cell as each measured kernel did`` () : unit =
        for m in measurements.Force () do
            let fd, system = connectedClient m.Platform

            let rows = m.Rows |> List.filter (fun row -> row.Call = "getpeername")
            rows |> shouldNotEqual []

            for row in rows do
                let destination =
                    match row.Destination with
                    | "null" -> UserBuffer.Unmapped 0UL
                    | _ -> UserBuffer.Unmapped 0x1000UL

                match UnixSocket.tryGetpeername (Callers.leader system) fd destination row.Declared system with
                | Ok (GetSockNameAnswer.Failed (error, overwritten)) ->
                    let errno =
                        UnixError.toRawErrnoUnder (SimulatedUnixPlatform.rawErrnoNumbering m.Platform) error

                    let cell =
                        match overwritten with
                        | Some length -> uint32 length
                        | None -> row.Declared

                    if (errno, cell) <> (row.Errno, row.Cell) then
                        failwith $"%s{m.Resource} %A{row}: the model answered errno %d{errno}, cell %d{cell}"
                | other -> failwith $"%s{m.Resource} %A{row}: the model answered %A{other}"

    /// `getpeername` copies out through the same kernel routine, and every
    /// kernel measured agrees: the two calls' rows are the same.
    [<Test>]
    let ``getpeername's rows are getsockname's on every measured kernel`` () : unit =
        for m in measurements.Force () do
            let answers (call : string) =
                m.Rows
                |> List.filter (fun row -> row.Call = call)
                |> List.map (fun row -> row.Destination, row.Declared, row.Errno, row.Cell)

            answers "getpeername" |> shouldNotEqual []
            answers "getpeername" |> shouldEqual (answers "getsockname")

    /// The Linux measurements reach both answers, so the replay above cannot
    /// pass with Linux's rule fixed at either one: some kernel left every cell
    /// as declared, and some wrote 16 into every one.
    [<Test>]
    let ``the Linux measurements reach both answers`` () : unit =
        let linuxCells =
            measurements.Force ()
            |> List.filter (fun m -> SimulatedUnixPlatform.flavour m.Platform = SimulatedUnixFlavour.Linux)
            |> List.map (fun m -> m.Rows)

        linuxCells
        |> List.exists (List.forall (fun row -> row.Cell = row.Declared))
        |> shouldEqual true

        linuxCells
        |> List.exists (List.forall (fun row -> row.Cell = 16u))
        |> shouldEqual true

    /// 6.18.0 is the first release containing commit 1fb0e471611d. These rows
    /// are its edges, including two that a comparison of the wrong component
    /// first would get wrong.
    [<Test>]
    let ``Linux stores the length first from 6.18.0`` () : unit =
        let at (major : uint32) (minor : uint32) (patch : uint32) =
            SimulatedUnixPlatform.createOrFail
                "test"
                (SimulatedUnixKernel.Linux (
                    {
                        Major = major
                        Minor = minor
                        Patch = patch
                    },
                    {
                        DatagramCharge = LinuxDatagramCharge.SmallBuffer832
                        FileGoesForInotify = LinuxFileGoesForInotify.WithAnyName
                    }
                ))
                SimulatedUnixArchitecture.X64
                SimulatedPageSize.FourKiB
                "test"
            |> SimulatedUnixPlatform.getSockNameFaultLength

        at 6u 17u UInt32.MaxValue |> shouldEqual GetSockNameFaultLength.Untouched
        at 6u 18u 0u |> shouldEqual GetSockNameFaultLength.AlreadyReported
        at 5u 99u 0u |> shouldEqual GetSockNameFaultLength.Untouched
        at 7u 0u 0u |> shouldEqual GetSockNameFaultLength.AlreadyReported

        SimulatedUnixPlatform.getSockNameFaultLength SimulatedUnixPlatform.linuxX64
        |> shouldEqual GetSockNameFaultLength.Untouched

        SimulatedUnixPlatform.getSockNameFaultLength SimulatedUnixPlatform.linuxArm64
        |> shouldEqual GetSockNameFaultLength.AlreadyReported

        SimulatedUnixPlatform.getSockNameFaultLength SimulatedUnixPlatform.macOsArm64
        |> shouldEqual GetSockNameFaultLength.Untouched

    /// The recordings of `docs/probes/overlapping-output-order`.
    let private overlapResources : string list =
        [
            "darwin-27.2.0-arm64.txt"
            "linux-6.12.111-x86_64.txt"
            "linux-6.17.13-x86_64.txt"
            "linux-6.18.5-x86_64.txt"
            "linux-6.18.5-aarch64.txt"
        ]

    /// One line of an overlap recording, after its two header lines.
    type private OverlapLine =
        /// A control: the call made twice with a separate buffer and cell.
        | Control of
            call : string *
            declared : uint32 *
            firstReturned : string *
            secondReturned : string *
            stored : int *
            firstReported : string *
            secondReported : string *
            expected : string
        /// An overlapping row, and which order its bytes match.
        | Overlap of
            call : string *
            declared : uint32 *
            offset : int *
            line : string *
            returned : string *
            verdict : string

    /// One overlap recording: the kernel it ran on, and its lines.
    type private OverlapRecording =
        {
            Resource : string
            Platform : SimulatedUnixPlatform
            Lines : OverlapLine list
        }

    let private overlapControl : Regex =
        Regex
            @"^(\S+)\s+D=([0-9]+)\s+control\s+r=([-0-9]+),([-0-9]+)\s+errno=[0-9]+,[0-9]+\s+n=([0-9]+)\s+L=([-0-9]+),([-0-9]+)\s+expected=(\S+)\s"

    let private overlapRow : Regex =
        Regex
            @"^(\S+)\s+D=([0-9]+)\s+k=(-?[0-9]+)\s+r=([-0-9]+)\s+errno=[0-9]+\s+(addr-first|length-first|either|NEITHER)\b"

    let private overlapRecording (resource : string) : OverlapRecording =
        let name = $"WoofWare.PosixKernel.Test.overlapping-output-order.%s{resource}"

        use stream =
            match Assembly.GetExecutingAssembly().GetManifestResourceStream name with
            | null -> failwith $"no embedded resource %s{name}"
            | stream -> stream

        use reader = new StreamReader (stream)

        let lines =
            reader.ReadToEnd().Split ('\n', StringSplitOptions.RemoveEmptyEntries)
            |> List.ofArray

        match lines with
        | header :: _layout :: rows ->
            {
                Resource = resource
                Platform = platformOf resource header
                Lines =
                    rows
                    |> List.map (fun line ->
                        let control = overlapControl.Match line
                        let row = overlapRow.Match line
                        let group (m : Match) (i : int) = m.Groups.[i].Value

                        if control.Success then
                            OverlapLine.Control (
                                group control 1,
                                UInt32.Parse (group control 2),
                                group control 3,
                                group control 4,
                                Int32.Parse (group control 5),
                                group control 6,
                                group control 7,
                                group control 8
                            )
                        elif row.Success then
                            OverlapLine.Overlap (
                                group row 1,
                                UInt32.Parse (group row 2),
                                Int32.Parse (group row 3),
                                line,
                                group row 4,
                                group row 5
                            )
                        else
                            failwith $"%s{resource}: unparsed row %s{line}"
                    )
            }
        | _ -> failwith $"%s{resource} has no rows"

    let private overlapRecordings : Lazy<OverlapRecording list> =
        lazy (overlapResources |> List.map overlapRecording)

    /// The declared length and verdict of each of `recording`'s rows that tell
    /// the two orders apart, by call. Fails on a row that matched neither order
    /// or whose call failed.
    let private decisive (recording : OverlapRecording) : Map<string, (uint32 * string) list> =
        recording.Lines
        |> List.choose (fun line ->
            match line with
            | OverlapLine.Control _ -> None
            | OverlapLine.Overlap (call, declared, _, text, returned, verdict) ->
                (recording.Resource, text, returned)
                |> shouldEqual (recording.Resource, text, "0")

                verdict |> shouldNotEqual "NEITHER"

                if verdict = "either" then
                    None
                else
                    Some (call, (declared, verdict))
        )
        |> List.groupBy fst
        |> List.map (fun (call, rows) -> call, List.map snd rows)
        |> Map.ofList

    /// A control that failed, stored nothing, or read back two different
    /// lengths makes the probe skip its overlapping rows, which would leave a
    /// partial recording looking complete.
    [<Test>]
    let ``every overlap control succeeded`` () : unit =
        for recording in overlapRecordings.Force () do
            for line in recording.Lines do
                match line with
                | OverlapLine.Overlap _ -> ()
                | OverlapLine.Control (call, _, r1, r2, stored, l1, l2, expected) ->
                    (recording.Resource, call, r1, r2, stored > 0, l1 = l2, expected)
                    |> shouldEqual (recording.Resource, call, "0", "0", true, true, "yes")

    /// Each call the probe sweeps, in its order, with the declared lengths it
    /// sweeps it at.
    let private schedule (platform : SimulatedUnixPlatform) : (string * uint32 list) list =
        let address = [ 6u ; 10u ; 16u ; 128u ]
        let address6 = [ 10u ; 20u ; 26u ; 28u ; 128u ]
        let int' = [ 2u ; 4u ; 64u ]
        let linger = [ 4u ; 6u ; 8u ; 64u ]

        let lingerSeconds =
            match SimulatedUnixPlatform.flavour platform with
            | SimulatedUnixFlavour.Linux -> []
            | SimulatedUnixFlavour.Darwin -> [ "SO_LINGER_SEC", linger ]

        [
            "getsockname", address
            "getpeername", address
            "accept", address
            "recvfrom", address
            "getsockname6", address6
            "getpeername6", address6
            "SO_REUSEADDR", int'
            "SO_ERROR", int'
            "SO_LINGER", linger
        ]
        @ lingerSeconds
        @ [ "TCP_NODELAY", int' ; "IPV6_V6ONLY", int' ]

    /// The probe puts the cell at every offset from -3 to 30 from the buffer.
    let private offsets : int list = [ -3 .. 30 ]

    /// Every recording holds the probe's whole schedule, in order: for each
    /// call and declared length a control, then a row at every offset. So no
    /// recording can lose a sweep, or the end of one, and still pass.
    [<Test>]
    let ``every overlap recording holds the probe's whole schedule`` () : unit =
        for recording in overlapRecordings.Force () do
            let expected =
                [
                    for call, lengths in schedule recording.Platform do
                        for declared in lengths do
                            yield call, declared, None

                            for offset in offsets do
                                yield call, declared, Some offset
                ]

            let actual =
                recording.Lines
                |> List.map (fun line ->
                    match line with
                    | OverlapLine.Control (call, declared, _, _, _, _, _, _) -> call, declared, None
                    | OverlapLine.Overlap (call, declared, offset, _, _, _) -> call, declared, Some offset
                )

            (recording.Resource, actual) |> shouldEqual (recording.Resource, expected)

    /// The calls whose successful store order `GetSockNameAnswer.Reported` and
    /// `PeerAddressCopy.Written` say follows `getSockNameFaultLength`.
    let private nameCalls : Set<string> =
        Set.ofList
            [
                "getsockname"
                "getpeername"
                "getsockname6"
                "getpeername6"
                "accept"
                "recvfrom"
            ]

    /// A successful name call stores its two outputs in the order in which a
    /// call whose copy faults stores them, on every recorded kernel.
    [<Test>]
    let ``a successful name call stores in the fault path's order on every measured kernel`` () : unit =
        for recording in overlapRecordings.Force () do
            let expected =
                match SimulatedUnixPlatform.getSockNameFaultLength recording.Platform with
                | GetSockNameFaultLength.AlreadyReported -> "length-first"
                | GetSockNameFaultLength.Untouched -> "addr-first"

            let rows = decisive recording

            for call in nameCalls do
                let verdicts = rows |> Map.tryFind call |> Option.defaultValue [] |> List.map snd

                (recording.Resource, call, List.isEmpty verdicts)
                |> shouldEqual (recording.Resource, call, false)

                (recording.Resource, call, List.distinct verdicts)
                |> shouldEqual (recording.Resource, call, [ expected ])

    /// The option labels a recording can hold, with the domain of the socket
    /// that carries each, and its level and name on `platform`.
    let private optionOf (platform : SimulatedUnixPlatform) (label : string) : SocketDomain * int * int =
        let socket = SimulatedUnixPlatform.socketOptionLevel platform

        match label with
        | "SO_REUSEADDR" -> SocketDomain.Inet, socket, SimulatedUnixPlatform.reuseAddressOption platform
        | "SO_ERROR" -> SocketDomain.Inet, socket, SimulatedUnixPlatform.socketErrorOption platform
        | "SO_LINGER" -> SocketDomain.Inet, socket, SimulatedUnixPlatform.lingerOption platform
        | "SO_LINGER_SEC" ->
            match SimulatedUnixPlatform.lingerSecondsOption platform with
            | Some name -> SocketDomain.Inet, socket, name
            | None -> failwith $"%O{platform} has no SO_LINGER_SEC"
        | "TCP_NODELAY" ->
            SocketDomain.Inet,
            SimulatedUnixPlatform.tcpOptionLevel platform,
            SimulatedUnixPlatform.noDelayOption platform
        | "IPV6_V6ONLY" ->
            SocketDomain.Inet6,
            SimulatedUnixPlatform.ipv6OptionLevel platform,
            SimulatedUnixPlatform.ipv6OnlyOption platform
        | other -> failwith $"unknown option %s{other}"

    /// The getsockopt options each flavour's recording measures.
    let private recordedOptions (platform : SimulatedUnixPlatform) : Set<string> =
        let common =
            Set.ofList [ "SO_REUSEADDR" ; "SO_ERROR" ; "SO_LINGER" ; "TCP_NODELAY" ; "IPV6_V6ONLY" ]

        match SimulatedUnixPlatform.flavour platform with
        | SimulatedUnixFlavour.Linux -> common
        | SimulatedUnixFlavour.Darwin -> Set.add "SO_LINGER_SEC" common

    /// A fresh socket of `recording`'s kernel that carries the option `label`,
    /// with that option's level and name.
    let private optionSocket
        (recording : OverlapRecording)
        (label : string)
        : int * int * int * UnixSystem<int, string, unit>
        =
        let domain, level, name = optionOf recording.Platform label

        let system : UnixSystem<int, string, unit> =
            UnixSystem.initial recording.Platform
            |> Launched.boot UnixSystem.pipedStandardStreams 0 (CpuId 0)

        let fd, system =
            NewSocket.create domain SocketKind.Stream SocketProtocol.Default system

        fd, level, name, system

    /// The probe's name for the order of `stores`, and the bytes they copy out.
    let private orderOf (stores : GetSockOptStores) : string * int =
        match stores with
        | GetSockOptStores.ValueThenLength copiedOut -> "addr-first", copiedOut.Length
        | GetSockOptStores.LengthThenValue copiedOut -> "length-first", copiedOut.Length

    /// What a successful getsockopt of `label` answers at `declared`, through
    /// a value buffer and a length cell of real storage.
    let private succeeding (recording : OverlapRecording) (label : string) (declared : uint32) : GetSockOptStores =
        let fd, level, name, system = optionSocket recording label

        match SockOptCalls.get fd level name (UserBuffer.Mapped ()) (UserBuffer.Mapped ()) declared system with
        | Ok (GetSockOptAnswer.Reported stores, _) -> stores
        | other -> failwith $"%s{recording.Resource} %s{label} at %d{declared}: the get answered %A{other}"

    /// A successful getsockopt answers its two stores in the order every
    /// decisive row of the recording made them, and copies out as many bytes
    /// as each control found stored and reported.
    [<Test>]
    let ``a successful getsockopt answers the recorded store order for every recorded option`` () : unit =
        for recording in overlapRecordings.Force () do
            let rows = decisive recording

            for label in recordedOptions recording.Platform do
                let verdicts = rows |> Map.tryFind label |> Option.defaultValue []

                (recording.Resource, label, List.isEmpty verdicts)
                |> shouldEqual (recording.Resource, label, false)

                for declared, verdict in verdicts do
                    let order, _ = orderOf (succeeding recording label declared)

                    (recording.Resource, label, declared, verdict)
                    |> shouldEqual (recording.Resource, label, declared, order)

                for line in recording.Lines do
                    match line with
                    | OverlapLine.Control (call, declared, _, _, stored, reported, _, _) when call = label ->
                        let _, copied = orderOf (succeeding recording label declared)

                        (recording.Resource, label, declared, stored, reported)
                        |> shouldEqual (recording.Resource, label, declared, copied, string copied)
                    | OverlapLine.Control _
                    | OverlapLine.Overlap _ -> ()

    /// A getsockopt whose value faults has stored exactly the stores that
    /// precede the value's in the order its successful call answers: the
    /// length where the length comes first, and nothing where the value does.
    [<Test>]
    let ``a faulting getsockopt stores the prefix of its successful order`` () : unit =
        for recording in overlapRecordings.Force () do
            for label in recordedOptions recording.Platform do
                let fd, level, name, system = optionSocket recording label

                for declared in [ 1u .. 16u ] @ [ 64u ] do
                    let expected =
                        match succeeding recording label declared with
                        | GetSockOptStores.LengthThenValue copiedOut -> Some (uint32 copiedOut.Length)
                        | GetSockOptStores.ValueThenLength _ -> None

                    match
                        SockOptCalls.get
                            fd
                            level
                            name
                            (UserBuffer.Unmapped 0x1000UL)
                            (UserBuffer.Mapped ())
                            declared
                            system
                    with
                    | Ok (GetSockOptAnswer.Failed (UnixError.EFAULT, stored), _) ->
                        (recording.Resource, label, declared, stored)
                        |> shouldEqual (recording.Resource, label, declared, expected)
                    | other ->
                        failwith
                            $"%s{recording.Resource} %s{label} at %d{declared}: the faulting get answered %A{other}"

    /// The options whose store order `docs/probes/socket-type` measured (its
    /// section O, which `TestSocketType` replays), by the numbers it recorded.
    /// All are at SOL_SOCKET.
    let private measuredWithSocketType (platform : SimulatedUnixPlatform) : Set<int * int> =
        let label =
            match SimulatedUnixPlatform.flavour platform with
            | SimulatedUnixFlavour.Linux -> "linux"
            | SimulatedUnixFlavour.Darwin -> "darwin"

        use stream =
            Assembly.GetExecutingAssembly().GetManifestResourceStream
                $"WoofWare.PosixKernel.Test.socket-type.%s{label}.txt"

        use reader = new StreamReader (stream)

        let lines =
            reader.ReadToEnd().Split '\n'
            |> Array.map (fun line -> line.Split ' ')
            |> Array.toList

        lines
        |> List.choose (fun fields ->
            if fields.[0] = "O" then
                lines
                |> List.pick (fun header ->
                    if header.Length = 3 && header.[0] = "#" && header.[1] = fields.[1] then
                        Some (SimulatedUnixPlatform.socketOptionLevel platform, Convert.ToInt32 (header.[2], 16))
                    else
                        None
                )
                |> Some
            else
                None
        )
        |> Set.ofList

    /// `SO_RCVTIMEO` and `SO_SNDTIMEO`, by the numbers
    /// `docs/probes/socket-timeout` recorded, whose section L measured that a get
    /// of either stores the value first and then the length:
    /// with the length cell on the value's first four bytes, those hold the
    /// length, 16, afterwards.
    let private measuredWithSocketTimeout (platform : SimulatedUnixPlatform) : Set<int * int> =
        let label =
            match SimulatedUnixPlatform.flavour platform with
            | SimulatedUnixFlavour.Linux -> "linux"
            | SimulatedUnixFlavour.Darwin -> "darwin"

        use stream =
            Assembly.GetExecutingAssembly().GetManifestResourceStream
                $"WoofWare.PosixKernel.Test.socket-timeout.%s{label}.txt"

        use reader = new StreamReader (stream)
        let lines = reader.ReadToEnd().Split '\n' |> Array.toList

        let after (prefix : string) : string =
            lines
            |> List.filter (fun line -> line.StartsWith (prefix, StringComparison.Ordinal))
            |> List.head
            |> fun line -> line.Substring prefix.Length

        for option in [ "rcv" ; "snd" ] do
            let overlapped =
                after $"L get %s{option} {{3, 500000}}, length cell on the value: 0 "

            overlapped.Substring (0, 8) |> shouldEqual "10000000"

        // `O SOL_SOCKET=0x.. SO_RCVTIMEO=0x.. SO_SNDTIMEO=0x.. ...`
        match (after "O ").Split ' ' |> Array.map (fun field -> field.Split '=') with
        | fields when fields.Length > 2 ->
            let number (index : int) (name : string) : int =
                fields.[index].[0] |> shouldEqual name
                Convert.ToInt32 (fields.[index].[1], 16)

            let level = number 0 "SOL_SOCKET"
            Set.ofList [ level, number 1 "SO_RCVTIMEO" ; level, number 2 "SO_SNDTIMEO" ]
        | other -> failwith $"not the probe's header: %A{other}"

    /// Linux's `TCP_FASTOPEN`, by the number `docs/probes/socket-extras` recorded,
    /// whose last length row measured that a get stores the length first and then
    /// the value: with the length cell on the value, it holds the value afterwards.
    let private measuredWithSocketExtras (platform : SimulatedUnixPlatform) : Set<int * int> =
        match SimulatedUnixPlatform.flavour platform with
        | SimulatedUnixFlavour.Darwin -> Set.empty
        | SimulatedUnixFlavour.Linux ->

        use stream =
            Assembly.GetExecutingAssembly().GetManifestResourceStream
                "WoofWare.PosixKernel.Test.socket-extras.linux.txt"

        use reader = new StreamReader (stream)
        let lines = reader.ReadToEnd().Split '\n' |> Array.toList

        lines
        |> List.filter (fun line -> line.StartsWith ("F!\toverlapped, 0x4\trv=0 - cell=0 ", StringComparison.Ordinal))
        |> List.length
        |> shouldEqual 1

        match lines.Head.Split [| '\t' ; ' ' |] with
        | fields when fields.[0] = "#" ->
            let number (name : string) : int =
                fields
                |> Array.pick (fun field ->
                    match field.Split '=' with
                    | [| found ; value |] when found = name -> Some (Convert.ToInt32 (value, 16))
                    | _ -> None
                )

            Set.singleton (number "IPPROTO_TCP", number "TCP_FASTOPEN")
        | other -> failwith $"not the probe's header: %A{other}"

    /// The options the model answers a getsockopt of are exactly the ones each
    /// recording, or the socket-type, socket-timeout or socket-extras probe,
    /// measured the store order of: any
    /// other is refused as unmodelled, so the model states no order that was not
    /// measured.
    [<Test>]
    let ``every option getsockopt answers has a recorded store order`` () : unit =
        for recording in overlapRecordings.Force () do
            let platform = recording.Platform

            let fd, _, _, system = optionSocket recording "SO_REUSEADDR"

            let levels =
                [
                    0
                    SimulatedUnixPlatform.socketOptionLevel platform
                    SimulatedUnixPlatform.tcpOptionLevel platform
                    SimulatedUnixPlatform.ipv6OptionLevel platform
                    17
                ]
                |> List.distinct

            let answered =
                [
                    for level in levels do
                        for name in 0..0x1100 do
                            match
                                Lone.UnixSocket.tryAdmitGetSockOpt
                                    fd
                                    level
                                    name
                                    (UserBuffer.Mapped ())
                                    (UserBuffer.Mapped ())
                                    system
                            with
                            | Error (SocketOptionRefusal.UnmodelledOption _) -> ()
                            | _ -> yield level, name
                ]
                |> Set.ofList

            let recorded =
                recordedOptions platform
                |> Set.map (fun label ->
                    let _, level, name = optionOf platform label
                    level, name
                )
                |> Set.union (measuredWithSocketType platform)
                |> Set.union (measuredWithSocketTimeout platform)
                |> Set.union (measuredWithSocketExtras platform)

            (recording.Resource, answered) |> shouldEqual (recording.Resource, recorded)

    /// The Linux overlap recordings must lie on both sides of 6.18, or the
    /// comparison could not tell the versioned rule from one that ignored the
    /// version.
    [<Test>]
    let ``the Linux overlap recordings reach both fault-path answers`` () : unit =
        overlapRecordings.Force ()
        |> List.filter (fun recording -> SimulatedUnixPlatform.flavour recording.Platform = SimulatedUnixFlavour.Linux)
        |> List.map (fun recording -> SimulatedUnixPlatform.getSockNameFaultLength recording.Platform)
        |> Set.ofList
        |> shouldEqual (Set.ofList [ GetSockNameFaultLength.AlreadyReported ; GetSockNameFaultLength.Untouched ])

/// `getsockname(2)`'s fault path put to the kernel running the suite and to a
/// model of that same kernel: its flavour, its architecture and, on Linux, its
/// own version, read from `uname`. So it holds on whichever kernel it runs on,
/// on either side of the 6.18 change.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestSockNameFaultLengthAgainstHost =

    [<DllImport("libc", EntryPoint = "getsockname", SetLastError = true)>]
    extern int private hostGetSockName(int fd, nativeint address, nativeint length)

    [<Literal>]
    let private AF_INET = 2

    [<Literal>]
    let private SOCK_STREAM = 1

    [<Literal>]
    let private PROT_NONE = 0

    let private mapPrivateAnonymous (flavour : SimulatedUnixFlavour) : int =
        match flavour with
        | SimulatedUnixFlavour.Linux -> 0x02 ||| 0x20
        | SimulatedUnixFlavour.Darwin -> 0x02 ||| 0x1000

    /// One reserved page nothing can be mapped over, whose address faults on
    /// every access. Never unmapped: it is a process-lifetime fixture.
    let private faultingPage : Lazy<uint64> =
        lazy
            match HostPlatform.flavour () with
            | None -> failwith "TestSockNameFaultLengthAgainstHost: no Unix host, so nothing to reserve"
            | Some flavour ->
                let page =
                    HostCalls.mmap (
                        0n,
                        unativeint Environment.SystemPageSize,
                        PROT_NONE,
                        mapPrivateAnonymous flavour,
                        -1,
                        0L
                    )

                if page = -1n then
                    failwith
                        $"TestSockNameFaultLengthAgainstHost: mmap failed with errno %d{Marshal.GetLastPInvokeError ()}"

                uint64 (int64 page)

    let private lengths : uint32 list =
        [
            0u
            1u
            2u
            4u
            7u
            8u
            13u
            15u
            16u
            17u
            100u
            128u
            4096u
            0x7fff_ffffu
            0x8000_0000u
            UInt32.MaxValue
        ]

    /// `sockaddr_in` for 127.0.0.1, port 0, as `platform` lays it out.
    let private loopbackAnyPort (platform : SimulatedUnixPlatform) : byte[] =
        CopyIn.inet platform (Ipv4Endpoint.ofParts Ipv4Address.loopback 0us)

    /// The errno and the length cell after one host call.
    let private hostCall (fd : int) (address : nativeint) (declared : uint32) : int * uint32 =
        let cell = Marshal.AllocHGlobal 4

        try
            Marshal.WriteInt32 (cell, int declared)
            Marshal.SetLastPInvokeError 0

            let errno =
                if hostGetSockName (fd, address, cell) = 0 then
                    0
                else
                    Marshal.GetLastPInvokeError ()

            errno, uint32 (Marshal.ReadInt32 cell)
        finally
            Marshal.FreeHGlobal cell

    let private modelCall
        (fd : int)
        (destination : UserBuffer<unit>)
        (declared : uint32)
        (system : UnixSystem<int, string, unit>)
        : int * uint32
        =
        let platform = UnixSystem.platform system

        match UnixSocket.tryGetsockname (Callers.leader system) fd destination declared system with
        | Ok (GetSockNameAnswer.Reported (_, reported)) -> 0, uint32 reported
        | Ok (GetSockNameAnswer.Failed (error, overwritten)) ->
            UnixError.toRawErrnoUnder (SimulatedUnixPlatform.rawErrnoNumbering platform) error,
            (match overwritten with
             | Some length -> uint32 length
             | None -> declared)
        | Error refusal -> failwith $"the model refused: %s{GetSockNameRefusal.describe refusal}"

    [<Test>]
    let ``getsockname's fault path answers as this kernel does`` () : unit =
        HostPlatform.onUnixHostKernel (fun platform ->
            if not BitConverter.IsLittleEndian then
                Assert.Ignore "the model's presets are little-endian machines"

            let fd = HostCalls.socket (AF_INET, SOCK_STREAM, 0)

            if fd < 0 then
                failwith $"socket failed with errno %d{Marshal.GetLastPInvokeError ()}"

            try
                let address = loopbackAnyPort platform

                if HostCalls.bind (fd, address, 16u) <> 0 then
                    failwith $"bind failed with errno %d{Marshal.GetLastPInvokeError ()}"

                let system =
                    UnixSystem.initial platform
                    |> Launched.boot UnixSystem.pipedStandardStreams 0 (CpuId 0)

                let modelFd, system =
                    NewSocket.create SocketDomain.Inet SocketKind.Stream SocketProtocol.Tcp system

                let system =
                    match CopyIn.bind modelFd (UserBuffer.Mapped ()) 16u address system with
                    | Ok (BindAnswer.Bound _, system) -> system
                    | other -> failwith $"the model's bind: %A{other}"

                let destinations =
                    [
                        "null", 0n, UserBuffer.Unmapped 0UL
                        "unmapped", nativeint (int64 faultingPage.Value), UserBuffer.Unmapped faultingPage.Value
                    ]

                let disagreements =
                    [
                        for name, hostAddress, modelDestination in destinations do
                            for declared in lengths do
                                let host = hostCall fd hostAddress declared
                                let model = modelCall modelFd modelDestination declared system

                                if host <> model then
                                    $"%s{name} at %d{declared}: the host answered (errno, cell) %A{host}, the model %A{model}"
                    ]

                if not disagreements.IsEmpty then
                    failwith $"on %O{platform}:\n%s{String.Join ('\n', disagreements)}"
            finally
                HostCalls.close fd |> ignore<int>
        )
