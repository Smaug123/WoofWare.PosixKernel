namespace WoofWare.PosixKernel.Test

open System
open System.Collections.Immutable
open System.Reflection
open FsCheck
open FsCheck.FSharp
open FsUnitTyped
open Microsoft.FSharp.Reflection
open NUnit.Framework
open WoofWare.PosixKernel

/// What `UnixBootImage.boot` checks of the machine it builds: for each
/// `MachineSetting`, that a machine boots with any value its platform admits,
/// and holds it; and that any other value is refused, naming that setting, as
/// the exception its reason calls for, in words that show the value.
///
/// `TestLaunchRefusals` does the same for the settings of the launch. The
/// fixtures about what a setting does hold its rule to what was measured
/// (`TestLocalPortRangeMeasured`, `TestGetHostName`, `TestClock`, ...).
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestMachineRefusals =

    let private context : string = "TestMachineRefusals"

    let private config : Config = Config.QuickThrowOnFailure.WithMaxTest 200

    type private System = UnixSystem<int, string, unit>

    /// A setter given a value the platform admits, and whether a system booted
    /// from the image holds it.
    type private Valid = (UnixBootImage -> UnixBootImage) * (System -> bool)

    /// A setter given a value the platform does not admit, what kind of
    /// exception `boot` refuses the image as, and a part of the reason that
    /// shows the value.
    type private Wrong = (UnixBootImage -> UnixBootImage) * RefusalKind * string

    /// `values`, each set by `setter`, and read back from a system by `read`.
    let private set
        (setter : 'Value -> UnixBootImage -> UnixBootImage)
        (read : System -> 'Value)
        (values : Gen<'Value>)
        : Gen<Valid> option
        =
        values
        |> Gen.map (fun value -> setter value, (fun system -> read system = value))
        |> Some

    /// `set`, for a setter whose `None` asks for `fallback`.
    let private setOr
        (fallback : 'Value)
        (setter : 'Value option -> UnixBootImage -> UnixBootImage)
        (read : UnixMachineState -> 'Value)
        (values : Gen<'Value option>)
        : Gen<Valid> option
        =
        values
        |> Gen.map (fun value ->
            setter value, (fun system -> read (Kernel.machine system) = Option.defaultValue fallback value)
        )
        |> Some

    /// `values`, each set by `setter` and refused as `kind`, in words that hold
    /// what `shown` says of the value.
    let private refusedAs
        (kind : RefusalKind)
        (setter : 'Value -> UnixBootImage -> UnixBootImage)
        (shown : 'Value -> string)
        (values : Gen<'Value>)
        : Gen<Wrong>
        =
        values |> Gen.map (fun value -> setter value, kind, shown value)

    let private outOfRange : RefusalKind = RefusalKind.OutOfRange "image"
    let private contradictory : RefusalKind = RefusalKind.Contradictory "image"

    let private anything<'Value> () : Gen<'Value> =
        ArbMap.defaults |> ArbMap.generate<'Value>

    /// An int in `[low, high]`, often at or beside either end.
    let private within (low : int) (high : int) : Gen<int> =
        Gen.frequency
            [
                2, Gen.elements [ low ; min high (low + 1) ; max low (high - 1) ; high ]
                3, Gen.choose (low, high)
            ]

    let private below (bound : int) : Gen<int> = within Int32.MinValue (bound - 1)
    let private above (bound : int) : Gen<int> = within (bound + 1) Int32.MaxValue

    let private orNone (values : Gen<'Value>) : Gen<'Value option> =
        Gen.frequency [ 1, Gen.constant None ; 3, Gen.map Some values ]

    /// Every value of a union none of whose cases has a field.
    let private everyCase<'Union> () : 'Union list =
        FSharpType.GetUnionCases typeof<'Union>
        |> Array.map (fun case -> FSharpValue.MakeUnion (case, [||]) :?> 'Union)
        |> List.ofArray

    let private name (text : string) : DirectoryEntryName =
        DirectoryEntryName.parseOrFail context text

    let private bits (mode : int) : PermissionBits = PermissionBits.parseOrFail context mode

    let private file : SeedEntry = SeedEntry.file ImmutableArray.Empty

    let private node (major : uint32) (minor : uint32) : SeedEntry =
        SeedEntry.CharacterDevice (DeviceNumber (major, minor), bits 0o666, None)

    let private seededWith (seed : Map<DirectoryEntryName, SeedEntry>) : UnixBootImage -> UnixBootImage =
        UnixBootImage.withFileSystem UnixTimestamp.epoch (InodeOwner.ofProcess Owners.root) seed

    /// The names in the root directory, or in the device filesystem's.
    let private namesIn (path : string) (system : System) : Set<DirectoryEntryName> =
        match
            PathWalk.resolveExistingFromRoot
                (SimulatedUnixPlatform.pathLimits (UnixSystem.platform system))
                Owners.root
                SymlinkProtection.Off
                SymlinkPolicy.Follow
                (UnixPath.parseOrFail context path)
                (UnixSystem.fileSystem system)
        with
        | Error error -> failwith $"%s{path}: %O{error}"
        | Ok inode ->
            match VirtualFileSystem.tryGetDirectory inode (UnixSystem.fileSystem system) with
            | Some directory -> directory.Entries |> Map.keys |> Set.ofSeq
            | None -> failwith $"%s{path} is not a directory"

    let private hostName (length : int) : UnixByteString =
        match UnixByteString.ofBytes (ImmutableArray.CreateRange (Seq.replicate length (byte 'h'))) with
        | Ok bytes -> bytes
        | Error defect -> failwith $"test bug: %s{UnixByteString.describe defect}"

    let private productVersion : Gen<MacOsProductVersion> =
        Gen.zip3 (anything ()) (anything ()) (anything ())
        |> Gen.map (fun (major, minor, patch) ->
            {
                MajorVersion = major
                MinorVersion = minor
                PatchVersion = patch
            }
        )

    let private protections : ProtectedFiles list =
        [
            for symlinks in everyCase<SymlinkProtection> () do
                for regular in everyCase<CreationProtection> () do
                    for fifos in everyCase<CreationProtection> () do
                        for hardlinks in everyCase<HardlinkProtection> () do
                            {
                                Symlinks = symlinks
                                RegularFiles = regular
                                Fifos = fifos
                                Hardlinks = hardlinks
                            }
        ]

    let private inotifyLimits (instances : int, watches : int, events : int) : InotifyLimits =
        {
            MaxUserInstances = instances
            MaxUserWatches = watches
            MaxQueuedEvents = events
        }

    let private instant (seconds : int64, nanoseconds : int) : UnixTimestamp =
        UnixTimestamp.createOrFail context seconds nanoseconds

    /// Values of `setting` that `platform` admits, whatever valid values the
    /// other settings have; or `None` if it has no such setting.
    let private admitted (platform : SimulatedUnixPlatform) (setting : MachineSetting) : Gen<Valid> option =
        let flavour = SimulatedUnixPlatform.flavour platform

        /// Linux's `linux`, and Darwin's `darwin`.
        let by (linux : 'Value) (darwin : 'Value) : 'Value =
            match flavour with
            | SimulatedUnixFlavour.Linux -> linux
            | SimulatedUnixFlavour.Darwin -> darwin

        let machine (read : UnixMachineState -> 'Value) (system : System) : 'Value = read (Kernel.machine system)

        match setting with
        | MachineSetting.ProcessId ->
            within 1 (by 4194303 99998)
            |> Gen.map (ProcessId.parseOrFail context)
            |> set UnixBootImage.withProcessId (UnixSystem.processIds >> Seq.exactlyOne)
        | MachineSetting.LeaderThreadId ->
            Gen.oneof
                [
                    Gen.elements [ 1UL ; UInt64.MaxValue - 1UL ]
                    Gen.choose64 (2L, Int64.MaxValue) |> Gen.map uint64
                ]
            |> set
                UnixBootImage.withLeaderThreadId
                (machine (fun machine ->
                    ThreadIdAllocator.live machine.ThreadIds
                    |> Seq.exactlyOne
                    |> OsThreadId.toUInt64
                ))
            |> by None
        | MachineSetting.FileSystem ->
            [
                [ name "dev", SeedEntry.directory Map.empty ]
                [
                    name "d", SeedEntry.directory (Map.ofList [ name "f", file ])
                    name "link", SeedEntry.Symlink (SymlinkTarget.parseOrFail context "d/f", None)
                ]
            ]
            |> List.map (fun seed ->
                let expected = seed |> List.map fst |> Set.ofList |> Set.add (name "dev")
                seededWith (Map.ofList seed), (fun system -> namesIn "/" system = expected)
            )
            |> Gen.elements
            |> Some
        | MachineSetting.DeviceFileSystem ->
            [
                []
                [ name "node", node 3u 2u ]
                [
                    name "d", SeedEntry.Directory (Map.ofList [ name "node", node 3u 2u ], bits 0o555, None)
                ]
            ]
            |> List.map (fun contents ->
                UnixBootImage.withDeviceFileSystem (Map.ofList contents),
                (fun system -> namesIn "/dev" system = Set.ofList (List.map fst contents))
            )
            |> Gen.elements
            |> Some
        | MachineSetting.UserAddressLimit ->
            Gen.elements [ 0x0000_7FFF_FFFF_F000UL ; 0x00FF_FFFF_FFFF_F000UL ]
            |> Gen.map (fun limit ->
                UnixBootImage.withUserAddressLimit limit,
                (fun system -> UnixSystem.userBufferCheck system = UserBufferCheck.BeforeOperation limit)
            )
            |> Some
            |> fun limits -> by limits None
        | MachineSetting.EntropySeed ->
            anything<uint64> ()
            |> Gen.map (fun seed ->
                UnixBootImage.withEntropySeed seed,
                (fun system -> UnixSystem.entropyPool system = EntropyPool.ofSeed seed)
            )
            |> Some
        | MachineSetting.ProcessorCount ->
            within 1 Int32.MaxValue
            |> set UnixBootImage.withProcessorCount UnixSystem.processorCount
        | MachineSetting.HostName ->
            by (within 0 64) (within 1 255)
            |> Gen.map hostName
            |> set UnixBootImage.withHostName (machine (fun machine -> machine.HostName))
        | MachineSetting.MacOsProductVersion ->
            productVersion
            |> set UnixBootImage.withMacOsProductVersion (UnixSystem.macOsProductVersion >> Option.get)
            |> by None
        | MachineSetting.EphemeralPortRange ->
            within 1024 65535
            |> Gen.bind (fun low -> within low 65535 |> Gen.map (fun high -> uint16 low, uint16 high))
            |> Gen.map (fun (low, high) ->
                UnixBootImage.withEphemeralPortRange (low, high),
                (fun system ->
                    UnixSystem.ephemeralPortRange system = (low, high)
                    && (Kernel.machine system).NextEphemeralPort = low
                )
            )
            |> Some
        | MachineSetting.UnprivilegedPortStart ->
            // At most the lowest start of a range that this gives a machine.
            within 0 1024
            |> Gen.map uint16
            |> set UnixBootImage.withUnprivilegedPortStart UnixSystem.unprivilegedPortStart
            |> fun starts -> by starts None
        | MachineSetting.BootTime ->
            Gen.zip
                (Gen.oneof
                    [
                        Gen.elements [ 0L ; UnixMachineState.maxBootTimeSeconds ]
                        Gen.choose64 (0L, UnixMachineState.maxBootTimeSeconds)
                    ])
                (within 0 999_999)
            |> Gen.map (fun (seconds, small) -> instant (seconds, small * by 1 1000))
            |> set UnixBootImage.withBootTime (machine (fun machine -> machine.BootTime))
        | MachineSetting.LocalIpv4Addresses ->
            Gen.elements
                [
                    [], []
                    [ Ipv4Address.loopback ], [ Ipv4Prefix.loopbackNetwork ]
                    [ Ipv4Address.loopback ; Ipv4Address.loopback ], []
                ]
            |> set
                (fun (addresses, routes) -> UnixBootImage.withLocalIpv4Addresses addresses routes)
                (machine (fun machine -> machine.LocalIpv4Addresses, machine.LocalRoutes))
        | MachineSetting.Mount ->
            let own = EmulatedMount.defaultFor flavour

            Gen.elements [ None ; Some EmulatedMount.Nfs ; Some own ]
            |> setOr own UnixBootImage.withMount (fun machine -> machine.Mount)
        | MachineSetting.ProtectedFiles ->
            Gen.elements (by protections [ ProtectedFiles.off ])
            |> set UnixBootImage.withProtectedFiles UnixSystem.protectedFiles
        | MachineSetting.PipeDevice ->
            Gen.oneof [ Gen.elements [ 0L ; Int64.MaxValue ] ; Gen.choose64 (0L, Int64.MaxValue) ]
            |> fun devices -> orNone (by devices (Gen.constant 0L))
            |> setOr (by 12L 0L) UnixBootImage.withPipeDevice (fun machine -> machine.PipeDevice)
        | MachineSetting.SoMaxConn ->
            orNone (within 1 Int32.MaxValue)
            |> setOr (by 4096 128) UnixBootImage.withSoMaxConn (fun machine -> machine.SoMaxConn)
        | MachineSetting.InotifyLimits ->
            Gen.zip3 (within 1 Int32.MaxValue) (within 1 Int32.MaxValue) (within 1 InotifyLimits.largestQueuedEvents)
            |> Gen.map inotifyLimits
            |> set UnixBootImage.withInotifyLimits (machine (fun machine -> machine.InotifyLimits))
            |> fun limits -> by limits None
        | MachineSetting.Ipv6OnlyByDefault ->
            anything<bool> ()
            |> set UnixBootImage.withIpv6OnlyByDefault (machine (fun machine -> machine.Ipv6OnlyByDefault))
        | MachineSetting.TcpSendSpace ->
            by (Gen.constant None) (orNone (within 49152 8388608))
            |> setOr (by 16384 131072) UnixBootImage.withTcpSendSpace (fun machine -> machine.TcpSendSpace)
        | MachineSetting.TcpReceiveSpace ->
            // `TestTcpBufferSizing` holds Darwin's sizes to the handshake's rule.
            let settles =
                within 49152 244680
                |> Gen.filter (fun value -> (TcpBufferSizing.darwinReceiveSpaceRefusal value).IsNone)

            orNone (by (within 1 Int32.MaxValue) settles)
            |> setOr 131072 UnixBootImage.withTcpReceiveSpace (fun machine -> machine.TcpReceiveSpace)
        | MachineSetting.UdpReceiveSpace ->
            orNone (by (within 212992 (Int32.MaxValue / 2)) (within 786896 1048576))
            |> setOr (by 212992 786896) UnixBootImage.withUdpReceiveSpace (fun machine -> machine.UdpReceiveSpace)
        | MachineSetting.TcpSendSpaceMax ->
            by (orNone (within 1 Int32.MaxValue)) (Gen.constant None)
            |> setOr 4194304 UnixBootImage.withTcpSendSpaceMax (fun machine -> machine.TcpSendSpaceMax)

    /// Values of `setting` that `platform` does not admit, whatever valid
    /// values the other settings have. Empty if it admits every value.
    let private refused (platform : SimulatedUnixPlatform) (setting : MachineSetting) : Gen<Wrong> list =
        let by (linux : 'Value) (darwin : 'Value) : 'Value =
            match SimulatedUnixPlatform.flavour platform with
            | SimulatedUnixFlavour.Linux -> linux
            | SimulatedUnixFlavour.Darwin -> darwin

        let notHere = RefusalKind.NotOnPlatform
        let unmodelled = RefusalKind.Unmodelled

        /// Refused for the entry whose name comes last.
        let entries
            (setter : Map<DirectoryEntryName, SeedEntry> -> UnixBootImage -> UnixBootImage)
            (kind : RefusalKind)
            (entries : (string * SeedEntry) list)
            : Gen<Wrong>
            =
            let entries = entries |> List.map (fun (text, entry) -> name text, entry)

            Gen.constant (Map.ofList entries)
            |> refusedAs kind setter (fun _ -> DirectoryEntryName.toEscaped (fst (List.last entries)))

        /// `(low, high)`, each in its own bounds, the first above the second if
        /// `descending`.
        let ranges (kind : RefusalKind) (pairs : Gen<int * int>) : Gen<Wrong> =
            pairs
            |> refusedAs
                kind
                (fun (low, high) -> UnixBootImage.withEphemeralPortRange (uint16 low, uint16 high))
                (fun (low, high) -> $"%d{low}-%d{high}")

        let descendingFrom (floor : int) : Gen<int * int> =
            within floor 65534
            |> Gen.bind (fun high -> within (high + 1) 65535 |> Gen.map (fun low -> low, high))

        match setting with
        | MachineSetting.ProcessId ->
            [
                above (by 4194303 99998)
                |> refusedAs outOfRange (ProcessId.parseOrFail context >> UnixBootImage.withProcessId) string<int>
            ]
        | MachineSetting.LeaderThreadId ->
            by
                [
                    anything ()
                    |> refusedAs notHere UnixBootImage.withLeaderThreadId (fun _ -> "set the process ID instead")
                ]
                [
                    Gen.elements [ 0UL ; UInt64.MaxValue ]
                    |> refusedAs unmodelled UnixBootImage.withLeaderThreadId string<uint64>
                ]
        | MachineSetting.FileSystem ->
            let target = SymlinkTarget.parseOrFail context (String ('t', 5000))

            [
                entries seededWith contradictory [ String ('a', 256), file ]
                entries seededWith contradictory [ "dev", file ]
                entries seededWith contradictory [ "link", SeedEntry.Symlink (target, None) ]
                entries seededWith unmodelled [ "node", node 1u 3u ]
            ]
            // One name spelt two ways: "e" with a combining acute, and "é".
            @ by [] [ entries seededWith unmodelled [ "e\u0301", file ; "\u00e9", file ] ]
        | MachineSetting.DeviceFileSystem ->
            let entries = entries UnixBootImage.withDeviceFileSystem

            [
                entries unmodelled [ "f", file ]
                entries contradictory [ String ('a', by 256 32), node 3u 2u ]
            ]
            @ by
                []
                [
                    entries contradictory [ "n", node 256u 0u ]
                    entries unmodelled [ "d", SeedEntry.Directory (Map.empty, bits 0o755, None) ]
                ]
        | MachineSetting.UserAddressLimit ->
            [
                Gen.oneof
                    [
                        Gen.elements [ 0UL ; 0x0001_0000_0000_0000UL ; UInt64.MaxValue ]
                        anything ()
                    ]
                |> Gen.filter (fun limit -> limit <> 0x0000_7FFF_FFFF_F000UL && limit <> 0x00FF_FFFF_FFFF_F000UL)
                |> refusedAs
                    (by unmodelled notHere)
                    UnixBootImage.withUserAddressLimit
                    (fun limit -> by $"0x%x{limit}" "Darwin")
            ]
        | MachineSetting.ProcessorCount ->
            [ below 1 |> refusedAs outOfRange UnixBootImage.withProcessorCount string<int> ]
        | MachineSetting.HostName ->
            [
                within (by 65 256) 1000
                |> refusedAs contradictory (hostName >> UnixBootImage.withHostName) string<int>
            ]
            @ by
                []
                [
                    Gen.constant 0
                    |> refusedAs unmodelled (hostName >> UnixBootImage.withHostName) (fun _ -> "empty")
                ]
        | MachineSetting.MacOsProductVersion ->
            by
                [
                    productVersion
                    |> refusedAs notHere UnixBootImage.withMacOsProductVersion string<MacOsProductVersion>
                ]
                []
        | MachineSetting.EphemeralPortRange ->
            ranges outOfRange (within 0 65535 |> Gen.map (fun high -> 0, high))
            :: by
                [
                    ranges contradictory (descendingFrom 1)
                    descendingFrom 1
                    |> refusedAs
                        contradictory
                        (fun (start, low) ->
                            UnixBootImage.withUnprivilegedPortStart (uint16 start)
                            >> UnixBootImage.withEphemeralPortRange (uint16 low, 65535us)
                        )
                        (fun (start, low) -> $"port %d{low}, below the unprivileged port start, %d{start}")
                ]
                [
                    ranges outOfRange (Gen.zip (within 1 1023) (within 1 65535))
                    ranges outOfRange (Gen.zip (within 1 65535) (within 0 1023))
                    ranges unmodelled (descendingFrom 1024)
                ]
        | MachineSetting.UnprivilegedPortStart ->
            // Linux takes any start by itself; one that conflicts with the range
            // has a test of its own.
            by
                []
                [
                    anything ()
                    |> refusedAs notHere UnixBootImage.withUnprivilegedPortStart (fun _ -> "ip_unprivileged_port_start")
                ]
        | MachineSetting.BootTime ->
            let latest = UnixMachineState.maxBootTimeSeconds
            let anyNanoseconds = within 0 999_999_999

            let bootTimes (kind : RefusalKind) (seconds : Gen<int64>) (nanoseconds : Gen<int>) : Gen<Wrong> =
                Gen.zip seconds nanoseconds
                |> Gen.map instant
                |> refusedAs kind UnixBootImage.withBootTime string<UnixTimestamp>

            [
                bootTimes unmodelled (Gen.elements [ -1L ; -1_000_000_000_000L ]) anyNanoseconds
                bootTimes unmodelled (Gen.elements [ latest + 1L ; Int64.MaxValue ]) anyNanoseconds
            ]
            @ by
                []
                [
                    anyNanoseconds
                    |> Gen.filter (fun nanoseconds -> nanoseconds % 1000 <> 0)
                    |> bootTimes contradictory (Gen.choose64 (0L, latest))
                ]
        | MachineSetting.Mount ->
            [
                Gen.constant (by EmulatedFileSystemType.Apfs EmulatedFileSystemType.Tmpfs)
                |> refusedAs
                    (by contradictory unmodelled)
                    (EmulatedMount.defaultOf >> Some >> UnixBootImage.withMount)
                    string<EmulatedFileSystemType>
            ]
        | MachineSetting.ProtectedFiles ->
            by
                []
                [
                    protections
                    |> List.filter (fun protection -> protection <> ProtectedFiles.off)
                    |> Gen.elements
                    |> refusedAs notHere UnixBootImage.withProtectedFiles (sprintf "%A")
                ]
        | MachineSetting.PipeDevice ->
            [
                by (Gen.oneof [ Gen.constant -1L ; Gen.choose64 (Int64.MinValue, -1L) ]) (anything ())
                |> Gen.filter (fun device -> device <> 0L)
                |> refusedAs (by outOfRange notHere) (Some >> UnixBootImage.withPipeDevice) string<int64>
            ]
        | MachineSetting.SoMaxConn ->
            [
                below 1
                |> refusedAs unmodelled (Some >> UnixBootImage.withSoMaxConn) string<int>
            ]
        | MachineSetting.InotifyLimits ->
            let limit
                (sysctl : string)
                (limits : int -> int * int * int)
                (kind : RefusalKind)
                (values : Gen<int>)
                : Gen<Wrong>
                =
                values
                |> refusedAs
                    kind
                    (limits >> inotifyLimits >> UnixBootImage.withInotifyLimits)
                    (fun value -> by $"%s{sysctl} %d{value} is" "inotify")

            by
                [
                    below 1 |> limit "max_user_instances" (fun value -> value, 1, 1) unmodelled
                    below 1 |> limit "max_user_watches" (fun value -> 1, value, 1) unmodelled
                    below 1 |> limit "max_queued_events" (fun value -> 1, 1, value) unmodelled
                    above InotifyLimits.largestQueuedEvents
                    |> limit "max_queued_events" (fun value -> 1, 1, value) unmodelled
                ]
                [ Gen.constant 1 |> limit "" (fun value -> value, 1, 1) notHere ]
        | MachineSetting.TcpSendSpace ->
            let sizes (kind : RefusalKind) : Gen<int> -> Gen<Wrong> =
                refusedAs kind (Some >> UnixBootImage.withTcpSendSpace) string<int>

            by [ sizes notHere (anything ()) ] [ sizes unmodelled (below 49152) ; sizes outOfRange (above 8388608) ]
        | MachineSetting.TcpReceiveSpace ->
            let sizes (kind : RefusalKind) : Gen<int> -> Gen<Wrong> =
                refusedAs kind (Some >> UnixBootImage.withTcpReceiveSpace) string<int>

            by
                [ sizes outOfRange (below 1) ]
                [
                    // Below the route's receive pipe, above fifteen segments,
                    // and a whole number of an IPv4 or an IPv6 segment.
                    sizes unmodelled (below 49152)
                    sizes unmodelled (above 244680)
                    sizes unmodelled (Gen.elements [ 4 * 16332 ; 9 * 16332 ; 9 * 16312 ; 15 * 16312 ])
                ]
        | MachineSetting.UdpReceiveSpace ->
            [ below (by 212992 786896) ; above (by (Int32.MaxValue / 2) 1048576) ]
            |> List.map (refusedAs unmodelled (Some >> UnixBootImage.withUdpReceiveSpace) string<int>)
        | MachineSetting.TcpSendSpaceMax ->
            [
                by (below 1) (anything ())
                |> refusedAs (by outOfRange notHere) (Some >> UnixBootImage.withTcpSendSpaceMax) string<int>
            ]
        | MachineSetting.EntropySeed
        | MachineSetting.LocalIpv4Addresses
        | MachineSetting.Ipv6OnlyByDefault -> []

    let private allSettings : MachineSetting list = everyCase<MachineSetting> ()

    /// Each way of being wrong on each platform that `refused` lists, as a case
    /// of its own, so that every one of them is reached.
    let private wrongCases : TestCaseData list =
        [
            for setting in allSettings do
                for platform in Machines.platforms do
                    for index in 0 .. List.length (refused platform setting) - 1 do
                        let flavour = SimulatedUnixPlatform.flavour platform

                        TestCaseData(platform, setting, index).SetName
                            $"boot refuses a wrong %O{setting} on %O{flavour}, naming it (%d{index})"
        ]

    /// Some of `platform`'s settings, in some order, each set to a value it
    /// admits.
    let private validCalls (platform : SimulatedUnixPlatform) : Gen<Valid list> =
        gen {
            let! settings = allSettings |> List.choose (admitted platform) |> Gen.subListOf
            let! calls = Gen.sequenceToList settings
            let! shuffled = Gen.shuffle calls
            return List.ofArray shuffled
        }

    let private apply (platform : SimulatedUnixPlatform) (calls : Valid list) : UnixBootImage =
        (UnixSystem.initial platform, calls)
        ||> List.fold (fun image (setter, _) -> setter image)

    /// `image` booted, holding what each of `calls` set, and nothing in it that
    /// the library calls a defect.
    let private boots (image : UnixBootImage) (calls : Valid list) : unit =
        match UnixBootImage.tryBoot<int, string, unit> (Machines.defaultLaunch ()) image with
        | Error refusal -> failwith $"refused, %s{BootRefusal.describe refusal}: %A{image}"
        | Ok system ->
            if not (calls |> List.forall (fun (_, held) -> held system)) then
                failwith $"the booted machine does not hold every setting of %A{image}"

            UnixSystem.checkInvariants system |> shouldEqual []

    [<Test>]
    let ``every setter sets the setting of its name`` () : unit =
        let setters =
            typeof<UnixBootImage>.Assembly.GetExportedTypes ()
            |> Array.filter (fun t -> LibraryNames.dottedName t = "UnixBootImage")
            |> Array.collect (fun t -> t.GetMethods (BindingFlags.Public ||| BindingFlags.Static))
            |> Array.map (fun m -> m.Name)
            |> Array.filter (fun name -> name.StartsWith ("with", StringComparison.Ordinal))

        allSettings
        |> List.map (fun setting -> $"with%O{setting}")
        |> Set.ofList
        |> shouldEqual (Set.ofArray setters)

    [<TestCaseSource(nameof allSettings)>]
    let ``a machine boots with any value of a setting that its platform admits, and holds it``
        (setting : MachineSetting)
        : unit
        =
        for platform in Machines.platforms do
            match admitted platform setting with
            | None -> ()
            | Some calls ->
                Check.One (
                    config,
                    Prop.forAll (Arb.fromGen calls) (fun call -> boots (apply platform [ call ]) [ call ])
                )

    [<Test>]
    let ``a machine boots with every setting its platform admits, set in any order`` () : unit =
        for platform in Machines.platforms do
            let property (calls : Valid list) : unit =
                let image = apply platform calls
                apply platform (List.rev calls) |> shouldEqual image
                boots image calls

            Check.One (config, Prop.forAll (Arb.fromGen (validCalls platform)) property)

    [<TestCaseSource(nameof wrongCases)>]
    let ``boot refuses the one wrong setting, naming it`` (platform : SimulatedUnixPlatform, setting, index) : unit =
        let property (calls : Valid list, (breakIt, kind, shown) : Wrong) : unit =
            let image = apply platform calls |> breakIt

            match UnixBootImage.tryBoot<int, string, unit> (Machines.defaultLaunch ()) image with
            | Ok _ -> failwith $"booted %A{image}"
            | Error refusal ->

            BootRefusal.setting refusal |> shouldEqual (BootSetting.Machine setting)
            BootRefusal.kind refusal |> shouldEqual kind
            BootRefusal.describe refusal |> shouldContainText shown

            // And raised, for a client that calls `boot`.
            let expected =
                Refusal.exceptionOf "UnixBootImage.boot" kind (BootRefusal.describe refusal)

            let raised =
                Assert.Catch (fun () -> UnixBootImage.boot (Machines.defaultLaunch ()) image |> ignore<System>)

            raised.GetType () |> shouldEqual (expected.GetType ())
            raised.Message |> shouldEqual expected.Message

        let wrongs = refused platform setting |> List.item index
        Check.One (config, Prop.forAll (Arb.fromGen (Gen.zip (validCalls platform) wrongs)) property)

    /// The settings that machines of one flavour alone have: asking for any on
    /// the other is one and the same refusal.
    [<Test>]
    let ``a setting that a platform does not have is refused as not supported there`` () : unit =
        let missingFrom (platform : SimulatedUnixPlatform) : MachineSetting list =
            allSettings
            |> List.filter (fun setting ->
                refused platform setting
                |> List.exists (fun wrongs ->
                    let _, kind, _ = wrongs |> Gen.sample 1 |> Array.exactlyOne
                    kind = RefusalKind.NotOnPlatform
                )
            )

        missingFrom SimulatedUnixPlatform.linuxX64
        |> shouldEqual
            [
                MachineSetting.LeaderThreadId
                MachineSetting.MacOsProductVersion
                MachineSetting.TcpSendSpace
            ]

        missingFrom SimulatedUnixPlatform.macOsArm64
        |> shouldEqual
            [
                MachineSetting.UserAddressLimit
                MachineSetting.UnprivilegedPortStart
                MachineSetting.ProtectedFiles
                MachineSetting.PipeDevice
                MachineSetting.InotifyLimits
                MachineSetting.TcpSendSpaceMax
            ]

    /// Linux keeps a machine's ephemeral range at or above its unprivileged port
    /// start, whichever of the two the client set. The setting refused is one
    /// that it did set, so that it has a knob to name.
    [<Test>]
    let ``a range and a start that conflict are refused as a setting the client set`` () : unit =
        let refusal (set : UnixBootImage -> UnixBootImage) : (MachineSetting * RefusalKind) option =
            UnixSystem.initial SimulatedUnixPlatform.linuxX64 |> set |> Configured.refusal

        let range (low : uint16) : UnixBootImage -> UnixBootImage =
            UnixBootImage.withEphemeralPortRange (low, 65535us)

        let start : uint16 -> UnixBootImage -> UnixBootImage =
            UnixBootImage.withUnprivilegedPortStart

        // The other's default: a start of 1024, and a range from 32768.
        refusal (range 1024us) |> shouldEqual None
        refusal (start 32768us) |> shouldEqual None

        refusal (range 1023us)
        |> shouldEqual (Some (MachineSetting.EphemeralPortRange, contradictory))

        refusal (start 32769us)
        |> shouldEqual (Some (MachineSetting.UnprivilegedPortStart, contradictory))

        refusal (start 2000us >> range 1999us)
        |> shouldEqual (Some (MachineSetting.EphemeralPortRange, contradictory))

    /// Where both the machine and the launch are wrong, there is no machine to
    /// launch on.
    [<Test>]
    let ``a wrong machine is refused before its launch is looked at`` () : unit =
        let launch = ProcessLaunch.create UnixSystem.pipedStandardStreams 0 (CpuId 7)

        let refusedSetting (image : UnixBootImage) : BootSetting =
            match UnixBootImage.tryBoot<int, string, unit> launch image with
            | Ok _ -> failwith "booted a leader on a processor the machine does not have"
            | Error refusal -> BootRefusal.setting refusal

        let image = UnixSystem.initial SimulatedUnixPlatform.linuxX64

        refusedSetting image |> shouldEqual (BootSetting.Launch LaunchSetting.LeaderCpu)

        refusedSetting (UnixBootImage.withSoMaxConn (Some 0) image)
        |> shouldEqual (BootSetting.Machine MachineSetting.SoMaxConn)
