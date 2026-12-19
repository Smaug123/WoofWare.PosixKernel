namespace WoofWare.PosixKernel.Test

open System
open FsCheck
open FsCheck.FSharp
open FsUnitTyped
open NUnit.Framework
open WoofWare.PosixKernel

/// The facts that follow from a platform's architecture and page size, checked
/// against the values measured on real kernels, and the rule that no machine can
/// mix one architecture's facts with another's.
///
/// Every expected value here is a literal from
/// docs/plans/2026-08-23-posix-kernel-extraction/architecture-facts-linux.c and
/// architecture-facts-darwin.c, never a call to the derivation under test.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestArchitectureFacts =

    let private config : Config = Config.QuickThrowOnFailure.WithMaxTest 1000

    let private flavours : SimulatedUnixFlavour list =
        [ SimulatedUnixFlavour.Linux ; SimulatedUnixFlavour.Darwin ]

    let private architectures : SimulatedUnixArchitecture list =
        [ SimulatedUnixArchitecture.X64 ; SimulatedUnixArchitecture.Arm64 ]

    let private pageSizes : SimulatedPageSize list =
        [
            SimulatedPageSize.FourKiB
            SimulatedPageSize.SixteenKiB
            SimulatedPageSize.SixtyFourKiB
        ]

    /// The kernels that have been measured, with the page size in bytes and
    /// `getrandom`'s per-call cap (`None` where the flavour has no `getrandom`).
    let private measuredKernels
        : ((SimulatedUnixFlavour * SimulatedUnixArchitecture * SimulatedPageSize) * int * uint64 option) list =
        [
            (SimulatedUnixFlavour.Linux, SimulatedUnixArchitecture.X64, SimulatedPageSize.FourKiB),
            4096,
            Some 0x7FFF_F000UL
            (SimulatedUnixFlavour.Linux, SimulatedUnixArchitecture.Arm64, SimulatedPageSize.FourKiB),
            4096,
            Some 0x7FFF_F000UL
            (SimulatedUnixFlavour.Darwin, SimulatedUnixArchitecture.Arm64, SimulatedPageSize.SixteenKiB), 16384, None
        ]

    /// `sizeof(struct epoll_event)` and the largest `maxevents` that is not
    /// EINVAL, per architecture.
    let private measuredEpoll : (SimulatedUnixArchitecture * int * int) list =
        [
            SimulatedUnixArchitecture.X64, 12, 178_956_970
            SimulatedUnixArchitecture.Arm64, 16, 134_217_727
        ]

    /// Every `TASK_SIZE_MAX` observed, with the architecture it was observed on.
    let private observedLimits : (uint64 * SimulatedUnixArchitecture) list =
        [
            0x0000_7FFF_FFFF_F000UL, SimulatedUnixArchitecture.X64
            0x00FF_FFFF_FFFF_F000UL, SimulatedUnixArchitecture.X64
            0x0001_0000_0000_0000UL, SimulatedUnixArchitecture.Arm64
        ]

    /// Each preset, and the buffer check a fresh machine on it applies.
    let private presetChecks : (SimulatedUnixPlatform * UserBufferCheck) list =
        [
            SimulatedUnixPlatform.linuxX64, UserBufferCheck.BeforeOperation 0x0000_7FFF_FFFF_F000UL
            SimulatedUnixPlatform.linuxArm64, UserBufferCheck.BeforeOperation 0x0001_0000_0000_0000UL
            SimulatedUnixPlatform.macOsArm64, UserBufferCheck.AtCopyTime
        ]

    let private isMeasured
        (flavour : SimulatedUnixFlavour)
        (architecture : SimulatedUnixArchitecture)
        (pageSize : SimulatedPageSize)
        : bool
        =
        measuredKernels
        |> List.exists (fun (kernel, _, _) -> kernel = (flavour, architecture, pageSize))

    /// Releases a `uname` could report, plus a few it could not, so that the two
    /// ways `create` can refuse meet each other.
    let private releaseGen : Gen<string> =
        Gen.oneof
            [
                Gen.elements [ "6.17.0-1022-azure" ; "6.18.5" ; "27.0.0" ; "x" ]
                Gen.elements [ "" ; "6.8.0-é" ; String.replicate 256 "a" ]
                (ArbMap.defaults |> ArbMap.generate<string>)
                |> Gen.map (fun s -> if isNull s then "" else s)
            ]

    /// A kernel of `flavour`. Every version is one `create` admits, so the
    /// version is generated freely.
    let private kernelGen (flavour : SimulatedUnixFlavour) : Gen<SimulatedUnixKernel> =
        match flavour with
        | SimulatedUnixFlavour.Darwin ->
            gen {
                let! major = ArbMap.defaults |> ArbMap.generate<uint32>
                let! minor = ArbMap.defaults |> ArbMap.generate<uint32>
                let! revision = ArbMap.defaults |> ArbMap.generate<uint32>

                return
                    SimulatedUnixKernel.Darwin
                        {
                            VersionMajor = major
                            VersionMinor = minor
                            VersionRevision = revision
                        }
            }
        | SimulatedUnixFlavour.Linux ->
            gen {
                let! major = ArbMap.defaults |> ArbMap.generate<uint32>
                let! minor = ArbMap.defaults |> ArbMap.generate<uint32>
                let! patch = ArbMap.defaults |> ArbMap.generate<uint32>

                let! charge = Gen.elements [ LinuxDatagramCharge.SmallBuffer832 ; LinuxDatagramCharge.SmallBuffer960 ]

                let! fileGoes =
                    Gen.elements [ LinuxFileGoesForInotify.WithAnyName ; LinuxFileGoesForInotify.WithLastName ]

                let build =
                    {
                        DatagramCharge = charge
                        FileGoesForInotify = fileGoes
                    }

                return
                    SimulatedUnixKernel.Linux (
                        {
                            Major = major
                            Minor = minor
                            Patch = patch
                        },
                        build
                    )
            }

    /// The kernel of `flavour` the admission tables are asked about.
    let private kernelOf (flavour : SimulatedUnixFlavour) : SimulatedUnixKernel =
        match flavour with
        | SimulatedUnixFlavour.Darwin ->
            SimulatedUnixKernel.Darwin
                {
                    VersionMajor = 27u
                    VersionMinor = 0u
                    VersionRevision = 0u
                }
        | SimulatedUnixFlavour.Linux ->
            SimulatedUnixKernel.Linux (
                {
                    Major = 6u
                    Minor = 18u
                    Patch = 5u
                },
                {
                    DatagramCharge = LinuxDatagramCharge.SmallBuffer832
                    FileGoesForInotify = LinuxFileGoesForInotify.WithAnyName
                }
            )

    let private combinationGen : Gen<SimulatedUnixKernel * SimulatedUnixArchitecture * SimulatedPageSize * string> =
        gen {
            let! flavour = Gen.elements flavours
            let! kernel = kernelGen flavour
            let! architecture = Gen.elements architectures
            let! pageSize = Gen.elements pageSizes
            let! release = releaseGen
            return kernel, architecture, pageSize, release
        }

    let private releaseIsValid (release : string) : bool =
        not (String.IsNullOrEmpty release)
        && release.Length <= 255
        && release |> Seq.forall (fun c -> c >= ' ' && c <= '~')

    /// Every platform `create` admits, with each release a preset uses.
    let private admittedPlatforms : SimulatedUnixPlatform list =
        [
            for flavour in flavours do
                for architecture in architectures do
                    for pageSize in pageSizes do
                        match SimulatedUnixPlatform.create (kernelOf flavour) architecture pageSize "6.18.5" with
                        | Ok platform -> yield platform
                        | Error _ -> ()
        ]

    [<Test>]
    let ``every measured kernel is admitted, and nothing else is`` () : unit =
        admittedPlatforms |> List.length |> shouldEqual (List.length measuredKernels)

        let property (kernel, architecture, pageSize, release) : unit =
            let flavour = SimulatedUnixKernel.flavour kernel

            match SimulatedUnixPlatform.create kernel architecture pageSize release with
            | Ok platform ->
                releaseIsValid release |> shouldEqual true
                isMeasured flavour architecture pageSize |> shouldEqual true
                SimulatedUnixPlatform.kernel platform |> shouldEqual kernel
                SimulatedUnixPlatform.flavour platform |> shouldEqual flavour
                SimulatedUnixPlatform.architecture platform |> shouldEqual architecture
                SimulatedUnixPlatform.pageSize platform |> shouldEqual pageSize
                SimulatedUnixPlatform.unixRelease platform |> shouldEqual release
            | Error (SimulatedUnixPlatformError.Release _) -> releaseIsValid release |> shouldEqual false
            | Error (SimulatedUnixPlatformError.UnmeasuredKernel (f, a, p)) ->
                // The release is judged first, so this refusal is about the
                // combination alone.
                releaseIsValid release |> shouldEqual true
                (f, a, p) |> shouldEqual (flavour, architecture, pageSize)
                isMeasured flavour architecture pageSize |> shouldEqual false

        Check.One (config, Prop.forAll (Arb.fromGen combinationGen) property)

    /// A recorded host corpus names the platform in a `#` header line, so the
    /// description must not break that line.
    [<Test>]
    let ``every admitted platform describes itself in one printable line`` () : unit =
        let property (kernel, architecture, pageSize, release) : unit =
            match SimulatedUnixPlatform.create kernel architecture pageSize release with
            | Ok platform ->
                let description = platform.ToString ()
                description |> Seq.forall (fun c -> c >= ' ' && c <= '~') |> shouldEqual true
            | Error _ -> ()

        Check.One (config, Prop.forAll (Arb.fromGen combinationGen) property)

    [<Test>]
    let ``each preset is a measured kernel`` () : unit =
        let describe (platform : SimulatedUnixPlatform) =
            SimulatedUnixPlatform.flavour platform,
            SimulatedUnixPlatform.architecture platform,
            SimulatedUnixPlatform.pageSize platform

        describe SimulatedUnixPlatform.linuxX64
        |> shouldEqual (SimulatedUnixFlavour.Linux, SimulatedUnixArchitecture.X64, SimulatedPageSize.FourKiB)

        describe SimulatedUnixPlatform.linuxArm64
        |> shouldEqual (SimulatedUnixFlavour.Linux, SimulatedUnixArchitecture.Arm64, SimulatedPageSize.FourKiB)

        describe SimulatedUnixPlatform.macOsArm64
        |> shouldEqual (SimulatedUnixFlavour.Darwin, SimulatedUnixArchitecture.Arm64, SimulatedPageSize.SixteenKiB)

    [<Test>]
    let ``each preset runs the kernel version its release names`` () : unit =
        let versionOf (platform : SimulatedUnixPlatform) : SimulatedUnixKernel = SimulatedUnixPlatform.kernel platform

        versionOf SimulatedUnixPlatform.linuxX64
        |> shouldEqual (
            SimulatedUnixKernel.Linux (
                {
                    Major = 6u
                    Minor = 17u
                    Patch = 0u
                },
                {
                    DatagramCharge = LinuxDatagramCharge.SmallBuffer960
                    FileGoesForInotify = LinuxFileGoesForInotify.WithAnyName
                }
            )
        )

        versionOf SimulatedUnixPlatform.linuxArm64
        |> shouldEqual (
            SimulatedUnixKernel.Linux (
                {
                    Major = 6u
                    Minor = 18u
                    Patch = 5u
                },
                {
                    DatagramCharge = LinuxDatagramCharge.SmallBuffer832
                    FileGoesForInotify = LinuxFileGoesForInotify.WithAnyName
                }
            )
        )

        versionOf SimulatedUnixPlatform.macOsArm64
        |> shouldEqual (
            SimulatedUnixKernel.Darwin
                {
                    VersionMajor = 27u
                    VersionMinor = 0u
                    VersionRevision = 0u
                }
        )

        // And the release each preset reports begins with that version, so the
        // preset describes one machine.
        for platform in
            [
                SimulatedUnixPlatform.linuxX64
                SimulatedUnixPlatform.linuxArm64
                SimulatedUnixPlatform.macOsArm64
            ] do
            let release = SimulatedUnixPlatform.unixRelease platform

            let parsed =
                match SimulatedUnixPlatform.kernel platform with
                | SimulatedUnixKernel.Linux (_, build) ->
                    LinuxRelease.version release
                    |> Option.map (fun version -> SimulatedUnixKernel.Linux (version, build))
                | SimulatedUnixKernel.Darwin _ -> DarwinRelease.version release |> Option.map SimulatedUnixKernel.Darwin

            parsed |> shouldEqual (Some (SimulatedUnixPlatform.kernel platform))

    [<Test>]
    let ``kernel versions are ordered by their components, most significant first`` () : unit =
        let linux (major, minor, patch) : LinuxKernelVersion =
            {
                Major = major
                Minor = minor
                Patch = patch
            }

        let darwin (major, minor, revision) : DarwinKernelVersion =
            {
                VersionMajor = major
                VersionMinor = minor
                VersionRevision = revision
            }

        // Small components, so that equal ones are common enough to exercise
        // the later fields.
        let part : Gen<uint32> =
            Gen.oneof
                [
                    Gen.choose (0, 3) |> Gen.map uint32
                    ArbMap.defaults |> ArbMap.generate<uint32>
                ]

        let triple : Gen<uint32 * uint32 * uint32> = Gen.zip3 part part part

        let property (a : uint32 * uint32 * uint32, b : uint32 * uint32 * uint32) : unit =
            compare (linux a) (linux b) |> sign |> shouldEqual (compare a b |> sign)
            compare (darwin a) (darwin b) |> sign |> shouldEqual (compare a b |> sign)

        Check.One (config, Prop.forAll (Arb.fromGen (Gen.zip triple triple)) property)

    [<Test>]
    let ``page sizes and getrandom's cap agree with the measured table`` () : unit =
        for (flavour, architecture, pageSize), pageBytes, maxTransfer in measuredKernels do
            let platform =
                SimulatedUnixPlatform.createOrFail "test" (kernelOf flavour) architecture pageSize "6.18.5"

            SimulatedPageSize.bytes (SimulatedUnixPlatform.pageSize platform)
            |> shouldEqual pageBytes

            match maxTransfer with
            | None -> ()
            | Some expected -> UnixEntropy.getRandomMaxTransfer platform |> shouldEqual expected

    [<Test>]
    let ``epoll's constants agree with the measured table`` () : unit =
        for architecture, size, cap in measuredEpoll do
            LinuxEpollLimits.eventSize architecture |> shouldEqual size
            LinuxEpollLimits.maxEvents architecture |> shouldEqual cap

            // The property the admission screen relies on: every count the cap
            // admits has a byte extent inside `int32`, and one more does not, so
            // the bound is tight rather than merely sufficient.
            int64 cap * int64 size <= int64 Int32.MaxValue |> shouldEqual true
            int64 (cap + 1) * int64 size > int64 Int32.MaxValue |> shouldEqual true

    [<Test>]
    let ``each observed limit belongs to the architecture it was observed on`` () : unit =
        let property (limit : uint64) : unit =
            let expected =
                observedLimits
                |> List.tryFind (fun (observed, _) -> observed = limit)
                |> Option.map snd

            ObservedUserAddressLimit.architectureOf limit |> shouldEqual expected

        let limitGen =
            Gen.oneof
                [
                    Gen.elements (observedLimits |> List.map fst)
                    Gen.elements (observedLimits |> List.collect (fun (l, _) -> [ l - 1UL ; l + 1UL ]))
                    ArbMap.defaults |> ArbMap.generate<uint64>
                ]

        Check.One (config, Prop.forAll (Arb.fromGen limitGen) property)

    /// A fresh machine applies its platform's own check, and a limit can be set
    /// only where the platform screens, and only to one its architecture has.
    [<Test>]
    let ``no machine mixes one architecture's address limit with another's`` () : unit =
        for platform, expected in presetChecks do
            let system =
                UnixSystem.initial<int, string, unit> platform
                |> Launched.boot UnixSystem.pipedStandardStreams 0 (CpuId 0)

            UnixMachineState.userBufferCheck (Kernel.machine system) |> shouldEqual expected
            UnixSystem.checkInvariants system |> shouldEqual []

        let limitGen =
            Gen.oneof
                [
                    Gen.elements (observedLimits |> List.map fst)
                    Gen.elements [ 0UL ; 1UL ; UInt64.MaxValue ]
                    ArbMap.defaults |> ArbMap.generate<uint64>
                ]

        let property (platform : SimulatedUnixPlatform, limit : uint64) : unit =
            let image = UnixSystem.initial<int, string, unit> platform

            let flavour = SimulatedUnixPlatform.flavour platform
            let architecture = SimulatedUnixPlatform.architecture platform

            // From the observation table rather than from `architectureOf`, so
            // that the oracle shares nothing with the setter.
            let observedOn =
                observedLimits
                |> List.tryFind (fun (observed, _) -> observed = limit)
                |> Option.map snd

            let expected : Result<unit, UserAddressLimitRefusal> =
                match flavour with
                | SimulatedUnixFlavour.Darwin -> Error (UserAddressLimitRefusal.NoUpFrontScreen flavour)
                | SimulatedUnixFlavour.Linux ->
                    if observedOn = Some architecture then
                        Ok ()
                    else
                        Error (UserAddressLimitRefusal.NotObservedOn (limit, architecture, observedOn))

            match UnixBootImage.tryWithUserAddressLimit limit image with
            | Ok image ->
                expected |> shouldEqual (Ok ())

                UnixMachineState.userBufferCheck (
                    Kernel.machine (image |> Launched.boot UnixSystem.pipedStandardStreams 0 (CpuId 0))
                )
                |> shouldEqual (UserBufferCheck.BeforeOperation limit)
            | Error refusal -> Error refusal |> shouldEqual expected

        let gen = Gen.zip (Gen.elements (presetChecks |> List.map fst)) limitGen

        Check.One (config, Prop.forAll (Arb.fromGen gen) property)

    /// A record update is the one way past `withUserAddressLimit`, and
    /// `checkInvariants` is what catches it.
    [<Test>]
    let ``a check its platform cannot have is a defect`` () : unit =
        let checkGen : Gen<UserBufferCheck> =
            Gen.oneof
                [
                    Gen.constant UserBufferCheck.AtCopyTime
                    Gen.elements (observedLimits |> List.map (fst >> UserBufferCheck.BeforeOperation))
                    ArbMap.defaults
                    |> ArbMap.generate<uint64>
                    |> Gen.map UserBufferCheck.BeforeOperation
                ]

        let property (platform : SimulatedUnixPlatform, check : UserBufferCheck) : unit =
            let system =
                UnixSystem.initial<int, string, unit> platform
                |> Launched.boot UnixSystem.pipedStandardStreams 0 (CpuId 0)

            let forged =
                Kernel.mapMachine
                    (fun machine ->
                        { machine with
                            UserBufferCheck = check
                        }
                    )
                    system

            let sound =
                match SimulatedUnixPlatform.flavour platform, check with
                | SimulatedUnixFlavour.Darwin, UserBufferCheck.AtCopyTime -> true
                | SimulatedUnixFlavour.Linux, UserBufferCheck.BeforeOperation limit ->
                    observedLimits
                    |> List.contains (limit, SimulatedUnixPlatform.architecture platform)
                | _ -> false

            UnixSystem.checkInvariants forged
            |> shouldEqual (
                if sound then
                    []
                else
                    [ UnixSystemDefect.UserBufferCheckNotOfPlatform (platform, check) ]
            )

        let gen = Gen.zip (Gen.elements (presetChecks |> List.map fst)) checkGen

        Check.One (config, Prop.forAll (Arb.fromGen gen) property)
