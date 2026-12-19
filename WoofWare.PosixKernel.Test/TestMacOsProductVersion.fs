namespace WoofWare.PosixKernel.Test

open System
open System.IO
open System.Reflection
open System.Text.RegularExpressions
open FsCheck
open FsCheck.FSharp
open FsUnitTyped
open NUnit.Framework
open WoofWare.PosixKernel

/// The macOS product version a machine reports: its default on each kernel,
/// what `UnixBootImage.withMacOsProductVersion` admits, and the facts of
/// `docs/probes/macos-product-version` that make it machine configuration.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestMacOsProductVersion =
    let private config : Config = Config.QuickThrowOnFailure.WithMaxTest 200

    /// A Darwin platform on a kernel no macOS release is known to pair with.
    let private darwin26 : SimulatedUnixPlatform =
        SimulatedUnixPlatform.createOrFail
            "TestMacOsProductVersion"
            (SimulatedUnixKernel.Darwin
                {
                    VersionMajor = 26u
                    VersionMinor = 0u
                    VersionRevision = 0u
                })
            SimulatedUnixArchitecture.Arm64
            SimulatedPageSize.SixteenKiB
            "26.0.0"

    let private boot (image : UnixBootImage<int, string, unit>) : UnixSystem<int, string, unit> =
        Launched.boot UnixSystem.pipedStandardStreams 0 (CpuId 0) image

    let private versionOf (major : uint32, minor : uint32, patch : uint32) : MacOsProductVersion =
        {
            MajorVersion = major
            MinorVersion = minor
            PatchVersion = patch
        }

    [<Test>]
    let ``a machine nobody configures reports its kernel's default`` () : unit =
        UnixSystem.initial SimulatedUnixPlatform.macOsArm64
        |> boot
        |> UnixSystem.macOsProductVersion
        |> shouldEqual (Some (versionOf (27u, 0u, 0u)))

        for platform in [ SimulatedUnixPlatform.linuxX64 ; SimulatedUnixPlatform.linuxArm64 ] do
            UnixSystem.initial platform
            |> boot
            |> UnixSystem.macOsProductVersion
            |> shouldEqual None

        let unconfigured = UnixSystem.initial darwin26 |> boot

        unconfigured
        |> UnixSystem.tryMacOsProductVersion
        |> shouldEqual (
            Error (
                MacOsProductVersionReadRefusal.Unconfigured
                    {
                        VersionMajor = 26u
                        VersionMinor = 0u
                        VersionRevision = 0u
                    }
            )
        )

        Assert.Throws<UnmodelledException> (fun () ->
            UnixSystem.macOsProductVersion unconfigured
            |> ignore<MacOsProductVersion option>
        )
        |> ignore<UnmodelledException>

    [<Test>]
    let ``a Darwin machine reports the product version it was given`` () : unit =
        let property (version : uint32 * uint32 * uint32) : unit =
            let version = versionOf version

            for platform in [ SimulatedUnixPlatform.macOsArm64 ; darwin26 ] do
                UnixSystem.initial platform
                |> UnixBootImage.withMacOsProductVersion version
                |> boot
                |> UnixSystem.macOsProductVersion
                |> shouldEqual (Some version)

        Check.One (config, property)

    [<Test>]
    let ``a Linux machine refuses a product version as contradictory`` () : unit =
        for platform in [ SimulatedUnixPlatform.linuxX64 ; SimulatedUnixPlatform.linuxArm64 ] do
            let version = versionOf (27u, 2u, 1u)

            UnixSystem.initial platform
            |> UnixBootImage.tryWithMacOsProductVersion version
            |> Result.map ignore<UnixBootImage<int, string, unit>>
            |> shouldEqual (Error (MacOsProductVersionRefusal.OnLinux version))

            Assert.Throws<ArgumentException> (fun () ->
                UnixSystem.initial platform
                |> UnixBootImage.withMacOsProductVersion version
                |> ignore<UnixBootImage<int, string, unit>>
            )
            |> ignore<ArgumentException>

    [<Test>]
    let ``a product version on a Linux machine is a defect`` () : unit =
        let version = versionOf (27u, 0u, 0u)

        for platform in [ SimulatedUnixPlatform.linuxX64 ; SimulatedUnixPlatform.linuxArm64 ] do
            UnixSystem.initial platform
            |> boot
            |> Kernel.mapMachine (fun machine ->
                { machine with
                    MacOsProductVersion = Some version
                }
            )
            |> UnixSystem.checkInvariants
            |> shouldEqual [ UnixSystemDefect.MacOsProductVersionOnLinux version ]

    let private recorded (name : string) : string list =
        match Assembly.GetExecutingAssembly().GetManifestResourceStream name with
        | null -> failwith $"no embedded resource %s{name}"
        | stream ->
            use reader = new StreamReader (stream)

            reader.ReadToEnd().Split ('\n')
            |> Array.filter (fun line -> line <> "")
            |> List.ofArray

    let private field (lines : string list) (name : string) : string =
        match
            lines
            |> List.choose (fun line ->
                let m = Regex.Match (line, "^" + Regex.Escape name + ": (.*)$") in
                if m.Success then Some m.Groups.[1].Value else None
            )
        with
        | [ value ] -> value
        | found -> failwith $"expected one %s{name} row, found %A{found}"

    [<Test>]
    let ``a null product version is refused naming the parameter`` () : unit =
        for platform in [ SimulatedUnixPlatform.macOsArm64 ; SimulatedUnixPlatform.linuxX64 ] do
            let image : UnixBootImage<int, string, unit> = UnixSystem.initial platform

            image
            |> UnixBootImage.tryWithMacOsProductVersion Unchecked.defaultof<MacOsProductVersion>
            |> Result.map ignore<UnixBootImage<int, string, unit>>
            |> shouldEqual (Error MacOsProductVersionRefusal.Null)

            let raised =
                Assert.Throws<ArgumentNullException> (fun () ->
                    image
                    |> UnixBootImage.withMacOsProductVersion Unchecked.defaultof<MacOsProductVersion>
                    |> ignore<UnixBootImage<int, string, unit>>
                )

            raised.ParamName |> shouldEqual "version"

    /// The pairing the probe measured, a release that `uname -r` does not
    /// reveal, configured on a machine running the measured kernel: the machine
    /// reports what Foundation reported there, and the measured Linux machine,
    /// which has no product version, reports none.
    [<Test>]
    let ``the probe's machines report what the probe measured`` () : unit =
        let darwin = recorded "WoofWare.PosixKernel.Test.macos-product-version.darwin.txt"
        let release = field darwin "kern.osrelease"
        let foundation = field darwin "after Foundation: operatingSystemVersion"

        let parts (text : string) : uint32 list =
            text.Split '.' |> Array.map UInt32.Parse |> List.ofArray

        let platform =
            match parts release with
            | [ major ; minor ; revision ] ->
                SimulatedUnixPlatform.createOrFail
                    "TestMacOsProductVersion"
                    (SimulatedUnixKernel.Darwin
                        {
                            VersionMajor = major
                            VersionMinor = minor
                            VersionRevision = revision
                        })
                    SimulatedUnixArchitecture.Arm64
                    SimulatedPageSize.SixteenKiB
                    release
            | _ -> failwith $"unrecognised release %s{release}"

        let version =
            match parts (field darwin "kern.osproductversion") with
            | [ major ; minor ; patch ] -> versionOf (major, minor, patch)
            | found -> failwith $"unrecognised product version %A{found}"

        UnixSystem.initial platform
        |> UnixBootImage.withMacOsProductVersion version
        |> boot
        |> UnixSystem.macOsProductVersion
        |> Option.map string
        |> shouldEqual (Some foundation)

        let linux = recorded "WoofWare.PosixKernel.Test.macos-product-version.linux.txt"
        field linux "/proc/sys/kernel entries listed" |> shouldEqual "some"

        field linux "/proc/sys/kernel entries naming a product version"
        |> shouldEqual "0"

        UnixSystem.initial SimulatedUnixPlatform.linuxArm64
        |> boot
        |> UnixSystem.macOsProductVersion
        |> shouldEqual None

    /// The measured Darwin machine reports one product version through both
    /// `kern.osproductversion` and Foundation, and it is not the kernel's
    /// release, so two machines on one kernel can report different ones; Linux
    /// has none.
    [<Test>]
    let ``the probe measured a product version apart from the kernel release, and none on Linux`` () : unit =
        let darwin = recorded "WoofWare.PosixKernel.Test.macos-product-version.darwin.txt"
        let product = field darwin "kern.osproductversion"
        product |> shouldEqual "27.2.1"
        field darwin "after Foundation: operatingSystemVersion" |> shouldEqual product
        field darwin "kern.osrelease" |> shouldNotEqual product

        let linux = recorded "WoofWare.PosixKernel.Test.macos-product-version.linux.txt"

        field linux "/proc/sys/kernel entries naming a product version"
        |> shouldEqual "0"
