namespace WoofWare.PosixKernel.Test

open System
open System.Globalization
open System.IO
open System.Reflection
open FsCheck
open FsCheck.FSharp
open FsUnitTyped
open NUnit.Framework
open WoofWare.PosixKernel

/// The layouts a platform states: the parts of a `dev_t`, `struct sockaddr_un`, the room a control
/// message takes and the clock tick of `times(2)`. The rows `docs/probes/layouts` measured, replayed.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestLayouts =

    let private platforms : (string * SimulatedUnixPlatform) list =
        [
            "linux", SimulatedUnixPlatform.linuxX64
            "linux", SimulatedUnixPlatform.linuxArm64
            "darwin", SimulatedUnixPlatform.macOsArm64
        ]

    /// The fields after the tag of each row tagged `tag`.
    let private rows (tag : string) (label : string) : string list list =
        use stream =
            Assembly.GetExecutingAssembly().GetManifestResourceStream $"WoofWare.PosixKernel.Test.layouts.%s{label}.txt"

        use reader = new StreamReader (stream)

        reader.ReadToEnd().Split ('\n', StringSplitOptions.RemoveEmptyEntries)
        |> Array.toList
        |> List.map (fun line -> line.Split ' ' |> Array.toList)
        |> List.choose (fun fields -> if fields.Head = tag then Some fields.Tail else None)

    let private only (rows : string list list) : string list =
        match rows with
        | [ row ] -> row
        | rows -> failwith $"expected one row, and there are %d{rows.Length}"

    /// A `dev_t` as the probe prints one: Darwin's is signed, and widened to 64 bits.
    let private hexadecimal (text : string) : int64 =
        int64 (UInt64.Parse (text, NumberStyles.HexNumber, CultureInfo.InvariantCulture))

    [<Test>]
    let ``struct sockaddr_un is laid out as measured`` () : unit =
        for label, platform in platforms do
            [
                SimulatedUnixPlatform.unixSocketAddressSize platform
                SimulatedUnixPlatform.unixSocketPathOffset
                SimulatedUnixPlatform.unixSocketPathSize platform
            ]
            |> shouldEqual (only (rows "U" label) |> List.map int)

    [<Test>]
    let ``a control message takes the room measured`` () : unit =
        for label, platform in platforms do
            let measured = (only (rows "C" label)).Tail |> List.map int64
            measured.Length |> shouldEqual 25

            List.init 25 (SimulatedUnixPlatform.controlMessageSpace platform)
            |> shouldEqual measured

            let expected =
                [
                    "in_pktinfo", SimulatedUnixPlatform.internetPacketInformationSize
                    "in6_pktinfo", SimulatedUnixPlatform.internetV6PacketInformationSize
                ]
                |> List.map (fun (name, size) ->
                    [
                        name
                        string<int> size
                        string<int64> (SimulatedUnixPlatform.controlMessageSpace platform size)
                    ]
                )

            rows "P" label |> shouldEqual expected

    [<Test>]
    let ``a control message with less than no data is refused`` () : unit =
        for _, platform in platforms do
            Assert.Throws<ArgumentOutOfRangeException> (fun () ->
                SimulatedUnixPlatform.controlMessageSpace platform -1 |> ignore<int64>
            )
            |> ignore<ArgumentOutOfRangeException>

    [<Test>]
    let ``times counts in the ticks measured`` () : unit =
        for label, _ in platforms do
            only (rows "K" label)
            |> shouldEqual [ string<int> SimulatedUnixPlatform.clockTicksPerSecond ]

    [<Test>]
    let ``makedev answers as measured`` () : unit =
        for label, platform in platforms do
            let measured = rows "M" label
            measured.Length |> shouldEqual 389

            for row in measured do
                match row with
                | [ major ; minor ; device ] ->
                    let number = DeviceNumber (uint32 major, uint32 minor)

                    (number, SimulatedUnixPlatform.makedev platform number)
                    |> shouldEqual (number, hexadecimal device)
                | row -> failwith $"unexpected row: %A{row}"

    [<Test>]
    let ``major and minor answer as measured`` () : unit =
        for label, platform in platforms do
            let measured = rows "D" label
            measured.Length |> shouldEqual 329

            for row in measured do
                match row with
                | [ device ; major ; minor ] ->
                    (device, SimulatedUnixPlatform.deviceNumber platform (hexadecimal device))
                    |> shouldEqual (device, DeviceNumber (uint32 major, uint32 minor))
                | row -> failwith $"unexpected row: %A{row}"

    /// Every `dev_t` is some device's: taking it apart and putting it back changes nothing.
    [<Test>]
    let ``makedev undoes major and minor`` () : unit =
        let property (device : uint64) : bool =
            let linux = int64 device
            let darwin = int64 (int32 device)

            [
                SimulatedUnixPlatform.linuxX64, linux
                SimulatedUnixPlatform.macOsArm64, darwin
            ]
            |> List.forall (fun (platform, device) ->
                SimulatedUnixPlatform.deviceNumber platform device
                |> SimulatedUnixPlatform.makedev platform = device
            )

        Check.One (Config.QuickThrowOnFailure, Prop.forAll (ArbMap.defaults |> ArbMap.arbitrary<uint64>) property)
