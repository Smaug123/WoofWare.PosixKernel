namespace WoofWare.PosixKernel.Test

open System
open System.Collections.Immutable
open FsCheck
open FsCheck.FSharp
open FsUnitTyped
open NUnit.Framework
open WoofWare.PosixKernel

/// `CopyOutBytes` held to the bytes each of its sources describes, built
/// eagerly by the source's own module.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestCopyOutBytes =

    let private config : Config = Config.QuickThrowOnFailure.WithMaxTest 500

    /// Where a value's bytes come from.
    [<RequireQualifiedAccess>]
    type private Source =
        | Built of bytes : byte[]
        | Drawn of seed : uint64 * count : int

        override this.ToString () : string =
            match this with
            | Source.Built bytes -> $"Built (%d{bytes.Length} bytes)"
            | Source.Drawn (seed, count) -> $"Drawn (seed %d{seed}, %d{count} bytes)"

    let private valueOf (source : Source) : CopyOutBytes =
        match source with
        | Source.Built bytes -> CopyOutBytes.ofImmutableArray (ImmutableArray.CreateRange bytes)
        | Source.Drawn (seed, count) ->
            EntropyPool.take count (EntropyPool.ofSeed seed)
            |> fst
            |> CopyOutBytes.ofEntropyDraw

    /// The bytes `source` describes, built without `CopyOutBytes`.
    let private expected (source : Source) : byte[] =
        match source with
        | Source.Built bytes -> bytes
        | Source.Drawn (seed, count) -> EntropyPool.draw count (EntropyPool.ofSeed seed) |> fst |> Seq.toArray

    /// A count that is small, or either side of the 64 KiB chunk equality
    /// compares in.
    let private countGen : Gen<int> =
        Gen.frequency
            [
                6, Gen.choose (0, 40)
                1, Gen.elements [ 65535 ; 65536 ; 65537 ; 2 * 65536 + 3 ]
            ]

    let private sourceGen : Gen<Source> =
        gen {
            let! count = countGen
            let! seed = Gen.choose (0, Int32.MaxValue) |> Gen.map uint64
            let! built = Gen.elements [ true ; false ]

            if built then
                return Source.Built (EntropyPool.draw count (EntropyPool.ofSeed (seed + 1UL)) |> fst |> Seq.toArray)
            else
                return Source.Drawn (seed, count)
        }

    [<Test>]
    let ``count, IsEmpty and bytes agree with the source`` () : unit =
        let property (source : Source) : unit =
            let value = valueOf source
            let bytes = expected source
            CopyOutBytes.count value |> shouldEqual bytes.Length
            value.Length |> shouldEqual bytes.Length
            value.IsEmpty |> shouldEqual (bytes.Length = 0)
            CopyOutBytes.bytes value |> Seq.toArray |> shouldEqual bytes

        Check.One (config, Prop.forAll (Arb.fromGen sourceGen) property)

    [<Test>]
    let ``a range is the slice of the source's bytes, and one outside is refused`` () : unit =
        let gen =
            gen {
                let! source = sourceGen
                let count = (expected source).Length
                let! offset = Gen.frequency [ 4, Gen.choose (0, count) ; 1, Gen.choose (-2, count + 2) ]

                let! length =
                    Gen.frequency [ 4, Gen.choose (0, count - min offset count) ; 1, Gen.choose (-2, count + 2) ]

                return source, offset, length
            }

        let property (source : Source, offset : int, length : int) : unit =
            let value = valueOf source
            let bytes = expected source
            let count = bytes.Length

            if offset < 0 || offset > count then
                (Assert.Throws<ArgumentOutOfRangeException> (fun () -> CopyOutBytes.range offset length value |> ignore))
                    .ParamName
                |> shouldEqual "offset"
            elif length < 0 || length > count - offset then
                (Assert.Throws<ArgumentOutOfRangeException> (fun () -> CopyOutBytes.range offset length value |> ignore))
                    .ParamName
                |> shouldEqual "length"
            else
                CopyOutBytes.range offset length value
                |> Seq.toArray
                |> shouldEqual (Array.sub bytes offset length)

        Check.One (config, Prop.forAll (Arb.fromGen gen) property)

    [<Test>]
    let ``two values are equal exactly when their bytes are, whatever their sources`` () : unit =
        // The second value is often the first's bytes built eagerly, and
        // sometimes those with one byte changed, possibly past the first chunk
        // that equality compares.
        let gen =
            gen {
                let! first = sourceGen

                let! second =
                    Gen.frequency
                        [
                            1, sourceGen
                            2, Gen.constant (Source.Built (expected first))
                            2,
                            gen {
                                let bytes = Array.copy (expected first)

                                if bytes.Length = 0 then
                                    return Source.Built bytes
                                else
                                    let! index =
                                        Gen.frequency
                                            [ 1, Gen.choose (0, bytes.Length - 1) ; 1, Gen.constant (bytes.Length - 1) ]

                                    bytes.[index] <- bytes.[index] + 1uy
                                    return Source.Built bytes
                            }
                        ]

                return first, second
            }

        let property (first : Source, second : Source) : unit =
            let a = valueOf first
            let b = valueOf second
            let same = expected first = expected second
            a.Equals b |> shouldEqual same
            b.Equals a |> shouldEqual same
            (a = b) |> shouldEqual same

            if same then
                hash a |> shouldEqual (hash b)

            // An answer that carries the value compares as the value does.
            (ReadAnswer.Completed a = ReadAnswer.Completed b) |> shouldEqual same

        Check.One (config, Prop.forAll (Arb.fromGen gen) property)

    [<Test>]
    let ``empty is no bytes, and equals every empty value`` () : unit =
        CopyOutBytes.count CopyOutBytes.empty |> shouldEqual 0
        CopyOutBytes.empty.IsEmpty |> shouldEqual true
        CopyOutBytes.empty |> shouldEqual (valueOf (Source.Drawn (0UL, 0)))
        CopyOutBytes.empty |> shouldEqual (valueOf (Source.Built [||]))

    [<Test>]
    let ``two values describing the same bytes the same way compare without building them`` () : unit =
        let count = 16 * 1024 * 1024
        let a = valueOf (Source.Drawn (7UL, count))
        let b = valueOf (Source.Drawn (7UL, count))
        let before = GC.GetAllocatedBytesForCurrentThread ()
        let equal = a.Equals b
        let allocated = GC.GetAllocatedBytesForCurrentThread () - before
        equal |> shouldEqual true

        if allocated > 64L * 1024L then
            failwith $"comparing two equal 16 MiB draws allocated %d{allocated} bytes"

    [<Test>]
    let ``two built values compare without allocating`` () : unit =
        let count = 16 * 1024 * 1024
        let bytes = Array.init count byte
        let a = valueOf (Source.Built bytes)
        let b = valueOf (Source.Built (Array.copy bytes))
        let changed = Array.copy bytes
        changed.[count - 1] <- changed.[count - 1] + 1uy
        let c = valueOf (Source.Built changed)

        for other, expected in [ b, true ; c, false ] do
            let before = GC.GetAllocatedBytesForCurrentThread ()
            let equal = a.Equals other
            let allocated = GC.GetAllocatedBytesForCurrentThread () - before
            equal |> shouldEqual expected

            if allocated > 64L * 1024L then
                failwith $"comparing two built 16 MiB values allocated %d{allocated} bytes"

    [<Test>]
    let ``distinct values of one length hash apart`` () : unit =
        let values =
            [ 1UL .. 40UL ] |> List.map (fun seed -> valueOf (Source.Drawn (seed, 65536)))

        let set = Collections.Generic.HashSet<CopyOutBytes> ()
        let before = GC.GetAllocatedBytesForCurrentThread ()

        for value in values do
            set.Add value |> shouldEqual true

        let allocated = GC.GetAllocatedBytesForCurrentThread () - before

        if allocated > 1024L * 1024L then
            failwith $"adding 40 distinct 64 KiB draws to a set allocated %d{allocated} bytes"
