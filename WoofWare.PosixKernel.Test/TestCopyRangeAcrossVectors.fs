namespace WoofWare.PosixKernel.Test

open FsCheck
open FsCheck.FSharp
open FsUnitTyped
open NUnit.Framework
open WoofWare.PosixKernel

/// `CopyRange.acrossVectors`, which names a run of a `sendmsg`'s gathered
/// bytes as a range of each iovec's own, held to the bytes themselves: each
/// byte of the gathered run is named once, in order, from the iovec that
/// holds it, and nothing else is.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestCopyRangeAcrossVectors =

    let private propertyConfig : Config = Config.QuickThrowOnFailure.WithMaxTest 1000

    /// Iovec lengths, empty ones and empty arrays included, and a range of
    /// their gathered bytes, weighted towards its ends lying on an iovec's
    /// boundary.
    let private lengthsAndRange : Gen<int list * CopyRange> =
        gen {
            let! lengths = Gen.listOf (Gen.elements [ 0 ; 1 ; 2 ; 3 ; 7 ; 100 ]) |> Gen.resize 6
            let total = List.sum lengths

            let boundaries = lengths |> List.scan (+) 0

            let offset (from : int) =
                Gen.oneof
                    [
                        Gen.choose (from, total)
                        Gen.elements (boundaries |> List.filter (fun b -> b >= from))
                    ]

            let! first = offset 0
            let! stop = offset first

            return
                lengths,
                {
                    FirstByte = first
                    ByteCount = stop - first
                }
        }

    [<Test>]
    let ``each gathered byte in the range is named once, in order, from its own iovec`` () : unit =
        let property (cover : string -> unit) (lengths : int list, gathered : CopyRange) : unit =
            let ranges = CopyRange.acrossVectors lengths gathered |> List.ofSeq
            ranges.Length |> shouldEqual lengths.Length

            let starts = lengths |> List.scan (+) 0 |> List.take lengths.Length
            let stop = gathered.FirstByte + gathered.ByteCount

            for (start, length), range in List.zip (List.zip starts lengths) ranges do
                if
                    range.FirstByte < 0
                    || range.ByteCount < 0
                    || range.FirstByte + range.ByteCount > length
                then
                    failwith $"%A{range} is not a range of an iovec of %d{length} bytes"

                // An iovec the run misses has the empty range on the run's side
                // of it.
                if start + length <= gathered.FirstByte && length > 0 && gathered.ByteCount > 0 then
                    cover "an iovec wholly before the run"

                    range
                    |> shouldEqual
                        {
                            FirstByte = length
                            ByteCount = 0
                        }
                elif start >= stop && length > 0 then
                    cover "an iovec wholly after the run"

                    range
                    |> shouldEqual
                        {
                            FirstByte = 0
                            ByteCount = 0
                        }

            // The gathered byte at offset i, named by where it lies.
            let named =
                List.zip starts ranges
                |> List.collect (fun (start, range) -> List.init range.ByteCount (fun i -> start + range.FirstByte + i))

            named
            |> shouldEqual (List.init gathered.ByteCount (fun i -> gathered.FirstByte + i))

            if ranges |> List.filter (fun range -> range.ByteCount > 0) |> List.length > 1 then
                cover "the run split across iovecs"

            if ranges |> List.exists (fun range -> range.ByteCount > 0 && range.FirstByte > 0) then
                cover "the run starting within an iovec"

        let coverage =
            CoverageSample.check propertyConfig (Arb.fromGen lengthsAndRange) property

        for label in
            [
                "an iovec wholly before the run"
                "an iovec wholly after the run"
                "the run split across iovecs"
                "the run starting within an iovec"
            ] do
            if coverage.Count label < 50 then
                failwith $"the generator reached %s{label} %d{coverage.Count label} times of 1000"

    [<Test>]
    let ``a range beyond the iovecs fails loudly`` () : unit =
        let fails (lengths : int list) (gathered : CopyRange) =
            (fun () -> CopyRange.acrossVectors lengths gathered |> ignore) |> shouldFail

        fails
            [ 2 ; 3 ]
            {
                FirstByte = 4
                ByteCount = 2
            }

        fails
            [ 2 ; 3 ]
            {
                FirstByte = -1
                ByteCount = 1
            }

        fails
            [ 2 ; 3 ]
            {
                FirstByte = 0
                ByteCount = -1
            }

        fails
            [ 2 ; -1 ]
            {
                FirstByte = 0
                ByteCount = 0
            }

        // A range whose end is past `Int32.MaxValue`.
        fails
            [ System.Int32.MaxValue ]
            {
                FirstByte = System.Int32.MaxValue
                ByteCount = 1
            }

    /// A run whose gathered offsets pass `Int32.MaxValue` is still named in
    /// each iovec's own offsets, which do not.
    [<Test>]
    let ``a run past Int32.MaxValue in the gathered bytes is named exactly`` () : unit =
        CopyRange.acrossVectors
            [ System.Int32.MaxValue ; 1 ]
            {
                FirstByte = System.Int32.MaxValue
                ByteCount = 1
            }
        |> List.ofSeq
        |> shouldEqual
            [
                {
                    FirstByte = System.Int32.MaxValue
                    ByteCount = 0
                }
                {
                    FirstByte = 0
                    ByteCount = 1
                }
            ]

    /// `SentMessage.bytesOf` given a default iovec array, which holds no
    /// array at all, says so, as it does of one too short.
    [<Test>]
    let ``bytesOf refuses a default iovec array as a bug in the caller`` () : unit =
        let ranges =
            CopyRange.acrossVectors
                [ 2 ]
                {
                    FirstByte = 0
                    ByteCount = 2
                }

        let e =
            Assert.Throws<System.InvalidOperationException> (fun () ->
                SentMessage.bytesOf
                    "test"
                    ranges
                    Unchecked.defaultof<System.Collections.Immutable.ImmutableArray<SentVector<unit>>>
                |> ignore
            )

        e.Message |> shouldContainText "default ImmutableArray"
