namespace WoofWare.PosixKernel.Test

open FsCheck
open FsCheck.FSharp
open FsUnitTyped
open NUnit.Framework

/// `CoverageSample.replayRange`, which lets a fixed sample be checked in
/// batches that each draw only their own cases.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestCoverageSample =

    /// Cases whose shape depends on the size and the seed they are drawn from.
    let private sized : Gen<int list> =
        Gen.sized (fun size -> Gen.listOfLength size (Gen.choose (0, 1000)))

    /// Each index `replayRange count first stop` calls back with, and the case
    /// it gives with it, in order.
    let private drawn (count : int) (first : int) (stop : int) : (int * int list) list =
        let cases = ResizeArray<int * int list> ()
        CoverageSample.replayRange count first stop sized (fun index case -> cases.Add (index, case))
        List.ofSeq cases

    [<Test>]
    let ``a range draws, at each of its indices, the case the whole sample draws there`` () : unit =
        let property (count : PositiveInt) (a : NonNegativeInt) (b : NonNegativeInt) : unit =
            let count = count.Get % 300 + 1
            let a = a.Get % (count + 1)
            let b = b.Get % (count + 1)
            let first, stop = min a b, max a b

            let whole = drawn count 0 count
            whole |> List.map fst |> shouldEqual [ 0 .. count - 1 ]

            drawn count first stop
            |> shouldEqual (whole |> List.filter (fun (index, _) -> first <= index && index < stop))

        Check.One (Config.QuickThrowOnFailure.WithMaxTest(50).WithQuietOnSuccess (true), property)

    [<Test>]
    let ``a failure names the case's index, and the size and seed it was drawn from`` () : unit =
        let failure =
            Assert.Throws<exn> (fun () ->
                CoverageSample.replayRange
                    20
                    5
                    15
                    sized
                    (fun index _ ->
                        if index = 11 then
                            failwith "the case failed"
                    )
            )

        failure.Message
        |> shouldContainText "case 11 of the fixed sample of 20 failed: the case failed"
        // FsCheck counts from 1, and gives the size and seed of the case.
        failure.Message |> shouldContainText "after 12 tests"
        failure.Message |> shouldContainText "Last step was invoked with size of"

    [<Test>]
    let ``a range outside the sample, or a sample of no cases, is refused`` () : unit =
        for count, first, stop in [ 10, -1, 3 ; 10, 3, 2 ; 10, 0, 11 ; 0, 0, 0 ] do
            let drawn = ref 0

            Assert.Throws<exn> (fun () ->
                CoverageSample.replayRange count first stop sized (fun _ _ -> drawn.Value <- drawn.Value + 1)
            )
            |> ignore

            drawn.Value |> shouldEqual 0
