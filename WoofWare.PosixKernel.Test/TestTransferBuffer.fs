namespace WoofWare.PosixKernel.Test

open FsCheck
open FsCheck.FSharp
open FsUnitTyped
open NUnit.Framework
open WoofWare.PosixKernel

/// `TransferBuffer.copy` against a reference that walks the bytes one at a time.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestTransferBuffer =

    let private storage : Gen<UserBuffer<int>> =
        Gen.frequency
            [
                5, Gen.map UserBuffer.Mapped (Gen.choose (0, 3))
                1, Gen.elements [ UserBuffer.Unmapped 0UL ; UserBuffer.Unmapped 0x1000UL ]
                1, Gen.constant UserBuffer.Opaque
                1, Gen.constant UserBuffer.Addressless
            ]

    /// The storage of each byte in turn.
    let private bytesOf (length : int) (buffer : TransferBuffer<int>) : UserBuffer<int> list =
        match buffer with
        | TransferBuffer.Single buffer -> List.replicate length buffer
        | TransferBuffer.Vectors vectors ->
            vectors
            |> List.collect (fun vector -> List.replicate (int vector.VectorLength) vector.VectorBase)

    let private reference (first : int) (count : int) (bytes : UserBuffer<int> list) : TransferCopy =
        let rec go (at : int) : TransferCopy =
            if at = first + count then
                TransferCopy.Whole
            else

            match bytes.[at] with
            | UserBuffer.Mapped _ -> go (at + 1)
            | UserBuffer.Unmapped _ when at = 0 -> TransferCopy.Faults
            | UserBuffer.Unmapped _ -> TransferCopy.FaultsPartWay
            | UserBuffer.Opaque -> TransferCopy.Refused BufferRefusal.OpaqueAtTransfer
            | UserBuffer.Addressless -> TransferCopy.Refused BufferRefusal.AddresslessAtTransfer

        go first

    [<Test>]
    let ``a copy comes to what walking its bytes does`` () : unit =
        let cases =
            gen {
                let! vectored = Gen.frequency [ 3, Gen.constant true ; 1, Gen.constant false ]

                let! buffer, length =
                    if vectored then
                        gen {
                            let! vectors =
                                Gen.listOf (
                                    Gen.map2
                                        (fun buffer length ->
                                            {
                                                VectorBase = buffer
                                                VectorLength = uint64<int> length
                                            }
                                        )
                                        storage
                                        (Gen.choose (0, 4))
                                )

                            let length =
                                vectors |> List.sumBy (fun (vector : IoVector<int>) -> int vector.VectorLength)

                            return TransferBuffer.Vectors vectors, length
                        }
                    else
                        Gen.map2 (fun buffer length -> TransferBuffer.Single buffer, length) storage (Gen.choose (1, 9))

                let! first = Gen.choose (0, max 0 (length - 1))
                let! count = Gen.choose (1, max 1 (length - first))
                return buffer, length, first, count
            }
            |> Gen.filter (fun (_, length, _, _) -> length > 0)

        let seen = System.Collections.Concurrent.ConcurrentDictionary<string, unit> ()

        let property (buffer : TransferBuffer<int>, length : int, first : int, count : int) : unit =
            let expected = reference first count (bytesOf length buffer)
            seen.[UnionCaseName.ofValue expected] <- ()
            TransferBuffer.copy first count buffer |> shouldEqual expected

        Check.One (Config.QuickThrowOnFailure.WithMaxTest 2000, Prop.forAll (Arb.fromGen cases) property)

        seen.Keys
        |> Seq.sort
        |> List.ofSeq
        |> shouldEqual [ "Faults" ; "FaultsPartWay" ; "Refused" ; "Whole" ]

    [<Test>]
    let ``a copy that is no part of the buffer is a bug`` () : unit =
        let vectors =
            TransferBuffer.Vectors
                [
                    {
                        VectorBase = UserBuffer.Mapped ()
                        VectorLength = 4UL
                    }
                ]

        for first, count in [ -1, 1 ; 0, 0 ; 0, 5 ; 4, 1 ; 2, 3 ] do
            Assert.Throws<exn> (fun () -> TransferBuffer.copy first count vectors |> ignore<TransferCopy>)
            |> ignore<exn>

        TransferBuffer.copy 3 1 vectors |> shouldEqual TransferCopy.Whole
