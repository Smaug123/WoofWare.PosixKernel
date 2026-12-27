namespace WoofWare.PosixKernel.Test

open FsCheck
open FsCheck.FSharp
open FsUnitTyped
open NUnit.Framework
open WoofWare.PosixKernel

/// What every reader of a park answers for `ParkedSyscall.Select`: its wake
/// condition, its deadline, the descriptions it holds, and how a signal ends it.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestSelectPark =

    let private propertyConfig : Config = Config.QuickThrowOnFailure.WithMaxTest 1000

    let private watchedGen : Gen<SelectedDescriptor list> =
        gen {
            let! fds = Gen.subListOf [ 0..9 ]

            return!
                fds
                |> List.ofSeq
                |> List.map (fun fd ->
                    gen {
                        let! description = Gen.choose (0, 5)
                        let! read = Gen.elements [ true ; false ]
                        let! write = Gen.elements [ true ; false ]

                        return
                            {
                                Fd = fd
                                Description = OpenFileDescriptionId (int64 description)
                                ForReading = read
                                ForWriting = write
                                ForErrors = not (read || write)
                            }
                    }
                )
                |> Gen.sequenceToList
        }

    let private selectGen : Gen<ParkedSelect> =
        gen {
            let! watched = watchedGen
            let! deadline = ArbMap.defaults |> ArbMap.generate<int64 option>
            let! ended = Gen.elements [ true ; false ]

            return
                {
                    Selected = watched
                    Given = struct (true, true, true)
                    SetBytes = 4
                    // A close ends only a select that watches something.
                    Ended = ended && not watched.IsEmpty
                    Deadline = deadline
                }
        }

    [<Test>]
    let ``a select waits for what it watches, a close of it, its deadline or a signal, and fails with EINTR under SA_RESTART``
        ()
        : unit
        =
        let property (select : ParkedSelect) : unit =
            let parked : ParkedSyscall<unit> = ParkedSyscall.Select select

            let expected =
                if select.Ended then
                    [ WakePrimitive.EndedByClose ; WakePrimitive.SignalDeliverable ]
                else
                    [
                        if not select.Selected.IsEmpty then
                            yield WakePrimitive.SelectReportable
                            yield WakePrimitive.EndedByClose

                        yield! select.Deadline |> Option.map WakePrimitive.DeadlinePassed |> Option.toList
                        yield WakePrimitive.SignalDeliverable
                    ]

            let rec primitives (condition : WakeCondition) : WakePrimitive list =
                match condition with
                | WakeCondition.Primitive primitive -> [ primitive ]
                | WakeCondition.AnyOf (first, rest) -> List.collect primitives (first :: rest)

            WakeCondition.ofPark parked |> primitives |> shouldEqual expected

            ParkedSyscall.descriptions parked
            |> shouldEqual (
                if select.Ended then
                    []
                else
                    select.Selected |> List.map _.Description
            )

            // Measured (`docs/probes/select-park`, row A3): EINTR under
            // SA_RESTART too, on both flavours.
            for flavour in [ SimulatedUnixFlavour.Linux ; SimulatedUnixFlavour.Darwin ] do
                SyscallInterruption.ruleOf flavour parked
                |> shouldEqual SignalRestartRule.FailsWithEintr

        Check.One (propertyConfig, Prop.forAll (Arb.fromGen selectGen) property)

    [<Test>]
    let ``a select parked under Linux, or on what its descriptor no longer names, is a defect`` () : unit =
        let thread = 1

        for flavour in [ SimulatedUnixFlavour.Linux ; SimulatedUnixFlavour.Darwin ] do
            let awake =
                UnixSystem.initial (HostPlatform.platformOf flavour)
                |> Launched.boot UnixSystem.pipedStandardStreams 0 (CpuId 0)
                |> Threads.ensure thread

            let stdin, stdout =
                let named (fd : int) =
                    FileDescriptorRegistry.tryFindId fd (Lone.fileDescriptors awake) |> Option.get

                named 0, named 1

            let watching (description : OpenFileDescriptionId) : ParkedSyscall<unit> =
                ParkedSyscall.Select
                    {
                        Selected =
                            [
                                {
                                    Fd = 0
                                    Description = description
                                    ForReading = true
                                    ForWriting = false
                                    ForErrors = false
                                }
                            ]
                        Given = struct (true, false, false)
                        SetBytes = 4
                        Ended = false
                        Deadline = None
                    }

            let defects (parked : ParkedSyscall<unit>) =
                Lone.Parking.park thread parked awake |> UnixSystem.checkInvariants

            let caller = Callers.ofDefault thread

            match flavour with
            | SimulatedUnixFlavour.Linux ->
                defects (watching stdin)
                |> shouldEqual [ UnixSystemDefect.ReservedPark (caller, watching stdin) ]
            | SimulatedUnixFlavour.Darwin ->
                defects (watching stdin) |> shouldEqual []

                defects (watching stdout)
                |> shouldEqual [ UnixSystemDefect.ParkedCallDescriptorRebound (caller, 0, stdout, Some stdin) ]

    [<Test>]
    let ``a select parked on a kqueue or a Unix-domain socket is a defect`` () : unit =
        let thread = 1

        let awake =
            UnixSystem.initial SimulatedUnixPlatform.macOsArm64
            |> Launched.boot UnixSystem.pipedStandardStreams 0 (CpuId 0)
            |> Threads.ensure thread

        let kqueue, withKqueue =
            match UnixKqueue.kqueue (Callers.leader awake) awake with
            | DescriptorAnswer.Returned fd, system -> fd, system
            | other -> failwith $"%A{other}"

        let socket, withSocket =
            NewSocket.create SocketDomain.Unix SocketKind.Stream SocketProtocol.Default awake

        for fd, system in [ kqueue, withKqueue ; socket, withSocket ] do
            let id, description =
                FileDescriptorRegistry.tryFindWithId fd (Lone.fileDescriptors system)
                |> Option.get

            let parked : ParkedSyscall<unit> =
                ParkedSyscall.Select
                    {
                        Selected =
                            [
                                {
                                    Fd = fd
                                    Description = id
                                    ForReading = true
                                    ForWriting = false
                                    ForErrors = false
                                }
                            ]
                        Given = struct (true, false, false)
                        SetBytes = 4
                        Ended = false
                        Deadline = None
                    }

            Lone.Parking.park thread parked system
            |> UnixSystem.checkInvariants
            |> shouldEqual
                [
                    UnixSystemDefect.ParkedSelectOnUnmodelledTarget (Callers.ofDefault thread, id, description.Target)
                ]
