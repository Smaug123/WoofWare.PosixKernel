namespace WoofWare.PosixKernel.Test

open System
open System.Collections.Immutable
open System.IO
open System.Reflection
open FsUnitTyped
open NUnit.Framework
open WoofWare.PosixKernel

/// Linux's `fallocate(2)` and Darwin's `fcntl(F_PREALLOCATE)`: the rows `docs/probes/fallocate`
/// measured, replayed.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestFAllocate =

    let private context : string = "TestFAllocate"

    let private runNamed (platform : string) : FcntlWorld.Run =
        let name =
            match platform with
            | "linux" -> "linux uid 1000"
            | other -> other

        FcntlWorld.runs |> List.find (fun run -> run.Name = name)

    /// The fields after the tag of each row tagged `tag`.
    let private rows (tag : string) (platform : string) : string list list =
        use stream =
            Assembly.GetExecutingAssembly().GetManifestResourceStream
                $"WoofWare.PosixKernel.Test.fallocate.%s{platform}.txt"

        use reader = new StreamReader (stream)

        reader.ReadToEnd().Split ('\n', StringSplitOptions.RemoveEmptyEntries)
        |> Array.toList
        |> List.map (fun line -> line.Split ' ' |> Array.toList)
        |> List.choose (fun fields -> if fields.Head = tag then Some fields.Tail else None)

    let private isLinux (system : UnixSystem<int, string, unit>) : bool =
        SimulatedUnixPlatform.flavour (UnixSystem.platform system) = SimulatedUnixFlavour.Linux

    /// The call the probe makes on the system's flavour, for `length` bytes from the start.
    let private tryAllocate
        (fd : int)
        (length : int64)
        (system : UnixSystem<int, string, unit>)
        : Result<SyscallAnswer * UnixSystem<int, string, unit>, AllocationRefusal>
        =
        if isLinux system then
            UnixDescriptor.tryFallocate (Callers.leader system) fd 1 0L length system
        else
            UnixDescriptor.tryPreallocate (Callers.leader system) fd length system

    let private allocate
        (fd : int)
        (length : int64)
        (system : UnixSystem<int, string, unit>)
        : SyscallAnswer * UnixSystem<int, string, unit>
        =
        match tryAllocate fd length system with
        | Ok (SyscallAnswer.Failed _ as failed, after) ->
            after |> shouldEqual system
            failed, after
        | Ok answered -> answered
        | Error refusal -> failwith $"%s{context}: %d{length} bytes: %s{AllocationRefusal.describe refusal}"

    let private printed (answer : SyscallAnswer) : string =
        match answer with
        | SyscallAnswer.Completed value -> string<int64> value
        | SyscallAnswer.Failed error -> $"%O{error}"

    let private stat (fd : int) (system : UnixSystem<int, string, unit>) : FileStatus =
        match UnixPathResolution.tryFstat (Callers.leader system) fd (UserBuffer.Mapped ()) system with
        | Ok (FileStatusAnswer.Reported status) -> status
        | other -> failwith $"%s{context}: fstat: %A{other}"

    /// Fails unless the library states the `st_blocks` the probe printed, or on APFS states none where
    /// the file holds bytes or has storage.
    let private blocksAgree (platform : string) (measured : string) (status : FileStatus) : unit =
        let expected =
            if platform = "linux" || (status.Size = 0L && measured = "0") then
                Some (int64 measured)
            else
                None

        status.AllocatedBlocks |> shouldEqual expected

    let private truncate (fd : int) (length : int64) (system : UnixSystem<int, string, unit>) =
        match UnixDescriptor.tryFtruncate (Callers.leader system) fd length system with
        | Ok (SyscallAnswer.Completed 0L, system) -> system
        | other -> failwith $"%s{context}: ftruncate: %A{other}"

    let private write (fd : int) (count : int) (system : UnixSystem<int, string, unit>) =
        let bytes = ImmutableArray.CreateRange (Array.create count (byte 'x'))

        match
            UnixSystem.tryStep
                (Callers.leader system)
                (Syscall.Write (fd, CopiedArgument.Readable ((), bytes), uint64 count))
                system
        with
        | Ok (SteppedCall.Write (ProcessFate.Continues (WriteOutcome.Returns (WriteAnswer.Completed _), system), _)) ->
            system
        | other -> failwith $"%s{context}: write: %A{other}"

    /// An empty file, open for reading and writing.
    let private emptyFile (platform : string) : int * UnixSystem<int, string, unit> =
        let fd, system = FcntlWorld.make "file-rdwr" (FcntlWorld.system (runNamed platform))

        fd, truncate fd 0L system

    [<TestCase "linux">]
    [<TestCase "darwin">]
    let ``every descriptor answers as measured`` (platform : string) : unit =
        let skipped =
            rows "K" platform
            |> List.choose (fun row ->
                match EveryDescriptor.tryMake row.Head (FcntlWorld.system (runNamed platform)) with
                | None -> Some row.Head
                | Some (fd, system) ->
                    let lengths = [ 4096L ; 0L ; -1L ; Int64.MaxValue ] |> List.truncate row.Tail.Length

                    let answers =
                        lengths |> List.map (fun length -> printed (fst (allocate fd length system)))

                    row.Head :: answers |> shouldEqual row
                    None
            )

        skipped
        |> shouldEqual (
            if platform = "linux" then
                []
            else
                [
                    "dev-null-rdonly"
                    "dev-null-wronly"
                    "dev-null-rdwr"
                    "dev-urandom-rdonly"
                ]
        )

    /// Sections A and B.
    [<TestCase "linux">]
    [<TestCase "darwin">]
    let ``a file given storage reports it, and its times move, as measured`` (platform : string) : unit =
        let measured =
            (rows "A" platform |> List.map (fun row -> "0" :: row)) @ rows "B" platform

        measured.Length |> shouldEqual 18
        let mutable refused = 0

        for row in measured do
            match row with
            | [ first ; length ; answer ; size ; blocksAfter ; times ; _synced ] ->
                let fd, system = emptyFile platform

                let system =
                    match int first with
                    | 0 -> system
                    | first when first < 0 -> write fd -first system
                    | first -> snd (allocate fd (int64 first) system)

                let before = stat fd system
                let system = UnixSystem.advanceClock 1_000_000_000L system

                match tryAllocate fd (int64 length) system with
                | Error (AllocationRefusal.BeyondLongestFile _) ->
                    refused <- refused + 1
                    // Only what no machine measured had room for.
                    int64 length |> shouldBeGreaterThan (1L <<< 40)
                | Error refusal -> failwith $"%A{row}: %s{AllocationRefusal.describe refusal}"
                | Ok (actual, system) ->
                    UnixSystem.checkInvariants system |> shouldEqual []
                    let after = stat fd system

                    let moved =
                        [
                            "a", after.AccessTime <> before.AccessTime
                            "m", after.ModificationTime <> before.ModificationTime
                            "c", after.StatusChangeTime <> before.StatusChangeTime
                        ]
                        |> List.choose (fun (time, moved) -> if moved then Some time else None)
                        |> String.concat ""

                    (row, [ printed actual ; string<int64> after.Size ; moved + "-" ])
                    |> shouldEqual (row, [ answer ; size ; times ])

                    blocksAgree platform blocksAfter after
            | row -> failwith $"unexpected row: %A{row}"

        refused |> shouldEqual 3

    [<TestCase "linux">]
    [<TestCase "darwin">]
    let ``every history leaves the length and blocks measured`` (platform : string) : unit =
        let measured = rows "H" platform
        measured.Length |> shouldEqual 23

        for row in measured do
            let fd, system = emptyFile platform

            (system, List.zip (List.ofArray (row.Head.Split ',')) row.Tail)
            ||> List.fold (fun system (call, seen) ->
                let count = int64 (call.Substring 1)

                let system =
                    match call.[0] with
                    | 'f' -> snd (allocate fd count system)
                    | 'w' -> write fd (int count) system
                    | 't' -> truncate fd count system
                    | 'o' ->
                        // O_TRUNC, on each flavour.
                        let flag = if platform = "linux" then 0x200 else 0x400
                        let again, system = FcntlWorld.openRaw (2 ||| flag) "f" system

                        match UnixDescriptor.tryClose (Callers.leader system) again system with
                        | Ok (SyscallAnswer.Completed 0L, system) -> system
                        | other -> failwith $"%s{context}: close: %A{other}"
                    | _ -> failwith $"unknown call %s{call}"

                match seen.Split '/' with
                | [| size ; blocksAfter |] ->
                    let status = stat fd system

                    (row, call, string<int64> status.Size) |> shouldEqual (row, call, size)
                    blocksAgree platform blocksAfter status
                | _ -> failwith $"unexpected answer %s{seen}"

                system
            )
            |> ignore

    /// Section L.
    [<Test>]
    let ``a clone releases the storage its source was given`` () : unit =
        let measured = rows "L" "darwin"
        measured.Length |> shouldEqual 8

        for row in measured do
            match row with
            | [ holds ; given ; _before ; after ; cloned ; moved ] ->
                let fd, system = emptyFile "darwin"

                let system =
                    match int holds with
                    | 0 -> system
                    | holds -> write fd holds system

                let system =
                    match int64 given with
                    | 0L -> system
                    | given -> snd (allocate fd given system)

                let before = stat fd system
                let system = UnixSystem.advanceClock 1_000_000_000L system

                let system =
                    let call = Syscall.CloneFile (PathArg.ofText "f", PathArg.ofText "clone", 0)

                    match UnixSystem.tryStep (Callers.leader system) call system with
                    | Ok (SteppedCall.CloneFile (SyscallAnswer.Completed 0L, system)) -> system
                    | other -> failwith $"%s{context}: clonefile: %A{other}"

                let clone, system = FcntlWorld.openRaw 0 "clone" system

                for fd, seen in [ fd, after ; clone, cloned ] do
                    match seen.Split '/' with
                    | [| size ; blocks |] ->
                        let status = stat fd system
                        (row, string<int64> status.Size) |> shouldEqual (row, size)
                        blocksAgree "darwin" blocks status
                    | _ -> failwith $"unexpected answer %s{seen}"

                let after = stat fd system
                moved |> shouldEqual "0"

                (after.ModificationTime, after.StatusChangeTime)
                |> shouldEqual (before.ModificationTime, before.StatusChangeTime)
            | row -> failwith $"unexpected row: %A{row}"

    /// Section J.
    [<Test>]
    let ``a negative offset is EINVAL once the descriptor is known to be open`` () : unit =
        let measured = rows "J" "linux"
        measured.Length |> shouldEqual 3

        for row in measured do
            match EveryDescriptor.tryMake row.Head (FcntlWorld.system (runNamed "linux")) with
            | None -> failwith $"%s{row.Head} is not made"
            | Some (fd, system) ->
                let answers =
                    [ 4096L ; 0L ]
                    |> List.map (fun length ->
                        match UnixDescriptor.tryFallocate (Callers.leader system) fd 1 -1L length system with
                        | Ok (answer, _) -> printed answer
                        | Error refusal -> failwith $"%s{row.Head}: %s{AllocationRefusal.describe refusal}"
                    )

                row.Head :: answers |> shouldEqual row

    /// An empty file's blocks are stated once more when the storage it was given has gone.
    [<Test>]
    let ``APFS states an empty file's blocks only while it has no storage of its own`` () : unit =
        let fd, system = emptyFile "darwin"
        (stat fd system).AllocatedBlocks |> shouldEqual (Some 0L)
        let given = snd (allocate fd 10000L system)
        (stat fd given).AllocatedBlocks |> shouldEqual None
        (stat fd (truncate fd 0L given)).AllocatedBlocks |> shouldEqual None

        (stat fd (truncate fd 0L (write fd 1 given))).AllocatedBlocks
        |> shouldEqual (Some 0L)

    [<TestCase "linux">]
    [<TestCase "darwin">]
    let ``the mode loses the bits measured`` (platform : string) : unit =
        let measured = rows "M" platform
        measured.Length |> shouldEqual 5

        for row in measured do
            match row with
            | [ before ; answer ; after ] ->
                let fd, system = emptyFile platform

                let system =
                    match
                        UnixPathResolution.tryFchmod (Callers.leader system) fd (Convert.ToInt32 (before, 8)) system
                    with
                    | Ok (SyscallAnswer.Completed 0L, system) -> system
                    | other -> failwith $"%s{context}: fchmod: %A{other}"

                let actual, system = allocate fd 20000L system
                let mode = (stat fd system).Mode &&& 0o7777

                (row, [ printed actual ; Convert.ToString (mode, 8) ])
                |> shouldEqual (row, [ answer ; after ])
            | row -> failwith $"unexpected row: %A{row}"

    /// Section G: Darwin marks no description written, as `ftruncate` does.
    [<TestCase "linux">]
    [<TestCase "darwin">]
    let ``the descriptor's status flags do not change`` (platform : string) : unit =
        match rows "G" platform with
        | [ [ "0" ; first ; second ] ] -> second |> shouldEqual first
        | other -> failwith $"unexpected rows: %A{other}"

        let fd, system = FcntlWorld.make "file-rdwr" (FcntlWorld.system (runNamed platform))

        FcntlWorld.statusFlags fd (snd (allocate fd 20000L system))
        |> shouldEqual (FcntlWorld.statusFlags fd system)

    [<Test>]
    let ``inotify reports what was measured`` () : unit =
        rows "N" "linux"
        |> shouldEqual [ [ "644" ; "0" ; "2" ] ; [ "4755" ; "0" ; "4" ; "2" ] ]

        for row in rows "N" "linux" do
            let fd, system = emptyFile "linux"

            let system =
                match
                    UnixPathResolution.tryFchmod (Callers.leader system) fd (Convert.ToInt32 (row.Head, 8)) system
                with
                | Ok (SyscallAnswer.Completed 0L, system) -> system
                | other -> failwith $"%s{context}: fchmod: %A{other}"

            let watch, system =
                match EveryDescriptor.tryMake "inotify" system with
                | Some made -> made
                | None -> failwith "no inotify instance"

            // IN_ALL_EVENTS but for IN_ACCESS and IN_OPEN, which this library's watches do not take.
            let asked = 0xFDEu

            let system =
                match Eager.tryInotifyAddWatchAs (Callers.leader system) watch (PathArg.ofText "f") asked system with
                | Ok (_, system) -> system
                | Error refusal -> failwith $"%s{context}: inotify_add_watch: %A{refusal}"

            let _, system = allocate fd 30000L system

            match ReadOutcomes.read watch (UserBuffer.Mapped ()) 4096UL system with
            | Ok (ReadAnswer.Completed bytes, _) ->
                // Each record is sixteen bytes, with no name, and its mask the second four.
                let bytes = CopyOutBytes.bytes bytes |> Seq.toArray

                [
                    for at in 0..16 .. bytes.Length - 16 -> Convert.ToString (BitConverter.ToInt32 (bytes, at + 4), 16)
                ]
                |> shouldEqual (List.skip 2 row)
            | other -> failwith $"%s{context}: read: %A{other}"

    [<Test>]
    let ``what has not been measured is refused`` () : unit =
        let fd, linux = emptyFile "linux"
        let caller = Callers.leader linux

        for mode in [ 0 ; 2 ; 3 ; -1 ] do
            UnixDescriptor.tryFallocate caller fd mode 0L 1L linux
            |> shouldEqual (Error (AllocationRefusal.UnmodelledMode mode))

        UnixDescriptor.tryFallocate caller fd 1 4096L 1L linux
        |> shouldEqual (Error (AllocationRefusal.UnmodelledOffset 4096L))

        UnixDescriptor.tryPreallocate caller fd 1L linux
        |> shouldEqual (Error (AllocationRefusal.NotOnFlavour SimulatedUnixFlavour.Linux))

        let fd, darwin = emptyFile "darwin"

        UnixDescriptor.tryFallocate (Callers.leader darwin) fd 1 0L 1L darwin
        |> shouldEqual (Error (AllocationRefusal.NotOnFlavour SimulatedUnixFlavour.Darwin))

    /// Storage is a count, not pages of zeroes.
    [<Test>]
    let ``storage for the longest file costs nothing to keep`` () : unit =
        let fd, system = emptyFile "linux"
        let before = GC.GetAllocatedBytesForCurrentThread ()
        let _, system = allocate fd VirtualFileSystem.maxFileLength system
        let allocated = GC.GetAllocatedBytesForCurrentThread () - before
        allocated |> shouldBeSmallerThan 1_000_000L

        (stat fd system).AllocatedBlocks
        |> shouldEqual (Some ((VirtualFileSystem.maxFileLength + 4095L) / 4096L * 8L))
