namespace WoofWare.PosixKernel.Test

open System
open System.IO
open System.Reflection
open FsUnitTyped
open NUnit.Framework
open WoofWare.PosixKernel

/// `getcwd(3)`: the rows `docs/probes/getcwd` measured, replayed on the probe's directories, but for
/// most of section V's, whose mounted filesystem the model has nothing like.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestGetCwd =

    let private context : string = "TestGetCwd"

    let private platforms : (string * SimulatedUnixPlatform) list =
        [
            "linux", SimulatedUnixPlatform.linuxArm64
            "darwin", SimulatedUnixPlatform.macOsArm64
        ]

    let private lines (platform : string) : string list =
        use stream =
            Assembly.GetExecutingAssembly().GetManifestResourceStream
                $"WoofWare.PosixKernel.Test.getcwd.%s{platform}.txt"

        use reader = new StreamReader (stream)

        reader.ReadToEnd().Split ('\n', StringSplitOptions.RemoveEmptyEntries)
        |> Array.toList

    /// The probe's scratch directory. The model mounts a device filesystem on `/dev`, where Linux's
    /// was, so that one is moved to a directory whose name is as long.
    let private scratch (platform : string) : string =
        lines platform
        |> List.pick (fun line ->
            if line.StartsWith ("# SCRATCH ", StringComparison.Ordinal) then
                Some (line.Substring("# SCRATCH ".Length).Replace ("/dev/", "/run/"))
            else
                None
        )

    /// The fields after the tag of each row tagged `tag`, with a repeated answer written out.
    let private rows (tag : string) (platform : string) : string list list =
        lines platform
        |> List.map (fun line -> line.Split ' ' |> Array.toList)
        |> List.choose (fun fields -> if fields.Head = tag then Some fields.Tail else None)
        |> List.map (
            List.collect (fun field ->
                match field.Split '*' with
                | [| answer ; count |] -> List.replicate (int count) answer
                | _ -> [ field ]
            )
        )

    let private bits (mode : int) : PermissionBits = PermissionBits.parseOrFail context mode

    let private user : Credentials =
        Credentials.ofIds (UserId.parseOrFail context 1000u) (GroupId.parseOrFail context 1000u) []

    let private name (text : string) : DirectoryEntryName =
        DirectoryEntryName.parseOrFail context text

    /// The directory `path` and those above it, each mode 0755 and holding what is beside it in
    /// `beside`, by its path.
    let private tree (path : string) (beside : (string * SeedEntry) list) : Map<DirectoryEntryName, SeedEntry> =
        let rec inside (at : string) (names : string list) : Map<DirectoryEntryName, SeedEntry> =
            let others =
                beside
                |> List.choose (fun (path, entry) ->
                    let slash = path.LastIndexOf '/'

                    if path.Substring (0, slash) = at then
                        Some (name (path.Substring (slash + 1)), entry)
                    else
                        None
                )

            match names with
            | [] -> Map.ofList others
            | first :: rest ->
                Map.ofList (
                    (name first, SeedEntry.Directory (inside $"%s{at}/%s{first}" rest, bits 0o755, None))
                    :: others
                )

        inside "" (path.Split ('/', StringSplitOptions.RemoveEmptyEntries) |> Array.toList)

    /// A process of `user`, who owns every directory but `/dev`'s, whose current directory is `cwd`.
    let private boot
        (platform : SimulatedUnixPlatform)
        (cwd : string)
        (seed : Map<DirectoryEntryName, SeedEntry>)
        : UnixSystem<int, string, unit>
        =
        UnixSystem.initial platform
        |> UnixBootImage.withFileSystem (UnixTimestamp.ofMillisecondsSinceEpoch 0L) (InodeOwner.ofProcess user) seed
        |> Launched.bootWith
            (Launched.credentials user
             >> ProcessLaunch.withCurrentDirectory (AbsoluteUnixPath.parseOrFail context cwd))
            UnixSystem.pipedStandardStreams
            0
            (CpuId 0)
        |> UnixSystem.advanceClock 10_000_000_000_000L

    let private completed (what : string) (answer : SyscallAnswer, system : UnixSystem<int, string, unit>) =
        match answer with
        | SyscallAnswer.Completed _ -> system
        | SyscallAnswer.Failed error -> failwith $"%s{context}: %s{what}: %O{error}"

    /// `chmod` of `path` to the owner's bits `digit`.
    let private mode (path : string) (digit : string) (system : UnixSystem<int, string, unit>) =
        UnixPathResolution.chmod (Callers.leader system) (PathArg.ofText path) (int digit <<< 6) system
        |> completed $"chmod %s{path}"

    let private rmdir (path : string) (system : UnixSystem<int, string, unit>) : UnixSystem<int, string, unit> =
        UnixNamespace.rmdir (Callers.leader system) (PathArg.ofText path) system
        |> completed $"rmdir %s{path}"

    let private getcwd (capacity : uint64) (system : UnixSystem<int, string, unit>) =
        UnixPathResolution.tryGetcwd (Callers.leader system) (UserBuffer.Mapped ()) capacity system

    /// An answer in the probe's spelling, where the path expected is `path`.
    let private spelled (path : string) (answer : GetCwdAnswer) : string =
        match answer with
        | GetCwdAnswer.Failed error -> $"%O{error}"
        | GetCwdAnswer.Reported bytes ->
            if Text.Encoding.UTF8.GetString (Seq.toArray bytes) = path + "\000" then
                "ok"
            else
                "?"

    /// The capacities a row has answers for, in order.
    let private capacities (platform : SimulatedUnixPlatform) (path : string) : uint64 list =
        let limit =
            uint64 (PathLimits.pathMaxBytes (SimulatedUnixPlatform.pathLimits platform))

        let length = uint64 path.Length

        List.concat
            [
                [ 0UL .. 24UL ]
                [
                    length
                    length + 1UL
                    limit - 1UL
                    limit
                    limit + 1UL
                    2UL * limit + 512UL
                ]
            ]

    /// Hold every capacity of one row to its answers.
    let private replay
        (platform : SimulatedUnixPlatform)
        (row : string)
        (path : string)
        (answers : string list)
        (system : UnixSystem<int, string, unit>)
        : unit
        =
        let limit =
            uint64 (PathLimits.pathMaxBytes (SimulatedUnixPlatform.pathLimits platform))

        let length = uint64 path.Length
        let capacities = capacities platform path

        answers.Length |> shouldEqual capacities.Length

        let refused =
            SimulatedUnixPlatform.flavour platform = SimulatedUnixFlavour.Linux
            && length >= limit

        for capacity, expected in List.zip capacities answers do
            match getcwd capacity system with
            | Error (GetCwdRefusal.LongerThanLinuxReports bytes) when refused && capacity > 0UL ->
                uint64 bytes |> shouldEqual (length + 1UL)
            | Ok (answer, _) when not refused || capacity = 0UL ->
                if spelled path answer <> expected then
                    failwith $"%s{row} at capacity %d{capacity}: measured %s{expected}, got %s{spelled path answer}"
            | other -> failwith $"%s{row} at capacity %d{capacity}: measured %s{expected}, got %A{other}"

    /// The probe's three directories, `g`, `p` and `c`, in `scratch`.
    let private nested
        (platform : string)
        (model : SimulatedUnixPlatform)
        (g : string, p : string, c : string)
        (beside : (string * SeedEntry) list)
        : string * string * string * UnixSystem<int, string, unit>
        =
        let g = $"%s{scratch platform}/%s{g}"
        let p = $"%s{g}/%s{p}"
        let c = $"%s{p}/%s{c}"
        let beside = beside |> List.map (fun (name, entry) -> $"%s{p}/%s{name}", entry)
        g, p, c, boot model c (tree c beside)

    let private digits (text : string) : string list =
        text |> Seq.map string<char> |> Seq.toList

    [<Test>]
    let ``each owner's modes for the current directory and the two above answer as measured`` () : unit =
        for platform, model in platforms do
            for tag, names in [ "M", ("g", "p", "c") ; "U", ("uuuuu", "ppp", "ccccccc") ] do
                let measured = rows tag platform
                measured.Length |> shouldEqual (if tag = "M" then 512 else 64)
                let g, p, c, system = nested platform model names []

                for row in measured do
                    match digits row.Head with
                    | [ gMode ; pMode ; cMode ] ->
                        system
                        |> mode c cMode
                        |> mode p pMode
                        |> mode g gMode
                        |> replay model $"%s{platform} %s{tag} %s{row.Head}" c row.Tail
                    | _ -> failwith $"%A{row}"

    [<Test>]
    let ``a removed current directory answers as measured`` () : unit =
        for platform, model in platforms do
            let _, p, c, system = nested platform model ("r00", "p", "c") []
            let removed = rows "R" platform
            removed.Length |> shouldEqual 64

            for row in removed do
                match digits row.Head with
                | [ pMode ; cMode ] ->
                    system
                    |> mode c cMode
                    |> rmdir c
                    |> mode p pMode
                    |> replay model $"%s{platform} R %s{row.Head}" c row.Tail
                | _ -> failwith $"%A{row}"

            // Beside something else, which a search for the directory may have to look at.
            let siblings = rows "S" platform
            siblings.Length |> shouldEqual 18

            for row in siblings do
                let entry =
                    match row.Head with
                    | "file" -> SeedEntry.File (Collections.Immutable.ImmutableArray.Empty, bits 0o600, None)
                    | "directory" -> SeedEntry.Directory (Map.empty, bits 0o700, None)
                    | "link" -> SeedEntry.Symlink (SymlinkTarget.parseOrFail context "/", None)
                    | other -> failwith other

                match digits (List.item 1 row) with
                | [ pMode ; cMode ] ->
                    let _, p, c, system = nested platform model ("s000", "p", "c") [ "beside", entry ]

                    system
                    |> mode c cMode
                    |> rmdir c
                    |> mode p pMode
                    |> replay model $"%s{platform} S %s{row.Head} %s{pMode}%s{cMode}" c (List.skip 2 row)
                | _ -> failwith $"%A{row}"

    [<Test>]
    let ``the root and a mounted filesystem answer as measured`` () : unit =
        for platform, model in platforms do
            let paths = rows "X" platform
            paths.Length |> shouldEqual 2

            for row in paths do
                boot model row.Head Map.empty
                |> replay model $"%s{platform} X %s{row.Head}" row.Head row.Tail

    [<Test>]
    let ``a path near PATH_MAX answers as measured`` () : unit =
        for platform, model in platforms do
            let measured = rows "L" platform
            measured.Length |> shouldEqual 24

            for row in measured do
                let length = int row.Head

                // As the probe names them.
                let rec extend (path : string) : string * string =
                    if length - path.Length > 500 then
                        extend (path + "/" + String.replicate 200 "d")
                    else
                        let left = length - path.Length - 2
                        let above = path + "/" + String.replicate (left / 2) "e"
                        above, above + "/" + String.replicate (left - left / 2) "f"

                let above, path = extend $"%s{scratch platform}/l%d{length}"
                path.Length |> shouldEqual length
                let modeAbove = List.item 1 row

                boot model path (tree path [])
                |> mode above modeAbove
                |> replay model $"%s{platform} L %d{length} %s{modeAbove}" path (List.skip 2 row)

    [<Test>]
    let ``climbing from a filesystem's own directories answers as measured`` () : unit =
        // The model mounts one filesystem, on /dev, and an ordinary user may not change the mode of
        // its root, which is 0755 or 0555. So these are the rows where the mounted root may be read
        // and searched, and `/` is the directory above it.
        let measured = rows "V" "darwin"
        measured.Length |> shouldEqual 36
        let model = SimulatedUnixPlatform.macOsArm64
        let mutable replayed = 0

        for row in measured do
            match row.Head, digits (List.item 1 row) with
            | "mounted", [ above ; "5" ; "-" ] ->
                replayed <- replayed + 1
                let system = boot model "/dev" Map.empty |> mode "/" above
                // The capacities are those of the probe's path, which was longer, so only what does
                // not depend on them is compared.
                let answers = List.skip 2 row |> List.skip 26
                let answer, _ = Answered.unrefused (getcwd 4096UL system)
                spelled "/dev" answer |> shouldEqual (List.last answers)
            | _ -> ()

        replayed |> shouldEqual 3

    [<Test>]
    let ``the directories Darwin reads have their access times moved as measured`` () : unit =
        let time (seconds : int64) : TimespecFields =
            {
                Seconds = seconds
                Nanoseconds = 0L
            }

        for platform, model in platforms do
            let measured = rows "A" platform
            measured.Length |> shouldEqual 126

            for row in measured do
                match row with
                | [ modes ; state ; capacity ; answer ; moved ] ->
                    let g, p, c, system = nested platform model ("a000", "p", "c") []

                    let age (path : string) (system : UnixSystem<int, string, unit>) =
                        UnixPathResolution.utimensat
                            (Callers.leader system)
                            (AtDirectory.atFdCwd (SimulatedUnixPlatform.flavour model))
                            (NullablePathArgument.NotNull (PathArg.ofText path))
                            (TimesArgument.Fields (time 1000L, time 2000L))
                            0
                            system
                        |> completed $"utimensat %s{path}"

                    let gMode, pMode, cMode =
                        match digits modes with
                        | [ g ; p ; c ] -> g, p, c
                        | _ -> failwith modes

                    let system =
                        if state = "removed" then
                            rmdir c system
                        else
                            system |> age c |> mode c cMode

                    let system = system |> age p |> age g |> mode p pMode |> mode g gMode
                    let actual, after = Answered.unrefused (getcwd (uint64 capacity) system)
                    let label = $"%s{platform} A %s{modes} %s{state} %s{capacity}"

                    if spelled c actual <> answer then
                        failwith $"%s{label}: measured %s{answer}, got %s{spelled c actual}"

                    let after = after |> mode g "7" |> mode p "7"

                    let movedAt (letter : string) (path : string) : string =
                        match
                            UnixPathResolution.stat
                                (Callers.leader after)
                                SymlinkPolicy.Follow
                                (PathArg.ofText path)
                                (UserBuffer.Mapped ())
                                after
                        with
                        | FileStatusAnswer.Reported status ->
                            if UnixTimestamp.seconds status.AccessTime = 1000L then
                                "-"
                            else
                                letter
                        | FileStatusAnswer.Failed error -> failwith $"%s{label}: stat %s{path}: %O{error}"

                    let actual =
                        movedAt "g" g
                        + movedAt "p" p
                        + (if state = "removed" then "-" else movedAt "c" c)

                    if actual <> moved then
                        failwith $"%s{label}: measured %s{moved} moved, got %s{actual}"
                | _ -> failwith $"%A{row}"

    [<Test>]
    let ``Darwin with few descriptors to spare answers as measured, and refuses where that was EMFILE`` () : unit =
        // This kernel knows of no limit, and refuses a call which would put a descriptor at its bound.
        let model = SimulatedUnixPlatform.macOsArm64
        let bound = SimulatedUnixPlatform.descriptorBound model
        let above = scratch "darwin" + "/f"
        let inner = above + "/c"

        let filled (spare : int) (system : UnixSystem<int, string, unit>) : UnixSystem<int, string, unit> =
            let rec go (system : UnixSystem<int, string, unit>) =
                match Answered.dup (Callers.leader system) 0 system with
                | DescriptorAnswer.Returned fd, system when fd = bound - 1 - spare -> system
                | DescriptorAnswer.Returned _, system -> go system
                | other -> failwith $"%A{other}"

            go system

        let measured = rows "F" "darwin"
        measured.Length |> shouldEqual 24
        let mutable refused = 0

        for row in measured do
            let spare = int row.Head

            let path, system =
                match List.item 1 row with
                | "/" -> "/", boot model "/" Map.empty
                | modes ->
                    match digits modes with
                    | [ aboveMode ; innerMode ] ->
                        inner, boot model inner (tree inner []) |> mode inner innerMode |> mode above aboveMode
                    | _ -> failwith modes

            let system = filled spare system

            for capacity, expected in List.zip (capacities model path) (List.skip 2 row) do
                let label = $"F %d{spare} %s{List.item 1 row} at capacity %d{capacity}"

                match getcwd capacity system with
                | Error (GetCwdRefusal.DescriptorLimit _) when expected = "EMFILE" -> refused <- refused + 1
                | Ok (answer, _) when expected <> "EMFILE" ->
                    if spelled path answer <> expected then
                        failwith $"%s{label}: measured %s{expected}, got %s{spelled path answer}"
                | other -> failwith $"%s{label}: measured %s{expected}, got %A{other}"

        // Every one of the probe's EMFILEs.
        refused
        |> shouldEqual (
            measured
            |> List.sumBy (List.filter (fun answer -> answer = "EMFILE") >> List.length)
        )
