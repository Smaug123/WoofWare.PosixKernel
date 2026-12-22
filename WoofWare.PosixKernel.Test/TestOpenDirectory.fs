namespace WoofWare.PosixKernel.Test

open System
open System.Collections.Immutable
open System.IO
open System.Reflection
open FsUnitTyped
open NUnit.Framework
open WoofWare.PosixKernel

/// `open(2)` with `O_DIRECTORY` beside every access mode, `O_TRUNC`,
/// `O_NOFOLLOW` and `O_EXCL`: every row `docs/probes/open-directory` measured,
/// replayed on a filesystem holding the probe's objects. Its rows without
/// `O_DIRECTORY` are replayed as well, so that the two halves cannot both be
/// answered by one that ignores the flag.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestOpenDirectory =

    let private context : string = "TestOpenDirectory"

    type private Row =
        {
            Directory : bool
            Access : FileAccessMode
            Truncate : bool
            NoFollow : bool
            Exclusive : bool
            Object : string
            Answer : string
            After : string
        }

    let private lines (resource : string) : string list list =
        use stream =
            Assembly.GetExecutingAssembly().GetManifestResourceStream
                $"WoofWare.PosixKernel.Test.openDirectory.%s{resource}.txt"

        use reader = new StreamReader (stream)

        reader.ReadToEnd().Split ('\n', StringSplitOptions.RemoveEmptyEntries)
        |> Array.map (fun line -> line.Split '\t' |> Array.toList)
        |> Array.toList

    let private rows (resource : string) : Row list =
        let lines = lines resource
        List.last lines |> shouldEqual [ "DONE" ]

        lines
        |> List.choose (fun fields ->
            match fields with
            | [ "OPEN" | "WORD" as section ; request ; object ; answer ; after ] ->
                let parts = request.Split '+' |> Array.toList

                {
                    Directory = (section = "OPEN")
                    Access =
                        match parts.Head with
                        | "RDONLY" -> FileAccessMode.ReadOnly
                        | "WRONLY" -> FileAccessMode.WriteOnly
                        | "RDWR" -> FileAccessMode.ReadWrite
                        | other -> failwith $"unknown access mode %s{other}"
                    Truncate = List.contains "T" parts.Tail
                    NoFollow = List.contains "N" parts.Tail
                    Exclusive = List.contains "X" parts.Tail
                    Object = object
                    Answer = answer
                    After = after
                }
                |> Some
            | [ "KERNEL" ; _ ; _ ]
            | [ "DONE" ] -> None
            | other -> failwith $"unknown line %A{other}"
        )

    let private name (text : string) : DirectoryEntryName =
        DirectoryEntryName.parseOrFail context text

    let private bits (mode : int) : PermissionBits = PermissionBits.parseOrFail context mode

    let private directoryModes : int list = [ 0o755 ; 0o555 ; 0o333 ; 0o000 ]
    let private fileModes : int list = [ 0o644 ; 0o444 ; 0o200 ; 0o000 ]

    let private modeName (letter : char) (mode : int) : string =
        letter.ToString () + "0" + Convert.ToString(mode, 8).PadLeft (3, '0')

    /// A process running as `caller` in a directory it owns, which holds every
    /// object the probe opens.
    let private probeSystem (platform : SimulatedUnixPlatform) (caller : Credentials) : UnixSystem<int, string, unit> =
        let link (target : string) : SeedEntry =
            SeedEntry.Symlink (SymlinkTarget.parseOrFail context target, None)

        let objects =
            [
                for mode in directoryModes do
                    yield name (modeName 'd' mode), SeedEntry.Directory (Map.empty, bits mode, None)
                for mode in fileModes do
                    yield
                        name (modeName 'f' mode), SeedEntry.File (ImmutableArray.CreateRange "hello"B, bits mode, None)
                yield name "ld", link "d0755"
                yield name "lf", link "f0644"
                yield name "dangling", link "nothing"
                yield name "loop", link "loop"
                yield
                    name "closed",
                    SeedEntry.Directory (
                        Map.ofList [ name "x", SeedEntry.Directory (Map.empty, bits 0o700, None) ],
                        bits 0o600,
                        None
                    )
            ]
            |> Map.ofList

        let image : UnixBootImage<int, string, unit> = UnixSystem.initial platform

        match
            UnixBootImage.tryWithFileSystem
                (UnixTimestamp.ofMillisecondsSinceEpoch 0L)
                (InodeOwner.ofProcess caller)
                (Map.ofList [ name "p", SeedEntry.Directory (objects, bits 0o700, None) ])
                image
        with
        | Error fault -> failwith $"could not build the system: %A{fault}"
        | Ok image ->

        (Launched.bootWith
            (Launched.credentials caller
             >> ProcessLaunch.withCurrentDirectory (AbsoluteUnixPath.parseOrFail context "/p"))
            UnixSystem.pipedStandardStreams
            0
            (CpuId 0))
            image

    let private pathOf (object : string) : string =
        match object with
        | "null" -> "/dev/null"
        | "under" -> "f0644/x"
        | "shut" -> "closed/x"
        | other -> other

    /// The regular file a row's object is, or leads to.
    let private fileOf (object : string) : string option =
        match object with
        | "lf"
        | "lf/"
        | "under" -> Some "f0644"
        | object when object.[0] = 'f' -> Some (object.TrimEnd '/')
        | _ -> None

    let private after (object : string) (system : UnixSystem<int, string, unit>) : string =
        match fileOf object with
        | None -> "-"
        | Some file ->

        match
            UnixPathResolution.tryStat
                (Callers.leader system)
                SymlinkPolicy.NoFollowFinal
                (PathArg.ofText file)
                (UserBuffer.Mapped ())
                system
        with
        | Ok (FileStatusAnswer.Reported status) -> if status.Size = 5L then "kept" else "emptied"
        | other -> failwith $"stat %s{file}: %A{other}"

    let private statusFlags (fd : int) (system : UnixSystem<int, string, unit>) : string =
        // F_GETFL, 3 on both.
        match UnixDescriptor.tryFcntl (Callers.leader system) fd 3 0 system with
        | Ok (SyscallAnswer.Completed word, _) -> $"0x%x{word}"
        | other -> failwith $"F_GETFL: %A{other}"

    let private user (uid : uint32) (gid : uint32) : Credentials =
        Credentials.ofIds (UserId.parseOrFail context uid) (GroupId.parseOrFail context gid) []

    [<Test>]
    let ``every open the probe made is answered as measured`` () : unit =
        for platform, caller, resource in
            [
                SimulatedUnixPlatform.linuxArm64, Owners.root, "linuxRoot"
                SimulatedUnixPlatform.linuxArm64, user 1000u 1000u, "linuxUser"
                SimulatedUnixPlatform.macOsArm64, user 501u 20u, "darwinUser"
            ] do
            let system = probeSystem platform caller
            let rows = rows resource

            // Both halves, three access modes, three flags and 22 objects.
            rows.Length |> shouldEqual (2 * 3 * 8 * 22)

            let mismatches =
                [
                    for row in rows do
                        let word =
                            OpenFlagWords.encode
                                platform
                                {
                                    Access = row.Access
                                    Create = false
                                    Exclusive = row.Exclusive
                                    Truncate = row.Truncate
                                    NoFollow = row.NoFollow
                                    CloseOnExec = false
                                    Synchronous = false
                                    DataSynchronous = false
                                    NonBlocking = false
                                    Directory = row.Directory
                                }

                        let modelled =
                            match OpenOutcomes.openPath (PathArg.ofText (pathOf row.Object)) word 0 system with
                            | Ok (DescriptorAnswer.Failed error, system) -> Some ($"%A{error}", after row.Object system)
                            | Ok (DescriptorAnswer.Returned fd, system) ->
                                Some ($"ok/%s{statusFlags fd system}", after row.Object system)
                            // Darwin's devices have nodes and no driver here.
                            | Error (OpenRefusal.UndrivenDevice _) when
                                SimulatedUnixPlatform.flavour platform = SimulatedUnixFlavour.Darwin
                                && row.Object = "null"
                                && not row.Directory
                                ->
                                None
                            | Error refusal -> Some ($"refused (%s{OpenRefusal.describe refusal})", "")

                        match modelled with
                        | Some modelled when modelled <> (row.Answer, row.After) ->
                            yield $"%s{resource} %A{row}: modelled %A{modelled}"
                        | _ -> ()
                ]

            mismatches |> List.truncate 10 |> shouldEqual []
