namespace WoofWare.PosixKernel.Test

open System
open System.IO
open System.Reflection
open FsUnitTyped
open NUnit.Framework
open WoofWare.PosixKernel

/// `fsync(2)` and Darwin's `fcntl(F_FULLFSYNC)`: the rows `docs/probes/fsync` measured, replayed.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestFSync =

    let private run (name : string) : FcntlWorld.Run =
        FcntlWorld.runs |> List.find (fun run -> run.Name = name)

    let private darwin : FcntlWorld.Run = run "darwin"

    let private runs : (string * FcntlWorld.Run) list =
        [ "linux", run "linux uid 1000" ; "darwin", darwin ]

    /// The fields after the tag of each row tagged `tag`.
    let private rows (tag : string) (label : string) : string list list =
        use stream =
            Assembly.GetExecutingAssembly().GetManifestResourceStream $"WoofWare.PosixKernel.Test.fsync.%s{label}.txt"

        use reader = new StreamReader (stream)

        reader.ReadToEnd().Split ('\n', StringSplitOptions.RemoveEmptyEntries)
        |> Array.toList
        |> List.map (fun line -> line.Split ' ' |> Array.toList)
        |> List.choose (fun fields -> if fields.Head = tag then Some fields.Tail else None)

    let private fsync (fd : int) (system : UnixSystem<int, string, unit>) : SyscallAnswer =
        match UnixDescriptor.tryFsync (Callers.leader system) fd system with
        | Ok answer -> answer
        | Error refusal -> failwith $"fsync: %s{FileSyncRefusal.describe refusal}"

    /// `fcntl(fd, F_FULLFSYNC)`, which must change nothing.
    let private fullSync (fd : int) (system : UnixSystem<int, string, unit>) : SyscallAnswer =
        let answer, after = FcntlWorld.fcntl fd FcntlNumbering.DarwinFullSync 0 system
        after |> shouldEqual system
        answer

    /// The probe prints `ENODEV` as a number.
    let private printed (answer : SyscallAnswer) : string =
        match answer with
        | SyscallAnswer.Completed value -> string<int64> value
        | SyscallAnswer.Failed UnixError.ENODEV -> "errno19"
        | SyscallAnswer.Failed error -> $"%O{error}"

    [<Test>]
    let ``every descriptor answers as measured`` () : unit =
        for label, run in runs do
            let skipped =
                rows "F" label
                |> List.choose (fun row ->
                    match EveryDescriptor.tryMake row.Head (FcntlWorld.system run) with
                    | None -> Some row.Head
                    | Some (fd, system) ->
                        let answers =
                            match SimulatedUnixPlatform.flavour run.Platform with
                            | SimulatedUnixFlavour.Linux -> [ fsync fd system ]
                            | SimulatedUnixFlavour.Darwin -> [ fsync fd system ; fullSync fd system ]

                        row.Head :: List.map printed answers |> shouldEqual row
                        None
                )

            let devices =
                match SimulatedUnixPlatform.flavour run.Platform with
                | SimulatedUnixFlavour.Linux -> [ "dev-zero-rdonly" ; "dev-random-rdonly" ]
                | SimulatedUnixFlavour.Darwin ->
                    [
                        "dev-null-rdonly"
                        "dev-null-wronly"
                        "dev-null-rdwr"
                        "dev-zero-rdonly"
                        "dev-random-rdonly"
                        "dev-urandom-rdonly"
                    ]

            skipped |> shouldEqual (devices @ [ "fifo" ; "unix-connected" ])

    /// The rows prefixed `#` are the probe's header.
    [<Test>]
    let ``F_FULLFSYNC has the number measured`` () : unit =
        rows "#" "darwin"
        |> List.filter (fun row -> row.Head = "F_FULLFSYNC")
        |> shouldEqual [ [ "F_FULLFSYNC" ; string<int> FcntlNumbering.DarwinFullSync ] ]

    /// A flush moves none of the file's times, nor its size or the descriptor's offset, which is why
    /// `fsync` answers no system. It can change `st_blocks` on APFS (`docs/probes/stat-blocks`),
    /// which this library states for no file there that holds bytes.
    [<Test>]
    let ``the probe saw no flush change the file`` () : unit =
        rows "T" "linux" |> shouldEqual [ [ "fsync" ; "0" ; "-" ] ]

        rows "T" "darwin"
        |> shouldEqual [ [ "fsync" ; "0" ; "-" ] ; [ "F_FULLFSYNC" ; "0" ; "-" ] ]

    /// The number names something else on Linux, if anything.
    [<Test>]
    let ``Linux has no F_FULLFSYNC`` () : unit =
        let fd, system =
            FcntlWorld.make "file-rdwr" (FcntlWorld.system (run "linux uid 1000"))

        match UnixDescriptor.tryFcntl (Callers.leader system) fd FcntlNumbering.DarwinFullSync 0 system with
        | Error refusal ->
            refusal
            |> shouldEqual (FcntlRefusal.UnmodelledCommand FcntlNumbering.DarwinFullSync)
        | Ok answered -> failwith $"%A{answered}"

    [<Test>]
    let ``a flush to an NFS server is refused`` () : unit =
        for platform in [ SimulatedUnixPlatform.linuxX64 ; SimulatedUnixPlatform.macOsArm64 ] do
            let system =
                UnixSystem.initial platform
                |> UnixBootImage.withMount (Some EmulatedMount.Nfs)
                |> Launched.boot UnixSystem.pipedStandardStreams 0 (CpuId 0)

            let fd, system = FcntlWorld.openRaw 0 "/" system
            let refusal = FileSyncRefusal.UnmeasuredFileSystem EmulatedFileSystemType.Nfs

            UnixDescriptor.tryFsync (Callers.leader system) fd system
            |> shouldEqual (Error refusal)

            match SimulatedUnixPlatform.flavour platform with
            | SimulatedUnixFlavour.Linux -> ()
            | SimulatedUnixFlavour.Darwin ->
                match UnixDescriptor.tryFcntl (Callers.leader system) fd FcntlNumbering.DarwinFullSync 0 system with
                | Error actual -> actual |> shouldEqual (FcntlRefusal.FullSync refusal)
                | Ok answered -> failwith $"%A{answered}"
