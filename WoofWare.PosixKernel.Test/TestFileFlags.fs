namespace WoofWare.PosixKernel.Test

open System
open System.Collections.Immutable
open System.IO
open System.Reflection
open FsUnitTyped
open NUnit.Framework
open WoofWare.PosixKernel

/// Darwin's `lchflags(2)` and `fchflags(2)`: the rows
/// `docs/probes/darwin-chflags` measured, replayed on the probe's objects.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestFileFlags =

    let private context : string = "TestFileFlags"
    let private hidden : uint32 = 0x8000u

    let private rows (tag : string) : string list list =
        use stream =
            Assembly.GetExecutingAssembly().GetManifestResourceStream "WoofWare.PosixKernel.Test.chflags.darwin.txt"

        use reader = new StreamReader (stream)

        reader.ReadToEnd().Split ('\n', StringSplitOptions.RemoveEmptyEntries)
        |> Array.map (fun line -> line.Split '\t' |> Array.toList)
        |> Array.toList
        |> List.choose (fun fields -> if fields.Head = tag then Some fields.Tail else None)

    let private name (text : string) : DirectoryEntryName =
        DirectoryEntryName.parseOrFail context text

    let private bits (mode : int) : PermissionBits = PermissionBits.parseOrFail context mode

    let private user (uid : uint32) : Credentials =
        Credentials.ofIds (UserId.parseOrFail context uid) (GroupId.parseOrFail context 20u) []

    /// `/w`, uid 501's, holding the objects of the probe's PATH rows but its
    /// FIFO; run by `caller`, on the platform's own mount or on `mount`.
    let private bootWith
        (mount : EmulatedMount option)
        (platform : SimulatedUnixPlatform)
        (caller : Credentials)
        : UnixSystem<int, string, unit>
        =
        let link (target : string) =
            SeedEntry.Symlink (SymlinkTarget.parseOrFail context target, None)

        let directory (mode : int) (entries : (string * SeedEntry) list) =
            SeedEntry.Directory (entries |> List.map (fun (n, e) -> name n, e) |> Map.ofList, bits mode, None)

        let cell =
            [
                "f", SeedEntry.File (ImmutableArray.CreateRange "hello"B, bits 0o644, None)
                "d", directory 0o755 []
                "lf", link "f"
                "ld", link "d"
                "dang", link "nx"
                "cyc", link "cyc"
                "shut", directory 0o600 [ "x", directory 0o700 [] ]
            ]

        let image : UnixBootImage<int, string, unit> =
            match mount with
            | None -> UnixSystem.initial platform
            | Some mount -> UnixSystem.initial platform |> UnixBootImage.withMount (Some mount)

        match
            UnixBootImage.tryWithFileSystem
                (UnixTimestamp.ofMillisecondsSinceEpoch 0L)
                (InodeOwner.ofProcess (user 501u))
                (Map.ofList [ name "w", directory 0o755 cell ])
                image
        with
        | Error fault -> failwith $"%s{context}: could not build the cell: %A{fault}"
        | Ok image ->

        (Launched.bootWith
            (Launched.credentials caller
             >> ProcessLaunch.withCurrentDirectory (AbsoluteUnixPath.parseOrFail context "/w"))
            UnixSystem.pipedStandardStreams
            0
            (CpuId 0))
            image
        |> UnixSystem.advanceClock 1_000_000_000L

    let private boot (platform : SimulatedUnixPlatform) (caller : Credentials) : UnixSystem<int, string, unit> =
        bootWith None platform caller

    let private darwin () : UnixSystem<int, string, unit> =
        boot SimulatedUnixPlatform.macOsArm64 (user 501u)

    let private lstat (path : string) (system : UnixSystem<int, string, unit>) : FileStatus =
        match
            UnixPathResolution.tryStat
                (Callers.leader system)
                SymlinkPolicy.NoFollowFinal
                (PathArg.ofText path)
                (UserBuffer.Mapped ())
                system
        with
        | Ok (FileStatusAnswer.Reported status) -> status
        | other -> failwith $"%s{context}: lstat(%s{path}): %A{other}"

    let private flagsOf (path : string) (system : UnixSystem<int, string, unit>) : uint32 =
        match (lstat path system).FileFlags with
        | Some flags -> flags
        | None -> failwith $"%s{context}: %s{path} reports no flags"

    let private lchflags (path : string) (flags : uint32) (system : UnixSystem<int, string, unit>) =
        UnixPathResolution.tryLchflags (Callers.leader system) (PathArg.ofText path) flags system

    let private completed
        (result : Result<SyscallAnswer * UnixSystem<int, string, unit>, 'refusal>)
        : UnixSystem<int, string, unit>
        =
        match result with
        | Ok (SyscallAnswer.Completed 0L, system) -> system
        | other -> failwith $"%s{context}: expected success, got %A{other}"

    let private answerName (answer : SyscallAnswer) : string =
        match answer with
        | SyscallAnswer.Completed _ -> "ok"
        | SyscallAnswer.Failed error -> $"%A{error}"

    let private word (text : string) : uint32 = Convert.ToUInt32 (text, 16)

    [<Test>]
    let ``every word answers as measured, or is refused for a flag that is not modelled`` () : unit =
        let rows = rows "BIT" @ rows "WORD"
        rows.Length |> shouldEqual (32 + 8)
        let system = darwin ()

        let answered =
            [
                for row in rows do
                    match row with
                    | [ flags ; answer ; after ] ->
                        match lchflags "f" (word flags) system with
                        | Ok (modelled, system) ->
                            (row, answerName modelled, flagsOf "f" system)
                            |> shouldEqual (row, answer, word after)

                            yield word flags
                        | Error (ChFlagsRefusal.UnmodelledFlags refused) ->
                            refused |> shouldEqual (word flags)
                            // Only a word that would set another flag.
                            answer |> shouldEqual "ok"

                            (word flags &&& 0x3FFFFFFFu &&& ~~~hidden = 0u) |> shouldEqual false
                        | Error refusal -> failwith $"%s{context}: %A{row}: %s{ChFlagsRefusal.describe refusal}"
                    | other -> failwith $"%s{context}: a malformed row %A{other}"
            ]

        for flags in [ 0u ; hidden ; 0x80u ; 0x10000u ; 0x40000000u ; 0x80000000u ; UInt32.MaxValue ] do
            List.contains flags answered |> shouldEqual true

    [<Test>]
    let ``every pathname answers as measured`` () : unit =
        let rows = rows "PATH"
        rows.Length |> shouldEqual 19
        let system = darwin ()

        for row in rows do
            match row with
            // This library makes no FIFO here.
            | "p" :: _ -> ()
            | [ label ; _ ; answer ] ->
                let path, flags =
                    match label with
                    | "NULL" -> PathArgumentBytes.Unreadable, hidden
                    | "NULL (SF_ARCHIVED)" -> PathArgumentBytes.Unreadable, 0x10000u
                    | "nx (SF_ARCHIVED)" -> PathArg.ofText "nx", 0x10000u
                    | path -> PathArg.ofText path, hidden

                match UnixPathResolution.tryLchflags (Callers.leader system) path flags system with
                | Ok (modelled, _) -> (label, $"lchflags=%s{answerName modelled}") |> shouldEqual (label, answer)
                | Error refusal -> failwith $"%s{context}: %A{row}: %s{ChFlagsRefusal.describe refusal}"
            | other -> failwith $"%s{context}: a malformed row %A{other}"

    [<Test>]
    let ``lchflags changes a link and not what it leads to`` () : unit =
        let system = darwin () |> lchflags "lf" hidden |> completed

        let link, target = flagsOf "lf" system, flagsOf "f" system

        rows "LINK"
        |> List.head
        |> shouldEqual [ "lchflags" ; $"link=0x%08x{link}" ; $"target=0x%08x{target}" ]

    [<Test>]
    let ``only the status-change time moves, and it moves for the flags the file has`` () : unit =
        let rows = rows "TIMES"
        rows.Length |> shouldEqual 4

        for row in rows do
            let first, second =
                match row.Head with
                | "0 to hidden" -> 0u, hidden
                | "hidden to 0" -> hidden, 0u
                | "hidden to hidden" -> hidden, hidden
                | "0 to 0" -> 0u, 0u
                | other -> failwith $"%s{context}: unknown TIMES row %s{other}"

            let before =
                darwin ()
                |> lchflags "f" first
                |> completed
                |> UnixSystem.advanceClock 1_000_000_000L

            let after = before |> lchflags "f" second |> completed
            let before, after = lstat "f" before, lstat "f" after

            let moved (label : string) (time : FileStatus -> UnixTimestamp) =
                if time before = time after then
                    $"%s{label}=same"
                else
                    $"%s{label}=moved"

            [
                row.Head
                moved "ctime" (fun status -> status.StatusChangeTime)
                moved "mtime" (fun status -> status.ModificationTime)
                moved "atime" (fun status -> status.AccessTime)
            ]
            |> shouldEqual row

            after.BirthTime |> shouldEqual before.BirthTime

    [<Test>]
    let ``every descriptor answers as measured`` () : unit =
        let rows = rows "FD"
        rows.Length |> shouldEqual 10

        let opened (word : int) (path : string) (system : UnixSystem<int, string, unit>) =
            match OpenOutcomes.openPath (PathArg.ofText path) word 0 system with
            | Ok (DescriptorAnswer.Returned fd, system) -> fd, system
            | other -> failwith $"%s{context}: open(%s{path}): %A{other}"

        for row in rows do
            let system = darwin ()

            let made =
                match row.Head with
                | "file O_RDONLY" -> Some (opened 0 "f" system, hidden)
                | "file O_WRONLY" -> Some (opened 1 "f" (system |> lchflags "f" hidden |> completed), 0u)
                | "directory" -> Some (opened 0 "d" system, hidden)
                | "unlinked" ->
                    let fd, system = opened 0 "f" system

                    let system =
                        UnixNamespace.tryUnlink (Callers.leader system) (PathArg.ofText "f") system
                        |> completed

                    Some ((fd, system), hidden)
                | "pipe" ->
                    match UnixPipe.tryPipe2 (Callers.leader system) 0 (UserBuffer.Mapped ()) system with
                    | Ok (Pipe2Answer.Created (readFd, _), system) -> Some ((readFd, system), hidden)
                    | other -> failwith $"%s{context}: pipe: %A{other}"
                | "socket" ->
                    Some (NewSocket.create SocketDomain.Unix SocketKind.Stream SocketProtocol.Default system, hidden)
                | "kqueue" ->
                    match UnixKqueue.tryKqueue (Callers.leader system) system with
                    | Ok (DescriptorAnswer.Returned fd, system) -> Some ((fd, system), hidden)
                    | other -> failwith $"%s{context}: kqueue: %A{other}"
                | "not held" -> Some ((4242, system), hidden)
                | "-1" -> Some ((-1, system), hidden)
                // The library opens no device on Darwin.
                | "/dev/null" -> None
                | other -> failwith $"%s{context}: unknown FD row %s{other}"

            match made with
            | None -> ()
            | Some ((fd, system), flags) ->

            match UnixPathResolution.tryFchflags (Callers.leader system) fd flags system with
            | Error refusal -> failwith $"%s{context}: %A{row}: %s{ChFlagsRefusal.describe refusal}"
            | Ok (answer, system) ->
                let after =
                    match UnixPathResolution.tryFstat (Callers.leader system) fd (UserBuffer.Mapped ()) system with
                    | Ok (FileStatusAnswer.Reported status) ->
                        match status.FileFlags with
                        | Some flags -> flags
                        | None -> failwith $"%s{context}: %s{row.Head} reports no flags"
                    // The probe printed 0 for a descriptor `fstat` told it
                    // nothing about, none of which fchflags changed.
                    | Ok (FileStatusAnswer.Failed _)
                    | Error _ when answerName answer <> "ok" -> 0u
                    | other -> failwith $"%s{context}: fstat of %s{row.Head}: %A{other}"

                [ row.Head ; answerName answer ; $"0x%08x{after}" ] |> shouldEqual row

    [<Test>]
    let ``the flag stays with the inode, and clonefile copies it`` () : unit =
        let measured =
            rows "KEEP" |> List.map (fun row -> row.[0], word row.[1]) |> Map.ofList

        let holds (row : string) (path : string) (system : UnixSystem<int, string, unit>) =
            (row, flagsOf path system) |> shouldEqual (row, measured.[row])
            system

        let caller = Callers.leader (darwin ())
        let at = PathArg.ofText

        darwin ()
        |> lchflags "f" hidden
        |> completed
        |> holds "hidden" "f"
        |> Eager.tryRename (at "f") (at "g")
        |> completed
        |> holds "rename" "g"
        |> Eager.tryLink (at "g") (at "h")
        |> completed
        |> holds "link" "h"
        |> UnixPathResolution.tryChmod caller (at "g") 0o600
        |> completed
        |> holds "chmod" "g"
        |> fun system ->
            // O_WRONLY|O_TRUNC in Darwin's numbering.
            match OpenOutcomes.openPath (at "g") 0x401 0 system with
            | Ok (DescriptorAnswer.Returned fd, system) -> InotifyReplay.write fd "bye" system
            | other -> failwith $"%s{context}: open: %A{other}"
        |> holds "truncate+write" "g"
        |> Eager.tryCloneFileAs caller (at "g") (at "clone") 0
        |> completed
        |> holds "clonefile" "clone"
        |> lchflags "g" 0u
        |> completed
        |> holds "cleared" "h"
        |> lchflags "d" hidden
        |> completed
        |> fun system ->
            // O_WRONLY|O_CREAT in Darwin's numbering.
            match OpenOutcomes.openPath (at "d/new") 0x201 0o644 system with
            | Ok (DescriptorAnswer.Returned _, system) -> system
            | other -> failwith $"%s{context}: create: %A{other}"
        |> holds "file in hidden directory" "d/new"
        |> UnixNamespace.tryMkdir caller (at "d/sub") 0o755
        |> completed
        |> holds "directory in hidden directory" "d/sub"
        |> UnixSystem.checkInvariants
        |> shouldEqual []

    [<Test>]
    let ``what has not been measured is refused, and so is Linux`` () : unit =
        let attempt (platform : SimulatedUnixPlatform) (caller : Credentials) (path : string) =
            let system = boot platform caller
            lchflags path hidden system |> Result.map fst

        for caller in [ user 502u ; Owners.root ] do
            match attempt SimulatedUnixPlatform.macOsArm64 caller "f" with
            | Error (ChFlagsRefusal.UnmeasuredCaller _) -> ()
            | other -> failwith $"%s{context}: %A{caller}: %A{other}"

        match attempt SimulatedUnixPlatform.macOsArm64 (user 501u) "/dev/null" with
        | Error (ChFlagsRefusal.Devfs _) -> ()
        | other -> failwith $"%s{context}: /dev/null: %A{other}"

        attempt SimulatedUnixPlatform.linuxX64 (user 501u) "f"
        |> shouldEqual (Error (ChFlagsRefusal.UnmodelledFlavour SimulatedUnixFlavour.Linux))

        lchflags "f" hidden (bootWith (Some EmulatedMount.Nfs) SimulatedUnixPlatform.macOsArm64 (user 501u))
        |> Result.map fst
        |> shouldEqual (Error (ChFlagsRefusal.UnmeasuredFileSystem EmulatedFileSystemType.Nfs))
