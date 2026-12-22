namespace WoofWare.PosixKernel.Test

open System
open System.Collections.Immutable
open System.IO
open System.Reflection
open FsUnitTyped
open NUnit.Framework
open WoofWare.PosixKernel

/// What `mkfifo(2)` makes, which is `mknod(2)` of `S_IFIFO` here, and what the
/// calls that name an inode do to a FIFO: the rows `docs/probes/fifo-inode`
/// measured, replayed under each caller it ran as. `TestMkNod` replays the
/// pathname and order rows of `mknod` itself.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestFifoInode =

    let private context : string = "TestFifoInode"
    let private fifoType : int = 0o010000

    let private name (text : string) : DirectoryEntryName =
        DirectoryEntryName.parseOrFail context text

    let private bits (mode : int) : PermissionBits = PermissionBits.parseOrFail context mode
    let private uid (n : uint32) : UserId = UserId.parseOrFail context n
    let private gid (n : uint32) : GroupId = GroupId.parseOrFail context n

    let private owner (user : uint32) (group : uint32) : InodeOwner =
        {
            User = uid user
            Group = gid group
        }

    type private Envelope =
        {
            Resource : string
            Platform : SimulatedUnixPlatform
            User : uint32
            Group : uint32
            /// The owner of the probe's working directory.
            Cell : InodeOwner
            /// The group of `far` and `farsg`, which the caller is not in.
            Far : uint32
        }

    let private envelopes : Envelope list =
        [
            {
                Resource = "linuxUser"
                Platform = SimulatedUnixPlatform.linuxX64
                User = 1000u
                Group = 1000u
                Cell = owner 0u 0u
                Far = 4321u
            }
            {
                Resource = "linuxRoot"
                Platform = SimulatedUnixPlatform.linuxX64
                User = 0u
                Group = 0u
                Cell = owner 0u 0u
                Far = 4321u
            }
            {
                Resource = "darwinUser"
                Platform = SimulatedUnixPlatform.macOsArm64
                User = 501u
                Group = 20u
                Cell = owner 501u 0u
                Far = 0u
            }
        ]

    let private rows (envelope : Envelope) (tag : string) : string list list =
        use stream =
            Assembly.GetExecutingAssembly().GetManifestResourceStream
                $"WoofWare.PosixKernel.Test.fifoInode.%s{envelope.Resource}.txt"

        use reader = new StreamReader (stream)

        let lines =
            reader.ReadToEnd().Split ('\n', StringSplitOptions.RemoveEmptyEntries)
            |> Array.map (fun line -> line.Split '\t' |> Array.toList)
            |> Array.toList

        List.last lines |> shouldEqual [ "DONE" ]

        lines
        |> List.choose (fun fields -> if fields.Head = tag then Some fields.Tail else None)

    let private octal (text : string) : int = Convert.ToInt32 (text, 8)

    /// The probe's working directory, `/w`, holding the four directories it
    /// made FIFOs in, `far` with what the ORDER rows name.
    let private boot (envelope : Envelope) (umask : int) : UnixSystem<int, string, unit> =
        let mine = Some (owner envelope.User envelope.Group)
        let far = Some (owner envelope.User envelope.Far)

        let directory (mode : int) (owner : InodeOwner option) (entries : (string * SeedEntry) list) : SeedEntry =
            SeedEntry.Directory (entries |> List.map (fun (n, e) -> name n, e) |> Map.ofList, bits mode, owner)

        let modeOf (label : string) : int =
            rows envelope "DIR"
            |> List.pick (fun fields ->
                match fields with
                | [ directory ; mode ; _ ] when directory = label -> Some (octal mode)
                | _ -> None
            )

        let cell =
            [
                "own", directory (modeOf "own") mine []
                "ownsg", directory (modeOf "ownsg") mine []
                "far",
                directory
                    (modeOf "far")
                    far
                    [
                        "shut", directory 0o555 far []
                        "d", directory 0o777 far []
                        "f", SeedEntry.File (ImmutableArray<byte>.Empty, bits 0o644, far)
                    ]
                "farsg", directory (modeOf "farsg") far []
                "other", SeedEntry.File (ImmutableArray<byte>.Empty, bits 0o644, mine)
                "dir", directory 0o755 mine []
            ]

        let image : UnixBootImage<int, string, unit> = UnixSystem.initial envelope.Platform

        match
            UnixBootImage.tryWithFileSystem
                (UnixTimestamp.ofMillisecondsSinceEpoch 0L)
                (owner 0u 0u)
                (Map.ofList [ name "w", directory 0o777 (Some envelope.Cell) cell ])
                image
        with
        | Error fault -> failwith $"%s{context}: could not build the cell: %A{fault}"
        | Ok image ->

        (Launched.bootWith
            (Launched.credentials (Credentials.ofIds (uid envelope.User) (gid envelope.Group) [])
             >> ProcessLaunch.withUmask (bits umask)
             >> ProcessLaunch.withCurrentDirectory (AbsoluteUnixPath.parseOrFail context "/w"))
            UnixSystem.pipedStandardStreams
            0
            (CpuId 0))
            image

    /// As the probe's own `umask(2)` did, which keeps the bits its flavour
    /// keeps.
    let private setUmask (mask : int) (system : UnixSystem<int, string, unit>) : UnixSystem<int, string, unit> =
        match UnixSystem.step (Callers.leader system) (Syscall.UMask mask) system with
        | SteppedCall.UMask (_, system) -> system
        | other -> failwith $"%s{context}: umask: %A{other}"

    let private pathOf (path : string) : PathArgumentBytes =
        match path with
        | "far/<ff>" -> PathArg.ofBytes [ byte 'f' ; byte 'a' ; byte 'r' ; byte '/' ; 0xffuy ]
        | path -> PathArg.ofText path

    let private mkfifo
        (path : string)
        (mode : int)
        (system : UnixSystem<int, string, unit>)
        : SyscallAnswer * UnixSystem<int, string, unit>
        =
        match UnixNamespace.tryMknod (Callers.leader system) (pathOf path) (fifoType ||| mode) 0u system with
        | Ok answer -> answer
        | Error refusal -> failwith $"%s{context}: mkfifo(%s{path}) was refused: %s{MkNodRefusal.describe refusal}"

    let private answerName (answer : SyscallAnswer) : string =
        match answer with
        | SyscallAnswer.Completed _ -> "ok"
        | SyscallAnswer.Failed error -> $"%A{error}"

    let private lstat (path : string) (system : UnixSystem<int, string, unit>) : FileStatus option =
        match
            UnixPathResolution.tryStat
                (Callers.leader system)
                SymlinkPolicy.NoFollowFinal
                (pathOf path)
                (UserBuffer.Mapped ())
                system
        with
        | Ok (FileStatusAnswer.Reported status) -> Some status
        | Ok (FileStatusAnswer.Failed _) -> None
        | Error refusal -> failwith $"%s{context}: lstat(%s{path}) was refused: %A{refusal}"

    [<Test>]
    let ``MODE: a FIFO has the mode and group the probe saw`` () : unit =
        for envelope in envelopes do
            let rows = rows envelope "MODE"
            // Four directories, ten modes and seven umasks.
            rows.Length |> shouldEqual (4 * 10 * 7)

            for row in rows do
                match row with
                | [ directory ; mode ; umask ; measured ; _ ] ->
                    let answer, system =
                        boot envelope 0
                        |> setUmask (octal umask)
                        |> mkfifo $"%s{directory}/n" (octal mode)

                    let modelled =
                        match answer, lstat $"%s{directory}/n" system with
                        | SyscallAnswer.Completed _, Some status ->
                            status.Mode &&& 0o170000 |> shouldEqual fifoType

                            let parentGroup =
                                match lstat directory system with
                                | Some parent -> parent.GroupId
                                | None -> failwith $"%s{context}: no %s{directory}"

                            let group =
                                if status.GroupId = parentGroup then
                                    if status.GroupId = gid envelope.Group then
                                        "both"
                                    else
                                        "parent"
                                elif status.GroupId = gid envelope.Group then
                                    "egid"
                                else
                                    "other"

                            Convert.ToString(status.Mode &&& 0o7777, 8).PadLeft (4, '0') + "/" + group
                        | SyscallAnswer.Failed error, None -> $"%A{error}"
                        | answer, left -> failwith $"%s{context}: %A{row}: %A{answer} left %A{left}"

                    (envelope.Resource, row, modelled)
                    |> shouldEqual (envelope.Resource, row, measured)
                | other -> failwith $"%s{context}: a malformed MODE row %A{other}"

    [<Test>]
    let ``ORDER: a pathname that fails does so ahead of the mode, and leaves nothing`` () : unit =
        for envelope in envelopes do
            let rows = rows envelope "ORDER"
            rows.Length |> shouldEqual (9 * 3)

            for row in rows do
                match row with
                | [ path ; mode ; measured ; left ] ->
                    let before = boot envelope 0
                    let answer, system = before |> mkfifo path (octal mode)
                    let found = if (lstat path system).IsSome then "there" else "nothing"

                    // Which sees a name that a trailing separator hides from
                    // `lstat`.
                    match answer with
                    | SyscallAnswer.Failed _ -> system |> shouldEqual before
                    | SyscallAnswer.Completed _ -> ()

                    (envelope.Resource, row, answerName answer, found)
                    |> shouldEqual (envelope.Resource, row, measured, left)
                | other -> failwith $"%s{context}: a malformed ORDER row %A{other}"

    [<Test>]
    let ``a privileged Darwin caller's set-group-ID FIFO in another group is refused`` () : unit =
        let envelope =
            { (envelopes |> List.find (fun e -> e.Resource = "darwinUser")) with
                User = 0u
                Group = 0u
                Far = 4321u
            }

        let system = boot envelope 0

        let attempt (path : string) (mode : int) =
            UnixNamespace.tryMknod (Callers.leader system) (pathOf path) (fifoType ||| mode) 0u system
            |> Result.map fst

        attempt "far/n" 0o2644
        |> shouldEqual (Error MkNodRefusal.PrivilegedSetGroupIdFifo)

        attempt "far/<ff>" 0o2644
        |> shouldEqual (Error MkNodRefusal.PrivilegedSetGroupIdFifo)

        attempt "far/n" 0o644 |> shouldEqual (Ok (SyscallAnswer.Completed 0L))
        attempt "own/n" 0o2644 |> shouldEqual (Ok (SyscallAnswer.Completed 0L))

    // ------------------------------------------------------------ calls on one

    let private setTimes
        (envelope : Envelope)
        (path : string)
        (access : int64)
        (modification : int64)
        (system : UnixSystem<int, string, unit>)
        : UnixSystem<int, string, unit>
        =
        let at (seconds : int64) : TimespecFields =
            {
                Seconds = seconds
                Nanoseconds = 0L
            }

        match
            UnixPathResolution.tryUtimensat
                (Callers.leader system)
                (AtDirectory.atFdCwd (SimulatedUnixPlatform.flavour envelope.Platform))
                (NullablePathArgument.NotNull (PathArg.ofText path))
                (TimesArgument.Fields (at access, at modification))
                0
                system
        with
        | Ok (SyscallAnswer.Completed _, system) -> system
        | other -> failwith $"%s{context}: utimensat(%s{path}): %A{other}"

    /// Makes the probe's call `label` of `p`: its answer, the system after it,
    /// and where the object is then. `None` where this library has no such
    /// call.
    let private call
        (envelope : Envelope)
        (label : string)
        (system : UnixSystem<int, string, unit>)
        : (string * UnixSystem<int, string, unit> * string) option
        =
        let caller = Callers.leader system
        let p = PathArg.ofText "p"

        let unrefused (result : Result<'answer, 'refusal>) : 'answer =
            match result with
            | Ok answer -> answer
            | Error refusal -> failwith $"%s{context}: %s{label} was refused: %A{refusal}"

        let changing (look : string) (result : Result<SyscallAnswer * UnixSystem<int, string, unit>, 'refusal>) =
            let answer, system = unrefused result
            Some (answerName answer, system, look)

        let reading (answer : string) = Some (answer, system, "p")

        let status (path : string) =
            match
                UnixPathResolution.tryStat
                    caller
                    SymlinkPolicy.Follow
                    (PathArg.ofText path)
                    (UserBuffer.Mapped ())
                    system
                |> unrefused
            with
            | FileStatusAnswer.Reported _ -> reading "ok"
            | FileStatusAnswer.Failed error -> reading $"%A{error}"

        let access (mode : int) =
            Eager.tryAccess p mode system |> unrefused |> answerName |> reading

        let opening (flags : OpenFlags) =
            match OpenOutcomes.openPath p (OpenFlagWords.encode envelope.Platform flags) 0o644 system with
            | Ok (DescriptorAnswer.Failed error, system) -> Some ($"%A{error}", system, "p")
            | other -> failwith $"%s{context}: %s{label} answered %A{other}"

        let readOnly : OpenFlags =
            {
                Access = FileAccessMode.ReadOnly
                Create = false
                Exclusive = false
                Truncate = false
                NoFollow = false
                CloseOnExec = false
                Synchronous = false
                DataSynchronous = false
                NonBlocking = true
                Directory = false
            }

        match label.Split('@').[0] with
        | "stat" -> status "p"
        | "stat-under" -> status "p/x"
        | "stat-slash" -> status "p/"
        | "chmod7777" -> UnixPathResolution.tryChmod caller p 0o7777 system |> changing "p"
        | "chmod2755" -> UnixPathResolution.tryChmod caller p 0o2755 system |> changing "p"
        | "chmod1644" -> UnixPathResolution.tryChmod caller p 0o1644 system |> changing "p"
        | "chown-self" ->
            UnixPathResolution.tryChown caller p (Some (uid envelope.User)) None system
            |> changing "p"
        | "chgrp-self" ->
            UnixPathResolution.tryChown caller p None (Some (gid envelope.Group)) system
            |> changing "p"
        | "access-r" -> access 4
        | "access-w" -> access 2
        | "access-x" -> access 1
        | "access-rw" -> access 6
        | "utimes" ->
            let at (seconds : int64) : TimespecFields =
                {
                    Seconds = seconds
                    Nanoseconds = 0L
                }

            UnixPathResolution.tryUtimensat
                caller
                (AtDirectory.atFdCwd (SimulatedUnixPlatform.flavour envelope.Platform))
                (NullablePathArgument.NotNull p)
                (TimesArgument.Fields (at 1_500_000_000L, at 1_600_000_000L))
                0
                system
            |> changing "p"
        | "link" -> Eager.tryLink p (PathArg.ofText "q") system |> changing "p"
        | "rename" -> Eager.tryRename p (PathArg.ofText "q") system |> changing "q"
        | "rename-over-file" -> Eager.tryRename p (PathArg.ofText "other") system |> changing "other"
        | "file-over" -> Eager.tryRename (PathArg.ofText "other") p system |> changing "p"
        | "rename-over-dir" -> Eager.tryRename p (PathArg.ofText "dir") system |> changing "p"
        | "dir-over" -> Eager.tryRename (PathArg.ofText "dir") p system |> changing "p"
        | "unlink" -> UnixNamespace.tryUnlink caller p system |> changing "p"
        | "rmdir" -> UnixNamespace.tryRmdir caller p system |> changing "p"
        | "mkdir" -> UnixNamespace.tryMkdir caller p 0o755 system |> changing "p"
        | "symlink" -> Eager.trySymlink (PathArg.ofText "x") p system |> changing "p"
        | "readlink" ->
            match UnixNamespace.tryReadlink caller p (UserBuffer.Mapped ()) 8 system |> unrefused with
            | ReadLinkAnswer.Failed error -> reading $"%A{error}"
            | ReadLinkAnswer.Reported _ -> reading "ok"
        | "chdir" -> UnixPathResolution.tryChdir caller p system |> changing "p"
        | "opendir"
        | "open-directory" ->
            opening
                { readOnly with
                    Directory = true
                }
        | "open-nofollow-directory" ->
            opening
                { readOnly with
                    Access = FileAccessMode.ReadWrite
                    NoFollow = true
                    Directory = true
                }
        | "creat-excl" ->
            opening
                { readOnly with
                    Create = true
                    Exclusive = true
                }
        | "clonefile" -> Eager.tryCloneFileAs caller p (PathArg.ofText "q") 0 system |> changing "p"
        | "truncate"
        | "d_type" -> None
        | other -> failwith $"%s{context}: the probe has no call %s{other}"

    [<Test>]
    let ``CALL: every call that names a FIFO answers and changes what the probe saw`` () : unit =
        for envelope in envelopes do
            let mutable replayed = 0

            for row in rows envelope "CALL" do
                match row with
                | [ label ; measured ; _ ] ->
                    let mode =
                        match label.Split '@' with
                        | [| _ ; mode |] -> octal mode
                        | _ when label = "unlink" -> 0
                        | _ -> 0o644

                    let answer, system = boot envelope 0o022 |> mkfifo "p" 0o600
                    answer |> shouldEqual (SyscallAnswer.Completed 0L)

                    let system =
                        match
                            UnixPathResolution.tryChown
                                (Callers.leader system)
                                (PathArg.ofText "p")
                                None
                                (Some (gid envelope.Group))
                                system
                        with
                        | Ok (SyscallAnswer.Completed _, system) -> system
                        | other -> failwith $"%s{context}: chown: %A{other}"

                    let system =
                        match UnixPathResolution.tryChmod (Callers.leader system) (PathArg.ofText "p") mode system with
                        | Ok (SyscallAnswer.Completed _, system) -> system
                        | other -> failwith $"%s{context}: chmod: %A{other}"

                    // No set-ID bit was dropped on the way to the call.
                    (lstat "p" system).Value.Mode &&& 0o7777 |> shouldEqual mode

                    // The times the probe set, a second apart on the FIFO and
                    // on what stands beside it, and then a clock which has
                    // moved on, so that no call's "now" is one of them.
                    let system =
                        [ "p", 0L ; "other", 1L ; "dir", 1L ]
                        |> List.fold
                            (fun system (path, later) ->
                                setTimes envelope path (1_000_000_000L + later) (1_200_000_000L + later) system
                            )
                            system
                        |> UnixSystem.advanceClock 1_800_000_000_000_000_000L

                    match call envelope label system with
                    | None -> ()
                    | Some (answer, after, look) ->

                    replayed <- replayed + 1

                    let state =
                        match lstat look after with
                        | None -> "gone"
                        | Some status ->
                            let time (time : UnixTimestamp) : string =
                                let seconds = UnixTimestamp.seconds time
                                if seconds > 1_700_000_000L then "now" else $"%d{seconds}"

                            let fileType = Convert.ToString (status.Mode >>> 12, 8)
                            let mode = Convert.ToString(status.Mode &&& 0o7777, 8).PadLeft (4, '0')

                            let blocks =
                                match status.AllocatedBlocks with
                                | Some blocks -> $"%d{blocks}"
                                | None -> "unknown"

                            $"type=%s{fileType},mode=%s{mode},nlink=%d{status.LinkCount},size=%d{status.Size},blocks=%s{blocks},blksize=%d{status.IoBlockSize |> Option.defaultValue -1L},rdev=%d{status.SpecialFileDevice},atime=%s{time status.AccessTime},mtime=%s{time status.ModificationTime}"

                    (envelope.Resource, label, $"%s{answer}:%s{state}")
                    |> shouldEqual (envelope.Resource, label, measured)
                | other -> failwith $"%s{context}: a malformed CALL row %A{other}"

            // Every call the probe made but truncate(2), which this library
            // does not have, and the d_type row below.
            replayed |> shouldEqual ((rows envelope "CALL").Length - 2)

    [<Test>]
    let ``a directory lists a FIFO as one, and an open of it is refused`` () : unit =
        for envelope in envelopes do
            let _, system = boot envelope 0o022 |> mkfifo "own/n" 0o644

            let word (flags : OpenFlags) =
                OpenFlagWords.encode envelope.Platform flags

            let readOnly : OpenFlags =
                {
                    Access = FileAccessMode.ReadOnly
                    Create = false
                    Exclusive = false
                    Truncate = false
                    NoFollow = false
                    CloseOnExec = false
                    Synchronous = false
                    DataSynchronous = false
                    NonBlocking = false
                    Directory = false
                }

            let fifo =
                match lstat "own/n" system with
                | Some status -> status.Inode
                | None -> failwith $"%s{context}: no FIFO"

            for flags in
                [
                    readOnly
                    { readOnly with
                        Access = FileAccessMode.WriteOnly
                        NonBlocking = true
                    }
                    { readOnly with
                        Create = true
                    }
                    { readOnly with
                        Truncate = true
                    }
                ] do
                match OpenOutcomes.openPath (PathArg.ofText "own/n") (word flags) 0o644 system with
                | Error (OpenRefusal.Fifo inode) -> inode |> shouldEqual fifo
                | other -> failwith $"%s{context}: %A{flags}: %A{other}"

            match OpenOutcomes.openPath (PathArg.ofText "own") (word readOnly) 0 system with
            | Ok (DescriptorAnswer.Returned fd, system) ->
                let rec kinds (system : UnixSystem<int, string, unit>) (found : DirectoryEntryKind list) =
                    match UnixNamespace.tryReadDirectoryEntry (Callers.leader system) fd system with
                    | Ok (ReadDirectoryAnswer.Entry record, system) -> kinds system (record.Kind :: found)
                    | Ok (ReadDirectoryAnswer.EndOfDirectory, _) -> found
                    | other -> failwith $"%s{context}: readdir: %A{other}"

                kinds system []
                |> List.filter (fun kind -> kind <> DirectoryEntryKind.Directory)
                |> shouldEqual [ DirectoryEntryKind.Fifo ]
            | other -> failwith $"%s{context}: open(own): %A{other}"

            UnixSystem.checkInvariants system |> shouldEqual []
