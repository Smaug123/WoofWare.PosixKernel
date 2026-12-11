namespace WoofWare.PosixKernel.Test

open System
open System.Collections.Immutable
open System.IO
open System.Reflection
open System.Runtime.InteropServices
open FsCheck
open FsCheck.FSharp
open FsUnitTyped
open NUnit.Framework
open WoofWare.PosixKernel

/// The Linux syscalls a file copy is made of: `futimens(2)` with explicit
/// times (glibc's `utimensat(2)` with a null pathname), `ioctl(FICLONE)` and
/// `copy_file_range(2)` at the descriptions' own offsets.
///
/// The rows come from `docs/plans/2026-08-23-posix-kernel-extraction/copy-file-syscalls.c`,
/// run on Linux 6.18.5 (aarch64, root in the container, tmpfs and ext4 alike);
/// its output is beside it, and both kinds matrices are replayed cell by cell
/// from that output, embedded; the rest are
/// literals here, and the copy's arithmetic is held to a naive reference over
/// generated files.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestCopyFileSyscalls =

    let private context : string = "TestCopyFileSyscalls"

    let private config : Config = Config.QuickThrowOnFailure.WithMaxTest 500

    let private epoch : UnixTimestamp = UnixTimestamp.ofMillisecondsSinceEpoch 0L

    let private uid (raw : uint32) : UserId = UserId.parseOrFail context raw
    let private gid (raw : uint32) : GroupId = GroupId.parseOrFail context raw

    let private owner (user : uint32) (group : uint32) : InodeOwner =
        {
            User = uid user
            Group = gid group
        }

    let private mode (bits : int) : PermissionBits = PermissionBits.parseOrFail context bits

    let private name (text : string) : DirectoryEntryName =
        DirectoryEntryName.parseOrFail context text

    let private bytes (text : string) : ImmutableArray<byte> =
        Text.Encoding.ASCII.GetBytes text |> ImmutableArray.CreateRange

    let private u1000 : Credentials = Credentials.ofIds (uid 1000u) (gid 1000u) []

    let private root : Credentials = Owners.root

    /// The clock `systemOn` starts every process at, past every timestamp of
    /// a hand-built filesystem.
    let private later : int64 = 5_000_000_000L

    /// A filesystem holding `files`, each `(name, owner, mode, contents)`
    /// directly under the root, every inode stamped at the epoch.
    let private filesystem (files : (string * InodeOwner * int * string) list) : VirtualFileSystem =
        files
        |> List.fold
            (fun vfs (fileName, by, bits, contents) ->
                GraphMutators.createFile
                    (VirtualFileSystem.root vfs)
                    (name fileName)
                    (mode bits)
                    by
                    epoch
                    (bytes contents)
                    vfs
                |> function
                    | Ok (_, vfs) -> vfs
                    | Error error -> failwith $"creating %s{fileName}: %O{error}"
            )
            (VirtualFileSystem.empty EntryNameMatching.Bytes epoch (owner 0u 0u))

    let private systemOnWith
        (configure : UnixBootImage<int, string, unit> -> UnixBootImage<int, string, unit>)
        (platform : SimulatedUnixPlatform)
        (credentials : Credentials)
        (vfs : VirtualFileSystem)
        : UnixSystem<int, string, unit>
        =
        let system : UnixSystem<int, string, unit> =
            UnixSystem.initial platform
            |> configure
            |> Launched.bootWith (Launched.credentials credentials) UnixSystem.pipedStandardStreams 0 (CpuId 0)

        system
        |> UnixSystem.advanceClock later
        |> Kernel.mapMachine (fun machine ->
            { machine with
                CommittedFileSystem = CommittedFileSystem.initial vfs
            }
        )
        |> Lone.mapProc (fun proc ->
            { proc with
                CurrentDirectoryInode = VirtualFileSystem.root vfs
            }
        )
        |> Lone.restand

    let private systemOn
        (platform : SimulatedUnixPlatform)
        (credentials : Credentials)
        (vfs : VirtualFileSystem)
        : UnixSystem<int, string, unit>
        =
        systemOnWith id platform credentials vfs

    let private inodeAt (system : UnixSystem<int, string, unit>) (fileName : string) : InodeNumber =
        match
            Lone.UnixPathResolution.resolvePath
                AtDirectory.CurrentDirectory
                SymlinkPolicy.NoFollowFinal
                (UnixPath.parseOrFail context ("/" + fileName))
                system
        with
        | Ok inode -> inode
        | Error error -> failwith $"/%s{fileName}: %O{error}"

    let private entryOf (system : UnixSystem<int, string, unit>) (fileName : string) : Inode =
        match VirtualFileSystem.tryGet (inodeAt system fileName) (UnixSystem.fileSystem system) with
        | Some entry -> entry
        | None -> failwith $"/%s{fileName} is absent"

    let private contentsOf (system : UnixSystem<int, string, unit>) (fileName : string) : byte[] =
        match (entryOf system fileName).Content with
        | InodeContent.RegularFile (contents, _) -> contents |> FileContents.toImmutableArray |> Seq.toArray
        | other -> failwith $"/%s{fileName} is %A{other}"

    let private modeOf (system : UnixSystem<int, string, unit>) (fileName : string) : int =
        PermissionBits.toInt (Inode.permissions (entryOf system fileName))

    let private withRegistry
        (registry : FileDescriptorRegistry)
        (system : UnixSystem<int, string, unit>)
        : UnixSystem<int, string, unit>
        =
        Lone.withFileDescriptors registry system

    let private opened
        (fileName : string)
        (access : FileAccessMode)
        (system : UnixSystem<int, string, unit>)
        : int * UnixSystem<int, string, unit>
        =
        let fd, registry =
            FileDescriptorRegistry.openFile
                (DescriptorFlags.none (SimulatedUnixPlatform.flavour (UnixSystem.platform system)))
                (OpenFileStatus.none (SimulatedUnixPlatform.flavour (UnixSystem.platform system)))
                false
                (ForgedName.ofInode system (inodeAt system fileName))
                (inodeAt system fileName)
                access
                (Lone.fileDescriptors system)

        fd, withRegistry registry system

    let private offsetOf (fd : int) (system : UnixSystem<int, string, unit>) : int64 =
        match FileDescriptorRegistry.tryFindTarget fd (Lone.fileDescriptors system) with
        | Some (OpenFileTarget.File (_, offset)) -> offset
        | other -> failwith $"fd %d{fd} names %A{other}"

    let private seekTo
        (fd : int)
        (offset : int64)
        (system : UnixSystem<int, string, unit>)
        : UnixSystem<int, string, unit>
        =
        withRegistry (FileDescriptorRegistry.setOffset fd offset (Lone.fileDescriptors system)) system

    let private answerText (answer : SyscallAnswer) : string =
        match answer with
        | SyscallAnswer.Completed count -> string<int64> count
        | SyscallAnswer.Failed error -> $"%O{error}"

    // ------------------------------------------------------------- descriptor kinds

    /// The kinds of descriptor the probe made, by the name it printed.
    let private kinds : string list =
        [
            "file-ro"
            "file-wo"
            "file-rw"
            "dir"
            "pipe-r"
            "pipe-w"
            "socket"
            "port"
            "closed"
            "fd9999"
        ]

    /// A descriptor of the kind the probe called `kind`, onto `fileName` where
    /// it names a file. "closed" is a number nothing was ever given, as the
    /// probe's was by the time it was used.
    let private make
        (kind : string)
        (fileName : string)
        (system : UnixSystem<int, string, unit>)
        : int * UnixSystem<int, string, unit>
        =
        match kind with
        | "file-ro" -> opened fileName FileAccessMode.ReadOnly system
        | "file-wo" -> opened fileName FileAccessMode.WriteOnly system
        | "file-rw" -> opened fileName FileAccessMode.ReadWrite system
        | "dir" ->
            let fd, registry =
                FileDescriptorRegistry.openDirectory
                    (DescriptorFlags.none (SimulatedUnixPlatform.flavour (UnixSystem.platform system)))
                    (OpenFileStatus.none (SimulatedUnixPlatform.flavour (UnixSystem.platform system)))
                    false
                    (ForgedName.ofInode system (VirtualFileSystem.root (UnixSystem.fileSystem system)))
                    (VirtualFileSystem.root (UnixSystem.fileSystem system))
                    (Lone.fileDescriptors system)

            fd, withRegistry registry system
        | "pipe-r"
        | "pipe-w" ->
            match UnixPipe.tryPipe2 (Callers.leader system) 0 (UserBuffer.Mapped ()) system with
            | Ok (Pipe2Answer.Created (readFd, writeFd), system) ->
                (if kind = "pipe-r" then readFd else writeFd), system
            | other -> failwith $"pipe2: %A{other}"
        | "socket" ->
            match UnixSocket.trySocket (Callers.leader system) 2 1 0 system with
            | Ok (DescriptorAnswer.Returned fd, system) -> fd, system
            | other -> failwith $"socket: %A{other}"
        | "port" ->
            match UnixPoll.tryEpollCreate1 (Callers.leader system) 0 system with
            | Ok (DescriptorAnswer.Returned fd, system) -> fd, system
            | other -> failwith $"epoll_create1: %A{other}"
        | "closed" -> 700, system
        | "fd9999" -> 9999, system
        | other -> failwith $"unknown kind %s{other}"

    let private kindsSystemWith
        (configure : UnixBootImage<int, string, unit> -> UnixBootImage<int, string, unit>)
        : UnixSystem<int, string, unit>
        =
        systemOnWith
            configure
            SimulatedUnixPlatform.linuxX64
            root
            (filesystem [ "ksrc", owner 0u 0u, 0o644, "hello" ; "kdst", owner 0u 0u, 0o644, "" ])

    let private kindsSystem () : UnixSystem<int, string, unit> = kindsSystemWith id

    /// The probe's two kinds matrices as it printed them on tmpfs: the lines
    /// starting "in=" between the tmpfs run's header and the ext4 run's, whose
    /// rows are identical.
    let private kindsRows : Lazy<string list> =
        lazy
            let assembly = Assembly.GetExecutingAssembly ()
            let resource = "WoofWare.PosixKernel.Test.copyFileSyscalls.linux.txt"

            use stream =
                match assembly.GetManifestResourceStream resource with
                | null -> failwith $"embedded resource %s{resource} not found"
                | stream -> stream

            use reader = new StreamReader (stream)

            let lines =
                reader.ReadToEnd().Split ('\n', StringSplitOptions.RemoveEmptyEntries)
                |> Array.toList
                |> List.map _.Trim()

            let tmpfs =
                lines
                |> List.skipWhile (fun line -> not (line.StartsWith ("base /dev/shm", StringComparison.Ordinal)))
                |> List.takeWhile (fun line -> line <> "===EXT4")

            let ext4 = lines |> List.skipWhile (fun line -> line <> "===EXT4")

            let rows (section : string list) =
                section
                |> List.filter (fun line -> line.StartsWith ("in=", StringComparison.Ordinal))

            if rows tmpfs <> rows ext4 then
                failwith
                    "the probe's tmpfs and ext4 kinds rows differ; decide which filesystem the model is answering for"

            rows tmpfs

    let private copyFileRangeAnswer
        (inFd : int)
        (outFd : int)
        (length : uint64)
        (flags : int)
        (system : UnixSystem<int, string, unit>)
        : SyscallAnswer * UnixSystem<int, string, unit>
        =
        match UnixReadWrite.tryCopyFileRange (Callers.leader system) inFd outFd length flags system with
        | Ok result -> result
        | Error refusal ->
            failwith
                $"copy_file_range(%d{inFd}, %d{outFd}, %d{length}, %d{flags}): %s{CopyFileRangeRefusal.describe refusal}"

    [<Test>]
    let ``copy_file_range answers the measured matrix over every pair of descriptor kinds`` () : unit =
        let rows = kindsRows.Force () |> List.filter (fun line -> line.Contains "len5=")

        rows.Length |> shouldEqual 100

        for row in rows do
            let parts = row.Split ('|', StringSplitOptions.TrimEntries)
            let header = parts.[0].Split (' ', StringSplitOptions.RemoveEmptyEntries)
            let inKind = header.[0].Substring "in=".Length
            let outKind = header.[1].Substring "out=".Length

            let measured =
                parts.[1..] |> Array.map (fun cell -> cell.Substring (cell.IndexOf '=' + 1))

            let actual =
                [| 5UL, 0 ; 0UL, 0 ; 5UL, 1 |]
                |> Array.map (fun (length, flags) ->
                    let inFd, system = make inKind "ksrc" (kindsSystem ())
                    let outFd, system = make outKind "kdst" system
                    copyFileRangeAnswer inFd outFd length flags system |> fst |> answerText
                )

            if actual <> measured then
                failwith $"%s{row}: the model answered %A{actual}"

    [<Test>]
    let ``FICLONE answers the measured matrix over every pair of descriptor kinds`` () : unit =
        let rows = kindsRows.Force () |> List.filter (fun line -> line.Contains " : ")

        rows.Length |> shouldEqual 10

        for row in rows do
            let inKind = row.Substring("in=".Length).Split(' ').[0]

            let cells =
                row.Substring(row.IndexOf " : " + 3).Split (' ', StringSplitOptions.RemoveEmptyEntries)

            for cell in cells do
                let outKind = cell.Substring (0, cell.IndexOf '=')
                let measured = cell.Substring (cell.IndexOf '=' + 1)
                let source, system = make inKind "ksrc" (kindsSystem ())
                let destination, system = make outKind "kdst" system

                match UnixDescriptor.tryFileClone (Callers.leader system) destination source system with
                | Ok (SyscallAnswer.Failed error, after) ->
                    if $"%O{error}" <> measured then
                        failwith $"in=%s{inKind} out=%s{outKind}: measured %s{measured}, the model answered %O{error}"

                    after |> shouldEqual system
                | Ok (SyscallAnswer.Completed result, _) ->
                    failwith
                        $"in=%s{inKind} out=%s{outKind}: measured %s{measured}, the model completed with %d{result}"
                | Error refusal ->
                    failwith $"in=%s{inKind} out=%s{outKind}: refused, %s{FileCloneRefusal.describe refusal}"

    [<Test>]
    let ``copy_file_range and FICLONE are Linux calls, and refuse a mount they were not measured on`` () : unit =
        let darwin =
            systemOn
                SimulatedUnixPlatform.macOsArm64
                (Credentials.ofIds (uid 501u) (gid 20u) [])
                (filesystem [ "f", owner 501u 20u, 0o644, "hello" ; "g", owner 501u 20u, 0o644, "" ])

        let inFd, darwin = opened "f" FileAccessMode.ReadOnly darwin
        let outFd, darwin = opened "g" FileAccessMode.WriteOnly darwin

        UnixReadWrite.tryCopyFileRange (Callers.leader darwin) inFd outFd 5UL 0 darwin
        |> Result.map fst
        |> shouldEqual (Error (CopyFileRangeRefusal.UnmodelledFlavour SimulatedUnixFlavour.Darwin))

        UnixDescriptor.tryFileClone (Callers.leader darwin) outFd inFd darwin
        |> Result.map fst
        |> shouldEqual (Error (FileCloneRefusal.UnmodelledFlavour SimulatedUnixFlavour.Darwin))

        let nfs =
            kindsSystemWith (
                UnixBootImage.tryWithMount (Some EmulatedMount.Nfs)
                >> Configured.expectOk MountRefusal.describe
            )

        let inFd, nfs = opened "ksrc" FileAccessMode.ReadOnly nfs
        let outFd, nfs = opened "kdst" FileAccessMode.WriteOnly nfs

        UnixReadWrite.tryCopyFileRange (Callers.leader nfs) inFd outFd 5UL 0 nfs
        |> Result.map fst
        |> shouldEqual (Error (CopyFileRangeRefusal.UnmeasuredFileSystem EmulatedFileSystemType.Nfs))

        UnixDescriptor.tryFileClone (Callers.leader nfs) outFd inFd nfs
        |> Result.map fst
        |> shouldEqual (Error (FileCloneRefusal.UnmeasuredFileSystem EmulatedFileSystemType.Nfs))

        // A refusal the descriptors earn first is still answered.
        UnixReadWrite.tryCopyFileRange (Callers.leader nfs) inFd 9999 5UL 0 nfs
        |> Result.map fst
        |> shouldEqual (Ok (SyscallAnswer.Failed UnixError.EBADF))

    // ------------------------------------------------------------- copy_file_range's arithmetic

    [<Test>]
    let ``copy_file_range copies the measured rows`` () : unit =
        let system =
            systemOn
                SimulatedUnixPlatform.linuxX64
                root
                (filesystem
                    [
                        "src", owner 0u 0u, 0o640, "hello world"
                        "dst", owner 0u 0u, 0o644, ""
                        "ten", owner 0u 0u, 0o640, "0123456789"
                        "abc", owner 0u 0u, 0o644, "abc"
                    ])

        let now = UnixSystem.realtime system

        // The whole of a short file, from both offsets, then 0 at the end with
        // nothing moved.
        let inFd, s = opened "src" FileAccessMode.ReadOnly system
        let outFd, s = opened "dst" FileAccessMode.WriteOnly s
        let answer, s = copyFileRangeAnswer inFd outFd 11UL 0 s
        answer |> shouldEqual (SyscallAnswer.Completed 11L)
        contentsOf s "dst" |> shouldEqual ((bytes "hello world") |> Seq.toArray)
        offsetOf inFd s |> shouldEqual 11L
        offsetOf outFd s |> shouldEqual 11L
        (entryOf s "src").Times |> shouldEqual (entryOf system "src").Times

        (entryOf s "dst").Times
        |> shouldEqual
            { (entryOf system "dst").Times with
                Modification = now
                StatusChange = now
            }

        let s2 = UnixSystem.advanceClock 1_000_000_000L s

        let answer, after = copyFileRangeAnswer inFd outFd 11UL 0 s2
        answer |> shouldEqual (SyscallAnswer.Completed 0L)
        after |> shouldEqual s2

        // More than remains, from the middle, into an offset past the end: the
        // gap is zeroes.
        let inFd, s = opened "ten" FileAccessMode.ReadOnly system
        let outFd, s = opened "abc" FileAccessMode.WriteOnly s
        let s = s |> seekTo inFd 4L |> seekTo outFd 6L
        let answer, s = copyFileRangeAnswer inFd outFd 100UL 0 s
        answer |> shouldEqual (SyscallAnswer.Completed 6L)

        contentsOf s "abc"
        |> shouldEqual
            [|
                0x61uy
                0x62uy
                0x63uy
                0uy
                0uy
                0uy
                0x34uy
                0x35uy
                0x36uy
                0x37uy
                0x38uy
                0x39uy
            |]

        offsetOf inFd s |> shouldEqual 10L
        offsetOf outFd s |> shouldEqual 12L

        // From offset 0, SSIZE_MAX and SIZE_MAX copy what remains.
        for length in [ uint64 Int64.MaxValue ; UInt64.MaxValue ] do
            let inFd, s = opened "src" FileAccessMode.ReadOnly system
            let outFd, s = opened "dst" FileAccessMode.WriteOnly s

            copyFileRangeAnswer inFd outFd length 0 s
            |> fst
            |> shouldEqual (SyscallAnswer.Completed 11L)

        // From past the source's end: 0.
        let inFd, s = opened "src" FileAccessMode.ReadOnly system
        let outFd, s = opened "dst" FileAccessMode.WriteOnly s
        let s = seekTo inFd (Int64.MaxValue - 2L) s
        let answer, after = copyFileRangeAnswer inFd outFd 5UL 0 s
        answer |> shouldEqual (SyscallAnswer.Completed 0L)
        after |> shouldEqual s

        // Into a destination at INT64_MAX: EFBIG, whatever the source and the
        // length, and nothing moves.
        for contents in [ "h" ; "hello" ; "" ] do
            for length in [ 1UL ; 5UL ; 0UL ] do
                let system =
                    systemOn
                        SimulatedUnixPlatform.linuxX64
                        root
                        (filesystem [ "s", owner 0u 0u, 0o644, contents ; "t", owner 0u 0u, 0o644, "" ])

                let inFd, s = opened "s" FileAccessMode.ReadOnly system
                let outFd, s = opened "t" FileAccessMode.WriteOnly s
                let s = seekTo outFd Int64.MaxValue s

                copyFileRangeAnswer inFd outFd length 0 s
                |> shouldEqual (SyscallAnswer.Failed UnixError.EFBIG, s)

        // Every flag bit alone is EINVAL.
        for bit in 0..31 do
            copyFileRangeAnswer inFd outFd 5UL (1 <<< bit) s
            |> shouldEqual (SyscallAnswer.Failed UnixError.EINVAL, s)

    [<Test>]
    let ``copy_file_range within one file is EINVAL exactly where the shortened ranges overlap`` () : unit =
        let system =
            systemOn SimulatedUnixPlatform.linuxX64 root (filesystem [ "same", owner 0u 0u, 0o644, "0123456789" ])

        let a, s = opened "same" FileAccessMode.ReadWrite system
        let b, s = opened "same" FileAccessMode.ReadWrite s

        let row (inFd : int) (inAt : int64) (outFd : int) (outAt : int64) (length : uint64) : string =
            let s = s |> seekTo a 0L |> seekTo b 0L |> seekTo inFd inAt |> seekTo outFd outAt
            copyFileRangeAnswer inFd outFd length 0 s |> fst |> answerText

        // The probe's rows, as it printed them.
        row a 0L a 0L 5UL |> shouldEqual "EINVAL"
        row a 0L b 3L 5UL |> shouldEqual "EINVAL"
        row a 0L b 5L 5UL |> shouldEqual "5"
        row a 0L b 5L 6UL |> shouldEqual "EINVAL"
        row a 8L b 0L 5UL |> shouldEqual "2"
        row a 2L b 0L 5UL |> shouldEqual "EINVAL"
        row a 0L b 12L 20UL |> shouldEqual "10"
        row a 0L a 0L 0UL |> shouldEqual "0"

    // ------------------------------------------------------------- copy_file_range's offset wrap

    /// The lines `docs/probes/copy-file-range-overflow/copy-file-range-overflow.c`
    /// printed on Linux 6.18.5 (tmpfs, uid 1000), embedded.
    let private overflowLines : Lazy<string list> =
        lazy
            let assembly = Assembly.GetExecutingAssembly ()
            let resource = "WoofWare.PosixKernel.Test.copy-file-range-overflow.linux.txt"

            use stream =
                match assembly.GetManifestResourceStream resource with
                | null -> failwith $"embedded resource %s{resource} not found"
                | stream -> stream

            use reader = new StreamReader (stream)

            reader.ReadToEnd().Split ('\n', StringSplitOptions.RemoveEmptyEntries)
            |> Array.toList
            |> List.map _.Trim()

    /// The value of the `key=value` token among `tokens`.
    let private tokenValue (key : string) (tokens : string[]) : string =
        match
            tokens
            |> Array.tryFind (fun token -> token.StartsWith (key + "=", StringComparison.Ordinal))
        with
        | Some token -> token.Substring (key.Length + 1)
        | None -> failwith $"no %s{key}= among %A{tokens}"

    /// The answer a probe row printed after its `->`.
    let private measuredAnswer (tokens : string[]) : string =
        match Array.tryFindIndex (fun token -> token = "->") tokens with
        | Some index -> tokens.[index + 1]
        | None -> failwith $"no answer among %A{tokens}"

    /// The probe's files: a 5-byte "src" (or `source`) and an empty "dst", both
    /// uid 1000's, copied by uid 1000.
    let private overflowSystem (source : string) : UnixSystem<int, string, unit> =
        systemOn
            SimulatedUnixPlatform.linuxX64
            u1000
            (filesystem
                [
                    "src", owner 1000u 1000u, 0o644, source
                    "dst", owner 1000u 1000u, 0o644, ""
                ])

    [<Test>]
    let ``copy_file_range answers the measured grid of offsets and lengths around the 64-bit wrap`` () : unit =
        // The probe's `form=desc` rows: the descriptions at the offsets, NULL
        // offset pointers, the only form this kernel expresses. Its `form=ptr`
        // rows answered the same at every point.
        let rows =
            overflowLines.Force ()
            |> List.filter (fun line -> line.StartsWith ("GRID form=desc ", StringComparison.Ordinal))

        rows.Length |> shouldEqual 1300

        let system = overflowSystem "hello"
        let inFd, system = opened "src" FileAccessMode.ReadOnly system
        let outFd, system = opened "dst" FileAccessMode.WriteOnly system

        let check (row : string) : Result<string, string> =
            let tokens = row.Split (' ', StringSplitOptions.RemoveEmptyEntries)

            let inAt =
                Int64.Parse (tokenValue "in" tokens, Globalization.CultureInfo.InvariantCulture)

            let outAt =
                Int64.Parse (tokenValue "out" tokens, Globalization.CultureInfo.InvariantCulture)

            let length =
                UInt64.Parse (tokenValue "len" tokens, Globalization.CultureInfo.InvariantCulture)

            let inPos = tokenValue "inpos" tokens
            let outPos = tokenValue "outpos" tokens
            let expected = $"%s{measuredAnswer tokens} inpos=%s{inPos} outpos=%s{outPos}"

            let before = system |> seekTo inFd inAt |> seekTo outFd outAt

            match UnixReadWrite.tryCopyFileRange (Callers.leader before) inFd outFd length 0 before with
            | Ok (answer, after) ->
                let actual =
                    $"%s{answerText answer} inpos=%d{offsetOf inFd after} outpos=%d{offsetOf outFd after}"

                match answer with
                | SyscallAnswer.Failed _ when after <> before -> Error $"%s{row}: failed, but the system changed"
                | _ when actual <> expected -> Error $"%s{row}: the model answered %s{actual}"
                | _ -> Ok (measuredAnswer tokens)
            | Error (CopyFileRangeRefusal.ExceedsRepresentableLength _) when
                outAt > int64 Int32.MaxValue && measuredAnswer tokens |> Seq.forall Char.IsDigit
                ->
                // Linux wrote a few bytes far into a sparse file, which this
                // kernel cannot hold, and says so rather than answering.
                Ok "refused"
            | Error refusal -> Error $"%s{row}: refused, %s{CopyFileRangeRefusal.describe refusal}"

        let results = rows |> List.map check

        results
        |> List.choose (fun result ->
            match result with
            | Error message -> Some message
            | Ok _ -> None
        )
        |> shouldEqual []

        // The wrap is reached, both ways round, and so is every later check.
        let answered =
            results
            |> List.choose (fun result ->
                match result with
                | Ok answer -> Some answer
                | Error _ -> None
            )
            |> List.countBy id
            |> Map.ofList

        for answer in [ "EOVERFLOW" ; "EFBIG" ; "0" ; "4" ; "5" ] do
            answered |> Map.containsKey answer |> shouldEqual true

    /// The descriptors the probe's ORDER row `label` made, and the flags it
    /// passed, in a fresh system; `None` for the one row this kernel cannot
    /// make, a copy between two filesystems (it has one mount).
    let private orderRow (label : string) : (int * int * int * UnixSystem<int, string, unit>) option =
        let at
            (fileName : string)
            (access : FileAccessMode)
            (offset : int64)
            (system : UnixSystem<int, string, unit>)
            : int * UnixSystem<int, string, unit>
            =
            let fd, system = opened fileName access system
            fd, seekTo fd offset system

        let system = overflowSystem "hello"

        match label with
        | "closed-in" ->
            let outFd, s = at "dst" FileAccessMode.WriteOnly 1L system
            Some (700, outFd, 0, s)
        | "closed-out" ->
            let inFd, s = at "src" FileAccessMode.ReadOnly 1L system
            Some (inFd, 700, 0, s)
        | "flags1" ->
            let inFd, s = at "src" FileAccessMode.ReadOnly 1L system
            let outFd, s = at "dst" FileAccessMode.WriteOnly 0L s
            Some (inFd, outFd, 1, s)
        | "dir-in" ->
            let inFd, s = make "dir" "src" system
            let outFd, s = at "dst" FileAccessMode.WriteOnly 1L s
            Some (inFd, outFd, 0, s)
        | "dir-out" ->
            let inFd, s = at "src" FileAccessMode.ReadOnly 1L system
            let outFd, s = make "dir" "dst" s
            Some (inFd, outFd, 0, s)
        | "pipe-in" ->
            let inFd, s = make "pipe-r" "src" system
            let outFd, s = at "dst" FileAccessMode.WriteOnly 1L s
            Some (inFd, outFd, 0, s)
        | "socket-out" ->
            let inFd, s = at "src" FileAccessMode.ReadOnly 1L system
            let outFd, s = make "socket" "dst" s
            Some (inFd, outFd, 0, s)
        | "write-only-in" ->
            let inFd, s = at "src" FileAccessMode.WriteOnly 1L system
            let outFd, s = at "dst" FileAccessMode.WriteOnly 0L s
            Some (inFd, outFd, 0, s)
        | "read-only-out" ->
            let inFd, s = at "src" FileAccessMode.ReadOnly 1L system
            let outFd, s = at "dst" FileAccessMode.ReadOnly 0L s
            Some (inFd, outFd, 0, s)
        | "cross-filesystem" -> None
        | "same-description" ->
            let fd, s = at "src" FileAccessMode.ReadWrite 1L system
            Some (fd, fd, 0, s)
        | "same-file" ->
            let inFd, s = at "src" FileAccessMode.ReadOnly 1L system
            let outFd, s = at "src" FileAccessMode.WriteOnly 2L s
            Some (inFd, outFd, 0, s)
        | "destination-at-max" ->
            let inFd, s = at "src" FileAccessMode.ReadOnly 0L system
            let outFd, s = at "dst" FileAccessMode.WriteOnly Int64.MaxValue s
            Some (inFd, outFd, 0, s)
        | "source-at-end" ->
            let inFd, s = at "src" FileAccessMode.ReadOnly 5L system
            let outFd, s = at "dst" FileAccessMode.WriteOnly 0L s
            Some (inFd, outFd, 0, s)
        | "empty-source" ->
            let system = overflowSystem ""
            let inFd, s = at "src" FileAccessMode.ReadOnly 1L system
            let outFd, s = at "dst" FileAccessMode.WriteOnly 0L s
            Some (inFd, outFd, 0, s)
        | other -> failwith $"the probe printed an ORDER row this test does not know: %s{other}"

    [<Test>]
    let ``copy_file_range checks the offset wrap where the probe found it among its other checks`` () : unit =
        // Each row once with a length that wraps an offset and once with one
        // that does not: the wrap comes after every descriptor check and
        // before EFBIG, the overlap and the count shortened to the source's
        // end.
        let rows =
            overflowLines.Force ()
            |> List.filter (fun line -> line.StartsWith ("ORDER ", StringComparison.Ordinal) && line.Contains "->")

        rows
        |> List.map (fun row -> row.Substring("ORDER ".Length).Split(':').[0])
        |> shouldEqual
            [
                "closed-in"
                "closed-out"
                "flags1"
                "dir-in"
                "dir-out"
                "pipe-in"
                "socket-out"
                "write-only-in"
                "read-only-out"
                "cross-filesystem"
                "same-description"
                "same-file"
                "destination-at-max"
                "source-at-end"
                "empty-source"
            ]

        for row in rows do
            let label = row.Substring("ORDER ".Length).Split(':').[0]

            for case in row.Substring(row.IndexOf ':' + 1).Split '|' do
                let tokens = case.Split (' ', StringSplitOptions.RemoveEmptyEntries)

                let length =
                    UInt64.Parse (tokenValue "len" tokens, Globalization.CultureInfo.InvariantCulture)

                let measured = measuredAnswer tokens

                match orderRow label with
                | None -> ()
                | Some (inFd, outFd, flags, before) ->
                    let answer, after = copyFileRangeAnswer inFd outFd length flags before

                    if answerText answer <> measured then
                        failwith $"%s{row}: at length %d{length} the model answered %s{answerText answer}"

                    match answer with
                    | SyscallAnswer.Failed _ when after <> before ->
                        failwith $"%s{row}: at length %d{length} the model failed, but changed the system"
                    | _ -> ()

    [<Test>]
    let ``copy_file_range strips set-ID bits from its destination as a write does`` () : unit =
        // The probe's rows: uid 1000 copying into its own file, and root.
        for credentials, rows in
            [
                u1000,
                [
                    0o6755, 0o0755
                    0o6745, 0o2745
                    0o4644, 0o0644
                    0o2755, 0o0755
                    0o2644, 0o2644
                    0o1644, 0o1644
                ]
                root,
                [
                    0o6755, 0o6755
                    0o6745, 0o6745
                    0o4644, 0o4644
                    0o2755, 0o2755
                    0o2644, 0o2644
                    0o1644, 0o1644
                ]
            ] do
            for before, expected in rows do
                let system =
                    systemOn
                        SimulatedUnixPlatform.linuxX64
                        credentials
                        (filesystem [ "src", owner 0u 0u, 0o644, "hello" ; "dst", owner 1000u 1000u, before, "" ])

                let inFd, s = opened "src" FileAccessMode.ReadOnly system
                let outFd, s = opened "dst" FileAccessMode.WriteOnly s
                let answer, s = copyFileRangeAnswer inFd outFd 5UL 0 s
                answer |> shouldEqual (SyscallAnswer.Completed 5L)

                let actual = modeOf s "dst"

                if actual <> expected then
                    failwith
                        $"%O{credentials.EffectiveUser}, dst 0o%o{before}: expected 0o%o{expected}, got 0o%o{actual}"

    /// One generated copy between regular files: what each file holds, where
    /// each description stands, whether the two are one file, the destination's
    /// mode and owner, who copies, and how much is asked for.
    type private CopyCase =
        {
            Source : string
            Destination : string
            SameFile : bool
            SourceOffset : int64
            DestinationOffset : int64
            Length : uint64
            DestinationMode : int
            DestinationOwner : uint32
            Caller : uint32
        }

    let private copyCaseGen : Gen<CopyCase> =
        gen {
            let! source = Gen.choose (0, 12) |> Gen.map (fun n -> String ('s', n))
            let! destination = Gen.choose (0, 12) |> Gen.map (fun n -> String ('d', n))
            let! sameFile = Gen.elements [ false ; true ]
            let! sourceOffset = Gen.choose (0, 16) |> Gen.map int64
            let! destinationOffset = Gen.choose (0, 16) |> Gen.map int64

            let! length =
                Gen.oneof
                    [
                        Gen.choose (0, 20) |> Gen.map uint64
                        Gen.elements [ uint64 Int64.MaxValue ; UInt64.MaxValue ]
                        // Either side of where an offset of up to 16 wraps.
                        Gen.choose (0, 20) |> Gen.map (fun below -> UInt64.MaxValue - uint64 below)
                    ]

            let! destinationMode = Gen.choose (0, 0o7777)
            let! destinationOwner = Gen.elements [ 0u ; 1000u ; 2000u ]
            let! caller = Gen.elements [ 0u ; 1000u ]

            return
                {
                    Source = source
                    Destination = destination
                    SameFile = sameFile
                    SourceOffset = sourceOffset
                    DestinationOffset = destinationOffset
                    Length = length
                    DestinationMode = destinationMode
                    DestinationOwner = destinationOwner
                    Caller = caller
                }
        }

    [<Test>]
    let ``copy_file_range moves what a read then a pwrite would, or refuses a wrap or an overlap`` () : unit =
        // The reference is naive on purpose: an offset whose sum with the
        // length passes 2^64 - 1 is EOVERFLOW; otherwise the bytes from the
        // source's offset to its end, cut to the length; an overlap within one
        // file is EINVAL;
        // and the destination ends exactly as `pwrite` of those bytes leaves it,
        // `pwrite` being the measured write this copy is said to be.
        let property (case : CopyCase) : unit =
            let destinationName = if case.SameFile then "src" else "dst"

            let system =
                systemOn
                    SimulatedUnixPlatform.linuxX64
                    (if case.Caller = 0u then root else u1000)
                    (filesystem
                        [
                            "src", owner case.DestinationOwner case.DestinationOwner, case.DestinationMode, case.Source
                            "dst",
                            owner case.DestinationOwner case.DestinationOwner,
                            case.DestinationMode,
                            case.Destination
                        ])

            let inFd, system = opened "src" FileAccessMode.ReadOnly system
            let outFd, system = opened destinationName FileAccessMode.WriteOnly system

            let system =
                system |> seekTo inFd case.SourceOffset |> seekTo outFd case.DestinationOffset

            let sourceBytes = contentsOf system "src"

            let moved =
                if case.SourceOffset >= int64 sourceBytes.Length then
                    [||]
                else
                    let available = uint64 (int64 sourceBytes.Length - case.SourceOffset)
                    let count = int (min case.Length available)
                    Array.sub sourceBytes (int case.SourceOffset) count

            let overlaps =
                case.SameFile
                && moved.Length > 0
                && case.DestinationOffset < case.SourceOffset + int64 moved.Length
                && case.SourceOffset < case.DestinationOffset + int64 moved.Length

            let wraps (offset : int64) : bool =
                bigint offset + bigint case.Length > bigint UInt64.MaxValue

            let answer, after = copyFileRangeAnswer inFd outFd case.Length 0 system

            if wraps case.SourceOffset || wraps case.DestinationOffset then
                answer |> shouldEqual (SyscallAnswer.Failed UnixError.EOVERFLOW)
                after |> shouldEqual system
            elif overlaps then
                answer |> shouldEqual (SyscallAnswer.Failed UnixError.EINVAL)
                after |> shouldEqual system
            elif moved.Length = 0 then
                answer |> shouldEqual (SyscallAnswer.Completed 0L)
                after |> shouldEqual system
            else
                answer |> shouldEqual (SyscallAnswer.Completed (int64 moved.Length))

                let expected =
                    match
                        WriteOutcomes.admitThenPwrite
                            0
                            outFd
                            (ImmutableArray.CreateRange moved)
                            case.DestinationOffset
                            system
                    with
                    | Ok (WriteAnswer.Completed _, written) ->
                        written
                        |> seekTo inFd (case.SourceOffset + int64 moved.Length)
                        |> seekTo outFd (case.DestinationOffset + int64 moved.Length)
                    | other -> failwith $"pwrite: %A{other}"

                after |> shouldEqual expected

            UnixSystem.checkInvariants after |> shouldEqual []

        Check.One (config, Prop.forAll (Arb.fromGen copyCaseGen) property)

    [<Test>]
    let ``step answers copy_file_range and FICLONE as the functions do`` () : unit =
        let system = kindsSystem ()
        let inFd, system = opened "ksrc" FileAccessMode.ReadOnly system
        let outFd, system = opened "kdst" FileAccessMode.WriteOnly system

        match UnixSystem.tryStep (Callers.thread 0 system) (Syscall.CopyFileRange (inFd, outFd, 5UL, 0)) system with
        | Ok (SteppedCall.CopyFileRange (answer, after)) ->
            (answer, after) |> shouldEqual (copyFileRangeAnswer inFd outFd 5UL 0 system)
        | other -> failwith $"%A{other}"

        match UnixSystem.tryStep (Callers.thread 0 system) (Syscall.FileClone (outFd, inFd)) system with
        | Ok (SteppedCall.FileClone (answer, after)) ->
            Ok (answer, after)
            |> shouldEqual (UnixDescriptor.tryFileClone (Callers.leader system) outFd inFd system)

            answer |> shouldEqual (SyscallAnswer.Failed UnixError.EOPNOTSUPP)
        | other -> failwith $"%A{other}"

    // ------------------------------------------------------------- futimens

    let private atime : UnixTimestamp =
        UnixTimestamp.createOrFail context 1_000_000_000L 111_111_111

    let private mtime : UnixTimestamp =
        UnixTimestamp.createOrFail context 900_000_000L 222_222_222

    let private fieldsOf (time : UnixTimestamp) : TimespecFields =
        {
            Seconds = UnixTimestamp.seconds time
            Nanoseconds = int64 (UnixTimestamp.nanoseconds time)
        }

    /// `futimens(2)` with two explicit times, which glibc makes
    /// `utimensat(fd, NULL, times, 0)`.
    let private futimens
        (fd : int)
        (access : UnixTimestamp)
        (modification : UnixTimestamp)
        (system : UnixSystem<int, string, unit>)
        =
        UnixPathResolution.tryUtimensat
            (Callers.leader system)
            fd
            NullablePathArgument.Null
            (TimesArgument.Fields (fieldsOf access, fieldsOf modification))
            0
            system

    [<Test>]
    let ``futimens sets both times of a file or directory through any descriptor of its owner`` () : unit =
        for kind in [ "file-ro" ; "file-wo" ; "file-rw" ; "dir" ] do
            let system = kindsSystem ()
            let fd, system = make kind "ksrc" system

            let target =
                if kind = "dir" then
                    VirtualFileSystem.root (UnixSystem.fileSystem system)
                else
                    inodeAt system "ksrc"

            let before = (VirtualFileSystem.tryGet target (UnixSystem.fileSystem system)).Value

            match futimens fd atime mtime system with
            | Ok (SyscallAnswer.Completed 0L, after) ->
                let entry = (VirtualFileSystem.tryGet target (UnixSystem.fileSystem after)).Value

                entry
                |> shouldEqual
                    { before with
                        Times =
                            {
                                Access = atime
                                Modification = mtime
                                StatusChange = UnixSystem.realtime system
                                Birth = before.Times.Birth
                            }
                    }

                // Nothing but that inode changed.
                (Kernel.mapMachine
                    (fun machine ->
                        { machine with
                            CommittedFileSystem = (Kernel.machine system).CommittedFileSystem
                        }
                    )
                    after)
                |> shouldEqual system
            | other -> failwith $"%s{kind}: %A{other}"

    [<Test>]
    let ``futimens answers EBADF for a descriptor not held, and as the probe saw for each other kind`` () : unit =
        for kind in [ "closed" ; "fd9999" ] do
            let fd, system = make kind "ksrc" (kindsSystem ())

            futimens fd atime mtime system
            |> shouldEqual (Ok (SyscallAnswer.Failed UnixError.EBADF, system))

        // Both ends of a pipe report the times set through either.
        let kinds = kindsSystem ()

        match UnixPipe.tryPipe2 (Callers.leader kinds) 0 (UserBuffer.Mapped ()) kinds with
        | Ok (Pipe2Answer.Created (readFd, writeFd), system) ->
            for fd in [ readFd ; writeFd ] do
                match futimens fd atime mtime system with
                | Ok (SyscallAnswer.Completed 0L, after) ->
                    for pipeEnd in [ readFd ; writeFd ] do
                        match
                            UnixPathResolution.tryFstat (Callers.leader after) pipeEnd (UserBuffer.Mapped ()) after
                        with
                        | Ok (FileStatusAnswer.Reported status) ->
                            (status.AccessTime, status.ModificationTime) |> shouldEqual (atime, mtime)
                        | other -> failwith $"fd %d{fd}: fstat(%d{pipeEnd}): %A{other}"
                | other -> failwith $"fd %d{fd}: %A{other}"
        | other -> failwith $"pipe2: %A{other}"

        let fd, system = make "port" "ksrc" (kindsSystem ())

        futimens fd atime mtime system
        |> shouldEqual (Ok (SyscallAnswer.Failed UnixError.EOPNOTSUPP, system))

        let fd, system = make "socket" "ksrc" (kindsSystem ())

        match futimens fd atime mtime system with
        | Error (UTimensAtRefusal.Socket _) -> ()
        | other -> failwith $"socket: %A{other}"

    [<Test>]
    let ``futimens sets explicit times only for the owner or a privileged caller`` () : unit =
        // The probe's rows: uid 1000 on root's 0666 file opened O_RDWR is EPERM;
        // on its own 0444 file opened O_RDONLY it succeeds; root on uid 1000's
        // 0600 file succeeds.
        let rows =
            [
                u1000, owner 0u 0u, 0o666, FileAccessMode.ReadWrite, false
                u1000, owner 1000u 1000u, 0o444, FileAccessMode.ReadOnly, true
                root, owner 1000u 1000u, 0o600, FileAccessMode.ReadOnly, true
                // A member of the file's group who does not own it.
                Credentials.ofIds (uid 2000u) (gid 1000u) [], owner 1000u 1000u, 0o666, FileAccessMode.ReadWrite, false
            ]

        for credentials, by, bits, access, permitted in rows do
            let system =
                systemOn SimulatedUnixPlatform.linuxX64 credentials (filesystem [ "t", by, bits, "hello" ])

            let fd, system = opened "t" access system

            match futimens fd atime mtime system, permitted with
            | Ok (SyscallAnswer.Completed 0L, after), true ->
                (entryOf after "t").Times.Modification |> shouldEqual mtime
            | Ok (SyscallAnswer.Failed UnixError.EPERM, after), false -> after |> shouldEqual system
            | other, _ -> failwith $"%O{credentials.EffectiveUser} on 0o%o{bits}: %A{other}"

    [<Test>]
    let ``futimens stores any time exactly and never moves the birth time`` () : unit =
        let timestampGen =
            gen {
                let! seconds =
                    Gen.oneof
                        [
                            Gen.choose (-2_000_000_000, 2_000_000_000) |> Gen.map int64
                            Gen.elements [ -1L ; 0L ; int64 Int32.MaxValue ; int64 Int32.MaxValue + 1L ; 253402300799L ]
                        ]

                let! nanoseconds = Gen.choose (0, 999_999_999)
                return UnixTimestamp.createOrFail context seconds nanoseconds
            }

        let property (access : UnixTimestamp, modification : UnixTimestamp) : unit =
            let system = kindsSystem ()
            let fd, system = opened "ksrc" FileAccessMode.ReadOnly system

            match futimens fd access modification system with
            | Ok (SyscallAnswer.Completed 0L, after) ->
                let times = (entryOf after "ksrc").Times
                times.Access |> shouldEqual access
                times.Modification |> shouldEqual modification
                times.Birth |> shouldEqual (entryOf system "ksrc").Times.Birth

                let call =
                    Syscall.UTimensAt (
                        fd,
                        NullablePathArgument.Null,
                        TimesArgument.Fields (fieldsOf access, fieldsOf modification),
                        0
                    )

                match UnixSystem.tryStep (Callers.thread 0 system) call system with
                | Ok (SteppedCall.UTimensAt (SyscallAnswer.Completed 0L, stepped)) -> stepped |> shouldEqual after
                | other -> failwith $"step: %A{other}"
            | other -> failwith $"%A{other}"

        Check.One (config, Prop.forAll (Arb.fromGen (Gen.zip timestampGen timestampGen)) property)

/// The copy that needs a file longer than one Linux call moves (0x7FFFF000
/// bytes): the source, the bytes moved and the destination's new contents are
/// two gigabytes each, so like `TestTransferCountsLarge` it is `[<Explicit>]`,
/// and CI runs it by category in a step of its own. See AGENTS.md.
[<TestFixture>]
[<Category("LargeMemory")>]
[<Explicit>]
[<NonParallelizable>]
module TestCopyFileRangeLarge =

    /// One call moves at most 0x7FFFF000 bytes of a longer source, whatever
    /// was asked for beyond that: measured on a 7 GiB tmpfs by
    /// `copy-file-range-cap.c`.
    [<Test>]
    [<NonParallelizable>]
    let ``copy_file_range moves at most one call's worth`` () : unit =
        let length = int TestTransferCounts.LinuxMaxTransfer + 16

        let content =
            ImmutableCollectionsMarshal.AsImmutableArray (Array.zeroCreate<byte> length)

        let source, system =
            TestTransferCounts.withFile content 0L (TestTransferCounts.systemOn (SimulatedUnixPlatform.linuxX64, None))

        // A second, empty file beside it, opened for writing.
        let destination, system =
            let inode, filesystem =
                match
                    GraphMutators.createFile
                        (VirtualFileSystem.root (UnixSystem.fileSystem system))
                        (DirectoryEntryName.parseOrFail "TestCopyFileRangeLarge" "g")
                        (PermissionBits.parseOrFail "TestCopyFileRangeLarge" 0o644)
                        (InodeOwner.ofProcess (Lone.proc system).Credentials)
                        TestTransferCounts.epoch
                        ImmutableArray.Empty
                        (UnixSystem.fileSystem system)
                with
                | Ok pair -> pair
                | Error error -> failwith $"could not seed the destination: %O{error}"

            let fd, registry =
                FileDescriptorRegistry.openFile
                    (DescriptorFlags.none (SimulatedUnixPlatform.flavour (UnixSystem.platform system)))
                    (OpenFileStatus.none (SimulatedUnixPlatform.flavour (UnixSystem.platform system)))
                    false
                    (ForgedName.ofInode system inode)
                    inode
                    FileAccessMode.WriteOnly
                    (Lone.fileDescriptors system)

            fd,
            Kernel.mapMachine
                (fun machine ->
                    { machine with
                        CommittedFileSystem = CommittedFileSystem.initial filesystem
                    }
                )
                system
            |> Lone.withFileDescriptors registry

        match UnixReadWrite.tryCopyFileRange (Callers.leader system) source destination (uint64 length) 0 system with
        | Ok (SyscallAnswer.Completed moved, after) ->
            moved |> shouldEqual (int64 TestTransferCounts.LinuxMaxTransfer)
            TestTransferCounts.positionOf source after |> shouldEqual moved
            TestTransferCounts.positionOf destination after |> shouldEqual moved
        | other -> failwith $"expected a completed copy, got %A{other}"

        GC.Collect ()
