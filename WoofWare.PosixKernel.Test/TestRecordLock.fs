namespace WoofWare.PosixKernel.Test

open System
open System.IO
open System.Reflection
open FsCheck
open FsCheck.FSharp
open FsUnitTyped
open NUnit.Framework
open WoofWare.PosixKernel

/// Linux's record locks, `fcntl(F_SETLK)`: the rows `docs/probes/record-lock` measured, replayed, and
/// `RecordLocks` against a byte-by-byte reference.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestRecordLock =

    let private context : string = "TestRecordLock"

    /// The fields after the tag of each row tagged `tag`.
    let private rows : string -> string list list =
        use stream =
            Assembly.GetExecutingAssembly().GetManifestResourceStream "WoofWare.PosixKernel.Test.record-lock.linux.txt"

        use reader = new StreamReader (stream)

        let byTag =
            reader.ReadToEnd().Split ('\n', StringSplitOptions.RemoveEmptyEntries)
            |> Array.toList
            |> List.map (fun line -> line.Split ' ' |> Array.toList)
            |> List.groupBy List.head
            |> Map.ofList

        fun tag -> byTag.[tag] |> List.map List.tail

    /// `F_RDLCK`, `F_WRLCK` and `F_UNLCK`.
    let private readLock : int16 = 0s
    let private writeLock : int16 = 1s
    let private unlock : int16 = 2s

    let private range (lockType : int16) (start : int64) (length : int64) : RecordLockPointer =
        RecordLockPointer.Readable
            {
                Type = lockType
                Whence = 0s
                Start = start
                Length = length
            }

    /// `F_SETLK`, which must not be refused, and must change nothing if it fails.
    let private setLock
        (caller : Caller<int>)
        (fd : int)
        (lock : RecordLockPointer)
        (system : UnixSystem<int, string, unit>)
        : SyscallAnswer * UnixSystem<int, string, unit>
        =
        match UnixDescriptor.trySetRecordLock caller fd lock system with
        | Ok (SyscallAnswer.Failed _ as failed, after) ->
            after |> shouldEqual system
            failed, after
        | Ok (completed, after) ->
            UnixSystem.checkInvariants after |> shouldEqual []
            completed, after
        | Error refusal -> failwith $"F_SETLK: %s{RecordLockRefusal.describe refusal}"

    let private printed (answer : SyscallAnswer) : string =
        match answer with
        | SyscallAnswer.Completed value -> string<int64> value
        | SyscallAnswer.Failed error -> $"%O{error}"

    let private run : FcntlWorld.Run =
        FcntlWorld.runs |> List.find (fun run -> run.Name = "linux uid 1000")

    let private fresh () : UnixSystem<int, string, unit> = FcntlWorld.system run

    /// Another process, launched in the directory `fresh`'s first stands in, as the same user.
    let private another (system : UnixSystem<int, string, unit>) : ProcessId * UnixSystem<int, string, unit> =
        let launch =
            Launched.launch UnixSystem.pipedStandardStreams 0 (CpuId 0)
            |> Launched.credentials run.Caller
            |> ProcessLaunch.withCurrentDirectory (AbsoluteUnixPath.parseOrFail context "/w")

        match Machines.tryLaunch launch system with
        | Ok launched -> launched
        | Error refusal -> failwith $"launch: %s{ProcessCreationRefusal.describe refusal}"

    /// `open(2)` of `path` by `caller`, creating it if need be.
    let private openAs
        (caller : Caller<int>)
        (flags : int)
        (path : string)
        (system : UnixSystem<int, string, unit>)
        : int * UnixSystem<int, string, unit>
        =
        // Linux's O_CREAT.
        match
            OpenOutcomes.openPathIn (Caller.processId caller) (PathArg.ofText path) (flags ||| 0o100) 0o600 system
        with
        | Ok (DescriptorAnswer.Returned fd, system) -> fd, system
        | other -> failwith $"open(%s{path}): %A{other}"

    let private closeAs
        (caller : Caller<int>)
        (fd : int)
        (system : UnixSystem<int, string, unit>)
        : UnixSystem<int, string, unit>
        =
        match UnixDescriptor.tryClose caller fd system with
        | Ok (SyscallAnswer.Completed 0L, system) -> system
        | other -> failwith $"close(%d{fd}): %A{other}"

    [<Test>]
    let ``every descriptor answers as measured`` () : unit =
        let skipped =
            rows "K"
            |> List.choose (fun row ->
                let label =
                    match row with
                    | "file" :: mode :: _
                    | "dev-null" :: mode :: _
                    | "dev-zero" :: mode :: _
                    | "dev-urandom" :: mode :: _
                    | "pipe" :: mode :: _ -> $"%s{row.Head}-%s{mode}"
                    | _ -> row.Head

                match EveryDescriptor.tryMake label (fresh ()) with
                | None -> Some label
                | Some (fd, system) ->
                    let caller = Callers.leader system

                    let answers, _ =
                        (system, [ readLock ; writeLock ; unlock ])
                        ||> List.mapFold (fun system lockType -> setLock caller fd (range lockType 0L 1L) system)

                    (label, List.map printed answers) |> shouldEqual (label, List.skip 2 row)
                    None
            )

        skipped |> shouldEqual [ "dev-zero-rdwr" ]

    [<Test>]
    let ``every struct flock answers as measured`` () : unit =
        let fd, system = FcntlWorld.make "file-rdwr" (fresh ())
        let measured = rows "A"
        measured.Length |> shouldEqual 94

        for row in measured do
            let lock =
                RecordLockPointer.Readable
                    {
                        Type = int16 row.[0]
                        Whence = int16 row.[1]
                        Start = int64 row.[2]
                        Length = int64 row.[3]
                    }

            let answer, _ = setLock (Callers.leader system) fd lock system
            (row, printed answer) |> shouldEqual (row, row.[4])

    [<Test>]
    let ``the checks come in the order measured`` () : unit =
        let system = fresh ()
        let readOnly, system = FcntlWorld.make "file-rdonly" system
        let caller = Callers.leader system
        let badType = range 9s 0L 1L

        let answers =
            [
                "open", readOnly, RecordLockPointer.Unreadable
                "closed", 900, RecordLockPointer.Unreadable
                "closed-bad-type", 900, badType
                "rdonly-wrlck-bad-type", readOnly, badType
                "rdonly-wrlck-overflow", readOnly, range writeLock 5L Int64.MaxValue
            ]
            |> List.map (fun (name, fd, lock) -> [ name ; printed (fst (setLock caller fd lock system)) ])

        rows "P" |> shouldEqual answers

    /// Section H, but for the row of a descriptor a `fork` inherited, which this library models none of.
    [<Test>]
    let ``a lock is met by another process, by any name, and by no flock`` () : unit =
        let answered (name : string) : string =
            match rows "H" |> List.find (fun row -> row.Head = name) with
            | [ _ ; answer ] -> answer
            | row -> failwith $"unexpected row: %A{row}"

        let system = fresh ()
        let holder = Callers.leader system
        let held, system = openAs holder 2 "held" system

        let system =
            let call = Syscall.Link (PathArg.ofText "held", PathArg.ofText "held-again")

            match UnixSystem.tryStep holder call system with
            | Ok (SteppedCall.Link (SyscallAnswer.Completed 0L, system)) -> system
            | other -> failwith $"link: %A{other}"

        let answer, system = setLock holder held (range writeLock 0L 0L) system
        answer |> shouldEqual (SyscallAnswer.Completed 0L)

        let pid, system = another system
        let other = Caller.make pid 0
        let mine, system = openAs other 2 "held" system
        let again, system = openAs other 2 "held-again" system

        setLock other mine (range readLock 0L 1L) system
        |> fst
        |> printed
        |> shouldEqual (answered "setlk-other")

        setLock other again (range readLock 0L 1L) system
        |> fst
        |> printed
        |> shouldEqual (answered "setlk-other-by-second-name")

        // LOCK_EX | LOCK_NB
        match UnixDescriptor.tryFlock other mine 6 system with
        | Ok (SyscallOutcome.Answered answer, _) -> printed answer |> shouldEqual (answered "flock-ex-against-setlk")
        | other -> failwith $"flock: %A{other}"

    /// Section I: every epoll and inotify instance is one object, whoever made it, so a lock on one is met
    /// through any other, and closing any of a process's lets go of it.
    [<Test>]
    let ``epoll and inotify instances share their locks as measured`` () : unit =
        let measured = rows "I"
        measured.Length |> shouldEqual 9

        let made (caller : Caller<int>) (kind : string) (system : UnixSystem<int, string, unit>) =
            let answer =
                match kind with
                | "epoll" ->
                    UnixPoll.tryEpollCreate1 caller 0 system
                    |> Result.mapError (fun refusal -> $"%A{refusal}")
                | "inotify" ->
                    UnixInotify.tryInotifyInit1 caller 0 system
                    |> Result.mapError (fun refusal -> $"%A{refusal}")
                | "tcp" ->
                    UnixSocket.trySocket caller 2 1 0 system
                    |> Result.mapError (fun refusal -> $"%A{refusal}")
                | other -> failwith $"unknown kind %s{other}"

            match answer with
            | Ok (DescriptorAnswer.Returned fd, system) -> fd, system
            | other -> failwith $"%s{kind}: %A{other}"

        let parsed (text : string) : string * RecordLockPointer =
            match text.Split '-' with
            | [| kind ; "read" |] -> kind, range readLock 0L 1L
            | [| kind ; "write" |] -> kind, range writeLock 0L 1L
            | _ -> failwith $"unknown lock %s{text}"

        for row in measured do
            let heldKind, heldLock = parsed row.[0]
            let triedKind, triedLock = parsed row.[1]
            let system = fresh ()
            let holder = Callers.leader system
            let mine, system = made holder heldKind system
            let unrelated, system = made holder "inotify" system
            let answer, system = setLock holder mine heldLock system
            answer |> shouldEqual (SyscallAnswer.Completed 0L)

            let pid, system = another system
            let other = Caller.make pid 0
            let theirs, system = made other triedKind system
            let first, system = setLock other theirs triedLock system
            let _, system = setLock other theirs (range unlock 0L 1L) system
            let second, _ = closeAs holder unrelated system |> setLock other theirs triedLock

            (row, List.map printed [ first ; second ]) |> shouldEqual (row, List.skip 2 row)

    /// The three processes of a trace: each one's descriptors, and which file each names.
    type private Processes = Map<int, ProcessId * (int * int) list>

    [<Test>]
    let ``every call of three processes on two files is answered as measured`` () : unit =
        let measured = rows "T"
        measured.Length |> shouldEqual 2000
        let files = [ "trace0" ; "trace1" ]

        /// Process `i` given its descriptors: 0 and 1 onto file 0, and 2 onto file 1.
        let started (i : int) (pid : ProcessId) (processes : Processes) (system : UnixSystem<int, string, unit>) =
            let descriptors, system =
                (system, [ 0 ; 0 ; 1 ])
                ||> List.mapFold (fun system file ->
                    let fd, system = openAs (Caller.make pid 0) 2 files.[file] system
                    (fd, file), system
                )

            Map.add i (pid, descriptors) processes, system

        for trace, calls in measured |> List.groupBy List.head do
            let first = fresh ()
            let processes, system = started 0 (Lone.pid first) Map.empty first

            // The probe's watcher, which holds a descriptor onto each file throughout.
            let watcher, system = another system
            let watching = Caller.make watcher 0
            let _, system = openAs watching 2 files.[0] system
            let _, system = openAs watching 2 files.[1] system

            let processes, system =
                ((processes, system), [ 1 ; 2 ])
                ||> List.fold (fun (processes, system) i ->
                    let pid, system = another system
                    started i pid processes system
                )

            let mutable processes : Processes = processes
            let mutable system = system

            calls
            |> List.iteri (fun n row ->
                let where = $"trace %s{trace} call %d{n}: %A{row}"
                let i = int row.[1]
                let pid, descriptors = processes.[i]
                let caller = Caller.make pid 0
                let answered = row |> List.findIndex (fun field -> field = "->")
                let argument (k : int) : int = int row.[3 + k]

                let set (k : int) (value : int * int) : unit =
                    processes <- Map.add i (pid, List.updateAt k value descriptors) processes

                let answer =
                    match row.[2] with
                    | "L" ->
                        let lockType =
                            match row.[4] with
                            | "r" -> readLock
                            | "w" -> writeLock
                            | "u" -> unlock
                            | other -> failwith $"%s{where}: unknown type %s{other}"

                        let fd, _ = descriptors.[argument 0]

                        let answer, after =
                            setLock caller fd (range lockType (int64 row.[5]) (int64 row.[6])) system

                        system <- after
                        printed answer
                    | "C" ->
                        let fd, file = descriptors.[argument 0]
                        let again, after = closeAs caller fd system |> openAs caller 2 files.[file]
                        set (argument 0) (again, file)
                        system <- after
                        "0"
                    | "D" ->
                        let source, file = descriptors.[argument 0]
                        let target, _ = descriptors.[argument 1]

                        match UnixDescriptor.tryDup2 caller source target system with
                        | Ok (DescriptorAnswer.Returned fd, after) when fd = target ->
                            set (argument 1) (target, file)
                            system <- after
                            "0"
                        | other -> failwith $"%s{where}: %A{other}"
                    | "O" ->
                        let _, file = descriptors.[argument 0]
                        let again, after = openAs caller 0 files.[file] system
                        system <- closeAs caller again after
                        "0"
                    // A child of a fork has none of its parent's locks, and its end lets go of none.
                    | "F" -> "0"
                    | "X" ->
                        let _, after = UnixThreadLifecycle.exitGroup caller 0 system
                        UnixSystem.checkInvariants after |> shouldEqual []
                        let pid, after = another after
                        let started, after = started i pid processes after
                        processes <- started
                        system <- after
                        "0"
                    | other -> failwith $"%s{where}: unknown call %s{other}"

                (where, answer) |> shouldEqual (where, row.[answered + 1])

                // What F_GETLK found on each byte: one of the locks on it, if there are any.
                for file in [ 0 ; 1 ] do
                    let object =
                        let _, descriptors = processes.[i]

                        let fd = descriptors |> List.tryFind (fun (_, on) -> on = file) |> Option.map fst

                        // A process whose descriptors a `dup2` moved all onto the other file.
                        let owner, fd =
                            match fd with
                            | Some fd -> fst processes.[i], fd
                            | None -> watcher, 3 + file

                        let table = UnixSystem.fileDescriptors owner system

                        match FileDescriptorRegistry.tryFindWithId fd table with
                        | Some (id, description) -> OpenFileDescription.object id description
                        | None -> failwith $"%s{where}: descriptor %d{fd} is not open"

                    let holding (byte : int64) : string list =
                        processes
                        |> Map.toList
                        |> List.choose (fun (i, (pid, _)) ->
                            OpenFileTable.recordLocks object pid (UnixSystem.openFiles system)
                            |> RecordLocks.toList
                            |> List.tryFind (fun lock -> lock.First <= byte && byte <= lock.Last)
                            |> Option.map (fun lock ->
                                match lock.Mode with
                                | RecordLockMode.Read -> $"%d{i}r"
                                | RecordLockMode.Write -> $"%d{i}w"
                            )
                        )

                    let rec found (text : char list) : string list =
                        match text with
                        | [] -> []
                        | '.' :: rest -> "." :: found rest
                        | holder :: mode :: rest -> String [| holder ; mode |] :: found rest
                        | rest -> failwith $"%s{where}: unreadable table ending %A{rest}"

                    let found = found (List.ofSeq row.[answered + 2 + file])
                    found.Length |> shouldEqual 13

                    List.zip ([ 0L .. 11L ] @ [ Int64.MaxValue - 1L ]) found
                    |> List.iter (fun (byte, found) ->
                        match holding byte, found with
                        | [], "." -> ()
                        | holders, found when List.contains found holders -> ()
                        | holders, found ->
                            failwith
                                $"%s{where}: byte %d{byte} of file %d{file} is held by %A{holders}, and F_GETLK found %s{found}"
                    )
            )

    /// One call on the locks of one process.
    [<RequireQualifiedAccess>]
    type private Op =
        | Acquire of mode : RecordLockMode * first : int * last : int
        | Unlock of first : int * last : int

    let private opGen : Gen<Op> =
        gen {
            let! a = Gen.choose (0, 15)
            let! b = Gen.choose (0, 15)
            let first, last = min a b, max a b

            return!
                Gen.elements
                    [
                        Op.Acquire (RecordLockMode.Read, first, last)
                        Op.Acquire (RecordLockMode.Write, first, last)
                        Op.Unlock (first, last)
                    ]
        }

    let private applied (ops : Op list) : RecordLocks =
        (RecordLocks.empty, ops)
        ||> List.fold (fun locks op ->
            match op with
            | Op.Acquire (mode, first, last) ->
                RecordLocks.acquire
                    {
                        Mode = mode
                        First = int64 first
                        Last = int64 last
                    }
                    locks
            | Op.Unlock (first, last) -> RecordLocks.unlock (int64 first) (int64 last) locks
        )

    /// What each of the sixteen bytes is held as, kept one byte at a time.
    let private reference (ops : Op list) : RecordLockMode option list =
        (List.replicate 16 None, ops)
        ||> List.fold (fun bytes op ->
            let set (first : int) (last : int) (mode : RecordLockMode option) =
                bytes
                |> List.mapi (fun i held -> if first <= i && i <= last then mode else held)

            match op with
            | Op.Acquire (mode, first, last) -> set first last (Some mode)
            | Op.Unlock (first, last) -> set first last None
        )

    let private byteByByte (locks : RecordLocks) : RecordLockMode option list =
        List.init
            16
            (fun i ->
                RecordLocks.toList locks
                |> List.filter (fun lock -> lock.First <= int64 i && int64 i <= lock.Last)
                |> fun found ->
                    match found with
                    | [] -> None
                    | [ lock ] -> Some lock.Mode
                    | locks -> failwith $"byte %d{i} is in %d{locks.Length} locks"
            )

    [<Test>]
    let ``locks hold what a byte-by-byte account of them does, in one form`` () : unit =
        let property (ops : Op list, others : Op list) : bool =
            let locks = applied ops
            let other = applied others

            RecordLocks.isCanonical locks
            && byteByByte locks = reference ops
            && (locks = other) = (reference ops = reference others)

        // Few calls, so that two lists often come to the same thing.
        let opsGen = Gen.choose (0, 6) |> Gen.bind (fun n -> Gen.listOfLength n opGen)

        Check.One (
            Config.QuickThrowOnFailure.WithMaxTest 2000,
            Prop.forAll (Arb.fromGen (Gen.zip opsGen opsGen)) property
        )

    [<Test>]
    let ``a lock conflicts exactly where some byte is wanted and held, and one is a write`` () : unit =
        let property (ops : Op list, wanted : Op) : bool =
            match wanted with
            | Op.Unlock _ -> true
            | Op.Acquire (mode, first, last) ->

            let expected =
                reference ops
                |> List.indexed
                |> List.exists (fun (i, held) ->
                    match held with
                    | None -> false
                    | Some held ->
                        first <= i
                        && i <= last
                        && (held = RecordLockMode.Write || mode = RecordLockMode.Write)
                )

            RecordLocks.conflict
                {
                    Mode = mode
                    First = int64 first
                    Last = int64 last
                }
                (applied ops) = expected

        let opsGen = Gen.choose (0, 6) |> Gen.bind (fun n -> Gen.listOfLength n opGen)

        Check.One (
            Config.QuickThrowOnFailure.WithMaxTest 2000,
            Prop.forAll (Arb.fromGen (Gen.zip opsGen opGen)) property
        )

    /// The bytes at either end of what a lock can name.
    [<Test>]
    let ``locks reach the first and last bytes there are`` () : unit =
        let whole =
            {
                Mode = RecordLockMode.Write
                First = 0L
                Last = Int64.MaxValue
            }

        let locks = RecordLocks.acquire whole RecordLocks.empty
        RecordLocks.toList locks |> shouldEqual [ whole ]

        RecordLocks.unlock 0L Int64.MaxValue locks |> shouldEqual RecordLocks.empty

        RecordLocks.unlock 0L 0L locks
        |> RecordLocks.toList
        |> shouldEqual
            [
                { whole with
                    First = 1L
                }
            ]

        RecordLocks.unlock Int64.MaxValue Int64.MaxValue locks
        |> RecordLocks.toList
        |> shouldEqual
            [
                { whole with
                    Last = Int64.MaxValue - 1L
                }
            ]

    [<Test>]
    let ``a lock whose process has no descriptor onto the file, or is gone, is a defect`` () : unit =
        let system = fresh ()
        let pid = Lone.pid system

        let locked (owner : ProcessId) (object : OpenFileObject) (system : UnixSystem<int, string, unit>) =
            Kernel.mapMachine
                (fun machine ->
                    let lock =
                        {
                            Mode = RecordLockMode.Read
                            First = 0L
                            Last = 9L
                        }

                    match OpenFileTable.tryAcquireRecordLock object owner lock machine.OpenFiles with
                    | Some openFiles ->
                        { machine with
                            OpenFiles = openFiles
                        }
                    | None -> failwith "the lock was refused"
                )
                system

        UnixSystem.checkInvariants (locked pid OpenFileObject.AnonymousInode system)
        |> shouldEqual
            [
                UnixSystemDefect.DescriptorTable (
                    pid,
                    FileDescriptorRegistryDefect.RecordLockWithoutDescriptor OpenFileObject.AnonymousInode
                )
            ]

        let gone = ProcessId.parseOrFail context (ProcessId.toInt32 pid + 1)

        UnixSystem.checkInvariants (locked gone OpenFileObject.AnonymousInode system)
        |> shouldEqual [ UnixSystemDefect.RecordLockOfNoProcess (gone, OpenFileObject.AnonymousInode) ]

    [<Test>]
    let ``what has not been measured is refused`` () : unit =
        let fd, system = FcntlWorld.make "file-rdwr" (fresh ())

        for whence in [ 1s ; 2s ] do
            let lock =
                RecordLockPointer.Readable
                    {
                        Type = readLock
                        Whence = whence
                        Start = 0L
                        Length = 1L
                    }

            UnixDescriptor.trySetRecordLock (Callers.leader system) fd lock system
            |> shouldEqual (Error (RecordLockRefusal.RelativeStart whence))

        let darwin =
            FcntlWorld.runs
            |> List.find (fun run -> run.Name = "darwin")
            |> FcntlWorld.system

        UnixDescriptor.trySetRecordLock (Callers.leader darwin) 0 (range readLock 0L 1L) darwin
        |> shouldEqual (Error (RecordLockRefusal.UnmodelledFlavour SimulatedUnixFlavour.Darwin))

        let nfs =
            UnixSystem.initial SimulatedUnixPlatform.linuxX64
            |> UnixBootImage.withMount (Some EmulatedMount.Nfs)
            |> Launched.boot UnixSystem.pipedStandardStreams 0 (CpuId 0)

        let root, nfs = FcntlWorld.openRaw 0 "/" nfs

        UnixDescriptor.trySetRecordLock (Callers.leader nfs) root (range readLock 0L 1L) nfs
        |> shouldEqual (Error (RecordLockRefusal.UnmeasuredFileSystem EmulatedFileSystemType.Nfs))
