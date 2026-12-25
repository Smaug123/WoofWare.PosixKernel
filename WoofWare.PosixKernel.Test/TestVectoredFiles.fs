namespace WoofWare.PosixKernel.Test

open System
open System.Collections.Immutable
open System.IO
open System.Reflection
open FsUnitTyped
open NUnit.Framework
open WoofWare.PosixKernel

/// `preadv(2)` and `pwritev(2)`: the rows `docs/probes/preadv-pwritev` measured,
/// replayed on the probe's objects.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestVectoredFiles =

    let private context : string = "TestVectoredFiles"

    let private platforms : (string * SimulatedUnixPlatform) list =
        [
            "linux", SimulatedUnixPlatform.linuxArm64
            "darwin", SimulatedUnixPlatform.macOsArm64
        ]

    let private lines (platform : string) : string list =
        let resource = $"WoofWare.PosixKernel.Test.preadv-pwritev.%s{platform}.txt"

        use stream = Assembly.GetExecutingAssembly().GetManifestResourceStream resource

        use reader = new StreamReader (stream)

        reader.ReadToEnd().Split ('\n', StringSplitOptions.RemoveEmptyEntries)
        |> Array.toList

    /// The fields after the tag of each row tagged `tag`.
    let private rows (tag : string) (platform : string) : string list list =
        lines platform
        |> List.map (fun line -> line.Split '\t' |> Array.toList)
        |> List.choose (fun fields -> if fields.Head = tag then Some fields.Tail else None)

    let private offsets (platform : string) : int64 list =
        lines platform
        |> List.pick (fun line ->
            if line.StartsWith ("# OFFSETS ", StringComparison.Ordinal) then
                line.Substring("# OFFSETS ".Length).Split ' '
                |> Array.map int64
                |> Array.toList
                |> Some
            else
                None
        )

    let private name (text : string) : DirectoryEntryName =
        DirectoryEntryName.parseOrFail context text

    let private bits (mode : int) : PermissionBits = PermissionBits.parseOrFail context mode

    let private user : Credentials =
        Credentials.ofIds (UserId.parseOrFail context 1000u) (GroupId.parseOrFail context 1000u) []

    let internal ten : string = "0123456789"

    /// `/w`, the caller's, holding `f` of ten bytes, `empty` and a directory `d`.
    let internal boot (platform : SimulatedUnixPlatform) : UnixSystem<int, string, unit> =
        let file (contents : string) =
            SeedEntry.File (
                ImmutableArray.CreateRange (Text.Encoding.ASCII.GetBytes contents : byte array),
                bits 0o644,
                None
            )

        let cell =
            Map.ofList
                [
                    name "f", file ten
                    name "empty", file ""
                    name "d", SeedEntry.Directory (Map.empty, bits 0o755, None)
                ]

        let image =
            UnixSystem.initial platform
            |> UnixBootImage.withFileSystem
                (UnixTimestamp.ofMillisecondsSinceEpoch 0L)
                (InodeOwner.ofProcess user)
                (Map.ofList [ name "w", SeedEntry.Directory (cell, bits 0o755, None) ])

        (Launched.bootWith
            (Launched.credentials user
             >> ProcessLaunch.withCurrentDirectory (AbsoluteUnixPath.parseOrFail context "/w"))
            UnixSystem.pipedStandardStreams
            0
            (CpuId 0))
            image
        |> UnixSystem.advanceClock 10_000_000_000_000L

    let internal opened
        (path : string)
        (word : int)
        (system : UnixSystem<int, string, unit>)
        : int * UnixSystem<int, string, unit>
        =
        match OpenOutcomes.openPath (PathArg.ofText path) word 0 system with
        | Ok (DescriptorAnswer.Returned fd, system) -> fd, system
        | other -> failwith $"%s{context}: open(%s{path}): %A{other}"

    /// The descriptor a row names, or `None` for a device this kernel opens none
    /// of: any of Darwin's, and `/dev/zero`.
    let private descriptor
        (flavour : SimulatedUnixFlavour)
        (label : string)
        (system : UnixSystem<int, string, unit>)
        : (int * UnixSystem<int, string, unit>) option
        =
        let device (path : string) (word : int) =
            match flavour with
            | SimulatedUnixFlavour.Linux -> Some (opened path word system)
            | SimulatedUnixFlavour.Darwin -> None

        let pipe () =
            match UnixPipe.tryPipe2 (Callers.leader system) 0 (UserBuffer.Mapped ()) system with
            | Ok (Pipe2Answer.Created (readFd, writeFd), system) -> readFd, writeFd, system
            | other -> failwith $"%s{context}: pipe: %A{other}"

        match label with
        | "rdonly" -> Some (opened "f" 0 system)
        | "wronly" -> Some (opened "f" 1 system)
        | "rdwr" -> Some (opened "f" 2 system)
        | "dir" -> Some (opened "d" 0 system)
        | "not-held" -> Some (999, system)
        | "minus-one" -> Some (-1, system)
        | "pipe-read" ->
            let readFd, _, system = pipe ()
            Some (readFd, system)
        | "pipe-write" ->
            let _, writeFd, system = pipe ()
            Some (writeFd, system)
        | "socket" -> Some (NewSocket.create SocketDomain.Inet SocketKind.Stream SocketProtocol.Default system)
        | "queue" ->
            let answer =
                match flavour with
                | SimulatedUnixFlavour.Linux ->
                    UnixPoll.tryEpollCreate1 (Callers.leader system) 0 system
                    |> Result.mapError (fun refusal -> $"%A{refusal}")
                | SimulatedUnixFlavour.Darwin ->
                    UnixKqueue.tryKqueue (Callers.leader system) system
                    |> Result.mapError (fun refusal -> $"%A{refusal}")

            match answer with
            | Ok (DescriptorAnswer.Returned fd, system) -> Some (fd, system)
            | other -> failwith $"%s{context}: queue: %A{other}"
        | "inotify" ->
            match UnixInotify.tryInotifyInit1 (Callers.leader system) 0 system with
            | Ok (DescriptorAnswer.Returned fd, system) -> Some (fd, system)
            | other -> failwith $"%s{context}: inotify: %A{other}"
        | "null" -> device "/dev/null" 2
        | "null-rdonly" -> device "/dev/null" 0
        | "null-wronly" -> device "/dev/null" 1
        | "urandom" -> device "/dev/urandom" 2
        | "zero" -> None
        | other -> failwith $"%s{context}: unknown descriptor %s{other}"

    /// The iovec array a row names, and the count passed with it. Each mapped
    /// buffer holds letters, a different one for each iovec.
    let internal shape (label : string) : CopiedArgument<unit, ImmutableArray<SentVector<unit>>> * int =
        let vector (index : int) (text : string) : SentVector<unit> =
            let letters =
                ImmutableArray.CreateRange (Array.create 16 (byte 'a' + byte (index % 26)))

            match text.Split ':' with
            | [| place ; length |] ->
                {
                    SentBase =
                        match place with
                        | "ok" -> CopiedArgument.Readable ((), letters)
                        | "null" -> CopiedArgument.Unmapped 0UL
                        | "prot" -> CopiedArgument.Unmapped 0x10000UL
                        | "high" -> CopiedArgument.Unmapped UInt64.MaxValue
                        | other -> failwith $"%s{context}: unknown storage %s{other}"
                    SentLength =
                        match length with
                        | "2^63" -> 1UL <<< 63
                        | "2^63-1" -> (1UL <<< 63) - 1UL
                        | length -> uint64 length
                }
            | _ -> failwith $"%s{context}: unknown iovec %s{text}"

        let many (count : int) =
            CopiedArgument.Readable ((), ImmutableArray.CreateRange (List.init count (fun i -> vector i "ok:1"))), count

        match label with
        | "none" -> many 0
        | "none-null-array" -> CopiedArgument.Unmapped 0UL, 0
        | "count-minus-one" -> fst (many 0), -1
        | "count-1024" -> many 1024
        | "count-1025" -> many 1025
        | "null-array" -> CopiedArgument.Unmapped 0UL, 1
        | "prot-array" -> CopiedArgument.Unmapped 0x10000UL, 1
        | "high-array" -> CopiedArgument.Unmapped 0xFFFF_FFFF_FFFF_FFC0UL, 1
        | vectors ->
            let vectors = vectors.Split ',' |> Seq.mapi vector |> ImmutableArray.CreateRange
            CopiedArgument.Readable ((), vectors), vectors.Length

    /// A shape whose transfer, if it goes far enough, moves the bytes of a
    /// mapped iovec and then reaches one that is not.
    let internal faultsPartWay (flavour : SimulatedUnixFlavour) (label : string) : bool =
        match label, flavour with
        | ("ok:3,null:4" | "ok:3,prot:4"), _ -> true
        // Linux's screen answers it first.
        | "ok:3,high:4", SimulatedUnixFlavour.Darwin -> true
        | _ -> false

    [<RequireQualifiedAccess>]
    type private Replayed =
        /// The answer as the probe prints it, the bytes a read answered, and the
        /// system after.
        | Answered of text : string * read : byte list * system : UnixSystem<int, string, unit>
        | PartialFault
        | TooLong

    let private call
        (writes : bool)
        (fd : int)
        (vectors : CopiedArgument<unit, ImmutableArray<SentVector<unit>>>, count : int)
        (offset : int64)
        (system : UnixSystem<int, string, unit>)
        : Replayed
        =
        let call =
            if writes then
                Syscall.PWriteV (fd, vectors, count, offset)
            else
                let vectors =
                    match vectors with
                    | CopiedArgument.Readable ((), vectors) ->
                        CopiedArgument.Readable (
                            (),
                            vectors
                            |> Seq.map (fun vector ->
                                {
                                    VectorBase = CopiedArgument.userBuffer vector.SentBase
                                    VectorLength = vector.SentLength
                                }
                            )
                            |> ImmutableArray.CreateRange
                        )
                    | CopiedArgument.Unmapped address -> CopiedArgument.Unmapped address
                    | CopiedArgument.Opaque -> CopiedArgument.Opaque
                    | CopiedArgument.Addressless -> CopiedArgument.Addressless

                Syscall.PReadV (fd, vectors, count, offset)

        match UnixSystem.tryStep (Callers.leader system) call system with
        | Ok (SteppedCall.PReadV (ReadAnswer.Completed bytes, system)) ->
            let bytes = CopyOutBytes.bytes bytes |> List.ofSeq
            Replayed.Answered (string<int> bytes.Length, bytes, system)
        | Ok (SteppedCall.PReadV (ReadAnswer.Failed error, system)) -> Replayed.Answered ($"%A{error}", [], system)
        | Ok (SteppedCall.PWriteV (WriteAnswer.Completed written, system)) ->
            Replayed.Answered (string<int64> written, [], system)
        | Ok (SteppedCall.PWriteV (WriteAnswer.Failed error, system)) -> Replayed.Answered ($"%A{error}", [], system)
        | Error (SyscallRefusal.PReadV (PReadVRefusal.PRead PReadRefusal.PartialFault))
        | Error (SyscallRefusal.PWriteV (PWriteVRefusal.PWrite PWriteRefusal.PartialFault)) -> Replayed.PartialFault
        | Error (SyscallRefusal.PWriteV (PWriteVRefusal.PWrite (PWriteRefusal.ExceedsRepresentableLength _))) ->
            Replayed.TooLong
        | other -> failwith $"%s{context}: %A{call}: %A{other}"

    let internal contents (path : string) (system : UnixSystem<int, string, unit>) : byte list =
        let fd, system = opened path 0 system

        match UnixReadWrite.tryPread (Callers.leader system) fd (UserBuffer.Mapped ()) 65536UL 0L system with
        | Ok (ReadAnswer.Completed bytes, _) -> CopyOutBytes.bytes bytes |> List.ofSeq
        | other -> failwith $"%s{context}: reading %s{path}: %A{other}"

    let internal stat (path : string) (system : UnixSystem<int, string, unit>) : FileStatus =
        match
            UnixPathResolution.tryStat
                (Callers.leader system)
                SymlinkPolicy.NoFollowFinal
                (PathArg.ofText path)
                (UserBuffer.Mapped ())
                system
        with
        | Ok (FileStatusAnswer.Reported status) -> status
        | other -> failwith $"%s{context}: stat(%s{path}): %A{other}"

    [<TestCase("linux", "P", 15 * 28 * 8)>]
    [<TestCase("linux", "W", 15 * 28 * 8)>]
    [<TestCase("darwin", "P", 10 * 28 * 8)>]
    [<TestCase("darwin", "W", 10 * 28 * 8)>]
    let ``every descriptor, iovec array and offset answers as measured``
        (platformName : string, tag : string, expected : int)
        : unit
        =
        let platform = platforms |> List.find (fst >> (=) platformName) |> snd
        let flavour = SimulatedUnixPlatform.flavour platform
        let offsets = offsets platformName
        let writes = tag = "W"
        let booted = boot platform
        let mutable replayed = 0

        for row in rows tag platformName do
            match row with
            | [ descriptorName ; shapeName ; answers ] ->
                match descriptor flavour descriptorName booted with
                | None -> ()
                | Some (fd, system) ->

                let answers = answers.Split ' ' |> Array.toList

                for offset, measured in List.zip offsets answers do
                    replayed <- replayed + 1
                    let label = $"%s{tag} %s{descriptorName} %s{shapeName} @%d{offset}"

                    match call writes fd (shape shapeName) offset system with
                    | Replayed.PartialFault ->
                        // Refused only where the shape can fault part way, and
                        // never where the measured call moved every byte or none.
                        (label, faultsPartWay flavour shapeName) |> shouldEqual (label, true)

                        let partial =
                            match flavour with
                            | SimulatedUnixFlavour.Linux -> measured.Split('/').[0] = "3"
                            | SimulatedUnixFlavour.Darwin -> measured.StartsWith ("EFAULT", StringComparison.Ordinal)

                        if not partial then
                            failwith $"%s{context}: %s{label} was refused, where the answer measured was %s{measured}"
                    | Replayed.TooLong ->
                        // Only where the measured call reached the file's end: it
                        // grew the file past what this kernel holds, or Darwin
                        // said it could not.
                        let reachedFile =
                            match flavour with
                            | SimulatedUnixFlavour.Linux -> measured.Contains '/'
                            | SimulatedUnixFlavour.Darwin -> measured = "EFBIG" && offset < Int64.MaxValue

                        if offset < Int64.MaxValue - 5L || not reachedFile then
                            failwith
                                $"%s{context}: %s{label} was refused as too long a file, where the answer measured was %s{measured}"
                    | Replayed.Answered (text, _, after) ->
                        let length = (stat "f" after).Size

                        let text =
                            if writes && length <> int64 ten.Length then
                                $"%s{text}/%d{length}"
                            else
                                text

                        (label, text) |> shouldEqual (label, measured)
            | other -> failwith $"%s{context}: a malformed row %A{other}"

        replayed |> shouldEqual expected

    /// The bytes `shown` starts each of the probe's four buffers with, once the
    /// client has stored `read` in the iovecs of `label`.
    let internal stored (label : string) (read : byte list) : string =
        let lengths =
            match shape label with
            | CopiedArgument.Readable ((), vectors), _ -> vectors |> Seq.map (fun v -> int v.SentLength) |> List.ofSeq
            | _ -> []

        let taken, _ =
            (read, lengths)
            ||> List.mapFold (fun (left : byte list) length -> List.splitAt (min length left.Length) left)

        List.init
            4
            (fun index ->
                let letter = char (int 'a' + index)

                let filled =
                    taken
                    |> List.tryItem index
                    |> Option.defaultValue []
                    |> List.map char
                    |> List.toArray
                    |> String

                (filled + String (letter, 5)).Substring (0, 5)
            )
        |> String.concat ","

    [<TestCase "linux">]
    [<TestCase "darwin">]
    let ``each call moves the bytes, times and offset it was measured to`` (platformName : string) : unit =
        let platform = platforms |> List.find (fst >> (=) platformName) |> snd
        let flavour = SimulatedUnixPlatform.flavour platform
        let rows = rows "T" platformName
        rows.Length |> shouldEqual (2 * 5 * 25)
        let mutable refused = 0

        for row in rows do
            match row with
            | [ kind ; shapeName ; offset ; measured ; file ; buffers ; moved ; position ] when
                not (shapeName.Contains "2^63")
                ->
                let label = String.concat " " [ kind ; shapeName ; offset ]

                // The probe's tmpfs was mounted `relatime`, and this kernel's is
                // `noatime`, where no read moves the time.
                let moved =
                    match flavour with
                    | SimulatedUnixFlavour.Linux -> moved.Replace ("a", "")
                    | SimulatedUnixFlavour.Darwin -> moved

                let fd, system = opened "f" 2 (boot platform)

                let system =
                    match UnixDescriptor.tryLseek (Callers.leader system) fd 7L 0 system with
                    | Ok (_, system) -> system
                    | Error refusal -> failwith $"%s{context}: lseek: %A{refusal}"

                let seconds (seconds : int64) : TimespecFields =
                    {
                        Seconds = seconds
                        Nanoseconds = 0L
                    }

                let system =
                    let times = TimesArgument.Fields (seconds 1000L, seconds 2000L)

                    match flavour with
                    | SimulatedUnixFlavour.Linux -> InotifyReplay.utimensat "f" times system
                    | SimulatedUnixFlavour.Darwin ->
                        match UnixPathResolution.tryFutimens (Callers.leader system) fd times system with
                        | Ok (SyscallAnswer.Completed _, system) -> system
                        | other -> failwith $"%s{context}: futimens: %A{other}"

                let before = stat "f" system
                let system = UnixSystem.advanceClock 1_000_000_000L system

                match call (kind = "pwritev") fd (shape shapeName) (int64 offset) system with
                | Replayed.PartialFault ->
                    refused <- refused + 1

                    let partial =
                        match flavour with
                        | SimulatedUnixFlavour.Linux -> "3"
                        | SimulatedUnixFlavour.Darwin -> "EFAULT"

                    (label, faultsPartWay flavour shapeName, measured)
                    |> shouldEqual (label, true, partial)
                | Replayed.TooLong -> failwith $"%s{context}: %s{label} was refused as too long a file"
                | Replayed.Answered (text, read, after) ->
                    let status = stat "f" after

                    let times =
                        [
                            "a", status.AccessTime <> before.AccessTime
                            "m", status.ModificationTime <> before.ModificationTime
                            "c", status.StatusChangeTime <> before.StatusChangeTime
                        ]
                        |> List.choose (fun (time, moved) -> if moved then Some time else None)
                        |> String.concat ""

                    let shown =
                        contents "f" after
                        |> List.map (fun b -> if b = 0uy then "\\0" else string<char> (char b))
                        |> String.concat ""

                    let at =
                        match UnixDescriptor.tryLseek (Callers.leader after) fd 0L 1 after with
                        | Ok (answer, _) -> answer
                        | Error refusal -> failwith $"%s{context}: lseek: %A{refusal}"

                    (label, [ text ; shown ; stored shapeName read ; times + "." ])
                    |> shouldEqual (label, [ measured ; file ; buffers ; moved ])

                    at |> shouldEqual (SyscallAnswer.Completed (int64 position))
            | [ _ ; shapeName ; _ ; _ ; _ ; _ ; _ ; _ ] when shapeName.Contains "2^63" -> ()
            | other -> failwith $"%s{context}: a malformed row %A{other}"

        refused |> shouldBeGreaterThan 0

    [<TestCase "linux">]
    [<TestCase "darwin">]
    let ``a total past one call's worth is cut or refused as measured`` (platformName : string) : unit =
        let platform = platforms |> List.find (fst >> (=) platformName) |> snd
        let flavour = SimulatedUnixPlatform.flavour platform
        let rows = rows "N" platformName
        rows.Length |> shouldEqual 24

        for row in rows do
            match row with
            | [ kind ; count ; each ; offset ; measured ] ->
                let writes = kind = "pwritev"

                let vector =
                    {
                        SentBase = CopiedArgument.Readable ((), ImmutableArray.CreateRange (Array.zeroCreate<byte> 16))
                        SentLength = uint64 each
                    }

                let vectors =
                    CopiedArgument.Readable ((), ImmutableArray.CreateRange (List.replicate (int count) vector)),
                    int count

                // The probe's object is /dev/null, which this kernel opens only
                // on Linux. A read of an empty file answers as a read of it does;
                // a write to a file does not, but for the errno of the total.
                let object =
                    match flavour with
                    | SimulatedUnixFlavour.Linux -> Some ("/dev/null", 2)
                    | SimulatedUnixFlavour.Darwin when writes && measured <> "EINVAL" -> None
                    | SimulatedUnixFlavour.Darwin -> Some ("empty", 2)

                match object with
                | None -> ()
                | Some (path, word) ->

                let fd, system = opened path word (boot platform)

                match call writes fd vectors (int64 offset) system with
                | Replayed.Answered (text, _, _) -> (row, text) |> shouldEqual (row, measured)
                | other -> failwith $"%s{context}: %A{row}: %A{other}"
            | other -> failwith $"%s{context}: a malformed row %A{other}"

    /// `pwritev` of `vectors` at offset 0 in `f`, up to its first copy of bytes.
    let private admitted (platform : SimulatedUnixPlatform) (vectors : IoVector<unit> list) =
        let fd, system = opened "f" 2 (boot platform)

        match UnixReadWrite.tryPwritev (Callers.leader system) fd (UserBuffer.Mapped ()) vectors.Length 0L system with
        | Ok (CallProgress.NeedsCopyIn paused) ->
            UnixReadWrite.tryPwritevWithVectors (ImmutableArray.CreateRange vectors) paused
        | other -> failwith $"%s{context}: pwritev did not stop for its iovecs: %A{other}"

    [<Test>]
    let ``Linux screens the iovecs in order, up to the first with no room for its length`` () : unit =
        let vector (storage : UserBuffer<unit>) : IoVector<unit> =
            {
                VectorBase = storage
                VectorLength = 1UL
            }

        let high = vector (UserBuffer.Unmapped UInt64.MaxValue)
        let addressless = vector UserBuffer.Addressless

        match admitted SimulatedUnixPlatform.linuxArm64 [ high ; addressless ] with
        | Ok (CallProgress.Answered (WriteAnswer.Failed UnixError.EFAULT, _)) -> ()
        | other -> failwith $"%s{context}: %A{other}"

        match admitted SimulatedUnixPlatform.linuxArm64 [ addressless ; high ] with
        | Error (PWriteVRefusal.PWrite (PWriteRefusal.Buffer _)) -> ()
        | other -> failwith $"%s{context}: %A{other}"

    /// Darwin admits a total of INT_MAX, which is more bytes than an array
    /// holds, and more than a file here may have.
    [<Test>]
    let ``a write too long for a file is refused before its bytes are asked for`` () : unit =
        let half : IoVector<unit> =
            {
                VectorBase = UserBuffer.Mapped ()
                VectorLength = uint64 (Int32.MaxValue / 2)
            }

        let rest : IoVector<unit> =
            { half with
                VectorLength = 1UL
            }

        match admitted SimulatedUnixPlatform.macOsArm64 [ half ; half ; rest ] with
        | Error (PWriteVRefusal.PWrite (PWriteRefusal.ExceedsRepresentableLength (_, 0L, count))) ->
            count |> shouldEqual Int32.MaxValue
        | other -> failwith $"%s{context}: %A{other}"

    [<TestCase "linux">]
    [<TestCase "darwin">]
    let ``a write that faults at its first byte writes none, however long it would have been``
        (platformName : string)
        : unit
        =
        let platform = platforms |> List.find (fst >> (=) platformName) |> snd

        let nothing : IoVector<unit> =
            {
                VectorBase = UserBuffer.Unmapped 0UL
                VectorLength = uint64 Int32.MaxValue
            }

        match admitted platform [ nothing ] with
        | Ok (CallProgress.Answered (WriteAnswer.Failed error, system)) ->
            [
                [
                    "pwritev"
                    "null:INT_MAX"
                    "0"
                    $"%A{error}"
                    string<int64> (stat "f" system).Size
                ]
            ]
            |> shouldEqual (rows "F" platformName)
        | other -> failwith $"%s{context}: %A{other}"
