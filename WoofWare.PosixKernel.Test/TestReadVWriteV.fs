namespace WoofWare.PosixKernel.Test

open System
open System.Collections.Immutable
open System.IO
open System.Reflection
open FsCheck
open FsCheck.FSharp
open FsUnitTyped
open NUnit.Framework
open WoofWare.PosixKernel

/// `readv(2)` and `writev(2)`: the rows `docs/probes/readv-writev` measured, replayed.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestReadVWriteV =

    let private context : string = "TestReadVWriteV"

    let private platformNamed (name : string) : SimulatedUnixPlatform =
        match name with
        | "linux" -> SimulatedUnixPlatform.linuxArm64
        | "darwin" -> SimulatedUnixPlatform.macOsArm64
        | other -> failwith other

    /// The fields after the tag of each row tagged `tag`.
    let private rows (tag : string) (platform : string) : string list list =
        use stream =
            Assembly.GetExecutingAssembly().GetManifestResourceStream
                $"WoofWare.PosixKernel.Test.readv-writev.%s{platform}.txt"

        use reader = new StreamReader (stream)

        reader.ReadToEnd().Split ('\n', StringSplitOptions.RemoveEmptyEntries)
        |> Array.toList
        |> List.map (fun line -> line.Split '\t' |> Array.toList)
        |> List.choose (fun fields -> if fields.Head = tag then Some fields.Tail else None)

    [<RequireQualifiedAccess>]
    type private Replayed =
        /// The answer as the probe prints it, "!" after it if the call raised a `SIGPIPE`; the bytes a
        /// read answered; and the system after.
        | Answered of text : string * read : byte list * system : UnixSystem<int, string, unit>
        | PartialFault
        /// The refusal `read` and `write` have of any fault on a connected socket.
        | ConnectionFault
        /// The refusal `read` has of a fault under a datagram on Darwin.
        | DatagramFault

    let private call
        (writes : bool)
        (fd : int)
        (vectors : CopiedArgument<unit, ImmutableArray<SentVector<unit>>>, count : int)
        (system : UnixSystem<int, string, unit>)
        : Replayed
        =
        let call =
            if writes then
                Syscall.WriteV (fd, vectors, count)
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

                Syscall.ReadV (fd, vectors, count)

        let written (answer : WriteAnswer) : string =
            match answer with
            | WriteAnswer.Completed count -> string<int64> count
            | WriteAnswer.Failed error -> $"%O{error}"

        match UnixSystem.tryStep (Callers.leader system) call system with
        | Ok (SteppedCall.ReadV (ReadOutcome.Answered (ReadAnswer.Completed bytes), system)) ->
            let bytes = CopyOutBytes.bytes bytes |> List.ofSeq
            Replayed.Answered (string<int> bytes.Length, bytes, system)
        | Ok (SteppedCall.ReadV (ReadOutcome.Answered (ReadAnswer.Failed error), system)) ->
            Replayed.Answered ($"%O{error}", [], system)
        | Ok (SteppedCall.WriteV (ProcessFate.Continues (WriteOutcome.Returns answer, system), _)) ->
            Replayed.Answered (written answer, [], system)
        | Ok (SteppedCall.WriteV (ProcessFate.Continues (WriteOutcome.ReturnsRaising (answer, _), system), _)) ->
            Replayed.Answered (written answer + "!", [], system)
        | Error (SyscallRefusal.ReadV (ReadVRefusal.Read ReadRefusal.PartialFault))
        | Error (SyscallRefusal.WriteV (WriteVRefusal.Write WriteRefusal.PartialFault)) -> Replayed.PartialFault
        | Error (SyscallRefusal.ReadV (ReadVRefusal.Read (ReadRefusal.DatagramFault _))) -> Replayed.DatagramFault
        | Error (SyscallRefusal.ReadV (ReadVRefusal.Read (ReadRefusal.ConnectionFault _)))
        | Error (SyscallRefusal.WriteV (WriteVRefusal.Write (WriteRefusal.ConnectionFault _))) ->
            Replayed.ConnectionFault
        | other -> failwith $"%s{context}: %A{call}: %A{other}"

    /// `text` written through `fd`, which must take all of it.
    let private wrote (fd : int) (text : string) (system : UnixSystem<int, string, unit>) =
        let bytes = ImmutableArray.CreateRange (Text.Encoding.ASCII.GetBytes text)

        match
            UnixSystem.tryStep
                (Callers.leader system)
                (Syscall.Write (fd, CopiedArgument.Readable ((), bytes), uint64 bytes.Length))
                system
        with
        | Ok (SteppedCall.Write (ProcessFate.Continues (WriteOutcome.Returns (WriteAnswer.Completed count), system), _)) when
            count = int64 bytes.Length
            ->
            system
        | other -> failwith $"%s{context}: write: %A{other}"

    let private closed (fd : int) (system : UnixSystem<int, string, unit>) : UnixSystem<int, string, unit> =
        match UnixDescriptor.tryClose (Callers.leader system) fd system with
        | Ok (SyscallAnswer.Completed 0L, system) -> system
        | other -> failwith $"%s{context}: close: %A{other}"

    let private nonBlockingPipe (system : UnixSystem<int, string, unit>) =
        FcntlWorld.pipe (OpenFlagWords.nonBlock (UnixSystem.platform system)) system

    /// `SIGPIPE` ignored, so that raising one ends nothing.
    let private ignoringSigPipe (system : UnixSystem<int, string, unit>) : UnixSystem<int, string, unit> =
        match UnixSignal.sigaction (Callers.leader system) 13 (Some SignalDisposition.Ignore) system with
        | SigactionAnswer.Completed _, system -> system
        | other -> failwith $"%s{context}: sigaction: %A{other}"

    /// The descriptor a row names, made ready as the probe made it, or `None` for a device this kernel
    /// opens none of: any of Darwin's, and `/dev/zero`.
    let private descriptor
        (flavour : SimulatedUnixFlavour)
        (label : string)
        (system : UnixSystem<int, string, unit>)
        : (int * UnixSystem<int, string, unit>) option
        =
        let file (word : int) =
            let fd, system = TestVectoredFiles.opened "f" word system

            match UnixDescriptor.tryLseek (Callers.leader system) fd 4L 0 system with
            | Ok (SyscallAnswer.Completed 4L, system) -> Some (fd, system)
            | other -> failwith $"%s{context}: lseek: %A{other}"

        let device (path : string) (word : int) =
            match flavour with
            | SimulatedUnixFlavour.Linux -> Some (TestVectoredFiles.opened path word system)
            | SimulatedUnixFlavour.Darwin -> None

        match label with
        | "rdonly" -> file 0
        | "wronly" -> file 1
        | "rdwr" -> file 2
        | "dir" -> Some (TestVectoredFiles.opened "d" 0 system)
        | "not-held" -> Some (999, system)
        | "minus-one" -> Some (-1, system)
        | "pipe-empty-read" ->
            let (readFd, _), system = nonBlockingPipe system
            Some (readFd, system)
        | "pipe-holding-read" ->
            let (readFd, writeFd), system = nonBlockingPipe system
            Some (readFd, wrote writeFd TestVectoredFiles.ten system)
        | "pipe-ended-read" ->
            let (readFd, writeFd), system = nonBlockingPipe system
            Some (readFd, closed writeFd system)
        | "pipe-write" ->
            let (_, writeFd), system = nonBlockingPipe system
            Some (writeFd, system)
        | "pipe-unread-write" ->
            let (readFd, writeFd), system = nonBlockingPipe system
            Some (writeFd, closed readFd system)
        | "tcp-holding" ->
            let listener, system = FcntlWorld.listener 5000us false system

            let client, system =
                NewSocket.create SocketDomain.Inet SocketKind.Stream SocketProtocol.Tcp system

            let system = FcntlWorld.connect client 5000us system

            match
                UnixConnection.tryAccept (Callers.leader system) listener (UserBuffer.Mapped ()) (Some 16u) 0 system
            with
            | Ok (AcceptOutcome.Accepted (fd, _), system) -> Some (fd, wrote client TestVectoredFiles.ten system)
            | other -> failwith $"%s{context}: accept: %A{other}"
        | "tcp-idle" -> Some (NewSocket.create SocketDomain.Inet SocketKind.Stream SocketProtocol.Default system)
        | "queue" -> Some (FcntlWorld.make "port" system)
        | "inotify" -> EveryDescriptor.tryMake "inotify" system
        | "null" -> device "/dev/null" 2
        | "null-rdonly" -> device "/dev/null" 0
        | "null-wronly" -> device "/dev/null" 1
        | "urandom" -> device "/dev/urandom" 2
        | "zero" -> None
        | other -> failwith $"%s{context}: unknown descriptor %s{other}"

    /// Whether a transfer of the shape could move the bytes of a mapped iovec and then reach one that is
    /// not, and what the measured call then answered.
    let private refusedAsPartial (flavour : SimulatedUnixFlavour) (shapeName : string) (measured : string) : bool =
        TestVectoredFiles.faultsPartWay flavour shapeName
        && (measured = "EFAULT"
            || (flavour = SimulatedUnixFlavour.Linux && measured.Split('/').[0] = "3"))

    [<TestCase("linux", "P", 18 * 28)>]
    [<TestCase("linux", "W", 19 * 28)>]
    [<TestCase("darwin", "P", 14 * 28)>]
    [<TestCase("darwin", "W", 14 * 28)>]
    let ``every descriptor and iovec array answers as measured``
        (platformName : string, tag : string, expected : int)
        : unit
        =
        let platform = platformNamed platformName
        let flavour = SimulatedUnixPlatform.flavour platform
        let booted = TestVectoredFiles.boot platform |> ignoringSigPipe
        let writes = tag = "W"
        let mutable replayed = 0

        for row in rows tag platformName do
            match row with
            | [ descriptorName ; shapeName ; measured ] ->
                match descriptor flavour descriptorName booted with
                | None -> ()
                | Some (fd, system) ->
                    replayed <- replayed + 1
                    let label = $"%s{tag} %s{descriptorName} %s{shapeName}"

                    match call writes fd (TestVectoredFiles.shape shapeName) system with
                    | Replayed.PartialFault ->
                        if not (refusedAsPartial flavour shapeName measured) then
                            failwith $"%s{context}: %s{label} was refused, where the answer measured was %s{measured}"
                    | Replayed.ConnectionFault ->
                        (label, descriptorName, measured)
                        |> shouldEqual (label, "tcp-holding", "EFAULT")
                    | Replayed.DatagramFault -> failwith $"%s{context}: %s{label} was refused as a datagram's fault"
                    | Replayed.Answered (text, _, after) ->
                        UnixSystem.checkInvariants after |> shouldEqual []
                        let length = (TestVectoredFiles.stat "f" after).Size

                        let text =
                            if length <> int64 TestVectoredFiles.ten.Length then
                                $"%s{text}/%d{length}"
                            else
                                text

                        (label, text) |> shouldEqual (label, measured)
            | other -> failwith $"%s{context}: a malformed row %A{other}"

        replayed |> shouldEqual expected

    [<TestCase "linux">]
    [<TestCase "darwin">]
    let ``each call on a file moves the bytes, times and offset it was measured to`` (platformName : string) : unit =
        let platform = platformNamed platformName
        let flavour = SimulatedUnixPlatform.flavour platform
        let rows = rows "T" platformName
        rows.Length |> shouldEqual (2 * 5 * 25)
        let mutable refused = 0

        for row in rows do
            match row with
            // Longer than any array of contents a test can hold.
            | [ _ ; shapeName ; _ ; _ ; _ ; _ ; _ ; _ ] when shapeName.Contains "2^63" -> ()
            | [ kind ; shapeName ; offset ; measured ; file ; buffers ; moved ; position ] ->
                let label = String.concat " " [ kind ; shapeName ; offset ]

                // The probe's tmpfs was mounted `relatime`, and this kernel's is `noatime`, where no read
                // moves the time.
                let moved =
                    match flavour with
                    | SimulatedUnixFlavour.Linux -> moved.Replace ("a", "")
                    | SimulatedUnixFlavour.Darwin -> moved

                let fd, system = TestVectoredFiles.opened "f" 2 (TestVectoredFiles.boot platform)

                let system =
                    match UnixDescriptor.tryLseek (Callers.leader system) fd (int64 offset) 0 system with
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

                let before = TestVectoredFiles.stat "f" system
                let system = UnixSystem.advanceClock 1_000_000_000L system

                match call (kind = "writev") fd (TestVectoredFiles.shape shapeName) system with
                | Replayed.PartialFault ->
                    refused <- refused + 1

                    (label, refusedAsPartial flavour shapeName measured)
                    |> shouldEqual (label, true)
                | Replayed.DatagramFault
                | Replayed.ConnectionFault -> failwith $"%s{context}: %A{row} was refused as a socket's"
                | Replayed.Answered (text, read, after) ->
                    let status = TestVectoredFiles.stat "f" after

                    let times =
                        [
                            "a", status.AccessTime <> before.AccessTime
                            "m", status.ModificationTime <> before.ModificationTime
                            "c", status.StatusChangeTime <> before.StatusChangeTime
                        ]
                        |> List.choose (fun (time, moved) -> if moved then Some time else None)
                        |> String.concat ""

                    let shown =
                        TestVectoredFiles.contents "f" after
                        |> List.map (fun b -> if b = 0uy then "\\0" else string<char> (char b))
                        |> String.concat ""

                    let at =
                        match UnixDescriptor.tryLseek (Callers.leader after) fd 0L 1 after with
                        | Ok (answer, _) -> answer
                        | Error refusal -> failwith $"%s{context}: lseek: %A{refusal}"

                    (label, [ text ; shown ; TestVectoredFiles.stored shapeName read ; times + "." ])
                    |> shouldEqual (label, [ measured ; file ; buffers ; moved ])

                    at |> shouldEqual (SyscallAnswer.Completed (int64 position))
            | other -> failwith $"%s{context}: a malformed row %A{other}"

        refused |> shouldBeGreaterThan 0

    let private heldBy (fd : int) (system : UnixSystem<int, string, unit>) : byte list =
        match ReadOutcomes.read fd (UserBuffer.Mapped ()) 65536UL system with
        | Ok (ReadAnswer.Completed bytes, _) -> CopyOutBytes.bytes bytes |> List.ofSeq
        | Ok (ReadAnswer.Failed UnixError.EAGAIN, _) -> []
        | other -> failwith $"%s{context}: read: %A{other}"

    /// Sections Q and V.
    [<TestCase "linux">]
    [<TestCase "darwin">]
    let ``each call on a pipe moves the bytes it was measured to`` (platformName : string) : unit =
        let platform = platformNamed platformName
        let flavour = SimulatedUnixPlatform.flavour platform
        let booted = TestVectoredFiles.boot platform
        (rows "Q" platformName).Length |> shouldEqual 25
        (rows "V" platformName).Length |> shouldEqual 25

        for row in rows "Q" platformName do
            match row with
            | [ shapeName ; measured ; buffers ; held ] ->
                let (readFd, writeFd), system = nonBlockingPipe booted
                let system = wrote writeFd TestVectoredFiles.ten system

                match call false readFd (TestVectoredFiles.shape shapeName) system with
                | Replayed.PartialFault -> (row, refusedAsPartial flavour shapeName measured) |> shouldEqual (row, true)
                | Replayed.DatagramFault
                | Replayed.ConnectionFault -> failwith $"%s{context}: %A{row} was refused as a socket's"
                | Replayed.Answered (text, read, after) ->
                    let shown =
                        // Refused before a byte moved, so no buffer is read for its shape.
                        if read.IsEmpty then
                            "aaaaa,bbbbb,ccccc,ddddd"
                        else
                            TestVectoredFiles.stored shapeName read

                    (row, [ text ; shown ; string<int> (heldBy readFd after).Length ])
                    |> shouldEqual (row, [ measured ; buffers ; held ])
            | other -> failwith $"%s{context}: a malformed row %A{other}"

        for row in rows "V" platformName do
            match row with
            | [ shapeName ; measured ; came ] ->
                let (readFd, writeFd), system = nonBlockingPipe booted

                match call true writeFd (TestVectoredFiles.shape shapeName) system with
                | Replayed.PartialFault -> (row, refusedAsPartial flavour shapeName measured) |> shouldEqual (row, true)
                | Replayed.DatagramFault
                | Replayed.ConnectionFault -> failwith $"%s{context}: %A{row} was refused as a socket's"
                | Replayed.Answered (text, _, after) ->
                    let held = heldBy readFd after |> List.map char |> List.toArray |> String
                    (row, [ text ; held ]) |> shouldEqual (row, [ measured ; came ])
            | other -> failwith $"%s{context}: a malformed row %A{other}"

    [<TestCase "linux">]
    [<TestCase "darwin">]
    let ``a total past one call's worth is cut or refused as measured`` (platformName : string) : unit =
        let platform = platformNamed platformName
        let flavour = SimulatedUnixPlatform.flavour platform
        let rows = rows "N" platformName
        rows.Length |> shouldEqual 14

        for row in rows do
            match row with
            | [ kind ; count ; each ; measured ] ->
                let writes = kind = "writev"

                let vector =
                    {
                        SentBase = CopiedArgument.Readable ((), ImmutableArray.CreateRange (Array.zeroCreate<byte> 16))
                        SentLength = uint64 each
                    }

                let vectors =
                    CopiedArgument.Readable ((), ImmutableArray.CreateRange (List.replicate (int count) vector)),
                    int count

                // The probe's object is /dev/null, which this kernel opens only on Linux. A read of an
                // empty file answers as a read of it does; a write to a file does not, but for the errno of
                // the total.
                let path =
                    match flavour with
                    | SimulatedUnixFlavour.Linux -> Some "/dev/null"
                    | SimulatedUnixFlavour.Darwin when writes && measured <> "EINVAL" -> None
                    | SimulatedUnixFlavour.Darwin -> Some "empty"

                match path with
                | None -> ()
                | Some path ->

                let fd, system = TestVectoredFiles.opened path 2 (TestVectoredFiles.boot platform)

                match call writes fd vectors system with
                | Replayed.Answered (text, _, _) -> (row, text) |> shouldEqual (row, measured)
                | Replayed.PartialFault
                | Replayed.DatagramFault
                | Replayed.ConnectionFault -> failwith $"%s{context}: %A{row} was refused"
            | other -> failwith $"%s{context}: a malformed row %A{other}"

    /// Two blocking UDP sockets, each connected to the other.
    let private udpPair<'Address when 'Address : equality>
        (setup : 'Address)
        (system : UnixSystem<int, string, 'Address>)
        : int * int * UnixSystem<int, string, 'Address>
        =
        let leader = Callers.leader system
        let platform = UnixSystem.platform system

        let endpoint (port : uint16) =
            CopyIn.inet platform (Ipv4Endpoint.ofParts Ipv4Address.loopback port)

        let bound (port : uint16) (system : UnixSystem<int, string, 'Address>) =
            let fd, system =
                NewSocket.createAs leader SocketDomain.Inet SocketKind.Datagram SocketProtocol.Udp system

            match CopyIn.bindAs leader fd (UserBuffer.Mapped setup) 16u (endpoint port) system with
            | Ok (BindAnswer.Bound _, system) -> fd, system
            | other -> failwith $"%s{context}: bind: %A{other}"

        let connected (fd : int) (port : uint16) (system : UnixSystem<int, string, 'Address>) =
            match CopyIn.connectAs leader fd (UserBuffer.Mapped setup) 16u (endpoint port) system with
            | Ok (SyscallAnswer.Completed 0L, system) -> system
            | other -> failwith $"%s{context}: connect: %A{other}"

        let first, system = bound 6501us system
        let second, system = bound 6502us system
        first, second, system |> connected first 6502us |> connected second 6501us

    /// Section U.
    [<TestCase "linux">]
    [<TestCase "darwin">]
    let ``each call on a UDP socket moves the bytes it was measured to`` (platformName : string) : unit =
        let platform = platformNamed platformName
        let flavour = SimulatedUnixPlatform.flavour platform

        let receiver, sender, booted =
            TestVectoredFiles.boot platform |> ignoringSigPipe |> udpPair ()

        let booted =
            (booted, [ receiver ; sender ])
            ||> List.fold (fun system fd -> snd (UnixDescriptor.setNonBlocking (Callers.leader system) fd true system))

        let rows = rows "U" platformName
        rows.Length |> shouldEqual (2 * 25)

        // The datagram `receiver` holds, if it holds one.
        let held (system : UnixSystem<int, string, unit>) : string option =
            match ReadOutcomes.read receiver (UserBuffer.Mapped ()) 256UL system with
            | Ok (ReadAnswer.Completed bytes, _) ->
                CopyOutBytes.bytes bytes |> Seq.map char |> Seq.toArray |> String |> Some
            | Ok (ReadAnswer.Failed UnixError.EAGAIN, _) -> None
            | other -> failwith $"%s{context}: read: %A{other}"

        for row in rows do
            match row with
            | [ "readv" ; shapeName ; measured ; buffers ; after ] ->
                match
                    call false receiver (TestVectoredFiles.shape shapeName) (wrote sender TestVectoredFiles.ten booted)
                with
                | Replayed.PartialFault -> (row, refusedAsPartial flavour shapeName measured) |> shouldEqual (row, true)
                | Replayed.DatagramFault ->
                    (row, flavour, measured)
                    |> shouldEqual (row, SimulatedUnixFlavour.Darwin, "EFAULT")
                | Replayed.ConnectionFault -> failwith $"%s{context}: %A{row} was refused as a connected socket's"
                | Replayed.Answered (text, read, system) ->
                    let shown =
                        if read.IsEmpty then
                            "aaaaa,bbbbb,ccccc,ddddd"
                        else
                            TestVectoredFiles.stored shapeName read

                    let left = if (held system).IsSome then "kept" else "gone"

                    (row, [ text ; shown ; left ])
                    |> shouldEqual (row, [ measured ; buffers ; after ])
            | [ "writev" ; shapeName ; measured ; came ] ->
                match call true sender (TestVectoredFiles.shape shapeName) booted with
                | Replayed.Answered (text, _, system) ->
                    let sent =
                        match held system with
                        | Some datagram -> $"%d{datagram.Length}:%s{datagram}"
                        | None -> "none"

                    (row, [ text ; sent ]) |> shouldEqual (row, [ measured ; came ])
                | refused -> failwith $"%s{context}: %A{row}: %A{refused}"
            | other -> failwith $"%s{context}: a malformed row %A{other}"

    let private sleeper : int = 1

    type private World = UnixSystem<int, string, string>

    /// The probe's blocking `pipe`, `tcp` or `udp` pair, its reading end first.
    let private blockingPair (platform : SimulatedUnixPlatform) (object : string) : int * int * World =
        let writer, reader, system = TestParkedAddress.connectedOn platform

        match object with
        | "tcp" -> reader, writer, system
        | "udp" -> udpPair "setup" system
        | "pipe" ->
            match UnixPipe.tryPipe2 (Callers.leader system) 0 (UserBuffer.Mapped "setup") system with
            | Ok (Pipe2Answer.Created (reader, writer), system) -> reader, writer, system
            | other -> failwith $"%s{context}: pipe2: %A{other}"
        | other -> failwith $"%s{context}: unknown object %s{other}"

    let private iovec (buffer : UserBuffer<string>) (length : int) : IoVector<string> =
        {
            VectorBase = buffer
            VectorLength = uint64 length
        }

    /// `count` bytes of the probe's ten written by the leader.
    let private given (fd : int) (count : int) (system : World) : World =
        let bytes =
            ImmutableArray.CreateRange (Text.Encoding.ASCII.GetBytes (TestVectoredFiles.ten.Substring (0, count)))

        match
            UnixSystem.tryStep
                (Callers.leader system)
                (Syscall.Write (fd, CopiedArgument.Readable ("given", bytes), uint64 count))
                system
        with
        | Ok (SteppedCall.Write (ProcessFate.Continues (WriteOutcome.Returns (WriteAnswer.Completed n), system), _)) when
            n = int64 count
            ->
            system
        | other -> failwith $"%s{context}: write: %A{other}"

    let private readvOf (thread : int) (fd : int) (vectors : IoVector<string> list) (system : World) =
        UnixReadWrite.tryReadv (Callers.thread thread system) fd (UserBuffer.Mapped "array") vectors.Length system
        |> CallProgress.resumeWith (UnixReadWrite.tryReadvWithVectors (ImmutableArray.CreateRange vectors))

    /// The bytes `storage` holds of each iovec a stopped `writev` names.
    let private bytesFrom
        (storage : string -> CopyRange -> ImmutableArray<byte>)
        (paused : PausedWriteVBytes<_, _, _>)
        =
        PausedWriteVBytes.copyRanges paused
        |> Seq.map (fun (buffer, range) ->
            match buffer with
            | _ when range.ByteCount = 0 -> ImmutableArray.Empty
            | UserBuffer.Mapped token -> storage token range
            | other -> failwith $"%s{context}: the writev stopped to copy %A{range} of %A{other}"
        )
        |> ImmutableArray.CreateRange

    let private writevOf storage (thread : int) (fd : int) (vectors : IoVector<string> list) (system : World) =
        UnixReadWrite.tryWritev (Callers.thread thread system) fd (UserBuffer.Mapped "array") vectors.Length system
        |> Result.map (CallProgress.mapAnswered (fun fate -> fate, None))
        |> CallProgress.resumeWith (fun paused ->
            UnixReadWrite.tryWritevWithVectors (ImmutableArray.CreateRange vectors) paused
            |> Result.map (CallProgress.mapAnswered (fun fate -> fate, None))
            |> CallProgress.resumeWith (fun paused ->
                UnixReadWrite.tryWritevWithBytes (bytesFrom storage paused) paused
                |> Result.mapError WriteVRefusal.Write
            )
        )

    let private finishWritev storage (thread : int) (system : World) =
        UnixReadWrite.tryFinishWriteV (Callers.thread thread system) system
        |> Result.map (CallProgress.mapAnswered (fun fate -> fate, None))
        |> CallProgress.resumeWith (fun paused -> UnixReadWrite.tryWritevWithBytes (bytesFrom storage paused) paused)

    let private filledWith (byteOf : string -> char) (token : string) (range : CopyRange) : ImmutableArray<byte> =
        ImmutableArray.Create<byte> (Array.create range.ByteCount (byte (byteOf token)))

    /// Sections S and K: a sleeping call moves its bytes through the iovecs it
    /// was made with, whose storage it reads as it is once the call is woken.
    [<TestCase "linux">]
    [<TestCase "darwin">]
    let ``a call that sleeps keeps the iovecs it was given, and not their bytes`` (platformName : string) : unit =
        let platform = platformNamed platformName

        let slept : (int * int list * string) list =
            [
                match rows "S" platformName with
                | [ [ "readv" ; count ; buffers ] ; [ "writev" ; written ; came ; wrong ] ] ->
                    (written, came, wrong) |> shouldEqual ("160000", "160000", "0")
                    yield int count, [ 2 ; 4 ], $"pipe %s{buffers}"
                | other -> failwith $"%s{context}: malformed rows %A{other}"
            ]

        slept |> shouldEqual [ 3, [ 2 ; 4 ], "pipe 01aaa,2bbbb,ccccc,ddddd" ]
        let rows = rows "K" platformName
        rows.Length |> shouldEqual 5

        for row in rows do
            match row with
            | [ "readv" ; object ; answer ; buffers ] ->
                let reader, writer, system = blockingPair platform object
                let vectors = [ iovec (UserBuffer.Mapped "a") 2 ; iovec (UserBuffer.Mapped "b") 4 ]

                let system =
                    match readvOf sleeper reader vectors system with
                    | Ok (ReadOutcome.WouldBlock _, system) -> system
                    | other -> failwith $"%s{context}: readv: %A{other}"

                UnixSystem.checkInvariants system |> shouldEqual []

                let held =
                    match Lone.parkedIn sleeper system with
                    | Some (ParkedSyscall.PipeRead read) -> read.Buffer
                    | Some (ParkedSyscall.ConnectionRead read) -> read.Buffer
                    | Some (ParkedSyscall.DatagramReceive receive) -> ParkedDatagramReceive.buffer receive
                    | other -> failwith $"%s{context}: the readv is parked as %A{other}"

                held |> shouldEqual (TransferBuffer.Vectors vectors)

                match
                    given writer (int answer) system
                    |> Woken.thread sleeper
                    |> fun system -> UnixReadWrite.tryFinishRead (Callers.thread sleeper system) system
                with
                | Ok (ReadOutcome.Answered (ReadAnswer.Completed bytes), _) ->
                    (row, TestVectoredFiles.stored "ok:2,ok:4" (CopyOutBytes.bytes bytes |> List.ofSeq))
                    |> shouldEqual (row, buffers)
                | other -> failwith $"%s{context}: finishRead: %A{other}"
            | [ "writev" ; object ; answer ; came ; "0" ; "0" ; "0" ; "both" ] ->
                let reader, writer, system = blockingPair platform object
                let piece = int came / 2
                answer |> shouldEqual came

                let vectors =
                    [ for token in [ "a" ; "b" ] -> iovec (UserBuffer.Mapped token) piece ]

                let system =
                    match writevOf (filledWith (fun token -> token.[0])) sleeper writer vectors system with
                    | Ok (ProcessFate.Continues (WriteOutcome.WouldBlock _, system), None) -> system
                    | other -> failwith $"%s{context}: writev: %A{other}"

                UnixSystem.checkInvariants system |> shouldEqual []

                // `fresh` once a byte written after the sleep has come.
                let rec drained (total : int) (fresh : bool) (returned : int64 option) (system : World) =
                    if total = 2 * piece then
                        returned |> shouldEqual (Some (int64 answer))
                        fresh |> shouldEqual true
                    else

                    match ReadOutcomes.read reader (UserBuffer.Mapped "drain") 65536UL system with
                    | Ok (ReadAnswer.Completed bytes, system) when bytes.Length > 0 ->
                        let bytes = CopyOutBytes.bytes bytes
                        let mutable fresh = fresh

                        for i in 0 .. bytes.Length - 1 do
                            let lower = if total + i < piece then 'a' else 'b'

                            if char bytes.[i] = Char.ToUpperInvariant lower then
                                fresh <- true
                            elif fresh || char bytes.[i] <> lower then
                                failwith $"%s{context}: byte %d{total + i} is %c{char bytes.[i]} (%A{row})"

                        let returned, system =
                            match Lone.wake system with
                            | [], system -> returned, system
                            | _, system ->
                                match
                                    finishWritev
                                        (filledWith (fun token -> Char.ToUpperInvariant token.[0]))
                                        sleeper
                                        system
                                with
                                | Ok (ProcessFate.Continues (WriteOutcome.WouldBlock _, system), None) -> None, system
                                | Ok (ProcessFate.Continues (WriteOutcome.Returns (WriteAnswer.Completed n), system),
                                      None) -> Some n, system
                                | other -> failwith $"%s{context}: finishWriteV: %A{other}"

                        drained (total + bytes.Length) fresh returned system
                    | other -> failwith $"%s{context}: read: %A{other}"

                drained 0 false None system
            | other -> failwith $"%s{context}: a malformed row %A{other}"

    /// Section E, and the `writev` rows of `docs/probes/tcp-sendmsg/past-room.c`:
    /// an iovec that is not mapped matters only once a byte would go to or come
    /// from it. What a call then answers, having moved others, is refused.
    [<TestCase "linux">]
    [<TestCase "darwin">]
    let ``an unmapped iovec past the bytes moved does not matter`` (platformName : string) : unit =
        let platform = platformNamed platformName
        let unmapped = UserBuffer.Unmapped 0UL
        let zeros = filledWith (fun _ -> '0')

        // What the call came to: its count, or "refused" as a fault part way.
        let read outcome =
            match outcome with
            | Ok (ReadOutcome.Answered (ReadAnswer.Completed bytes), _) -> string<int> bytes.Length
            | Error (ReadRefusal.PartialFault | ReadRefusal.ConnectionFault _) -> "refused"
            | other -> failwith $"%s{context}: %A{other}"

        let written most outcome =
            match outcome with
            | Ok (ProcessFate.Continues (WriteOutcome.Returns (WriteAnswer.Completed n), _), None) ->
                if most > 65536 && n > 0L && n < int64 most then
                    "part"
                else
                    string<int64> n
            | Error (WriteRefusal.PartialFault | WriteRefusal.ConnectionFault _) -> "refused"
            | other -> failwith $"%s{context}: %A{other}"

        let expected (moves : bool) (measured : string) = if moves then measured else "refused"
        let rows = rows "E" platformName
        rows.Length |> shouldEqual (12 + 4)

        for row in rows do
            match row with
            | [ "readv" ; object ; ``when`` ; count ; measured ] ->
                let reader, writer, system = blockingPair platform object
                let vectors = [ iovec (UserBuffer.Mapped "a") 2 ; iovec unmapped 4 ]

                let outcome =
                    if ``when`` = "at-once" then
                        readvOf sleeper reader vectors (given writer (int count) system)
                        |> Result.mapError (fun refusal ->
                            match refusal with
                            | ReadVRefusal.Read refusal -> refusal
                            | other -> failwith $"%s{context}: %A{other}"
                        )
                    else
                        match readvOf sleeper reader vectors system with
                        | Ok (ReadOutcome.WouldBlock _, system) ->
                            let system = given writer (int count) system |> Woken.thread sleeper
                            UnixReadWrite.tryFinishRead (Callers.thread sleeper system) system
                        | other -> failwith $"%s{context}: readv: %A{other}"

                (row, read outcome) |> shouldEqual (row, expected (count = "2") measured)
            | [ "writev" ; object ; ``when`` ; first ; measured ] ->
                let reader, writer, system = blockingPair platform object
                let vectors = [ iovec (UserBuffer.Mapped "a") (int first) ; iovec unmapped 1 ]

                let writev (system : World) =
                    writevOf zeros sleeper writer vectors system
                    |> Result.mapError (fun refusal ->
                        match refusal with
                        | WriteVRefusal.Write refusal -> refusal
                        | other -> failwith $"%s{context}: %A{other}"
                    )

                if ``when`` = "at-once" then
                    let system =
                        snd (UnixDescriptor.setNonBlocking (Callers.leader system) writer true system)

                    (row, written (int first) (writev system))
                    |> shouldEqual (row, expected (first <> "4096") measured)
                else
                    match writev system with
                    | Ok (ProcessFate.Continues (WriteOutcome.WouldBlock _, system), None) ->
                        match ReadOutcomes.read reader (UserBuffer.Mapped "drain") 65536UL system with
                        | Ok (_, system) ->
                            (row, written (int first) (finishWritev zeros sleeper (Woken.thread sleeper system)))
                            |> shouldEqual (row, "refused")
                        | other -> failwith $"%s{context}: read: %A{other}"
                    | other -> failwith $"%s{context}: writev: %A{other}"
            | other -> failwith $"%s{context}: a malformed row %A{other}"

        for blocking, slept, answer, received in TestParkedAddress.pastRoomRows platformName "writev" do
            slept |> shouldEqual blocking
            received |> shouldEqual "part"
            let _, writer, system = blockingPair platform "tcp"

            let system =
                snd (UnixDescriptor.setNonBlocking (Callers.leader system) writer (not blocking) system)

            let most = 6 * 1024 * 1024
            let vectors = [ iovec (UserBuffer.Mapped "a") most ; iovec unmapped 1 ]

            match writevOf zeros sleeper writer vectors system with
            | Ok (ProcessFate.Continues (WriteOutcome.WouldBlock _, _), None) when blocking -> ()
            | Ok (ProcessFate.Continues (WriteOutcome.Returns (WriteAnswer.Completed n), _), None) when not blocking ->
                answer |> shouldEqual "part"
                (n > 0L && n < int64 most) |> shouldEqual true
            | other -> failwith $"%s{context}: writev: %A{other}"

    /// Darwin takes a total of up to `INT_MAX`, and a pipe the client drains
    /// takes all of it at once.
    [<Test>]
    let ``a writev whose bytes no array holds is refused before they are asked for`` () : unit =
        let system = TestVectoredFiles.boot SimulatedUnixPlatform.macOsArm64

        let writev (lengths : int list) =
            match UnixReadWrite.tryWritev (Callers.leader system) 1 (UserBuffer.Mapped ()) lengths.Length system with
            | Ok (CallProgress.NeedsCopyIn paused) ->
                let vectors =
                    lengths
                    |> List.map (fun length ->
                        {
                            VectorBase = UserBuffer.Mapped ()
                            VectorLength = uint64 length
                        }
                    )

                UnixReadWrite.tryWritevWithVectors (ImmutableArray.CreateRange vectors) paused
            | other -> failwith $"%s{context}: writev: %A{other}"

        match writev [ 0x40000000 ; 0x3fffffff ] with
        | Error (WriteVRefusal.TooLong count) -> count |> shouldEqual Int32.MaxValue
        | other -> failwith $"%s{context}: %A{other}"

        match writev [ 0x40000000 ; Array.MaxLength - 0x40000000 ] with
        | Ok (CallProgress.NeedsCopyIn paused) ->
            PausedWriteVBytes.copyRanges paused
            |> Seq.sumBy (fun (_, range) -> range.ByteCount)
            |> shouldEqual Array.MaxLength
        | other -> failwith $"%s{context}: %A{other}"

    [<RequireQualifiedAccess>]
    type private Op =
        /// `thread`, not the leader, which makes the other calls, writes, or
        /// reads, as many bytes as `pieces` total.
        | Transfer of thread : int * writes : bool * pieces : int list
        | NonBlocking of writer : bool * on : bool
        | CloseReader

    /// What a call came to: its outcome, printed, and how many bytes it read
    /// and their SHA-256; or its refusal, described.
    type private Seen = Result<string * (int * string), string>

    /// One of the two systems the property compares: `Vectored` makes each
    /// transfer through `readv` or `writev`, and otherwise through `read` or
    /// `write`.
    type private Side =
        {
            Vectored : bool
            System : UnixSystem<int, string, unit>
            /// Each thread's last write: its bytes, and the lengths they are in.
            Writes : Map<int, ImmutableArray<byte> * int list>
        }

    let private ofRead (side : Side) (refusal : 'Refusal -> string) outcome : Seen * Side =
        match outcome with
        | Error refused -> Error (refusal refused), side
        | Ok (outcome, system) ->
            let bytes =
                match outcome with
                | ReadOutcome.Answered (ReadAnswer.Completed bytes) ->
                    let bytes = CopyOutBytes.bytes bytes

                    bytes.Length, Convert.ToHexString (System.Security.Cryptography.SHA256.HashData (bytes.AsSpan ()))
                | _ -> 0, ""

            let shown =
                match outcome with
                | ReadOutcome.Answered (ReadAnswer.Completed _) -> "Completed"
                | other -> $"%A{other}"

            Ok (shown, bytes),
            { side with
                System = system
            }

    let private ofWrite (side : Side) (refusal : 'Refusal -> string) outcome : Seen * Side =
        match outcome with
        | Error refused -> Error (refusal refused), side
        | Ok (ProcessFate.Continues (outcome, system), None) ->
            Ok ($"%A{outcome}", (0, "")),
            { side with
                System = system
            }
        | Ok other -> failwith $"%s{context}: %A{other}"

    let private slices (payload : ImmutableArray<byte>) (pieces : int list) (paused : PausedWriteVBytes<_, _, _>) =
        Seq.zip (pieces |> List.scan (+) 0) (PausedWriteVBytes.copyRanges paused)
        |> Seq.map (fun (start, (_, range)) ->
            ImmutableArray.Create (payload, start + range.FirstByte, range.ByteCount)
        )
        |> ImmutableArray.CreateRange

    let private slice (payload : ImmutableArray<byte>) (paused : PausedWrite<_, _, _>) =
        let range = PausedWrite.copyRange paused
        ImmutableArray.Create (payload, range.FirstByte, range.ByteCount)

    let private vectorsOf (pieces : int list) : ImmutableArray<IoVector<unit>> =
        pieces
        |> Seq.map (fun length ->
            {
                VectorBase = UserBuffer.Mapped ()
                VectorLength = uint64 length
            }
        )
        |> ImmutableArray.CreateRange

    let private transfer
        (reader : int, writer : int)
        (thread : int, writes : bool, pieces : int list)
        (payload : ImmutableArray<byte>)
        (side : Side)
        : Seen * Side
        =
        let caller = Callers.thread thread side.System
        let count = uint64 (List.sum pieces)

        match writes, side.Vectored with
        | false, false ->
            UnixReadWrite.tryRead caller reader (UserBuffer.Mapped ()) count side.System
            |> ofRead side ReadRefusal.describe
        | false, true ->
            UnixReadWrite.tryReadv caller reader (UserBuffer.Mapped ()) pieces.Length side.System
            |> CallProgress.resumeWith (UnixReadWrite.tryReadvWithVectors (vectorsOf pieces))
            |> ofRead side ReadVRefusal.describe
        | true, vectored ->
            let side =
                { side with
                    Writes = Map.add thread (payload, pieces) side.Writes
                }

            if vectored then
                UnixReadWrite.tryWritev caller writer (UserBuffer.Mapped ()) pieces.Length side.System
                |> Result.map (CallProgress.mapAnswered (fun fate -> fate, None))
                |> CallProgress.resumeWith (fun paused ->
                    UnixReadWrite.tryWritevWithVectors (vectorsOf pieces) paused
                    |> Result.map (CallProgress.mapAnswered (fun fate -> fate, None))
                    |> CallProgress.resumeWith (fun paused ->
                        UnixReadWrite.tryWritevWithBytes (slices payload pieces paused) paused
                        |> Result.mapError WriteVRefusal.Write
                    )
                )
                |> ofWrite side WriteVRefusal.describe
            else
                UnixReadWrite.tryWrite caller writer (UserBuffer.Mapped ()) count side.System
                |> Result.map (CallProgress.mapAnswered (fun fate -> fate, None))
                |> CallProgress.resumeWith (fun paused -> UnixReadWrite.tryWriteWithBytes (slice payload paused) paused)
                |> ofWrite side WriteRefusal.describe

    let private finish (caller : Caller<int>) (side : Side) : Seen * Side =
        let thread = Caller.thread caller
        FinishOracle.agree caller side.System |> ignore<string>

        match Lone.parkedIn thread side.System with
        | Some (ParkedSyscall.PipeRead _)
        | Some (ParkedSyscall.ConnectionRead _) ->
            UnixReadWrite.tryFinishRead caller side.System
            |> ofRead side ReadRefusal.describe
        | Some (ParkedSyscall.PipeWrite _)
        | Some (ParkedSyscall.ConnectionWrite _) ->
            FinishOracle.refusesOtherFamily caller side.System |> ignore<string list>
            let payload, pieces = side.Writes.[thread]

            if side.Vectored then
                UnixReadWrite.tryFinishWriteV caller side.System
                |> Result.map (CallProgress.mapAnswered (fun fate -> fate, None))
                |> CallProgress.resumeWith (fun paused ->
                    UnixReadWrite.tryWritevWithBytes (slices payload pieces paused) paused
                )
            else
                UnixReadWrite.tryFinishWrite caller side.System
                |> Result.map (CallProgress.mapAnswered (fun fate -> fate, None))
                |> CallProgress.resumeWith (fun paused -> UnixReadWrite.tryWriteWithBytes (slice payload paused) paused)
            |> ofWrite side WriteRefusal.describe
        | other -> failwith $"%s{context}: thread %d{thread} is parked in %A{other}"

    let private opsGen (most : int) : Gen<Op list> =
        let pieces =
            gen {
                let! total =
                    Gen.frequency
                        [
                            1, Gen.constant 0
                            4, Gen.choose (1, 40)
                            4, Gen.choose (1, 5000)
                            5, Gen.choose (1, most)
                        ]

                let! cuts =
                    Gen.choose (0, 5)
                    |> Gen.bind (fun n -> Gen.listOfLength n (Gen.choose (0, total)))

                return
                    0 :: List.sort cuts @ [ total ]
                    |> List.pairwise
                    |> List.map (fun (start, stop) -> stop - start)
            }

        Gen.frequency
            [
                20,
                Gen.map3
                    (fun thread writes pieces -> Op.Transfer (thread, writes, pieces))
                    (Gen.choose (1, 3))
                    (Gen.elements [ true ; false ])
                    pieces
                2,
                Gen.map2
                    (fun writer on -> Op.NonBlocking (writer, on))
                    (Gen.elements [ true ; false ])
                    (Gen.elements [ true ; false ])
                1, Gen.constant Op.CloseReader
            ]
        |> Gen.listOfLength 25

    /// `readv` and `writev` of any pieces come to what `read` and `write` of
    /// the same bytes do, whoever sleeps and whatever wakes them, and leave the
    /// machine as those do; but for Linux's of no bytes.
    [<TestCase("linux", "pipe")>]
    [<TestCase("linux", "tcp")>]
    [<TestCase("darwin", "pipe")>]
    [<TestCase("darwin", "tcp")>]
    let ``readv and writev are read and write of the same bytes, asleep or not``
        (platformName : string, object : string)
        : unit
        =
        let platform = platformNamed platformName

        let ends, start =
            let system =
                (TestVectoredFiles.boot platform |> ignoringSigPipe, [ 1..3 ])
                ||> List.fold (fun system thread -> Threads.spawn thread system)

            match object with
            | "pipe" -> FcntlWorld.pipe 0 system
            | _ ->

            let listener, system = FcntlWorld.listener 5000us false system

            let client, system =
                NewSocket.create SocketDomain.Inet SocketKind.Stream SocketProtocol.Tcp system

            let system = FcntlWorld.connect client 5000us system

            let reader, system =
                match
                    UnixConnection.tryAccept (Callers.leader system) listener (UserBuffer.Mapped ()) (Some 16u) 0 system
                with
                | Ok (AcceptOutcome.Accepted (fd, _), system) -> fd, system
                | other -> failwith $"%s{context}: accept: %A{other}"

            (reader, client), system

        // How much an empty object takes at once.
        let room =
            let system =
                snd (UnixDescriptor.setNonBlocking (Callers.leader start) (snd ends) true start)

            let most = 16 * 1024 * 1024

            let caller = Callers.leader system

            match UnixReadWrite.tryWrite caller (snd ends) (UserBuffer.Mapped ()) (uint64 most) system with
            | Ok (CallProgress.NeedsCopyIn paused) -> (PausedWrite.copyRange paused).ByteCount
            | other -> failwith $"%s{context}: write: %A{other}"

        // A connection holds so much that random transfers seldom fill it, so
        // half of its cases begin with a write that does, and enough reads to
        // wake it, take its next bytes and leave it asleep again: a Linux read
        // answers no more than the receive buffer holds.
        let casesGen =
            gen {
                let! ops = opsGen (room + room / 2)
                let! fills = Gen.elements [ object = "tcp" ; false ]

                return
                    if fills then
                        Op.Transfer (1, true, [ room / 3 ; room ; room / 7 ])
                        :: List.replicate 40 (Op.Transfer (2, false, [ room / 2 ; room ]))
                        @ ops
                    else
                        ops
            }

        let property (cover : string -> unit) (ops : Op list) : unit =
            let mutable plain =
                {
                    Vectored = false
                    System = start
                    Writes = Map.empty
                }

            let mutable vectored =
                { plain with
                    Vectored = true
                }

            let mutable next = 0uy
            let mutable refused = false

            // Both sides' next step, which must be seen alike.
            let both (what : string) (step : Side -> Seen * Side) : unit =
                let seenPlain, plainAfter = step plain
                let seenVectored, vectoredAfter = step vectored

                if seenPlain <> seenVectored then
                    failwith $"%s{context}: %s{what}: %A{seenPlain}, but vectored %A{seenVectored}"

                match seenPlain with
                | Ok (shown, _) -> cover $"%s{what}: %s{shown.Split([| ' ' ; '(' ; '\n' |]).[0]}"
                | Error _ -> refused <- true

                plain <- plainAfter
                vectored <- vectoredAfter

            for op in ops do
                if not refused then
                    match op with
                    | Op.Transfer (thread, _, _) when (Lone.parkedIn thread plain.System).IsSome -> ()
                    // Linux's answers 0 ahead of the object, where a `write` of no
                    // bytes to a socket that can send no more is EPIPE.
                    | Op.Transfer (_, _, pieces) when platformName = "linux" && List.sum pieces = 0 -> ()
                    | Op.Transfer (thread, writes, pieces) ->
                        let payload =
                            if writes then
                                ImmutableArray.Create<byte> (
                                    Array.init (List.sum pieces) (fun i -> next + byte (i % 251))
                                )
                            else
                                ImmutableArray.Empty

                        next <- next + 7uy

                        both (if writes then "write" else "read") (transfer ends (thread, writes, pieces) payload)
                    | Op.NonBlocking (writer, on) ->
                        let fd = if writer then snd ends else fst ends

                        both
                            "nonblocking"
                            (fun side ->
                                Ok ("", (0, "")),
                                { side with
                                    System =
                                        snd (
                                            UnixDescriptor.setNonBlocking
                                                (Callers.leader side.System)
                                                fd
                                                on
                                                side.System
                                        )
                                }
                            )
                    | Op.CloseReader ->
                        both
                            "close"
                            (fun side ->
                                match UnixDescriptor.tryClose (Callers.leader side.System) (fst ends) side.System with
                                | Ok (answer, system) ->
                                    Ok ($"%A{answer}", (0, "")),
                                    { side with
                                        System = system
                                    }
                                | Error refusal -> Error $"%A{refusal}", side
                            )

                // Every thread that can go on does, in the order it is woken.
                let mutable woken = true

                while woken && not refused do
                    let wokenPlain, plainSystem = UnixWait.wake plain.System
                    let wokenVectored, vectoredSystem = UnixWait.wake vectored.System
                    wokenVectored |> shouldEqual wokenPlain

                    plain <-
                        { plain with
                            System = plainSystem
                        }

                    vectored <-
                        { vectored with
                            System = vectoredSystem
                        }

                    woken <- not wokenPlain.IsEmpty

                    for caller, _ in wokenPlain do
                        if not refused then
                            both "finish" (finish caller)

            if not refused then
                Kernel.machine vectored.System |> shouldEqual (Kernel.machine plain.System)
                UnixSystem.checkInvariants vectored.System |> shouldEqual []

        let coverage =
            CoverageSample.check
                (Config.QuickThrowOnFailure.WithMaxTest (if object = "pipe" then 50 else 16))
                (Arb.fromGen casesGen)
                property

        let expected =
            [
                "read: Completed"
                "read: WouldBlock"
                "write: Returns"
                "write: WouldBlock"
                "finish: Completed"
                "finish: Returns"
                "finish: WouldBlock"
            ]

        expected
        |> List.filter (fun label -> coverage.Count label = 0)
        |> shouldEqual []

    /// Sections R and C: random calls on two pipes, and on two connections, one of each pair through
    /// `read` and `write`, never told apart.
    [<TestCase "linux">]
    [<TestCase "darwin">]
    let ``the probe never told readv and writev from read and write of the same bytes`` (platformName : string) : unit =
        let differed = rows "R" platformName @ rows "C" platformName
        differed.Length |> shouldEqual 25

        for row in differed do
            List.last row |> shouldEqual "0"

    [<Test>]
    let ``a writev to a device tells its watchers what a write does`` () : unit =
        let device, system =
            TestVectoredFiles.boot SimulatedUnixPlatform.linuxArm64
            |> TestVectoredFiles.opened "/dev/urandom" 2

        let instance, system = InotifyReplay.init1 InotifyReplay.nonblock system

        let _, system =
            InotifyReplay.watch instance "/dev/urandom" InotifyReplay.modify system

        let vectored =
            match call true device (TestVectoredFiles.shape "ok:3,ok:4") system with
            | Replayed.Answered ("7", _, system) -> system
            | other -> failwith $"%s{context}: writev: %A{other}"

        let plain = wrote device "0123456" system
        Kernel.machine vectored |> shouldEqual (Kernel.machine plain)
        let records, _ = InotifyReplay.drain instance vectored
        records |> shouldEqual (fst (InotifyReplay.drain instance plain))
        records |> shouldNotEqual (fst (InotifyReplay.drain instance system))

    /// Linux reads one once for each iovec.
    [<Test>]
    let ``a readv of an inotify instance is refused`` () : unit =
        match EveryDescriptor.tryMake "inotify" (TestVectoredFiles.boot SimulatedUnixPlatform.linuxArm64) with
        | None -> failwith "no inotify instance"
        | Some (fd, system) ->
            match
                UnixSystem.tryStep
                    (Callers.leader system)
                    (Syscall.ReadV (
                        fd,
                        CopiedArgument.Readable (
                            (),
                            ImmutableArray.Create
                                {
                                    VectorBase = UserBuffer.Mapped ()
                                    VectorLength = 64UL
                                }
                        ),
                        1
                    ))
                    system
            with
            | Error (SyscallRefusal.ReadV ReadVRefusal.Inotify) -> ()
            | other -> failwith $"%A{other}"
