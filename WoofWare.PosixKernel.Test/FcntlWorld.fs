namespace WoofWare.PosixKernel.Test

open System
open System.Collections.Immutable
open System.IO
open System.Reflection
open WoofWare.PosixKernel

/// The descriptors `fcntl-dup.c` measured, built through the syscalls on a
/// system shaped like the probe's, and the probe's output.
///
/// `docs/plans/2026-08-23-posix-kernel-extraction/fcntl-dup.c`, measured on
/// Darwin 27.0.0 arm64 (uid 501) and Linux 6.18.5 aarch64 (root and uid 1000),
/// and embedded.
[<RequireQualifiedAccess>]
module internal FcntlWorld =

    let private context : string = "FcntlWorld"

    /// One run of the probe: the platform that answers for it, who made it,
    /// and what it printed.
    type Run =
        {
            Name : string
            Platform : SimulatedUnixPlatform
            Caller : Credentials
            Lines : string list
        }

    let private lines (resource : string) : string list =
        let name = $"WoofWare.PosixKernel.Test.%s{resource}"

        use stream =
            match Assembly.GetExecutingAssembly().GetManifestResourceStream name with
            | null -> failwith $"no embedded resource %s{name}"
            | stream -> stream

        use reader = new StreamReader (stream)

        reader.ReadToEnd().Split ('\n', StringSplitOptions.RemoveEmptyEntries)
        |> List.ofArray

    /// The three runs, each with its own platform and caller.
    let runs : Run list =
        [
            {
                Name = "darwin"
                Platform = SimulatedUnixPlatform.macOsArm64
                Caller = Credentials.ofIds (UserId.parseOrFail context 501u) (GroupId.parseOrFail context 20u) []
                Lines = lines "fcntlDup.darwin.txt"
            }
            {
                Name = "linux root"
                Platform = SimulatedUnixPlatform.linuxArm64
                Caller = Owners.root
                Lines = lines "fcntlDup.linuxRoot.txt"
            }
            {
                Name = "linux uid 1000"
                Platform = SimulatedUnixPlatform.linuxArm64
                Caller = Credentials.ofIds (UserId.parseOrFail context 1000u) (GroupId.parseOrFail context 1000u) []
                Lines = lines "fcntlDup.linuxUser.txt"
            }
        ]

    /// The tab-separated fields of every line of `run` in `section`, without
    /// the section's name.
    let rows (section : string) (run : Run) : string list list =
        run.Lines
        |> List.filter (fun line -> line.StartsWith (section + "\t"))
        |> List.map (fun line -> line.Split '\t' |> List.ofArray |> List.tail)

    /// `F_DUPFD`, `F_GETFD`, `F_SETFD`, `F_GETFL` and `F_SETFL`, which both
    /// flavours number alike.
    [<Literal>]
    let DupFd = 0

    [<Literal>]
    let GetFd = 1

    [<Literal>]
    let SetFd = 2

    [<Literal>]
    let GetFl = 3

    [<Literal>]
    let SetFl = 4

    /// `F_DUPFD_CLOEXEC` in `platform`'s numbering.
    let dupFdCloexec (platform : SimulatedUnixPlatform) : int =
        match SimulatedUnixPlatform.flavour platform with
        | SimulatedUnixFlavour.Linux -> 1030
        | SimulatedUnixFlavour.Darwin -> 67

    /// The status flags `F_SETFL` takes that this kernel refuses to set
    /// (`FcntlRefusal.UnmodelledStatusFlags`), in `platform`'s numbering:
    /// `O_APPEND` and `O_ASYNC`, and on Linux `O_DIRECT` and `O_NOATIME`.
    let unmodelledStatusFlags (platform : SimulatedUnixPlatform) : int =
        let unmodelled =
            match SimulatedUnixPlatform.flavour platform with
            | SimulatedUnixFlavour.Linux ->
                [
                    UnmodelledOpenFlag.Append
                    UnmodelledOpenFlag.Asynchronous
                    UnmodelledOpenFlag.Direct
                    UnmodelledOpenFlag.NoAccessTime
                ]
            | SimulatedUnixFlavour.Darwin -> [ UnmodelledOpenFlag.Append ; UnmodelledOpenFlag.Asynchronous ]

        unmodelled
        |> List.fold (fun word flag -> word ||| OpenFlagWords.bitOf platform (OpenFlagBit.Unmodelled flag)) 0

    // The flag words other than open(2)'s that `make` passes, in Linux's
    // numbering, the only flavour that has them.

    /// `SOCK_NONBLOCK`, as `socket-arguments.c` measured it on Linux 6.18.5
    /// aarch64 (`socketSyscall/linux.tsv`): type 0x801 made a non-blocking
    /// stream socket.
    [<Literal>]
    let private LinuxSocketNonBlock : int = 0x800

    /// `SOCK_CLOEXEC`, as `socket-arguments.c` measured it on Linux 6.18.5
    /// aarch64 (`socketSyscall/linux.tsv`): type 0x80001 made a stream socket
    /// with `FD_CLOEXEC`.
    [<Literal>]
    let private LinuxSocketCloseOnExec : int = 0x80000

    /// `EPOLL_CLOEXEC`, as `epoll-wait.c` measured it on Linux 6.18.5 aarch64
    /// (section A, recorded in its header): the one bit `epoll_create1` took,
    /// and the one that gave the new descriptor `FD_CLOEXEC`.
    [<Literal>]
    let private LinuxEpollCloseOnExec : int = 0x80000

    let private name (text : string) : DirectoryEntryName =
        DirectoryEntryName.parseOrFail context text

    /// A system on `run`'s platform, made by `run`'s caller, whose working
    /// directory holds the probe's `f` (eight bytes, the caller's, 0644), `d`
    /// (the caller's, 0755) and `foreign` (root's, 0644), with threads 1 to 3
    /// beside the leader 0.
    let system (run : Run) : UnixSystem<int, string, unit> =
        let caller = InodeOwner.ofProcess run.Caller

        let root : InodeOwner =
            {
                User = UserId.root
                Group = GroupId.parseOrFail context 0u
            }

        let bits (mode : int) = PermissionBits.parseOrFail context mode

        let seed =
            Map.ofList
                [
                    name "w",
                    SeedEntry.Directory (
                        Map.ofList
                            [
                                name "f",
                                SeedEntry.File (ImmutableArray.CreateRange "abcdefgh"B, bits 0o644, Some caller)
                                name "d", SeedEntry.Directory (Map.empty, bits 0o755, Some caller)
                                name "foreign", SeedEntry.File (ImmutableArray.CreateRange "x"B, bits 0o644, Some root)
                            ],
                        bits 0o755,
                        Some caller
                    )
                ]

        let image : UnixBootImage<int, string, unit> = UnixSystem.initial run.Platform

        match UnixBootImage.tryWithFileSystem (UnixTimestamp.ofMillisecondsSinceEpoch 0L) root seed image with
        | Ok image ->
            (Launched.bootWith
                (Launched.credentials run.Caller
                 >> ProcessLaunch.withCurrentDirectory (AbsoluteUnixPath.parseOrFail context "/w"))
                UnixSystem.pipedStandardStreams
                0
                (CpuId 0))
                image
            |> fun system -> ([ 1..3 ], system) ||> List.foldBack Threads.ensure
        | Error fault -> failwith $"could not build the system: %A{fault}"

    /// `fcntl`, which must not be refused.
    let fcntl<'Address when 'Address : equality>
        (fd : int)
        (command : int)
        (argument : int)
        (system : UnixSystem<int, string, 'Address>)
        : SyscallAnswer * UnixSystem<int, string, 'Address>
        =
        match UnixDescriptor.tryFcntl (Callers.leader system) fd command argument system with
        | Ok answered -> answered
        | Error refusal ->
            failwith $"fcntl(%d{fd}, %d{command}, 0x%x{argument}) was refused: %s{FcntlRefusal.describe refusal}"

    /// An answer as the probe prints a flag word: "ok 0x..." or the errno.
    let word (answer : SyscallAnswer) : string =
        match answer with
        | SyscallAnswer.Completed value -> $"ok 0x%x{value}"
        | SyscallAnswer.Failed error -> $"%A{error}"

    /// An answer as the probe prints a number: "ok <n>" or the errno.
    let number (answer : SyscallAnswer) : string =
        match answer with
        | SyscallAnswer.Completed value -> $"ok %d{value}"
        | SyscallAnswer.Failed error -> $"%A{error}"

    /// A descriptor-making call's answer as the probe prints a number: "ok <n>"
    /// or the errno.
    let descriptorNumber (answer : DescriptorAnswer) : string =
        match answer with
        | DescriptorAnswer.Returned fd -> $"ok %d{fd}"
        | DescriptorAnswer.Failed error -> $"%A{error}"

    /// `F_GETFL` of `fd`, as the probe prints it.
    let statusFlags (fd : int) (system : UnixSystem<int, string, unit>) : string = word (fst (fcntl fd GetFl 0 system))

    /// `F_GETFD` of `fd`, as the probe prints it.
    let descriptorFlags (fd : int) (system : UnixSystem<int, string, unit>) : string =
        word (fst (fcntl fd GetFd 0 system))

    /// `open(2)` of `path` with the raw word `flags`, which must succeed.
    let openRaw
        (flags : int)
        (path : string)
        (system : UnixSystem<int, string, unit>)
        : int * UnixSystem<int, string, unit>
        =
        match OpenOutcomes.openPath (PathArg.ofText path) flags 0o644 system with
        | Ok (DescriptorAnswer.Returned fd, system) -> fd, system
        | other -> failwith $"open(%s{path}, 0x%x{flags}): %A{other}"

    /// `open(2)` of `path` with `flags`, which must succeed.
    let openWith
        (flags : OpenFlags)
        (path : string)
        (system : UnixSystem<int, string, unit>)
        : int * UnixSystem<int, string, unit>
        =
        openRaw (OpenFlagWords.encode (UnixSystem.platform system) flags) path system

    /// The request for `access` and nothing else.
    let opening (access : FileAccessMode) : OpenFlags =
        {
            Access = access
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

    /// A pipe made with the raw `pipe2` word `flags`: its read and write ends.
    let pipe (flags : int) (system : UnixSystem<int, string, unit>) : (int * int) * UnixSystem<int, string, unit> =
        match UnixPipe.tryPipe2 (Callers.leader system) flags (UserBuffer.Mapped ()) system with
        | Ok (Pipe2Answer.Created (r, w), system) -> (r, w), system
        | other -> failwith $"pipe2(0x%x{flags}): %A{other}"

    let private loopback (port : uint16) : Ipv4Endpoint =
        Ipv4Endpoint.ofParts Ipv4Address.loopback port

    /// A listening IPv4 stream socket at `port`, non-blocking when
    /// `nonBlocking`.
    let listener
        (port : uint16)
        (nonBlocking : bool)
        (system : UnixSystem<int, string, unit>)
        : int * UnixSystem<int, string, unit>
        =
        let fd, system =
            NewSocket.create SocketDomain.Inet SocketKind.Stream SocketProtocol.Tcp system

        let system =
            match
                CopyIn.bind
                    fd
                    (UserBuffer.Mapped ())
                    16u
                    (CopyIn.inet (UnixSystem.platform system) (loopback port))
                    system
            with
            | Ok (BindAnswer.Bound _, system) -> system
            | other -> failwith $"bind: %A{other}"

        let system =
            match UnixSocket.tryListen (Callers.leader system) fd 16 system with
            | Ok (ListenAnswer.Listening _, system) -> system
            | other -> failwith $"listen: %A{other}"

        if nonBlocking then
            fd, snd (UnixDescriptor.setNonBlocking (Callers.leader system) fd true system)
        else
            fd, system

    /// A blocking `connect` of the socket `client` to the loopback `port`,
    /// which must not be refused.
    let connect
        (client : int)
        (port : uint16)
        (system : UnixSystem<int, string, unit>)
        : UnixSystem<int, string, unit>
        =
        match
            CopyIn.connect
                client
                (UserBuffer.Mapped ())
                16u
                (CopyIn.inet (UnixSystem.platform system) (loopback port))
                system
        with
        | Ok (_, system) -> system
        | Error refusal -> failwith $"connect: %s{ConnectRefusal.describe refusal}"

    /// A socket accepted, with the `accept4` flag word `flags`, from a
    /// listener at `port` after a client connected to it: the accepted
    /// descriptor.
    let accepted
        (port : uint16)
        (nonBlocking : bool)
        (flags : int)
        (system : UnixSystem<int, string, unit>)
        : int * UnixSystem<int, string, unit>
        =
        let listenerFd, system = listener port nonBlocking system

        let client, system =
            NewSocket.create SocketDomain.Inet SocketKind.Stream SocketProtocol.Tcp system

        let system = connect client port system

        match
            UnixConnection.tryAccept (Callers.thread 0 system) listenerFd (UserBuffer.Mapped ()) (Some 16u) flags system
        with
        | Ok (AcceptOutcome.Accepted (fd, _), system) -> fd, system
        | other -> failwith $"accept: %A{other}"

    /// A fresh descriptor of the probe's kind `kind`. Fails for a kind the
    /// probe did not make on `system`'s flavour.
    let make (kind : string) (system : UnixSystem<int, string, unit>) : int * UnixSystem<int, string, unit> =
        let platform = UnixSystem.platform system
        let linux = SimulatedUnixPlatform.flavour platform = SimulatedUnixFlavour.Linux

        let socketWith (extra : int) =
            let domain, kind, protocol =
                NewSocket.arguments platform SocketDomain.Inet SocketKind.Stream SocketProtocol.Default

            match UnixSocket.trySocket (Callers.leader system) domain (kind ||| extra) protocol system with
            | Ok (DescriptorAnswer.Returned fd, system) -> fd, system
            | other -> failwith $"socket with 0x%x{extra}: %A{other}"

        let socket domain kind =
            (NewSocket.create domain kind SocketProtocol.Default system)

        match kind with
        | "file-rdonly" -> (openWith (opening FileAccessMode.ReadOnly) "f" system)
        | "file-wronly" -> (openWith (opening FileAccessMode.WriteOnly) "f" system)
        | "file-rdwr" -> (openWith (opening FileAccessMode.ReadWrite) "f" system)
        | "file-rdonly-cloexec" ->
            (openWith
                { opening FileAccessMode.ReadOnly with
                    CloseOnExec = true
                }
                "f"
                system)
        | "file-rdwr-cloexec" ->
            (openWith
                { opening FileAccessMode.ReadWrite with
                    CloseOnExec = true
                }
                "f"
                system)
        | "file-rdwr-sync" ->
            (openWith
                { opening FileAccessMode.ReadWrite with
                    Synchronous = true
                    DataSynchronous = linux
                }
                "f"
                system)
        | "dir" -> (openWith (opening FileAccessMode.ReadOnly) "d" system)
        | "dir-o_directory" ->
            (openWith
                { opening FileAccessMode.ReadOnly with
                    Directory = true
                }
                "d"
                system)
        | "foreign-rdonly" -> (openWith (opening FileAccessMode.ReadOnly) "foreign" system)
        | "pipe-r" -> pipe 0 system |> fun ((r, _), system) -> (r, system)
        | "pipe-w" -> pipe 0 system |> fun ((_, w), system) -> (w, system)
        | "pipe2-nonblock-r" ->
            pipe (OpenFlagWords.nonBlock platform) system
            |> fun ((r, _), system) -> (r, system)
        | "pipe2-nonblock-w" ->
            pipe (OpenFlagWords.nonBlock platform) system
            |> fun ((_, w), system) -> (w, system)
        | "pipe2-cloexec-r" ->
            pipe (OpenFlagWords.closeOnExec platform) system
            |> fun ((r, _), system) -> (r, system)
        | "pipe2-cloexec-w" ->
            pipe (OpenFlagWords.closeOnExec platform) system
            |> fun ((_, w), system) -> (w, system)
        | "pipe2-clofork-r" when not linux ->
            pipe (OpenFlagWords.bitOf platform (OpenFlagBit.Unmodelled UnmodelledOpenFlag.CloseOnFork)) system
            |> fun ((r, _), system) -> (r, system)
        | "pipe2-clofork-w" when not linux ->
            pipe (OpenFlagWords.bitOf platform (OpenFlagBit.Unmodelled UnmodelledOpenFlag.CloseOnFork)) system
            |> fun ((_, w), system) -> (w, system)
        | "inet-stream" -> socket SocketDomain.Inet SocketKind.Stream
        | "inet-dgram" -> socket SocketDomain.Inet SocketKind.Datagram
        | "inet6-stream" -> socket SocketDomain.Inet6 SocketKind.Stream
        | "unix-stream" -> socket SocketDomain.Unix SocketKind.Stream
        | "unix-dgram" -> socket SocketDomain.Unix SocketKind.Datagram
        | "inet-stream-sock_nonblock" when linux -> socketWith LinuxSocketNonBlock
        | "inet-stream-sock_cloexec" when linux -> socketWith LinuxSocketCloseOnExec
        | "accepted" -> (accepted 5000us false 0 system)
        | "accepted-from-nonblocking" -> (accepted 5000us true 0 system)
        | "accept4-sock_nonblock" when linux -> (accepted 5000us false LinuxSocketNonBlock system)
        | "accept4-sock_cloexec" when linux -> (accepted 5000us false LinuxSocketCloseOnExec system)
        | "port" when linux ->
            match UnixPoll.tryEpollCreate1 (Callers.leader system) 0 system with
            | Ok (DescriptorAnswer.Returned fd, system) -> fd, system
            | other -> failwith $"epoll_create1(0): %A{other}"
        | "port-cloexec" when linux ->
            match UnixPoll.tryEpollCreate1 (Callers.leader system) LinuxEpollCloseOnExec system with
            | Ok (DescriptorAnswer.Returned fd, system) -> fd, system
            | other -> failwith $"epoll_create1(EPOLL_CLOEXEC): %A{other}"
        | "port" ->
            match UnixKqueue.tryKqueue (Callers.leader system) system with
            | Ok (DescriptorAnswer.Returned fd, system) -> fd, system
            | Ok (DescriptorAnswer.Failed error, _) -> failwith $"kqueue: %O{error}"
            | Error refusal -> failwith $"kqueue: %s{KqueueRefusal.describe refusal}"
        | "null-rdonly" when linux -> (openWith (opening FileAccessMode.ReadOnly) "/dev/null" system)
        | "null-wronly" when linux -> (openWith (opening FileAccessMode.WriteOnly) "/dev/null" system)
        | "null-rdwr" when linux -> (openWith (opening FileAccessMode.ReadWrite) "/dev/null" system)
        | "urandom-rdonly" when linux -> (openWith (opening FileAccessMode.ReadOnly) "/dev/urandom" system)
        | "urandom-rdwr" when linux -> (openWith (opening FileAccessMode.ReadWrite) "/dev/urandom" system)
        | other -> failwith $"the probe made a %s{other} on %O{platform}, which FcntlWorld does not make"
