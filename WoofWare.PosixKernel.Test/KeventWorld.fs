namespace WoofWare.PosixKernel.Test

open System
open System.IO
open System.Reflection
open System.Text.RegularExpressions
open WoofWare.PosixKernel

/// A Darwin-flavoured system for driving `kevent` registrations, built through the
/// syscalls themselves, and the probe output those registrations are held to:
/// `docs/plans/2026-08-23-posix-kernel-extraction/kevent-register.c`'s, measured on
/// Darwin 27.0.0 arm64 and embedded.
[<RequireQualifiedAccess>]
module KeventWorld =

    /// A Darwin system with threads 1 to 4, booted from an image `configure`
    /// configured.
    let darwinWith
        (configure : UnixBootImage<int, string, unit> -> UnixBootImage<int, string, unit>)
        : UnixSystem<int, string, unit>
        =
        UnixSystem.initial<int, string, unit> SimulatedUnixPlatform.macOsArm64
        |> configure
        |> Launched.boot UnixSystem.pipedStandardStreams 0 (CpuId 0)
        |> fun system -> ([ 1..4 ], system) ||> List.foldBack Threads.ensure

    /// A Darwin system with threads 1 to 4.
    let darwin : UnixSystem<int, string, unit> = darwinWith id

    let private inet : int option = Some SimulatedUnixPlatform.internetAddressFamily

    let loopback (port : uint16) : Ipv4Endpoint =
        Ipv4Endpoint.ofParts Ipv4Address.loopback port

    let withRegistry
        (registry : FileDescriptorRegistry)
        (system : UnixSystem<int, string, unit>)
        : UnixSystem<int, string, unit>
        =
        Lone.withFileDescriptors registry system

    /// The open file description the process `pid`'s descriptor `fd` names.
    let idOfIn (pid : ProcessId) (fd : int) (system : UnixSystem<int, string, unit>) : OpenFileDescriptionId =
        match FileDescriptorRegistry.tryFindId fd (Proc.fileDescriptors pid system) with
        | Some id -> id
        | None -> failwith $"fd %d{fd} names no description"

    /// `idOfIn` the only process on the machine.
    let idOf (fd : int) (system : UnixSystem<int, string, unit>) : OpenFileDescriptionId =
        idOfIn (Lone.pid system) fd system

    /// A new kqueue, made by `caller`.
    let kqueueAs (caller : Caller<int>) (system : UnixSystem<int, string, unit>) : int * UnixSystem<int, string, unit> =
        match UnixKqueue.tryKqueue caller system with
        | Ok (DescriptorAnswer.Returned fd, system) -> fd, system
        | Ok (DescriptorAnswer.Failed error, _) -> failwith $"kqueue failed with %O{error}"
        | Error refusal -> failwith $"kqueue: %s{KqueueRefusal.describe refusal}"

    /// `kqueueAs` the leader of the process `pid`.
    let kqueueIn (pid : ProcessId) (system : UnixSystem<int, string, unit>) : int * UnixSystem<int, string, unit> =
        kqueueAs (Caller.make pid (Proc.leader pid system)) system

    /// `kqueueIn` the only process on the machine.
    let kqueue (system : UnixSystem<int, string, unit>) : int * UnixSystem<int, string, unit> =
        kqueueIn (Lone.pid system) system

    /// A new blocking stream socket, made by `caller`.
    let private blockingStream
        (caller : Caller<int>)
        (system : UnixSystem<int, string, unit>)
        : int * UnixSystem<int, string, unit>
        =
        NewSocket.createAs caller SocketDomain.Inet SocketKind.Stream SocketProtocol.Tcp system

    /// A new stream socket, which `caller` makes non-blocking when
    /// `nonBlocking`.
    let streamAs
        (caller : Caller<int>)
        (nonBlocking : bool)
        (system : UnixSystem<int, string, unit>)
        : int * UnixSystem<int, string, unit>
        =
        let fd, system = blockingStream caller system

        if nonBlocking then
            fd, UnixDescriptor.setNonBlocking caller fd true system |> snd
        else
            fd, system

    /// `streamAs` the leader of the process `pid`.
    let streamIn
        (pid : ProcessId)
        (nonBlocking : bool)
        (system : UnixSystem<int, string, unit>)
        : int * UnixSystem<int, string, unit>
        =
        streamAs (Caller.make pid (Proc.leader pid system)) nonBlocking system

    /// `streamIn` the only process on the machine.
    let stream (nonBlocking : bool) (system : UnixSystem<int, string, unit>) : int * UnixSystem<int, string, unit> =
        streamIn (Lone.pid system) nonBlocking system

    /// A bind of `fd` to the loopback address at `port`, by `caller`, which
    /// must succeed.
    let private bindAs
        (caller : Caller<int>)
        (fd : int)
        (port : uint16)
        (system : UnixSystem<int, string, unit>)
        : UnixSystem<int, string, unit>
        =
        match
            CopyIn.bindAs
                caller
                fd
                (UserBuffer.Mapped ())
                16u
                (CopyIn.inet (UnixSystem.platform system) (loopback port))
                system
        with
        | Ok (BindAnswer.Bound _, system) -> system
        | other -> failwith $"binding fd %d{fd} at port %d{port}: %A{other}"

    /// `bindAs` the leader of the only process on the machine.
    let bind (fd : int) (port : uint16) (system : UnixSystem<int, string, unit>) : UnixSystem<int, string, unit> =
        bindAs (Callers.leader system) fd port system

    /// A listen on `fd`, by `caller`, which must succeed.
    let private listenAs
        (caller : Caller<int>)
        (fd : int)
        (system : UnixSystem<int, string, unit>)
        : UnixSystem<int, string, unit>
        =
        match UnixSocket.tryListen caller fd 8 system with
        | Ok (ListenAnswer.Listening _, system) -> system
        | other -> failwith $"listening on fd %d{fd}: %A{other}"

    /// `listenAs` the leader of the only process on the machine.
    let listen (fd : int) (system : UnixSystem<int, string, unit>) : UnixSystem<int, string, unit> =
        listenAs (Callers.leader system) fd system

    /// A new listener at `port`, made by `caller`.
    let listenerAtAs
        (caller : Caller<int>)
        (port : uint16)
        (system : UnixSystem<int, string, unit>)
        : int * UnixSystem<int, string, unit>
        =
        let fd, system = blockingStream caller system
        fd, system |> bindAs caller fd port |> listenAs caller fd

    /// `listenerAtAs` the leader of the process `pid`.
    let listenerAtIn
        (pid : ProcessId)
        (port : uint16)
        (system : UnixSystem<int, string, unit>)
        : int * UnixSystem<int, string, unit>
        =
        listenerAtAs (Caller.make pid (Proc.leader pid system)) port system

    /// `listenerAtIn` the only process on the machine.
    let listenerAt (port : uint16) (system : UnixSystem<int, string, unit>) : int * UnixSystem<int, string, unit> =
        listenerAtIn (Lone.pid system) port system

    /// A connect of `fd` to `port`, made by `caller`, which must be awake.
    let connectAs
        (caller : Caller<int>)
        (fd : int)
        (port : uint16)
        (system : UnixSystem<int, string, unit>)
        : SyscallAnswer * UnixSystem<int, string, unit>
        =
        match
            CopyIn.connectAs
                caller
                fd
                (UserBuffer.Mapped ())
                16u
                (CopyIn.inet (UnixSystem.platform system) (loopback port))
                system
        with
        | Ok answered -> answered
        | Error refusal -> failwith $"connecting fd %d{fd} to port %d{port}: %s{ConnectRefusal.describe refusal}"

    /// A connect of `fd` to `port`, made by the leader of the process `pid`.
    let connectIn
        (pid : ProcessId)
        (fd : int)
        (port : uint16)
        (system : UnixSystem<int, string, unit>)
        : SyscallAnswer * UnixSystem<int, string, unit>
        =
        connectAs (Caller.make pid (Proc.leader pid system)) fd port system

    /// `connectIn` the only process on the machine.
    let connect
        (fd : int)
        (port : uint16)
        (system : UnixSystem<int, string, unit>)
        : SyscallAnswer * UnixSystem<int, string, unit>
        =
        connectIn (Lone.pid system) fd port system

    /// A new non-blocking socket connecting to `port`, as the probe's `client`
    /// makes, made non-blocking and connected by `caller`, which must be awake.
    let clientAs
        (caller : Caller<int>)
        (port : uint16)
        (system : UnixSystem<int, string, unit>)
        : int * UnixSystem<int, string, unit>
        =
        let fd, system = streamAs caller true system
        let _, system = connectAs caller fd port system
        fd, system

    /// `clientAs` the leader of the process `pid`.
    let clientIn
        (pid : ProcessId)
        (port : uint16)
        (system : UnixSystem<int, string, unit>)
        : int * UnixSystem<int, string, unit>
        =
        clientAs (Caller.make pid (Proc.leader pid system)) port system

    /// `clientIn` the only process on the machine.
    let client (port : uint16) (system : UnixSystem<int, string, unit>) : int * UnixSystem<int, string, unit> =
        clientIn (Lone.pid system) port system

    /// Accept one connection through `fd`, which must hold one, by `caller`.
    let acceptAs
        (caller : Caller<int>)
        (fd : int)
        (system : UnixSystem<int, string, unit>)
        : int * UnixSystem<int, string, unit>
        =
        match UnixConnection.tryAccept caller fd (UserBuffer.Mapped ()) (Some 16u) 0 system with
        | Ok (AcceptOutcome.Accepted (accepted, _), system) -> accepted, system
        | other -> failwith $"accepting on fd %d{fd}: %A{other}"

    /// `acceptAs` thread 1 of the process `pid`.
    let acceptIn
        (pid : ProcessId)
        (fd : int)
        (system : UnixSystem<int, string, unit>)
        : int * UnixSystem<int, string, unit>
        =
        acceptAs (Caller.make pid 1) fd system

    /// `acceptIn` the only process on the machine.
    let accept (fd : int) (system : UnixSystem<int, string, unit>) : int * UnixSystem<int, string, unit> =
        acceptIn (Lone.pid system) fd system

    /// A close of `fd` by `caller`, which must succeed.
    let closeAs
        (caller : Caller<int>)
        (fd : int)
        (system : UnixSystem<int, string, unit>)
        : UnixSystem<int, string, unit>
        =
        match UnixDescriptor.tryClose caller fd system with
        | Ok (SyscallAnswer.Completed 0L, closed) -> closed
        | other -> failwith $"closing fd %d{fd}: %A{other}"

    /// `closeAs` the leader of the process `pid`.
    let closeIn (pid : ProcessId) (fd : int) (system : UnixSystem<int, string, unit>) : UnixSystem<int, string, unit> =
        closeAs (Caller.make pid (Proc.leader pid system)) fd system

    /// `closeIn` the only process on the machine.
    let close (fd : int) (system : UnixSystem<int, string, unit>) : UnixSystem<int, string, unit> =
        closeIn (Lone.pid system) fd system

    /// A `dup` of `fd` by `caller`, which must succeed.
    let dupAs
        (caller : Caller<int>)
        (fd : int)
        (system : UnixSystem<int, string, unit>)
        : int * UnixSystem<int, string, unit>
        =
        match Answered.dup caller fd system with
        | DescriptorAnswer.Returned copy, system -> copy, system
        | other, _ -> failwith $"dup of fd %d{fd}: %A{other}"

    /// `dupAs` the leader of the process `pid`.
    let dupIn
        (pid : ProcessId)
        (fd : int)
        (system : UnixSystem<int, string, unit>)
        : int * UnixSystem<int, string, unit>
        =
        dupAs (Caller.make pid (Proc.leader pid system)) fd system

    /// `dupIn` the only process on the machine.
    let dup (fd : int) (system : UnixSystem<int, string, unit>) : int * UnixSystem<int, string, unit> =
        dupIn (Lone.pid system) fd system

    /// `getsockopt(SO_ERROR)` on `fd`.
    let readSocketError
        (fd : int)
        (system : UnixSystem<int, string, unit>)
        : GetSockOptAnswer * UnixSystem<int, string, unit>
        =
        let platform = UnixSystem.platform system
        let level = SimulatedUnixPlatform.socketOptionLevel platform
        let optionName = SimulatedUnixPlatform.socketErrorOption platform

        let read =
            match
                Lone.UnixSocket.tryAdmitGetSockOpt
                    fd
                    level
                    optionName
                    (UserBuffer.Mapped ())
                    (UserBuffer.Mapped ())
                    system
            with
            | Ok GetSockOptAdmission.ReadLength -> Some 4u
            | Ok GetSockOptAdmission.SkipLength
            | Ok (GetSockOptAdmission.Answered _)
            | Error _ -> None

        match
            Lone.UnixSocket.tryGetsockoptLength
                fd
                level
                optionName
                (UserBuffer.Mapped ())
                (UserBuffer.Mapped ())
                read
                system
        with
        | Ok answer -> answer
        | Error refusal -> failwith $"getsockopt refused: %s{SocketOptionRefusal.describe refusal}"

    let change (fd : int) (filter : int16) (flags : uint16) (userData : uint64) : Kevent =
        {
            Ident = uint64 (int64 fd)
            Filter = filter
            Flags = flags
            FilterFlags = 0u
            Data = 0L
            UserData = userData
        }

    /// `kevent(kq, changes, n, eventlist, nevents, {0,0})`, by `caller`.
    let applyAs
        (caller : Caller<int>)
        (kq : int)
        (changes : Kevent list)
        (nevents : int)
        (system : UnixSystem<int, string, unit>)
        : KeventOutcome * UnixSystem<int, string, unit>
        =
        match
            UnixKqueue.tryKevent
                caller
                kq
                (List.length changes)
                changes
                nevents
                (UserBuffer.Mapped ())
                (TimespecArgument.Readable
                    {
                        Seconds = 0L
                        Nanoseconds = 0L
                    })
                system
        with
        | Ok answered -> answered
        | Error refusal -> failwith $"kevent refused: %s{KeventRefusal.describe refusal}"

    /// `applyAs` thread 4 of the process `pid`, which no test parks.
    let applyIn
        (pid : ProcessId)
        (kq : int)
        (changes : Kevent list)
        (nevents : int)
        (system : UnixSystem<int, string, unit>)
        : KeventOutcome * UnixSystem<int, string, unit>
        =
        applyAs (Caller.make pid 4) kq changes nevents system

    /// `applyIn` the only process on the machine.
    let apply
        (kq : int)
        (changes : Kevent list)
        (nevents : int)
        (system : UnixSystem<int, string, unit>)
        : KeventOutcome * UnixSystem<int, string, unit>
        =
        applyIn (Lone.pid system) kq changes nevents system

    /// One change and no room, by thread 4 of the process `pid`, which must
    /// succeed: the probe's `reg`.
    let registerIn
        (pid : ProcessId)
        (kq : int)
        (fd : int)
        (filter : int16)
        (flags : uint16)
        (userData : uint64)
        (system : UnixSystem<int, string, unit>)
        : UnixSystem<int, string, unit>
        =
        match applyIn pid kq [ change fd filter flags userData ] 0 system with
        | KeventOutcome.Answered [], system -> system
        | other, _ -> failwith $"registering fd %d{fd}: %A{other}"

    /// `registerIn` the only process on the machine.
    let register
        (kq : int)
        (fd : int)
        (filter : int16)
        (flags : uint16)
        (userData : uint64)
        (system : UnixSystem<int, string, unit>)
        : UnixSystem<int, string, unit>
        =
        registerIn (Lone.pid system) kq fd filter flags userData system

    /// The registrations and the queue of the kqueue `kq` names.
    let stateOf (kq : int) (system : UnixSystem<int, string, unit>) : KqueueState =
        match FileDescriptorRegistry.tryFindTarget kq (Lone.fileDescriptors system) with
        | Some (OpenFileTarget.Kqueue state) -> state
        | other -> failwith $"fd %d{kq} names %A{other}, not a kqueue"

    // ------------------------------------------------------------------
    // The probe's output
    // ------------------------------------------------------------------

    /// One entry of an eventlist as the probe printed it: the name it gave the ident,
    /// the filter's name, flags, fflags, data and udata.
    type Entry =
        {
            Name : string
            Filter : string
            Flags : uint16
            FilterFlags : uint32
            Data : int64
            UserData : uint64
        }

    /// What one `kevent` the probe printed returned: its result, its errno's name
    /// ("-" for none) and the entries it wrote.
    type Observed =
        {
            Result : int
            Errno : string
            Entries : Entry list
        }

    let private probeText : Lazy<string list> =
        lazy
            (let assembly = Assembly.GetExecutingAssembly ()
             let resource = "WoofWare.PosixKernel.Test.keventRegister.darwin.txt"

             use stream =
                 match assembly.GetManifestResourceStream resource with
                 | null -> failwith $"embedded resource %s{resource} not found"
                 | stream -> stream

             use reader = new StreamReader (stream)

             reader.ReadToEnd().Split ('\n', StringSplitOptions.RemoveEmptyEntries)
             |> Array.toList)

    let private entryPattern : Regex =
        Regex
            @"^(?<name>.+):(?<filter>READ|WRITE|OTHER) flags=0x(?<flags>[0-9a-f]+) fflags=(?<fflags>\d+) data=(?<data>-?\d+) udata=0x(?<udata>[0-9a-f]+)$"

    let private parseEntries (text : string) : Entry list =
        if
            not (
                text.StartsWith ("[", StringComparison.Ordinal)
                && text.EndsWith ("]", StringComparison.Ordinal)
            )
        then
            failwith $"not an entry list: %s{text}"

        match text.Substring (1, text.Length - 2) with
        | "" -> []
        | inner ->
            inner.Split "; "
            |> Array.toList
            |> List.map (fun entry ->
                let m = entryPattern.Match entry

                if not m.Success then
                    failwith $"unparseable entry: %s{entry}"

                {
                    Name = m.Groups.["name"].Value
                    Filter = m.Groups.["filter"].Value
                    Flags = Convert.ToUInt16 (m.Groups.["flags"].Value, 16)
                    FilterFlags = UInt32.Parse m.Groups.["fflags"].Value
                    Data = Int64.Parse m.Groups.["data"].Value
                    UserData = Convert.ToUInt64 (m.Groups.["udata"].Value, 16)
                }
            )

    /// The columns after `prefix` of every line of the probe's output whose leading
    /// tab-separated columns are exactly `prefix` (the section, the mode where there is
    /// one, and the label), in the order the probe printed them.
    let private linesAfter (prefix : string list) : string list list =
        probeText.Force ()
        |> List.map (fun line -> line.Split '\t' |> Array.toList)
        |> List.filter (fun columns -> List.truncate (List.length prefix) columns = prefix)
        |> List.map (List.skip (List.length prefix))

    /// The columns after `prefix` of the one line of the probe's output that carries
    /// it.
    let probeColumns (prefix : string list) : string list =
        match linesAfter prefix with
        | [ columns ] -> columns
        | lines -> failwith $"the probe printed %d{List.length lines} lines for %A{prefix}, expected one"

    /// Every `kevent` the probe printed under `prefix`, parsed, in order.
    let observedAll (prefix : string list) : Observed list =
        linesAfter prefix
        |> List.map (fun columns ->
            match columns with
            | [ rv ; errno ; entries ] when rv.StartsWith ("rv=", StringComparison.Ordinal) ->
                {
                    Result = Int32.Parse (rv.Substring 3)
                    Errno = errno
                    Entries = parseEntries entries
                }
            | other -> failwith $"the probe's line for %A{prefix} has columns %A{other}"
        )

    let private filterName (filter : int16) : string =
        match filter with
        | -1s -> "READ"
        | -2s -> "WRITE"
        | _ -> "OTHER"

    let private errnoName (error : UnixError) : string =
        match error with
        | UnixError.EBADF -> "EBADF"
        | UnixError.EINVAL -> "EINVAL"
        | UnixError.EFAULT -> "EFAULT"
        | UnixError.ENOENT -> "ENOENT"
        | other -> $"%O{other}"

    /// What `outcome` would have printed, naming each ident through `names`.
    let render (names : Map<int, string>) (outcome : KeventOutcome) : Observed =
        let name (ident : uint64) =
            match Map.tryFind (int ident) names with
            | Some name when ident <= uint64 Int32.MaxValue -> name
            | _ -> $"ident%d{ident}"

        match outcome with
        // The probe prints entries only for a call that returned them, so what a
        // failure left written in the eventlist is compared separately.
        | KeventOutcome.Failed error
        | KeventOutcome.FailedAfterEchoing (error, _) ->
            {
                Result = -1
                Errno = errnoName error
                Entries = []
            }
        | KeventOutcome.Answered events ->
            {
                Result = List.length events
                Errno = "-"
                Entries =
                    events
                    |> List.map (fun event ->
                        {
                            Name = name event.Ident
                            Filter = filterName event.Filter
                            Flags = event.Flags
                            FilterFlags = event.FilterFlags
                            Data = event.Data
                            UserData = event.UserData
                        }
                    )
            }
        | KeventOutcome.Echoed changes ->
            {
                Result = List.length changes
                Errno = "-"
                Entries =
                    changes
                    |> List.map (fun change ->
                        {
                            Name = name change.Ident
                            Filter = filterName change.Filter
                            Flags = change.Flags
                            FilterFlags = change.FilterFlags
                            Data = change.Data
                            UserData = change.UserData
                        }
                    )
            }
        | KeventOutcome.WouldBlock _ -> failwith "a probe row never waited"
        | KeventOutcome.Interrupted -> failwith "a probe row never waited, so no signal interrupted it"

    /// Whether `modelled` agrees with what the probe printed, entry for entry and
    /// field for field.
    let agrees (measured : Observed) (modelled : Observed) : bool = measured = modelled
