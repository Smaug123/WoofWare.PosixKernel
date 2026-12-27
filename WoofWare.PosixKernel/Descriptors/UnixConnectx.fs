namespace WoofWare.PosixKernel

open System.Collections.Immutable

/// What a `connectx(2)` did, for a request this kernel could answer.
type ConnectxAnswer =
    {
        /// What the process's call returns: 0, or -1 having set errno.
        Outcome : SyscallAnswer
        /// What the client stores, as a `size_t`, at the `len` that the call was
        /// given: how many bytes of its data it took. It is stored whether or not the
        /// call failed, but `None`, for a descriptor that is no socket, is nothing
        /// stored.
        BytesTaken : uint64 option
    }

/// Why this kernel will not answer a `connectx(2)`.
[<RequireQualifiedAccess>]
type internal ConnectxRefusal =
    /// `flavour` has no `connectx`: only Darwin does.
    | NotOnFlavour of flavour : SimulatedUnixFlavour
    /// The flags have a bit other than `CONNECT_DATA_IDEMPOTENT`.
    | UnmodelledFlags of flags : uint32
    /// The argument called `name` is NULL, or unmapped. Which of the errors in one
    /// call Darwin reports first is not measured.
    | UnmodelledPointer of name : string
    /// The argument called `name` is storage that the client cannot describe.
    | Buffer of name : string * refusal : BufferRefusal
    /// The address is `length` bytes long, which is not how long an address of the
    /// socket's family is.
    | UnmodelledAddressLength of length : uint32
    /// The call has an iovec array of `count` iovecs: none, or more than 1024.
    | UnmodelledVectorCount of count : uint32
    /// `socket` is not an IPv4 stream socket, or a dual-mode IPv6 one.
    | UnmodelledSocket of socket : SocketId * domain : SocketDomain * kind : SocketKind
    /// The address is of family `family`, which is not `socket`'s own.
    | UnmodelledFamily of socket : SocketId * family : int
    /// As `connect(2)` is refused.
    | Connect of ConnectRefusal
    /// A blocking call has `length` bytes of data, more than the first piece of 2048
    /// that Darwin sends before the connection is made, and the connection was
    /// refused: which then fails the call with `EPIPE`.
    | RefusedMidway of length : uint64
    /// The call blocks, and has `length` bytes of data, more than `most`, seven
    /// eighths of what its connection's send buffer holds. Darwin grows the buffer for
    /// a little more than that.
    | GrowsSendBuffer of length : uint64 * most : int
    /// The call blocks and has iovecs, and `socket` has an `SO_SNDTIMEO`.
    | Timed of socket : SocketId
    /// The call has `length` bytes of data, more than an `int` holds.
    | LongerThanInt of length : uint64

[<RequireQualifiedAccess>]
module internal ConnectxRefusal =
    /// What this kernel knows about why it cannot answer. The client supplies its own
    /// half: which entry point asked.
    let describe (refusal : ConnectxRefusal) : string =
        match refusal with
        | ConnectxRefusal.NotOnFlavour flavour -> $"%O{flavour} has no connectx(2)."
        | ConnectxRefusal.UnmodelledFlags flags ->
            $"the flags are 0x%x{flags}. This library models 0 and CONNECT_DATA_IDEMPOTENT, 0x2, which changes nothing over loopback."
        | ConnectxRefusal.UnmodelledPointer name ->
            $"%s{name} is not storage the process can use, and which of a call's errors Darwin reports first is unmeasured."
        | ConnectxRefusal.Buffer (name, refusal) -> $"%s{name}: %s{BufferRefusal.describe refusal}"
        | ConnectxRefusal.UnmodelledAddressLength length ->
            $"the address is %d{length} bytes long. This library models connectx(2) for a whole struct sockaddr_in, of 16 bytes, on an IPv4 socket, and a whole struct sockaddr_in6, of 28, on an IPv6 one."
        | ConnectxRefusal.UnmodelledVectorCount count ->
            $"the call has an iovec array, of %d{count} iovecs. Darwin fails one of none and one of more than 1024 with EINVAL (measured, docs/probes/connectx section E), and which of a call's errors it reports first is unmeasured. A call with no data has a NULL array."
        | ConnectxRefusal.UnmodelledSocket (socket, domain, kind) ->
            $"socket %O{socket} is a %O{domain} %O{kind} socket. This library models connectx(2) for an IPv4 stream socket, and for an IPv6 one with IPV6_V6ONLY off."
        | ConnectxRefusal.UnmodelledFamily (socket, family) ->
            $"the address is of family %d{family}, which is not socket %O{socket}'s. Where among a connectx(2)'s other errors Darwin reports that is unmeasured."
        | ConnectxRefusal.Connect refusal -> ConnectRefusal.describe refusal
        | ConnectxRefusal.RefusedMidway length ->
            $"the call blocks, has %d{length} bytes of data, and its connection is refused. Darwin has by then taken 2048 bytes, and answers EPIPE for the rest (measured, docs/probes/connectx section D), leaving the refusal pending; this library does not model that."
        | ConnectxRefusal.Timed socket ->
            $"the call blocks and has iovecs, and socket %O{socket} has an SO_SNDTIMEO. Darwin gives up once the timeout passes, with EINPROGRESS, however much of the connecting and sending it has done by then (measured, docs/probes/connectx section O), and this library takes no time over a connect."
        | ConnectxRefusal.LongerThanInt length ->
            $"the call has %d{length} bytes of data, more than an int holds. Darwin fails it with EINVAL and connects nothing (measured, docs/probes/connectx section E), and which of a call's errors it reports first is unmeasured."
        | ConnectxRefusal.GrowsSendBuffer (length, most) ->
            $"the call blocks, and has %d{length} bytes of data, more than the %d{most} that this library answers for: seven eighths of what its connection's send buffer holds. Darwin grows the buffer for a little more than that, and of enough data takes only some, a different amount from one call to the next (measured, docs/probes/connectx sections G and M). This library models neither."

    /// Which exception a public entry point raises this refusal as.
    let kind (refusal : ConnectxRefusal) : RefusalKind =
        match refusal with
        | ConnectxRefusal.NotOnFlavour _ -> RefusalKind.NotOnPlatform
        | ConnectxRefusal.Connect refusal -> ConnectRefusal.kind refusal
        | ConnectxRefusal.Buffer (_, refusal) -> BufferRefusal.kind refusal
        | ConnectxRefusal.UnmodelledFlags _
        | ConnectxRefusal.UnmodelledPointer _
        | ConnectxRefusal.UnmodelledAddressLength _
        | ConnectxRefusal.UnmodelledVectorCount _
        | ConnectxRefusal.UnmodelledSocket _
        | ConnectxRefusal.UnmodelledFamily _
        | ConnectxRefusal.RefusedMidway _
        | ConnectxRefusal.Timed _
        | ConnectxRefusal.LongerThanInt _
        | ConnectxRefusal.GrowsSendBuffer _ -> RefusalKind.Unmodelled

/// A `connectx(2)` stopped where the kernel copies its address and its iovec array
/// in. `UnixConnectx.connectx` answers one.
///
/// To finish the call, the client reads the address and the iovecs, and passes them
/// to `UnixConnectx.connectxWithArguments`.
///
/// This value holds the whole system as it stood when the call stopped, and what
/// resumes it answers a system built from that one. So the client resumes the call
/// before it does anything else to the system: anything done in between is lost (see
/// "What every client does" in the README).
[<NoEquality ; NoComparison>]
type PausedConnectxArguments<'Thread, 'Handler, 'Address
    when 'Thread : comparison and 'Handler : equality and 'Address : equality> =
    private
        {
            Thread : 'Thread
            Fd : int
            Address : UserBuffer<'Address>
            AddressLength : uint32
            VectorCount : int
            System : ProcessView<'Thread, 'Handler, 'Address>
        }

[<RequireQualifiedAccess>]
module PausedConnectxArguments =
    /// Which bytes of the address the kernel copies: all of them.
    let addressRange<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (paused : PausedConnectxArguments<'Thread, 'Handler, 'Address>)
        : CopyRange
        =
        CopyRange.fromStart (int paused.AddressLength)

    /// How many iovecs the kernel copies: 0 for a NULL array.
    let vectorCount<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (paused : PausedConnectxArguments<'Thread, 'Handler, 'Address>)
        : int
        =
        paused.VectorCount

/// A `connectx(2)` whose connection is made or refused, stopped where the kernel copies the data it
/// sends. `UnixConnectx.connectxWithArguments` answers one.
///
/// To finish the call, the client reads the bytes that `PausedConnectxData.copyRanges`
/// names and passes them to `UnixConnectx.connectxWithBytes`, before it does anything
/// else to the system (see `PausedConnectxArguments`).
[<NoEquality ; NoComparison>]
type PausedConnectxData<'Thread, 'Handler, 'Address
    when 'Thread : comparison and 'Handler : equality and 'Address : equality> =
    private
        {
            Thread : 'Thread
            Fd : int
            Socket : SocketId
            Outcome : SyscallAnswer
            /// How many it takes.
            Taken : int
            Ranges : ImmutableArray<UserBuffer<'Address> * CopyRange>
            System : ProcessView<'Thread, 'Handler, 'Address>
        }

[<RequireQualifiedAccess>]
module PausedConnectxData =
    /// The bytes of each iovec that the kernel copies, one range for each in order,
    /// beside the iovec's base. A non-blocking call with more than 2048 bytes copies
    /// only the first 2048, so the later ranges can be empty.
    let copyRanges<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (paused : PausedConnectxData<'Thread, 'Handler, 'Address>)
        : ImmutableArray<UserBuffer<'Address> * CopyRange>
        =
        paused.Ranges

/// Darwin's `connectx(2)`.
[<RequireQualifiedAccess>]
module UnixConnectx =

    /// `CONNECT_DATA_IDEMPOTENT`: the data may be sent again, so the connection may
    /// ask for TCP Fast Open.
    [<Literal>]
    let private DataIdempotent : uint32 = 0x2u

    /// How much of its data Darwin sends before the connection is made. A
    /// non-blocking call sends no more (measured, `docs/probes/connectx` section L:
    /// all of 2048 bytes, and 2048 of 2049 and of everything longer, however the
    /// iovecs cut them up).
    [<Literal>]
    let private FirstPiece : int = 2048

    /// Why a call that uses the argument `name`, a pointer, is not answered, if it is
    /// not.
    let private refusalOf<'Address when 'Address : equality>
        (name : string)
        (pointer : UserBuffer<'Address>)
        : ConnectxRefusal option
        =
        match pointer with
        | UserBuffer.Mapped _ -> None
        | UserBuffer.Unmapped _ -> Some (ConnectxRefusal.UnmodelledPointer name)
        | UserBuffer.Opaque -> Some (ConnectxRefusal.Buffer (name, BufferRefusal.OpaqueAtTransfer))
        | UserBuffer.Addressless -> Some (ConnectxRefusal.Buffer (name, BufferRefusal.AddresslessAtScreen))

    /// `tryConnectx` once `Entry` has admitted its caller.
    let private tryConnectxIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (fd : int)
        (address : UserBuffer<'Address>)
        (addressLength : uint32)
        (flags : uint32)
        (vectors : UserBuffer<'Address>)
        (vectorCount : uint32)
        (length : UserBuffer<'Address>)
        (system : ProcessView<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedConnectxArguments<'Thread, 'Handler, 'Address>,
                  ConnectxAnswer * ProcessView<'Thread, 'Handler, 'Address>
               >,
              ConnectxRefusal
           >
        =
        // Measured (`docs/probes/connectx` section E): a NULL array is no data,
        // whatever its count, and any other of no iovecs is EINVAL.
        let hasVectors = vectors <> UserBuffer.Unmapped 0UL

        // How long an address of the family of `domain` is.
        let lengthOf (domain : SocketDomain) : uint32 =
            match domain with
            | SocketDomain.Inet6 -> 28u
            | SocketDomain.Inet
            | SocketDomain.Unix -> 16u

        match SimulatedUnixPlatform.flavour system.Machine.UnixPlatform with
        | SimulatedUnixFlavour.Linux -> Error (ConnectxRefusal.NotOnFlavour SimulatedUnixFlavour.Linux)
        | SimulatedUnixFlavour.Darwin ->

        // Measured (section B): both come before anything else that is wrong with the
        // call, and neither writes the length.
        let failed (error : UnixError) =
            Ok (
                CallProgress.Answered (
                    {
                        Outcome = SyscallAnswer.Failed error
                        BytesTaken = None
                    },
                    system
                )
            )

        match FileDescriptorRegistry.tryFindTarget fd (UnixSystemState.fileDescriptors system) with
        | None -> failed UnixError.EBADF
        | Some (OpenFileTarget.File _)
        | Some (OpenFileTarget.Directory _)
        | Some (OpenFileTarget.CharacterDevice _)
        | Some (OpenFileTarget.Fifo _)
        | Some (OpenFileTarget.Pipe _)
        | Some (OpenFileTarget.Kqueue _)
        | Some (OpenFileTarget.Inotify _)
        | Some (OpenFileTarget.Epoll _) -> failed UnixError.ENOTSOCK
        | Some (OpenFileTarget.Socket socketId) ->

        if flags &&& ~~~DataIdempotent <> 0u then
            Error (ConnectxRefusal.UnmodelledFlags flags)
        else

        match
            [
                refusalOf "the address" address
                refusalOf "len" length
                (if hasVectors then
                     refusalOf "the iovec array" vectors
                 else
                     None)
            ]
            |> List.tryPick id
        with
        | Some refusal -> Error refusal
        | None ->

        if hasVectors && (vectorCount = 0u || vectorCount > 1024u) then
            Error (ConnectxRefusal.UnmodelledVectorCount vectorCount)
        else

        let socket = UnixMachineState.socket socketId system.Machine

        match socket.Kind, socket.Addressing with
        | SocketKind.Stream, (SocketAddressing.Inet _ | SocketAddressing.Inet6DualMode _) when
            addressLength <> lengthOf socket.Domain
            ->
            Error (ConnectxRefusal.UnmodelledAddressLength addressLength)
        | SocketKind.Stream, SocketAddressing.Inet _
        | SocketKind.Stream, SocketAddressing.Inet6DualMode _ ->
            ({
                Thread = thread
                Fd = fd
                Address = address
                AddressLength = addressLength
                VectorCount = (if hasVectors then int vectorCount else 0)
                System = system
            }
            : PausedConnectxArguments<'Thread, 'Handler, 'Address>)
            |> CallProgress.NeedsCopyIn
            |> Ok
        | kind, _ -> Error (ConnectxRefusal.UnmodelledSocket (socketId, socket.Domain, kind))

    /// `connectx`, with a refusal answered as the `Error` rather than raised.
    let internal tryConnectx<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (address : UserBuffer<'Address>)
        (addressLength : uint32)
        (flags : uint32)
        (vectors : UserBuffer<'Address>)
        (vectorCount : uint32)
        (length : UserBuffer<'Address>)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedConnectxArguments<'Thread, 'Handler, 'Address>,
                  ConnectxAnswer * UnixSystem<'Thread, 'Handler, 'Address>
               >,
              ConnectxRefusal
           >
        =
        Entry.call
            "UnixConnectx.connectx"
            CallerRequirement.Running
            caller
            (Shape.result (Shape.progress Shape.withSystem))
            (tryConnectxIn (Caller.thread caller) fd address addressLength flags vectors vectorCount length)
            system

    /// Darwin's `connectx(2)`: connect the TCP socket `fd` to the destination at
    /// `address`, its `sae_dstaddr`, and send the start of the data in the iovecs at
    /// `vectors`.
    ///
    /// The other fields of the call's `sa_endpoints_t` are taken to be 0, its
    /// `associd` to be `SAE_ASSOCID_ANY` and its `connid` to be NULL. `length` is where
    /// the count of the data taken goes.
    ///
    /// The call answers, or stops where the kernel copies the address and the iovecs
    /// (`CallProgress.NeedsCopyIn`): `connectxWithArguments` takes them, and may stop
    /// for the data in turn, which `connectxWithBytes` takes. As measured by
    /// `docs/probes/connectx`, it connects as `UnixConnection.connect` does, answering
    /// what that would, and:
    ///
    /// - a non-blocking call, which answers `EINPROGRESS`, takes the first 2048 bytes
    ///   of its data, whether the connection is then made or refused;
    /// - a blocking one that connects takes all of it;
    /// - a blocking one that is refused, `ECONNREFUSED`, says that it took its data;
    /// - one that fails for any other reason takes none.
    ///
    /// Refused: flags other than `CONNECT_DATA_IDEMPOTENT`; any socket but an IPv4
    /// stream one and an IPv6 one with `IPV6_V6ONLY` off; an address of another family
    /// than the socket's, or of another length than its family's; a pointer that is
    /// not real storage, but for a NULL iovec array, which is no data; an array of no
    /// iovecs, or of more than 1024; and a blocking call with more than 2048 bytes
    /// that is refused, or with more than seven eighths of what its
    /// connection's send buffer holds (128614 bytes by default), since Darwin grows the
    /// buffer for a little more; a blocking call with iovecs on a socket with an
    /// `SO_SNDTIMEO`; and any call with more than an `int` holds.
    let connectx<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (address : UserBuffer<'Address>)
        (addressLength : uint32)
        (flags : uint32)
        (vectors : UserBuffer<'Address>)
        (vectorCount : uint32)
        (length : UserBuffer<'Address>)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : CallProgress<
              PausedConnectxArguments<'Thread, 'Handler, 'Address>,
              ConnectxAnswer * UnixSystem<'Thread, 'Handler, 'Address>
           >
        =
        tryConnectx caller fd address addressLength flags vectors vectorCount length system
        |> Refusal.orRaise "UnixConnectx.connectx" ConnectxRefusal.kind ConnectxRefusal.describe

    /// `tryConnectxWithArguments` before `Entry.resume` hands back the system it
    /// answers in.
    let private tryConnectxWithArgumentsIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (address : ImmutableArray<byte>)
        (vectors : ImmutableArray<IoVector<'Address>>)
        (paused : PausedConnectxArguments<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedConnectxData<'Thread, 'Handler, 'Address>,
                  ConnectxAnswer * ProcessView<'Thread, 'Handler, 'Address>
               >,
              ConnectxRefusal
           >
        =
        CallProgress.requirePaused "UnixConnectx.connectxWithArguments" "UnixConnectx.connectx" paused

        CopyRange.require "UnixConnectx.connectxWithArguments" (PausedConnectxArguments.addressRange paused) address

        let supplied = if vectors.IsDefault then 0 else vectors.Length

        if vectors.IsDefault || supplied <> paused.VectorCount then
            invalidOp
                $"UnixConnectx.connectxWithArguments: the call has %d{paused.VectorCount} iovecs, but %d{supplied} were supplied (this is a bug in the caller)."

        let system = paused.System
        let platform = system.Machine.UnixPlatform
        let descriptors = UnixSystemState.fileDescriptors system

        let socketId, nonBlocking =
            match FileDescriptorRegistry.tryFind paused.Fd descriptors with
            | Some {
                       Target = OpenFileTarget.Socket socketId
                   } & Some description -> socketId, description.NonBlocking
            | other ->
                failwith
                    $"UnixConnectx.connectxWithArguments: fd %d{paused.Fd} names %A{other}, yet the call reached the copy of its address, which only a socket's does (this is a bug in this library)."

        // Capped at the longest a `size_t` holds, which is refused.
        let given =
            (0UL, vectors)
            ||> Seq.fold (fun total vector ->
                if vector.VectorLength > System.UInt64.MaxValue - total then
                    System.UInt64.MaxValue
                else
                    total + vector.VectorLength
            )

        // The family is the second byte of a Darwin `struct sockaddr`, whose first is
        // its length.
        let ownFamily =
            match (UnixMachineState.socket socketId system.Machine).Domain with
            | SocketDomain.Inet6 -> SimulatedUnixPlatform.internetV6AddressFamily platform
            | SocketDomain.Inet
            | SocketDomain.Unix -> SimulatedUnixPlatform.internetAddressFamily

        if int address.[1] <> ownFamily then
            Error (ConnectxRefusal.UnmodelledFamily (socketId, int address.[1]))
        elif
            not nonBlocking
            && paused.VectorCount > 0
            && (UnixMachineState.socket socketId system.Machine).Options.SendTimeout
               <> SocketTimeout.Unlimited
        then
            Error (ConnectxRefusal.Timed socketId)
        elif given > uint64 System.Int32.MaxValue then
            Error (ConnectxRefusal.LongerThanInt given)
        else

        let given = int given

        match UnixConnection.tryConnectBytes paused.Fd paused.Address paused.AddressLength address system with
        | Error refusal -> Error (ConnectxRefusal.Connect refusal)
        | Ok (outcome, connected) ->

        let phase = (UnixMachineState.socket socketId connected.Machine).Phase

        // How much of the data the call takes.
        let taken : Result<int, ConnectxRefusal> =
            match outcome, phase with
            // A blocking call, connected. Darwin takes all of what fills seven eighths
            // of the send buffer, and leaves the buffer the size it was (measured,
            // section G: it grows from 130659 bytes, where seven eighths are 128614).
            | SyscallAnswer.Completed _, SocketPhase.Established (connection, connectionEnd) ->
                let capacity =
                    (UnixMachineState.connection connection connected.Machine).Transfer
                    |> TcpTransfer.sendSpace connectionEnd

                let most = int (int64 capacity * 7L / 8L)

                if given > most then
                    Error (ConnectxRefusal.GrowsSendBuffer (uint64 given, most))
                else
                    Ok given
            | SyscallAnswer.Completed _, phase ->
                failwith
                    $"UnixConnectx.connectxWithArguments: a connect answered 0 and left socket %O{socketId} in %A{phase} (this is a bug in this library)."
            | SyscallAnswer.Failed UnixError.ECONNREFUSED, _ when not nonBlocking && given > FirstPiece ->
                Error (ConnectxRefusal.RefusedMidway (uint64 given))
            | SyscallAnswer.Failed (UnixError.EINPROGRESS | UnixError.ECONNREFUSED), _ -> Ok (min given FirstPiece)
            | SyscallAnswer.Failed _, _ -> Ok 0

        match taken with
        | Error refusal -> Error refusal
        | Ok 0 ->
            Ok (
                CallProgress.Answered (
                    {
                        Outcome = outcome
                        BytesTaken = Some 0UL
                    },
                    connected
                )
            )
        | Ok taken ->

        let ranges =
            CopyRange.acrossVectors
                (vectors |> Seq.map (fun vector -> int vector.VectorLength) |> List.ofSeq)
                (CopyRange.fromStart taken)
            |> Seq.zip (vectors |> Seq.map (fun vector -> vector.VectorBase))
            |> ImmutableArray.CreateRange

        // Darwin looks at a base only where it copies from it (measured, section E).
        let unusable =
            ranges
            |> Seq.tryPick (fun (storage, range) ->
                if range.ByteCount = 0 then
                    None
                else
                    match storage with
                    // The copy is the first to look at it.
                    | UserBuffer.Addressless ->
                        Some (ConnectxRefusal.Buffer ("an iovec's base", BufferRefusal.AddresslessAtTransfer))
                    | storage -> refusalOf "an iovec's base" storage
            )

        match unusable with
        | Some refusal -> Error refusal
        | None ->

        ({
            Thread = paused.Thread
            Fd = paused.Fd
            Socket = socketId
            Outcome = outcome
            Taken = taken
            Ranges = ranges
            System = connected
        }
        : PausedConnectxData<'Thread, 'Handler, 'Address>)
        |> CallProgress.NeedsCopyIn
        |> Ok

    /// `connectxWithArguments`, with a refusal answered as the `Error` rather than
    /// raised.
    let internal tryConnectxWithArguments<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (address : ImmutableArray<byte>)
        (vectors : ImmutableArray<IoVector<'Address>>)
        (paused : PausedConnectxArguments<'Thread, 'Handler, 'Address>)
        : Result<
              CallProgress<
                  PausedConnectxData<'Thread, 'Handler, 'Address>,
                  ConnectxAnswer * UnixSystem<'Thread, 'Handler, 'Address>
               >,
              ConnectxRefusal
           >
        =
        Entry.resume
            (Shape.result (Shape.progress Shape.withSystem))
            (tryConnectxWithArgumentsIn address vectors paused)

    /// The rest of the `connectx` that `paused` stopped: `address` is every byte of
    /// its address, and `vectors` its iovecs, `PausedConnectxArguments.vectorCount` of
    /// them. The call answers, or stops for its data. See `connectx`.
    ///
    /// Fails with `InvalidOperationException` if either is not the length it should
    /// be.
    let connectxWithArguments<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (address : ImmutableArray<byte>)
        (vectors : ImmutableArray<IoVector<'Address>>)
        (paused : PausedConnectxArguments<'Thread, 'Handler, 'Address>)
        : CallProgress<
              PausedConnectxData<'Thread, 'Handler, 'Address>,
              ConnectxAnswer * UnixSystem<'Thread, 'Handler, 'Address>
           >
        =
        tryConnectxWithArguments address vectors paused
        |> Refusal.orRaise "UnixConnectx.connectxWithArguments" ConnectxRefusal.kind ConnectxRefusal.describe

    /// `tryConnectxWithBytes` before `Entry.resume` hands back the system it answers
    /// in.
    let private tryConnectxWithBytesIn<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (bytes : ImmutableArray<ImmutableArray<byte>>)
        (paused : PausedConnectxData<'Thread, 'Handler, 'Address>)
        : Result<ConnectxAnswer * ProcessView<'Thread, 'Handler, 'Address>, ConnectxRefusal>
        =
        CallProgress.requirePaused "UnixConnectx.connectxWithBytes" "UnixConnectx.connectxWithArguments" paused

        UnixReadWrite.requireRanges "UnixConnectx.connectxWithBytes" "PausedConnectxData.copyRanges" paused.Ranges bytes

        let answer : ConnectxAnswer =
            {
                Outcome = paused.Outcome
                BytesTaken = Some (uint64 paused.Taken)
            }

        let socket = UnixMachineState.socket paused.Socket paused.System.Machine

        match socket.Phase with
        // They stay in the send buffer (measured, section R).
        | SocketPhase.Refused _ ->
            Ok (
                answer,
                { paused.System with
                    Machine =
                        { paused.System.Machine with
                            Sockets =
                                SocketTable.set
                                    paused.Socket
                                    { socket with
                                        UnsentAtRefusal = paused.Taken
                                    }
                                    paused.System.Machine.Sockets
                        }
                }
            )
        | _ ->

        let gathered = ImmutableArray.CreateRange (Seq.concat bytes)

        let dontWait =
            MessageFlag.number SimulatedUnixFlavour.Darwin MessageFlag.DontWait
            |> Option.defaultWith (fun () ->
                failwith "UnixConnectx.connectxWithBytes: Darwin has no MSG_DONTWAIT (this is a bug in this library)."
            )

        // The bytes go as a `send` of them would (measured, section D: like a send,
        // and unlike a write, it leaves F_GETFL's 0x10000 alone). One range's storage
        // stands for them all, since each was copied already: one that holds some of
        // the bytes, since an empty iovec's base can be anything.
        let storage =
            paused.Ranges |> Seq.find (fun (_, range) -> range.ByteCount > 0) |> fst

        let sent =
            UnixReadWrite.trySendIn paused.Thread paused.Fd storage (uint64 paused.Taken) dontWait paused.System
            |> Result.bind (fun progress ->
                match progress with
                | CallProgress.NeedsCopyIn send -> UnixReadWrite.trySendWithBytesIn gathered send
                | CallProgress.Answered fate -> Ok fate
            )

        match sent with
        | Ok (ViewFate.Continues (WriteOutcome.Returns (WriteAnswer.Completed count), after)) when
            count = int64 paused.Taken
            ->
            Ok (answer, after)
        | other ->
            failwith
                $"UnixConnectx.connectxWithBytes: sending %d{paused.Taken} bytes on a connection just made came to %A{other} (this is a bug in this library)."

    /// `connectxWithBytes`, with a refusal answered as the `Error` rather than raised.
    let internal tryConnectxWithBytes<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (bytes : ImmutableArray<ImmutableArray<byte>>)
        (paused : PausedConnectxData<'Thread, 'Handler, 'Address>)
        : Result<ConnectxAnswer * UnixSystem<'Thread, 'Handler, 'Address>, ConnectxRefusal>
        =
        Entry.resume (Shape.result Shape.withSystem) (tryConnectxWithBytesIn bytes paused)

    /// The rest of the `connectx` that `paused` stopped: `bytes` holds, for each range
    /// that `PausedConnectxData.copyRanges` names, exactly those bytes. See
    /// `connectx`.
    ///
    /// Fails with `InvalidOperationException` if `bytes` does not hold one array for
    /// each range, or an array is not exactly its range's count long.
    let connectxWithBytes<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (bytes : ImmutableArray<ImmutableArray<byte>>)
        (paused : PausedConnectxData<'Thread, 'Handler, 'Address>)
        : ConnectxAnswer * UnixSystem<'Thread, 'Handler, 'Address>
        =
        tryConnectxWithBytes bytes paused
        |> Refusal.orRaise "UnixConnectx.connectxWithBytes" ConnectxRefusal.kind ConnectxRefusal.describe
