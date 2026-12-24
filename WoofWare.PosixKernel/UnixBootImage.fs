namespace WoofWare.PosixKernel

/// One of the settings of a `UnixBootImage`, for a client to map to the knob of
/// its own configuration that set it: what each setter in `UnixBootImage` sets.
///
/// `BootRefusal.setting` names the one an image was refused for. `EntropySeed`,
/// `LocalIpv4Addresses` and `Ipv6OnlyByDefault` are refused for nothing yet.
[<RequireQualifiedAccess>]
type MachineSetting =
    /// What `UnixBootImage.withProcessId` set.
    | ProcessId
    /// What `UnixBootImage.withLeaderThreadId` set.
    | LeaderThreadId
    /// What `UnixBootImage.withFileSystem` set.
    | FileSystem
    /// What `UnixBootImage.withDeviceFileSystem` set.
    | DeviceFileSystem
    /// What `UnixBootImage.withUserAddressLimit` set.
    | UserAddressLimit
    /// What `UnixBootImage.withEntropySeed` set.
    | EntropySeed
    /// What `UnixBootImage.withProcessorCount` set.
    | ProcessorCount
    /// What `UnixBootImage.withHostName` set.
    | HostName
    /// What `UnixBootImage.withMacOsProductVersion` set.
    | MacOsProductVersion
    /// What `UnixBootImage.withEphemeralPortRange` set.
    | EphemeralPortRange
    /// What `UnixBootImage.withUnprivilegedPortStart` set.
    | UnprivilegedPortStart
    /// What `UnixBootImage.withBootTime` set.
    | BootTime
    /// What `UnixBootImage.withLocalIpv4Addresses` set.
    | LocalIpv4Addresses
    /// What `UnixBootImage.withMount` set.
    | Mount
    /// What `UnixBootImage.withProtectedFiles` set.
    | ProtectedFiles
    /// What `UnixBootImage.withPipeDevice` set.
    | PipeDevice
    /// What `UnixBootImage.withSoMaxConn` set.
    | SoMaxConn
    /// What `UnixBootImage.withInotifyLimits` set.
    | InotifyLimits
    /// What `UnixBootImage.withIpv6OnlyByDefault` set.
    | Ipv6OnlyByDefault
    /// What `UnixBootImage.withTcpSendSpace` set.
    | TcpSendSpace
    /// What `UnixBootImage.withTcpReceiveSpace` set.
    | TcpReceiveSpace
    /// What `UnixBootImage.withUdpReceiveSpace` set.
    | UdpReceiveSpace
    /// What `UnixBootImage.withTcpSendSpaceMax` set.
    | TcpSendSpaceMax

/// A setting of what `UnixBootImage.boot` takes: the machine's, or its first
/// process's.
[<RequireQualifiedAccess>]
type BootSetting =
    /// A setting of the boot image.
    | Machine of MachineSetting
    /// A setting of the launch.
    | Launch of LaunchSetting

/// Why no machine can be built as a boot image asks, or why this library will
/// not build it.
type internal MachineRefusal =
    {
        /// The setting refused.
        Setting : MachineSetting
        /// Which exception `UnixBootImage.boot` raises the refusal as.
        Kind : RefusalKind
        /// What this library knows about why, in words that show the value at
        /// fault but do not name the client's knob.
        Reason : string
    }

/// Why `UnixBootImage.tryBoot` refuses to boot an image with a launch. Opaque:
/// `BootRefusal.setting` says which setting of either was refused, and
/// `BootRefusal.describe` what this library knows about why.
[<RequireQualifiedAccess>]
[<NoComparison>]
type BootRefusal =
    internal
    /// The machine cannot be built as the image asks.
    | Machine of MachineRefusal
    /// The launch cannot start on the machine.
    | Launch of LaunchRefusal

[<RequireQualifiedAccess>]
module BootRefusal =
    /// What this library knows about why it refused to boot, for a client
    /// composing a diagnostic that names its own knob. It has no stable
    /// structure, and does not name the knob.
    let describe (refusal : BootRefusal) : string =
        match refusal with
        | BootRefusal.Machine refusal -> refusal.Reason
        | BootRefusal.Launch refusal -> LaunchRefusal.describe refusal

    /// The setting that was refused: the image's, or the launch's. Where two
    /// that the client set conflict, one of them; where one conflicts with
    /// another's default, the one the client set.
    let setting (refusal : BootRefusal) : BootSetting =
        match refusal with
        | BootRefusal.Machine refusal -> BootSetting.Machine refusal.Setting
        | BootRefusal.Launch refusal -> BootSetting.Launch (LaunchRefusal.setting refusal)

    /// Which exception a public entry point raises this refusal as.
    let internal kind (refusal : BootRefusal) : RefusalKind =
        match refusal with
        | BootRefusal.Machine refusal -> refusal.Kind
        | BootRefusal.Launch refusal -> LaunchRefusal.kind refusal

/// The boot-time configuration of a simulated machine. The setters here
/// configure the `UnixBootImage` that `UnixSystem.initial` makes, and `boot`
/// turns the image into a running system by launching the machine's first
/// process.
///
/// Every setter takes an image and returns an image, and no syscall takes an
/// image. So a setting cannot be applied to a system that has already run: it
/// describes the machine from the moment it booted. While the machine runs, it
/// changes only through syscalls and the client's own operations on the
/// running system, such as `UnixSystem.advanceClock`. How a process starts is
/// set in its `ProcessLaunch`, which `boot` takes. The exception is the IDs of
/// the first process, which are where the machine's counters start, and which
/// are set here.
///
/// A setter only records what it is given. `boot` checks every setting against
/// the platform, so the order that the setters run in makes no difference. It
/// throws `ArgumentException` or `ArgumentOutOfRangeException` for a value no
/// machine of the flavour could have, `PlatformNotSupportedException` for a
/// setting that no machine of the flavour has, and `UnmodelledException` for a
/// value this library has not measured. The exception's message has no stable
/// structure, and does not know what the client called the value. `tryBoot`
/// answers the refusal instead of throwing it, and `BootRefusal.setting` says
/// which setting it was, so that a client can name its own knob.
///
/// The one value a setter itself throws for is a forged one, such as
/// `Unchecked.defaultof`: `ArgumentException`, or `ArgumentNullException` for a
/// null reference, naming the parameter.
[<RequireQualifiedAccess>]
[<CompilationRepresentation(CompilationRepresentationFlags.ModuleSuffix)>]
module UnixBootImage =

    /// The platform the machine was made for. `boot` checks the settings of the
    /// image and of the launch against it, and takes from it the defaults of
    /// those that neither states.
    let platform (image : UnixBootImage) : SimulatedUnixPlatform = image.Platform

    /// <summary>
    /// Set the ID `getpid(2)` reports for the machine's first process. On
    /// Linux this is also its leader's thread ID, and the thread IDs the
    /// machine hands out next follow on from it. On Darwin the process IDs the
    /// machine hands out next follow on from it.
    ///
    /// `boot` refuses, on Linux, a process ID that is not below
    /// `UnixSystem.defaultPidMax`, the `pid_max` a machine boots with, and on
    /// Darwin one that is not below `PID_MAX` (`ProcessIdTable.darwinPidMax`).
    /// </summary>
    /// <exception cref="T:System.ArgumentException">`pid` is a forged value, such as `Unchecked.defaultof`, which is no process ID.</exception>
    let withProcessId (pid : ProcessId) (image : UnixBootImage) : UnixBootImage =
        { image with
            ProcessId = ProcessId.assertValidFor "UnixBootImage.withProcessId" "pid" pid
        }

    /// <summary>
    /// Set the first process's leader's thread ID on Darwin, where it is
    /// unrelated to the process ID; the IDs the machine's later threads get
    /// follow on from it.
    ///
    /// `boot` refuses 0 and the largest 64-bit ID, and any ID on Linux, where
    /// the leader's thread ID is the process ID (set that with
    /// `withProcessId`).
    /// </summary>
    let withLeaderThreadId (id : uint64) (image : UnixBootImage) : UnixBootImage =
        { image with
            LeaderThreadId = Some id
        }

    /// `value`, which a setter was passed as `parameter`. Throws
    /// `ArgumentNullException` if it is null, as only a forged value is.
    let private notNull<'Value when 'Value : not struct>
        (setter : string)
        (parameter : string)
        (value : 'Value)
        : 'Value
        =
        if isNull (box value) then
            raise (
                Refusal.exceptionOf
                    $"UnixBootImage.%s{setter}"
                    (RefusalKind.Null parameter)
                    $"the %s{parameter} is null."
            )

        value

    /// Throws `ArgumentException`, naming `operation` and `parameter`, if any
    /// name, symbolic-link target or file's contents in `entries` is a forged
    /// value.
    let rec private assertNoForgedEntries
        (operation : string)
        (parameter : string)
        (entries : Map<DirectoryEntryName, SeedEntry>)
        : unit
        =
        for KeyValue (name, entry) in entries do
            DirectoryEntryName.assertValidFor operation parameter name
            |> ignore<DirectoryEntryName>

            match entry with
            | SeedEntry.Directory (children, _, _) -> assertNoForgedEntries operation parameter children
            | SeedEntry.Symlink (target, _) ->
                SymlinkTarget.assertValidFor operation parameter target |> ignore<SymlinkTarget>
            | SeedEntry.File (contents, _, _) when contents.IsDefault ->
                raise (
                    Refusal.exceptionOf
                        operation
                        (RefusalKind.Contradictory parameter)
                        $"the contents of the file %s{DirectoryEntryName.toEscaped name} are a default ImmutableArray, which came from `Unchecked.defaultof` or C# `default`; an empty file's are ImmutableArray.Empty."
                )
            | SeedEntry.File _
            | SeedEntry.CharacterDevice _ -> ()

    /// <summary>
    /// Make `seed` this machine's filesystem, created at `createdAt`: the
    /// entries of its root directory.
    ///
    /// Takes the moment explicitly rather than reading the machine's realtime
    /// clock, whose start `withBootTime` sets.
    ///
    /// `defaultOwner` owns the root and every seed entry that states no owner
    /// of its own.
    ///
    /// `boot` checks every name in the seed against the machine's platform: its
    /// `NAME_MAX`, then its rule for which names it binds, the order a binding
    /// checks them in. A name a kernel could never have created is not one its
    /// filesystem can hold. Likewise it checks every symbolic link's target
    /// against the longest target the platform's `symlink(2)` stores, which is
    /// its `PATH_MAX` less the NUL, whatever `withMount` says the filesystem
    /// is. It also refuses a seed whose `dev` at the root is anything but an
    /// empty directory, since the device filesystem is mounted there.
    ///
    /// On Darwin, whose filesystem holds at most one canonically equivalent
    /// spelling of a name in a directory, `boot` also refuses a seed with a
    /// directory holding two names that might be two such spellings: this
    /// library holds no Unicode tables to tell, and raises
    /// `UnmodelledException`. It refuses a seed holding a device node the same
    /// way: this kernel holds device nodes only in the device filesystem
    /// (`withDeviceFileSystem`).
    /// </summary>
    /// <exception cref="T:System.ArgumentException">The seed holds a forged name, symbolic-link target or file's contents, such as `Unchecked.defaultof`.</exception>
    let withFileSystem
        (createdAt : UnixTimestamp)
        (defaultOwner : InodeOwner)
        (seed : Map<DirectoryEntryName, SeedEntry>)
        (image : UnixBootImage)
        : UnixBootImage
        =
        assertNoForgedEntries "UnixBootImage.withFileSystem" "seed" seed

        { image with
            RootSeed =
                {
                    SeedCreatedAt = createdAt
                    SeedOwner = defaultOwner
                    SeedEntries = seed
                }
        }

    /// <summary>
    /// Set what the machine's device filesystem, mounted at `/dev`, holds:
    /// `contents`, realised as a `withFileSystem` seed is, owned by root
    /// unless an entry says otherwise. On Linux it is a devtmpfs, whose every
    /// inode is made at the epoch, as devtmpfs makes its own nodes before the
    /// realtime clock is set; on Darwin a devfs, whose inodes are made at the
    /// whole second `withBootTime` set and born at the epoch.
    ///
    /// Each name is what `readdir(3)` lists and `stat(2)` reports, whether or
    /// not this kernel has a driver for the number a node holds; opening a
    /// node whose number has none raises `UnmodelledException`
    /// (`CharacterDevice.all` lists the drivers, all of them Linux's). A name
    /// it does not hold is ENOENT. `UnixSystem.defaultDevtmpfsContents` and
    /// `UnixSystem.defaultDevfsContents` are what it holds unless this is
    /// called.
    ///
    /// `boot` refuses a name longer than the device filesystem holds, which is
    /// Linux's `NAME_MAX` for a devtmpfs and 31 bytes for Darwin's devfs, and
    /// on Darwin a node whose number its 32-bit `dev_t` cannot encode. It
    /// raises `UnmodelledException` for contents holding a regular file or a
    /// symbolic link: a device filesystem makes only device nodes and the
    /// directories holding them, at boot, and anything else in it was made by
    /// a process afterwards, at a time and with an access-time history this
    /// configuration does not describe. Likewise, on Darwin, for a directory
    /// whose mode is not 0555 or whose owner is not root, which is how devfs
    /// makes every directory, and for a directory holding two names that might
    /// be canonically equivalent spellings of one, which this kernel cannot
    /// tell apart.
    /// </summary>
    /// <exception cref="T:System.ArgumentException">The contents hold a forged name, symbolic-link target or file's contents, such as `Unchecked.defaultof`.</exception>
    let withDeviceFileSystem (contents : Map<DirectoryEntryName, SeedEntry>) (image : UnixBootImage) : UnixBootImage =
        assertNoForgedEntries "UnixBootImage.withDeviceFileSystem" "contents" contents

        { image with
            DeviceContents = contents
        }

    /// <summary>
    /// Set the greatest range end a user buffer may reach: the machine's
    /// `TASK_SIZE_MAX`.
    ///
    /// `boot` refuses a limit on a platform that screens no buffer up front,
    /// which has no such limit to set, and a limit no machine of the platform's
    /// architecture has been observed to have (see `ObservedUserAddressLimit`).
    /// </summary>
    let withUserAddressLimit (limit : uint64) (image : UnixBootImage) : UnixBootImage =
        { image with
            UserAddressLimit = Some limit
        }

    /// Seed the machine's entropy pool, which every random-bytes syscall draws
    /// from, with `seed` in place of `UnixSystem.defaultEntropySeed`. Every
    /// byte the pool hands out follows from the seed, so a run that must replay
    /// bit for bit depends on it.
    let withEntropySeed (seed : uint64) (image : UnixBootImage) : UnixBootImage =
        { image with
            EntropySeed = seed
        }

    /// <summary>
    /// Set how many logical processors the machine has, numbered from 0.
    ///
    /// The processors are the machine's, and every process on it shares them.
    /// The count is what a process reads as the number of processors, and it
    /// bounds every <c>CpuId</c> the client names: the leader's processor in
    /// <c>ProcessLaunch.create</c>, a new thread's in <c>UnixThreadLifecycle.spawn</c>,
    /// and the processor in <c>UnixScheduling.dispatch</c>. The client chooses
    /// which thread runs on which processor (see <c>UnixScheduling</c>).
    ///
    /// <c>boot</c> refuses a count below 1, rather than letting it reach a
    /// program that will divide by it.
    /// </summary>
    let withProcessorCount (count : int) (image : UnixBootImage) : UnixBootImage =
        { image with
            ProcessorCount = count
        }

    /// <summary>
    /// Set the name the machine reports from <c>gethostname(3)</c>, which is
    /// otherwise <c>UnixSystem.defaultHostName</c>.
    /// </summary>
    /// <remarks>
    /// The name is bytes, as the kernel holds it; it need not be a valid DNS
    /// name, since no kernel checks that either. <c>boot</c> refuses a name
    /// longer than the flavour's kernel holds, which is 64 bytes on Linux and
    /// 255 on Darwin, and an empty one on Darwin, where no machine was measured
    /// with one.
    /// </remarks>
    /// <exception cref="T:System.ArgumentException">`name` is a forged value, such as `Unchecked.defaultof`.</exception>
    let withHostName (name : UnixByteString) (image : UnixBootImage) : UnixBootImage =
        { image with
            HostName = UnixByteString.assertValidFor "UnixBootImage.withHostName" "name" name
        }

    /// Set the macOS product version the machine reports
    /// (`UnixSystem.macOsProductVersion`), which is otherwise
    /// `MacOsProductVersion.defaultFor` the platform. `boot` refuses one on
    /// Linux, which has no product version.
    let withMacOsProductVersion (version : MacOsProductVersion) (image : UnixBootImage) : UnixBootImage =
        { image with
            MacOsProductVersion = Some (notNull "withMacOsProductVersion" "version" version)
        }

    /// <summary>
    /// Set the range, inclusive at both ends, that `bind(2)` of port 0 draws
    /// from, starting at its low end.
    ///
    /// `boot` refuses a range that starts at port 0, and an empty one. On Linux
    /// it refuses a range that starts below the unprivileged port start
    /// (`withUnprivilegedPortStart`), as Linux's sysctl does. On Darwin it
    /// refuses a range with an end below 1024, which Darwin's sysctls never
    /// hold, and one whose low end is above its high end, which Darwin
    /// searches downwards and this kernel does not model.
    /// </summary>
    let withEphemeralPortRange ((low, high) : uint16 * uint16) (image : UnixBootImage) : UnixBootImage =
        { image with
            EphemeralPortRange = Some (low, high)
        }

    /// <summary>
    /// Sets Linux's <c>net.ipv4.ip_unprivileged_port_start</c>: the lowest port
    /// a process without privilege may bind. A port below it is
    /// <c>EACCES</c> to an unprivileged <c>bind(2)</c>, at every address. 0
    /// and 1 leave no port privileged.
    ///
    /// Linux takes a value only at or below the ephemeral range's low end, and
    /// a range only starting at or above it, so <c>boot</c> refuses an image
    /// whose range starts below the value. Darwin has no such setting, and
    /// there <c>boot</c> refuses any value.
    /// </summary>
    let withUnprivilegedPortStart (start : uint16) (image : UnixBootImage) : UnixBootImage =
        { image with
            UnprivilegedPortStart = Some start
        }

    /// <summary>
    /// Set what the realtime clock read when this machine booted. On Darwin,
    /// the device filesystem's times are this instant's whole second.
    ///
    /// `boot` refuses an instant before the Unix epoch, since this library
    /// models no realtime clock reading before it, and one after
    /// `UnixMachineState.maxBootTimeSeconds`, from which the realtime clock
    /// could leave `time_t`. On Darwin, it also refuses an instant with a
    /// nonzero sub-microsecond part: Darwin keeps the time it booted as a
    /// `struct timeval`, so it has no finer boot instant.
    /// </summary>
    let withBootTime (bootTime : UnixTimestamp) (image : UnixBootImage) : UnixBootImage =
        { image with
            BootTime = bootTime
        }

    /// Set the IPv4 addresses this machine holds (`addresses`) and
    /// the prefixes of its local routes (`routes`). Together they decide which
    /// addresses `bind(2)` takes, and which destinations `connect(2)` treats as
    /// this machine's own. The wildcard always binds. Beyond that the flavours
    /// read the lists differently: Linux binds any address inside a route's
    /// prefix, so `127.9.9.9` binds under `127.0.0.0/8`, while Darwin binds
    /// only the addresses themselves. Likewise a TCP connect: Linux answers it
    /// at any address inside a route's prefix, while Darwin answers it only at
    /// the addresses themselves and drops the SYN to any other address on a
    /// route, a wait `connect(2)` refuses to model. A datagram connect needs
    /// only the route, on both.
    ///
    /// Admits any lists, stored as given. An empty list is a machine with
    /// nothing in it: with no addresses, only the wildcard binds. Entries may
    /// repeat or overlap, as on a real machine: every Linux's local table holds
    /// both `127.0.0.0/8` and `127.0.0.1/32`, and an address assigned to two
    /// interfaces holds two routes to one prefix.
    let withLocalIpv4Addresses
        (addresses : Ipv4Address list)
        (routes : Ipv4Prefix list)
        (image : UnixBootImage)
        : UnixBootImage
        =
        { image with
            LocalIpv4Addresses = addresses
            LocalRoutes = routes
        }

    /// <summary>
    /// Set the mount the machine's filesystem claims to be. `None` takes the
    /// flavour's own default.
    ///
    /// `boot` refuses a mount of a type this machine's flavour could not
    /// report (`EmulatedFileSystemType.isReportableUnder`), because
    /// `fstatfs(2)` answers a *file* from the mount and every other descriptor
    /// from the flavour, so the pair must describe one machine.
    /// </summary>
    /// <exception cref="T:System.ArgumentNullException">`mount` holds null, which only a forged value is.</exception>
    let withMount (mount : EmulatedMount option) (image : UnixBootImage) : UnixBootImage =
        { image with
            Mount = mount |> Option.map (notNull "withMount" "mount")
        }

    /// <summary>
    /// Set the `fs.protected_*` sysctls. `boot` refuses anything but
    /// `ProtectedFiles.off` on Darwin, which has no such settings.
    /// </summary>
    /// <exception cref="T:System.ArgumentNullException">`protection` is null, which only a forged value is.</exception>
    let withProtectedFiles (protection : ProtectedFiles) (image : UnixBootImage) : UnixBootImage =
        { image with
            ProtectedFiles = notNull "withProtectedFiles" "protection" protection
        }

    /// <summary>
    /// Set the `st_dev` every pipe reports. `None` takes the flavour's default
    /// (`UnixMachineState.defaultPipeDevice`).
    ///
    /// `boot` refuses anything but 0 on Darwin, whose pipes all report 0, and a
    /// negative device on Linux, which no `dev_t` is.
    /// </summary>
    let withPipeDevice (device : int64 option) (image : UnixBootImage) : UnixBootImage =
        { image with
            PipeDevice = device
        }

    /// Set the `somaxconn` sysctl.
    ///
    /// `None` takes the measured default of this machine's flavour. The value
    /// is the ceiling to which `listen(2)` clamps its backlog, which decides how
    /// many connections a listener's accept queue holds. That clamp was
    /// measured with the sysctl set to 3 on Linux and at the default 128 on
    /// Darwin, so a configured value is on measured ground.
    ///
    /// `boot` refuses a value below 1, since no machine was measured with a
    /// non-positive somaxconn.
    let withSoMaxConn (value : int option) (image : UnixBootImage) : UnixBootImage =
        { image with
            SoMaxConn = value
        }

    /// <summary>
    /// Set Linux's `fs.inotify` sysctls (`InotifyLimits`); the defaults are
    /// `UnixSystem.defaultInotifyLimits`. `boot` refuses a limit that is not
    /// positive, a queue longer than `InotifyLimits.largestQueuedEvents`, and
    /// any limits on Darwin, which has no inotify to read them.
    /// </summary>
    /// <exception cref="T:System.ArgumentNullException">`limits` is null, which only a forged value is.</exception>
    let withInotifyLimits (limits : InotifyLimits) (image : UnixBootImage) : UnixBootImage =
        { image with
            InotifyLimits = Some (notNull "withInotifyLimits" "limits" limits)
        }

    /// Set the sysctl that gives a new IPv6 socket its `IPV6_V6ONLY`: Linux's
    /// `net.ipv6.bindv6only`, Darwin's `net.inet6.ip6.v6only`. Off by default
    /// on both.
    let withIpv6OnlyByDefault (value : bool) (image : UnixBootImage) : UnixBootImage =
        { image with
            Ipv6OnlyByDefault = value
        }

    /// <summary>
    /// Set the TCP send buffer sysctl, Darwin's `net.inet.tcp.sendspace`.
    /// `None` takes the measured default of this machine's flavour.
    ///
    /// On Darwin `boot` refuses a value outside
    /// `UnixMachineState.darwinLoopbackSendPipe` to
    /// `UnixMachineState.darwinSocketBufferMax`, inclusive: Darwin itself
    /// refuses a sendspace above the maximum, and below the send pipe the size
    /// a connection's buffer grows to depends on which route it took, which
    /// this kernel does not model. On Linux nothing reads the value, so `boot`
    /// refuses any configured one rather than silently ignoring it.
    /// </summary>
    let withTcpSendSpace (value : int option) (image : UnixBootImage) : UnixBootImage =
        { image with
            TcpSendSpace = value
        }

    /// <summary>
    /// Set the TCP receive buffer sysctl: Darwin's `net.inet.tcp.recvspace`, or
    /// the default (second) value of Linux's `net.ipv4.tcp_rmem`. `None` takes
    /// the measured default of this machine's flavour.
    ///
    /// `boot` refuses, on Linux, a value that is not positive, and on Darwin
    /// one whose buffer a connection's handshake would not size once and for
    /// all, since this library does not model a receive buffer that grows as
    /// data arrives.
    /// </summary>
    let withTcpReceiveSpace (value : int option) (image : UnixBootImage) : UnixBootImage =
        { image with
            TcpReceiveSpace = value
        }

    /// Set the receive buffer a new UDP socket starts with:
    /// Linux's `net.core.rmem_default` sysctl, Darwin's
    /// `net.inet.udp.recvspace`. `None` takes the measured default of this
    /// machine's flavour, 212992 on Linux and 786896 on Darwin.
    ///
    /// `boot` refuses a value below that default, the smallest buffer measured
    /// with datagrams of every size, and one above `INT_MAX >> 1` on Linux or
    /// 1048576 on Darwin, past which a rule this library has not measured
    /// decides what fits.
    let withUdpReceiveSpace (value : int option) (image : UnixBootImage) : UnixBootImage =
        { image with
            UdpReceiveSpace = value
        }

    /// <summary>
    /// Set the ceiling a TCP send buffer autotunes to: the maximum (third)
    /// value of Linux's `net.ipv4.tcp_wmem`. `None` takes the measured default
    /// of this machine's flavour.
    ///
    /// `boot` refuses, on Linux, a value that is not positive. On Darwin
    /// nothing reads the value, since this kernel sizes a Darwin send buffer
    /// from `withTcpSendSpace`'s alone, so `boot` refuses any configured one
    /// rather than silently ignoring it.
    /// </summary>
    let withTcpSendSpaceMax (value : int option) (image : UnixBootImage) : UnixBootImage =
        { image with
            TcpSendSpaceMax = value
        }

    // Each of the functions below, up to `tryMachine`, reads one setting, or
    // the few that constrain each other, off the image, and answers what the
    // machine holds for it or why there is no such machine.

    let private refuse<'Value>
        (setting : MachineSetting)
        (kind : RefusalKind)
        (reason : string)
        : Result<'Value, MachineRefusal>
        =
        Error
            {
                Setting = setting
                Kind = kind
                Reason = reason
            }

    let private flavourOf (image : UnixBootImage) : SimulatedUnixFlavour =
        SimulatedUnixPlatform.flavour image.Platform

    /// The leader's thread ID, and the machine's thread and process ID counters
    /// with the first process's IDs taken from them.
    let private ids (image : UnixBootImage) : Result<OsThreadId * ThreadIdAllocator * ProcessIdTable, MachineRefusal> =
        let pid = ProcessId.toInt32 image.ProcessId

        match flavourOf image, image.LeaderThreadId with
        | SimulatedUnixFlavour.Linux, Some _ ->
            refuse
                MachineSetting.LeaderThreadId
                RefusalKind.NotOnPlatform
                "on Linux the leader's thread ID is the process ID, so it cannot be set apart from it; set the process ID instead."
        | SimulatedUnixFlavour.Linux, None ->
            if pid >= UnixSystem.defaultPidMax then
                refuse
                    MachineSetting.ProcessId
                    (RefusalKind.OutOfRange "image")
                    $"process ID %d{pid} is not below pid_max %d{UnixSystem.defaultPidMax}, so a Linux kernel could not have handed it out."
            else

            let leader, threadIds =
                ThreadIdAllocator.startLinux "UnixBootImage.boot" UnixSystem.defaultPidMax image.ProcessId

            Ok (leader, threadIds, ProcessIdTable.linux)
        | SimulatedUnixFlavour.Darwin, id ->
            let first =
                id
                |> Option.defaultValue (uint64 (ProcessId.toInt32 UnixSystem.defaultProcessId))

            // `PID_MAX` is read from xnu's source and not measured.
            if pid >= ProcessIdTable.darwinPidMax then
                refuse
                    MachineSetting.ProcessId
                    (RefusalKind.OutOfRange "image")
                    $"process ID %d{pid} is not below Darwin's PID_MAX %d{ProcessIdTable.darwinPidMax}, so a Darwin kernel could not have handed it out."
            // Neither end has been observed. 0 is not refused because a kernel
            // was seen not to report it, but because nothing says one would,
            // and the largest leaves no ID for a second thread.
            elif first = 0UL || first = System.UInt64.MaxValue then
                refuse
                    MachineSetting.LeaderThreadId
                    RefusalKind.Unmodelled
                    $"%d{first} is not a thread ID this library will start a Darwin counter at; it must be between 1 and %d{System.UInt64.MaxValue - 1UL}."
            else

            let leader, threadIds = ThreadIdAllocator.startDarwin "UnixBootImage.boot" first

            Ok (leader, threadIds, ProcessIdTable.darwinAfter image.ProcessId)

    /// The first name in `seed`, wherever it sits, that a filesystem of
    /// `platform` could not hold as the seed says, and why. The first in `Map`
    /// order, which is the order the seed is realised in; a directory's names
    /// are each checked, and its subdirectories with them, before the directory
    /// itself is checked for two spellings of one name.
    let rec internal seedFault
        (platform : SimulatedUnixPlatform)
        (seed : Map<DirectoryEntryName, SeedEntry>)
        : FileSystemSeedFault option
        =
        let limits = SimulatedUnixPlatform.pathLimits platform
        let flavour = SimulatedUnixPlatform.flavour platform

        let ofEntry (name : DirectoryEntryName) (entry : SeedEntry) : FileSystemSeedFault option =
            if not (PathLimits.nameWithinLimit limits name) then
                Some (FileSystemSeedFault.SeedNameTooLong (name, flavour))
            elif not (BindableEntryNames.admits (SimulatedUnixPlatform.bindableEntryNames platform) name) then
                Some (FileSystemSeedFault.SeedNameNotBindable (name, flavour))
            else

            match entry with
            | SeedEntry.Directory (children, _, _) -> seedFault platform children
            | SeedEntry.File _ -> None
            | SeedEntry.CharacterDevice _ -> Some (FileSystemSeedFault.SeedHoldsDeviceNode name)
            | SeedEntry.Symlink (target, _) ->
                // `symlink(2)` copies its target in as it does a pathname, so a
                // target it could not copy in is one no process made. Measured
                // by `docs/probes/symlink-target-length` on tmpfs, ext4, APFS
                // and HFS+: the limit is the flavour's whatever the filesystem,
                // as the mount type here does not change it.
                match PathArgument.copyIn limits (PathArgumentBytes.Bytes (SymlinkTarget.toByteString target)) with
                | Ok _ -> None
                | Error _ -> Some (FileSystemSeedFault.SeedSymlinkTargetTooLong (name, flavour))

        match seed |> Map.tryPick ofEntry, SimulatedUnixPlatform.entryNameMatching platform with
        | Some fault, _ -> Some fault
        | None, EntryNameMatching.Bytes -> None
        | None, EntryNameMatching.CanonicalEquivalence ->
            EntryNameMatching.firstPossiblyEquivalentPair (Map.keys seed)
            |> Option.map (fun (first, second) ->
                FileSystemSeedFault.SeedNamesPossiblyEquivalent (first, second, flavour)
            )

    /// The first entry of `contents` that the device filesystem of a machine of
    /// `platform` would not hold, and why, found in the order `seedFault` finds
    /// one.
    let rec internal deviceContentsFault
        (platform : SimulatedUnixPlatform)
        (contents : Map<DirectoryEntryName, SeedEntry>)
        : DeviceFileSystemFault option
        =
        let flavour = SimulatedUnixPlatform.flavour platform

        let nameFault (name : DirectoryEntryName) : DeviceFileSystemFault option =
            match flavour with
            // Linux binds any name and matches names byte for byte, so the
            // length is all there is to check of a name there.
            | SimulatedUnixFlavour.Linux ->
                if PathLimits.nameWithinLimit (SimulatedUnixPlatform.pathLimits platform) name then
                    None
                else
                    Some (DeviceFileSystemFault.NameTooLong (name, 255))
            // devfs keeps a name in a 32-byte buffer with its NUL, and
            // `pathconf(_PC_NAME_MAX)` of `/dev` reports 31 (measured on
            // Darwin 27.0, `darwin-devfs.c`, PATHCONF row).
            | SimulatedUnixFlavour.Darwin ->
                if UnixByteString.length (DirectoryEntryName.toByteString name) <= 31 then
                    None
                else
                    Some (DeviceFileSystemFault.NameTooLong (name, 31))

        let ofEntry (name : DirectoryEntryName) (entry : SeedEntry) : DeviceFileSystemFault option =
            match nameFault name with
            | Some fault -> Some fault
            | None ->

            match entry, flavour with
            | SeedEntry.File _, _
            | SeedEntry.Symlink _, _ -> Some (DeviceFileSystemFault.NotMadeByDeviceFileSystem name)
            | SeedEntry.Directory (children, permissions, owner), SimulatedUnixFlavour.Darwin ->
                let root =
                    {
                        User = UserId.root
                        Group = GroupId.parseOrFail "UnixBootImage.deviceContentsFault" 0u
                    }

                let owner = owner |> Option.defaultValue root

                if PermissionBits.toInt permissions <> 0o555 || owner <> root then
                    Some (DeviceFileSystemFault.DirectoryNotAsDevfsMakesIt (name, permissions, owner))
                else
                    deviceContentsFault platform children
            | SeedEntry.Directory (children, _, _), SimulatedUnixFlavour.Linux -> deviceContentsFault platform children
            | SeedEntry.CharacterDevice (number, _, _), SimulatedUnixFlavour.Darwin when
                not (DeviceNumber.isEncodableUnder flavour number)
                ->
                Some (DeviceFileSystemFault.NumberNotEncodable (name, number))
            | SeedEntry.CharacterDevice _, _ -> None

        match contents |> Map.tryPick ofEntry, SimulatedUnixPlatform.entryNameMatching platform with
        | Some fault, _ -> Some fault
        | None, EntryNameMatching.Bytes -> None
        | None, EntryNameMatching.CanonicalEquivalence ->
            EntryNameMatching.firstPossiblyEquivalentPair (Map.keys contents)
            |> Option.map DeviceFileSystemFault.NamesPossiblyEquivalent

    /// The machine's filesystem: the root seed realised, with the device
    /// filesystem mounted over its `dev`; or what is wrong with the seed. The
    /// device filesystem's contents must have passed `deviceContentsFault`.
    let internal tryRealiseSeed (image : UnixBootImage) : Result<VirtualFileSystem, FileSystemSeedFault> =
        match seedFault image.Platform image.RootSeed.SeedEntries with
        | Some fault -> Error fault
        | None ->
            UnixSystem.realiseFileSystem
                image.Platform
                (DeviceFileSystemMount.defaultFor (flavourOf image))
                image.BootTime
                image.RootSeed
                image.DeviceContents
            |> Result.mapError (fun (MountFault.CoveredEntryNotAnEmptyDirectory name) ->
                FileSystemSeedFault.SeedCoversDeviceFileSystem name
            )

    let private fileSystem (image : UnixBootImage) : Result<VirtualFileSystem, MachineRefusal> =
        match deviceContentsFault image.Platform image.DeviceContents with
        | Some fault ->
            refuse
                MachineSetting.DeviceFileSystem
                (DeviceFileSystemFault.kind fault)
                (DeviceFileSystemFault.describe fault)
        | None ->

        match tryRealiseSeed image with
        | Error fault ->
            refuse MachineSetting.FileSystem (FileSystemSeedFault.kind fault) (FileSystemSeedFault.describe fault)
        | Ok filesystem -> Ok filesystem

    let private userBufferCheck (image : UnixBootImage) : Result<UserBufferCheck, MachineRefusal> =
        match image.UserAddressLimit with
        | None -> Ok (UnixSystem.defaultUserBufferCheck image.Platform)
        | Some _ when not (SimulatedUnixPlatform.screensUserBufferUpFront image.Platform) ->
            refuse
                MachineSetting.UserAddressLimit
                RefusalKind.NotOnPlatform
                $"a %O{flavourOf image} kernel screens no buffer before performing an operation, so it has no user address limit to set."
        | Some limit ->
            let architecture = SimulatedUnixPlatform.architecture image.Platform

            match ObservedUserAddressLimit.architectureOf limit with
            | Some observed when observed = architecture -> Ok (UserBufferCheck.BeforeOperation limit)
            | Some observed ->
                refuse
                    MachineSetting.UserAddressLimit
                    RefusalKind.Unmodelled
                    $"0x%x{limit} is the TASK_SIZE_MAX of an %O{observed} machine, but this platform is %O{architecture}."
            | None ->
                refuse
                    MachineSetting.UserAddressLimit
                    RefusalKind.Unmodelled
                    $"no %O{architecture} machine has been observed with a TASK_SIZE_MAX of 0x%x{limit}; ObservedUserAddressLimit lists those that have."

    let private processorCount (image : UnixBootImage) : Result<int, MachineRefusal> =
        if image.ProcessorCount < 1 then
            refuse
                MachineSetting.ProcessorCount
                (RefusalKind.OutOfRange "image")
                $"%d{image.ProcessorCount} logical processors is not a machine: a process runs on at least one, and programs divide by the count."
        else
            Ok image.ProcessorCount

    let private hostName (image : UnixBootImage) : Result<UnixByteString, MachineRefusal> =
        let length = UnixByteString.length image.HostName

        // Linux's `__NEW_UTS_LEN` (measured, `sethostname(2)` of 65 bytes is
        // EINVAL, and of none succeeds), and Darwin's `MAXHOSTNAMELEN` less its
        // terminator (`sysconf(_SC_HOST_NAME_MAX)` measured). Setting Darwin's
        // `kern.hostname` needs root, so none was measured empty.
        let maximum =
            match flavourOf image with
            | SimulatedUnixFlavour.Linux -> 64
            | SimulatedUnixFlavour.Darwin -> 255

        if length > maximum then
            refuse
                MachineSetting.HostName
                (RefusalKind.Contradictory "image")
                $"the host name is %d{length} bytes, and this flavour's kernel holds one of at most %d{maximum}."
        elif length = 0 && flavourOf image = SimulatedUnixFlavour.Darwin then
            refuse
                MachineSetting.HostName
                RefusalKind.Unmodelled
                "the host name is empty, and no Darwin machine was measured with an empty kern.hostname, so what gethostname(3) would report of it is a guess."
        else
            Ok image.HostName

    let private macOsProductVersion (image : UnixBootImage) : Result<MacOsProductVersion option, MachineRefusal> =
        match image.MacOsProductVersion, flavourOf image with
        | None, _ -> Ok (MacOsProductVersion.defaultFor image.Platform)
        | Some version, SimulatedUnixFlavour.Darwin -> Ok (Some version)
        // `docs/probes/macos-product-version` finds no `/proc/sys/kernel` entry
        // naming one.
        | Some version, SimulatedUnixFlavour.Linux ->
            refuse
                MachineSetting.MacOsProductVersion
                RefusalKind.NotOnPlatform
                $"the machine runs Linux, which has no macOS product version, so it cannot report %O{version}."

    /// The ephemeral port range, and the lowest port a process without
    /// privilege may bind.
    let private ports (image : UnixBootImage) : Result<(uint16 * uint16) * uint16, MachineRefusal> =
        let low, high =
            image.EphemeralPortRange
            |> Option.defaultValue (UnixSystem.defaultEphemeralPortRange (flavourOf image))

        let refuseRange (kind : RefusalKind) (reason : string) : Result<(uint16 * uint16) * uint16, MachineRefusal> =
            refuse MachineSetting.EphemeralPortRange kind reason

        match flavourOf image, image.UnprivilegedPortStart with
        | SimulatedUnixFlavour.Darwin, Some _ ->
            refuse
                MachineSetting.UnprivilegedPortStart
                RefusalKind.NotOnPlatform
                "the machine is Darwin's, which has no ip_unprivileged_port_start: its privileged ports end at 1024, and no sysctl moves that (measured: net.inet.ip.portrange.reservedlow and reservedhigh do not exist)."
        | flavour, start ->

        let start = start |> Option.defaultValue UnixSystem.defaultUnprivilegedPortStart

        if low = 0us then
            refuseRange
                (RefusalKind.OutOfRange "image")
                $"the ephemeral range 0-%d{high} starts at port 0, which is how a process asks for an ephemeral port, so it cannot also be one that gets handed out. Start the range at 1 or above."
        else

        match flavour with
        // Measured (`docs/probes/local-port-range`,
        // `docs/probes/unprivileged-port-start`): each sysctl takes only a value
        // that keeps ip_unprivileged_port_start <= low <= high.
        | SimulatedUnixFlavour.Linux ->
            if low > high then
                refuseRange
                    (RefusalKind.Contradictory "image")
                    $"the ephemeral range %d{low}-%d{high} is empty, so no bind of port 0 could ever be answered."
            elif low < start then
                // Either could give way. The one refused is one that was set.
                let setting =
                    match image.EphemeralPortRange with
                    | Some _ -> MachineSetting.EphemeralPortRange
                    | None -> MachineSetting.UnprivilegedPortStart

                refuse
                    setting
                    (RefusalKind.Contradictory "image")
                    $"the ephemeral range starts at port %d{low}, below the unprivileged port start, %d{start}. Linux's ip_local_port_range takes a low end only at or above ip_unprivileged_port_start, and ip_unprivileged_port_start a value only at or below the range's low end (measured), so no Linux machine has these two settings. Lower the unprivileged port start to %d{low}, or start the range at %d{start} or above."
            else
                Ok ((low, high), start)
        // Measured on Darwin 27.0 as root
        // (`docs/probes/darwin-root/port-range.c`): any value below 1024 written
        // to first or last reads back 1024, and any above 65535 reads back
        // 65535; a first above last is kept, and binds of port 0 then take the
        // ports between them downwards.
        | SimulatedUnixFlavour.Darwin ->
            if low < 1024us || high < 1024us then
                refuseRange
                    (RefusalKind.OutOfRange "image")
                    $"the ephemeral range %d{low}-%d{high} has an end below 1024, where no Darwin machine's range can: Darwin keeps net.inet.ip.portrange.first and last within 1024 to 65535 whatever is written to them. Keep both ends at 1024 or above."
            elif low > high then
                refuseRange
                    RefusalKind.Unmodelled
                    $"the ephemeral range %d{low}-%d{high} runs downwards. Darwin takes such a pair and searches the ports between them from the high end down, which this kernel does not model; give the low end first."
            else
                Ok ((low, high), start)

    let private bootTime (image : UnixBootImage) : Result<UnixTimestamp, MachineRefusal> =
        let bootTime = image.BootTime
        let seconds = UnixTimestamp.seconds bootTime

        if seconds < 0L then
            refuse
                MachineSetting.BootTime
                RefusalKind.Unmodelled
                $"the boot time %O{bootTime} is before the Unix epoch, and this kernel does not model a realtime clock reading before it."
        elif seconds > UnixMachineState.maxBootTimeSeconds then
            refuse
                MachineSetting.BootTime
                RefusalKind.Unmodelled
                $"the boot time %O{bootTime} is after %d{UnixMachineState.maxBootTimeSeconds} seconds since the Unix epoch, from which the realtime clock could pass the largest time_t within the longest uptime this kernel represents."
        elif
            flavourOf image = SimulatedUnixFlavour.Darwin
            && UnixTimestamp.nanoseconds bootTime % 1000 <> 0
        then
            refuse
                MachineSetting.BootTime
                (RefusalKind.Contradictory "image")
                $"the boot time %O{bootTime} is finer than a microsecond, and Darwin keeps its boot instant as a struct timeval (sysctl kern.boottime), so no Darwin machine booted at it."
        else
            Ok bootTime

    let private mount (image : UnixBootImage) : Result<EmulatedMount, MachineRefusal> =
        let flavour = flavourOf image

        match image.Mount with
        | None -> Ok (EmulatedMount.defaultFor flavour)
        | Some mount ->

        let fileSystemType = EmulatedMount.fileSystemType mount

        if EmulatedFileSystemType.isReportableUnder flavour fileSystemType then
            Ok mount
        else

        // No mainline Linux filesystem reports APFS's type, while a Darwin
        // machine can mount a tmpfs, which none has been measured with.
        let kind =
            match flavour with
            | SimulatedUnixFlavour.Linux -> RefusalKind.Contradictory "image"
            | SimulatedUnixFlavour.Darwin -> RefusalKind.Unmodelled

        refuse
            MachineSetting.Mount
            kind
            $"a %O{flavour} kernel cannot report %O{fileSystemType}, so a process asking fstatfs would learn a fact no such system could tell it."

    let private protectedFiles (image : UnixBootImage) : Result<ProtectedFiles, MachineRefusal> =
        if UnixMachineState.isProtectedFilesOf (flavourOf image) image.ProtectedFiles then
            Ok image.ProtectedFiles
        else
            refuse
                MachineSetting.ProtectedFiles
                RefusalKind.NotOnPlatform
                $"%A{image.ProtectedFiles} sets an fs.protected_* sysctl, which a %O{flavourOf image} kernel does not have; it applies none of their rules (measured on Darwin 27.0, protected-sysctls.c). Leave every one of them Off."

    let private pipeDevice (image : UnixBootImage) : Result<int64, MachineRefusal> =
        match image.PipeDevice, flavourOf image with
        | None, flavour -> Ok (UnixMachineState.defaultPipeDevice flavour)
        | Some device, SimulatedUnixFlavour.Darwin when device <> 0L ->
            refuse
                MachineSetting.PipeDevice
                RefusalKind.NotOnPlatform
                $"%d{device} is not a device a Darwin pipe reports; every pipe on Darwin reports st_dev 0 (measured on 27.0.0)."
        | Some device, SimulatedUnixFlavour.Linux when device < 0L ->
            refuse
                MachineSetting.PipeDevice
                (RefusalKind.OutOfRange "image")
                $"the pipe device %d{device} is negative, which no dev_t is."
        | Some device, _ -> Ok device

    let private soMaxConn (image : UnixBootImage) : Result<int, MachineRefusal> =
        match image.SoMaxConn with
        | None -> Ok (UnixMachineState.defaultSoMaxConn (flavourOf image))
        | Some value when value < 1 ->
            refuse
                MachineSetting.SoMaxConn
                RefusalKind.Unmodelled
                $"%d{value} is not positive, and no kernel was measured with a non-positive somaxconn, so the accept-queue capacity it would imply is a guess."
        | Some value -> Ok value

    let private inotifyLimits (image : UnixBootImage) : Result<InotifyLimits, MachineRefusal> =
        let unmodelled (reason : string) : Result<InotifyLimits, MachineRefusal> =
            refuse MachineSetting.InotifyLimits RefusalKind.Unmodelled reason

        match image.InotifyLimits, flavourOf image with
        | None, _ -> Ok UnixSystem.defaultInotifyLimits
        | Some _, SimulatedUnixFlavour.Darwin ->
            refuse
                MachineSetting.InotifyLimits
                RefusalKind.NotOnPlatform
                "the machine is Darwin's, which has no inotify, so nothing would read the inotify limits."
        | Some limits, SimulatedUnixFlavour.Linux ->
            if limits.MaxUserInstances < 1 then
                unmodelled
                    $"max_user_instances %d{limits.MaxUserInstances} is not positive. Linux accepts 0, under which every inotify_init1 is EMFILE, but no machine was measured with a limit below 1."
            elif limits.MaxUserWatches < 1 then
                unmodelled
                    $"max_user_watches %d{limits.MaxUserWatches} is not positive. Linux accepts 0, under which every new watch is ENOSPC, but no machine was measured with a limit below 1."
            elif limits.MaxQueuedEvents < 1 then
                unmodelled
                    $"max_queued_events %d{limits.MaxQueuedEvents} is not positive, and what an instance that may queue no record does with its first one was not measured."
            elif limits.MaxQueuedEvents > InotifyLimits.largestQueuedEvents then
                unmodelled
                    $"max_queued_events %d{limits.MaxQueuedEvents} is above %d{InotifyLimits.largestQueuedEvents}: a full queue's bytes would pass what ioctl(FIONREAD) reports in an int, where Linux's count wraps, which this kernel does not model."
            else
                Ok limits

    let private tcpSendSpace (image : UnixBootImage) : Result<int, MachineRefusal> =
        match image.TcpSendSpace, flavourOf image with
        | None, flavour -> Ok (UnixMachineState.defaultTcpSendSpace flavour)
        | Some value, SimulatedUnixFlavour.Linux ->
            refuse
                MachineSetting.TcpSendSpace
                RefusalKind.NotOnPlatform
                $"a TCP send space of %d{value} was configured on a Linux machine, but this kernel models no Linux TCP send buffer that starts at one, so nothing would read it."
        | Some value, SimulatedUnixFlavour.Darwin ->
            if value > UnixMachineState.darwinSocketBufferMax then
                refuse
                    MachineSetting.TcpSendSpace
                    (RefusalKind.OutOfRange "image")
                    $"%d{value} exceeds kern.ipc.maxsockbuf (%d{UnixMachineState.darwinSocketBufferMax}), and Darwin refuses such a net.inet.tcp.sendspace with ERANGE."
            elif value < UnixMachineState.darwinLoopbackSendPipe then
                refuse
                    MachineSetting.TcpSendSpace
                    RefusalKind.Unmodelled
                    $"a TCP send space of %d{value} is below %d{UnixMachineState.darwinLoopbackSendPipe}, the send pipe of Darwin's route to 127.0.0.1. A connection's handshake grows a send buffer that small to the send pipe of the route it takes, and this kernel does not model routes."
            else
                Ok value

    let private tcpReceiveSpace (image : UnixBootImage) : Result<int, MachineRefusal> =
        match image.TcpReceiveSpace, flavourOf image with
        | None, flavour -> Ok (UnixMachineState.defaultTcpReceiveSpace flavour)
        | Some value, SimulatedUnixFlavour.Linux ->
            if value < 1 then
                refuse
                    MachineSetting.TcpReceiveSpace
                    (RefusalKind.OutOfRange "image")
                    $"%d{value} is not positive, and Linux refuses such a net.ipv4.tcp_rmem default."
            else
                Ok value
        | Some value, SimulatedUnixFlavour.Darwin ->
            match TcpBufferSizing.darwinReceiveSpaceRefusal value with
            | Some reason ->
                refuse MachineSetting.TcpReceiveSpace RefusalKind.Unmodelled $"the TCP receive space: %s{reason}"
            | None -> Ok value

    let private udpReceiveSpace (image : UnixBootImage) : Result<int, MachineRefusal> =
        let flavour = flavourOf image

        // Measured with datagrams of every size at the defaults, and on Linux
        // at 1048576 too (`udp-capacity.c` and `udp-truesize.c` in
        // docs/plans/2026-10-18-udp-data-path); the rules scale with the
        // buffer between those and the ceilings. Past them another rule decides
        // what fits: Linux's admission takes another branch above
        // `INT_MAX >> 1`, and Darwin's `kern.ipc.maxsockbuf` (8388608) caps the
        // mbuf budget of a buffer above an eighth of it.
        let floor = UnixMachineState.defaultUdpReceiveSpace flavour

        let ceiling =
            match flavour with
            | SimulatedUnixFlavour.Linux -> System.Int32.MaxValue >>> 1
            | SimulatedUnixFlavour.Darwin -> 8388608 / 8

        match image.UdpReceiveSpace with
        | None -> Ok floor
        | Some value when value < floor ->
            refuse
                MachineSetting.UdpReceiveSpace
                RefusalKind.Unmodelled
                $"%d{value} is below %d{floor}, the smallest UDP receive buffer measured with datagrams of every size on this flavour, so what it admits is a guess."
        | Some value when value > ceiling ->
            refuse
                MachineSetting.UdpReceiveSpace
                RefusalKind.Unmodelled
                $"%d{value} is above %d{ceiling}, past which a rule this library has not measured decides what a UDP receive buffer admits."
        | Some value -> Ok value

    let private tcpSendSpaceMax (image : UnixBootImage) : Result<int, MachineRefusal> =
        match image.TcpSendSpaceMax, flavourOf image with
        | None, flavour -> Ok (UnixMachineState.defaultTcpSendSpaceMax flavour)
        | Some value, SimulatedUnixFlavour.Darwin ->
            refuse
                MachineSetting.TcpSendSpaceMax
                RefusalKind.NotOnPlatform
                $"a TCP send space maximum of %d{value} was configured on a Darwin machine, but this kernel sizes a Darwin send buffer from its TCP send space alone, so nothing would read it."
        | Some value, SimulatedUnixFlavour.Linux ->
            if value < 1 then
                refuse
                    MachineSetting.TcpSendSpaceMax
                    (RefusalKind.OutOfRange "image")
                    $"%d{value} is not positive, and Linux refuses such a net.ipv4.tcp_wmem maximum."
            else
                Ok value

    /// The machine `image` describes, with nothing yet run on it but its first
    /// process's IDs handed out, and the thread ID of that process's leader; or
    /// the first setting found that no such machine could have, or that this
    /// library will not build one with.
    let internal tryMachine (image : UnixBootImage) : Result<UnixMachineState * OsThreadId, MachineRefusal> =
        match ids image with
        | Error refusal -> Error refusal
        | Ok (leaderThreadId, threadIds, processIds) ->

        match userBufferCheck image with
        | Error refusal -> Error refusal
        | Ok userBufferCheck ->

        match processorCount image with
        | Error refusal -> Error refusal
        | Ok processorCount ->

        match hostName image with
        | Error refusal -> Error refusal
        | Ok hostName ->

        match macOsProductVersion image with
        | Error refusal -> Error refusal
        | Ok macOsProductVersion ->

        match ports image with
        | Error refusal -> Error refusal
        | Ok (ephemeralPortRange, unprivilegedPortStart) ->

        match bootTime image with
        | Error refusal -> Error refusal
        | Ok bootTime ->

        match mount image with
        | Error refusal -> Error refusal
        | Ok mount ->

        match protectedFiles image with
        | Error refusal -> Error refusal
        | Ok protectedFiles ->

        match pipeDevice image with
        | Error refusal -> Error refusal
        | Ok pipeDevice ->

        match soMaxConn image with
        | Error refusal -> Error refusal
        | Ok soMaxConn ->

        match inotifyLimits image with
        | Error refusal -> Error refusal
        | Ok inotifyLimits ->

        match tcpSendSpace image with
        | Error refusal -> Error refusal
        | Ok tcpSendSpace ->

        match tcpReceiveSpace image with
        | Error refusal -> Error refusal
        | Ok tcpReceiveSpace ->

        match udpReceiveSpace image with
        | Error refusal -> Error refusal
        | Ok udpReceiveSpace ->

        match tcpSendSpaceMax image with
        | Error refusal -> Error refusal
        | Ok tcpSendSpaceMax ->

        match fileSystem image with
        | Error refusal -> Error refusal
        | Ok fileSystem ->

        let flavour = flavourOf image

        let machine : UnixMachineState =
            {
                OpenFiles = OpenFileTable.empty
                Sockets = SocketTable.empty
                Pipes = Map.empty
                MadePipePages = 0L
                NextPipeId = PipeId 0L
                // Any start would do; one, because no filesystem hands out
                // inode 0.
                NextPipeInode = InodeNumber 1L
                PipeDevice = pipeDevice
                Connections = Map.empty
                DatagramReceivers = Map.empty
                ChosenDatagramReceives = Map.empty
                PortUnreachableReplies = PortUnreachableReplies.defaultFor flavour
                TimeWaits = Map.empty
                TcpTimeWait = UnixMachineState.defaultTcpTimeWait flavour
                NextConnectionId = ConnectionId 0L
                NextEventRegistrationOrdinal = 0L
                NextParkOrdinal = ParkOrdinal 0L
                PollQueues = PollQueueTable.empty
                NextPollQueueId = PollQueueId 0L
                ThreadIds = threadIds
                ProcessIds = processIds
                CurrentDirectories = Map.empty
                NextSocketId = SocketId 0L
                NextEphemeralPort = fst ephemeralPortRange
                EphemeralPortRange = ephemeralPortRange
                UnprivilegedPortStart = unprivilegedPortStart
                SoMaxConn = soMaxConn
                InotifyLimits = inotifyLimits
                TcpSendSpace = tcpSendSpace
                Ipv6OnlyByDefault = image.Ipv6OnlyByDefault
                TcpReceiveSpace = tcpReceiveSpace
                TcpSendSpaceMax = tcpSendSpaceMax
                UdpReceiveSpace = udpReceiveSpace
                UdpSendSpace = UnixMachineState.defaultUdpSendSpace flavour
                LocalIpv4Addresses = image.LocalIpv4Addresses
                LocalRoutes = image.LocalRoutes
                BootTime = bootTime
                EntropyPool = EntropyPool.ofSeed image.EntropySeed
                ProcessorCount = processorCount
                HostName = hostName
                MacOsProductVersion = macOsProductVersion
                UserBufferCheck = userBufferCheck
                UnixPlatform = image.Platform
                CommittedFileSystem = CommittedFileSystem.initial fileSystem
                Mount = mount
                DeviceMount = DeviceFileSystemMount.defaultFor flavour
                ProtectedFiles = protectedFiles
            }

        Ok (machine, leaderThreadId)

    /// `boot`, with a refusal answered as the `Error` rather than raised: of one
    /// of the image's settings, or of one of the launch's
    /// (`BootRefusal.setting`).
    let tryBoot<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (launch : ProcessLaunch<'Thread>)
        (image : UnixBootImage)
        : Result<UnixSystem<'Thread, 'Handler, 'Address>, BootRefusal>
        =
        match tryMachine image with
        | Error refusal -> Error (BootRefusal.Machine refusal)
        | Ok (machine, leaderThreadId) ->

        match ProcessLaunch.launchOnto launch image.ProcessId leaderThreadId machine with
        | Error refusal -> Error (BootRefusal.Launch refusal)
        | Ok (machine, proc, threads) ->

        let slot : ProcessSlot<'Thread, 'Handler, 'Address> =
            {
                Process = proc
                Threads = threads
                Leader = ProcessLaunch.leader launch
            }

        Ok
            {
                Machine = machine
                Scheduling = UnixSchedulingState.initial
                Processes = ProcessTable.empty |> ProcessTable.add (ProcessId.toInt32 image.ProcessId) slot
                Sweep = WakeMemo.none
            }

    /// <summary>
    /// The machine this image describes, booted, with `launch` as its first
    /// process, ready for that process's first syscall. After this, nothing in
    /// this module applies to it.
    ///
    /// The process has the ID `withProcessId` set, `UnixSystem.defaultProcessId`
    /// unless it was set, and its leader the thread ID the machine's counter
    /// starts at. Chooses defaults for the settings that the image and the
    /// launch leave out, and checks the ones they state against the platform:
    /// each setter in this module and in `ProcessLaunch` says what is refused.
    /// Also rejects a leader on a processor the machine does not have, and a
    /// directory the filesystem does not let the process start in. `tryBoot`
    /// answers the refusal instead of throwing it, and says which setting it was.
    /// </summary>
    /// <exception cref="T:System.ArgumentException">No machine of the platform could have one of the image's settings, or two of them together, such as an ephemeral port range that starts below the unprivileged port start. The launch requests too many supplementary groups, umask bits the platform never stores, an unavailable processor, or an unusable current directory.</exception>
    /// <exception cref="T:WoofWare.PosixKernel.UnmodelledException">One of the image's settings has a value this library has not measured. A descriptor reaches the model's bound or supplies more bytes than one write(2) moves, or Darwin credentials have differing real, effective or saved IDs.</exception>
    /// <exception cref="T:System.PlatformNotSupportedException">The image sets something that no machine of the platform has, such as inotify limits on Darwin. An explicit pending-signal limit was requested on Darwin.</exception>
    let boot<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (launch : ProcessLaunch<'Thread>)
        (image : UnixBootImage)
        : UnixSystem<'Thread, 'Handler, 'Address>
        =
        tryBoot launch image
        |> Refusal.orRaise "UnixBootImage.boot" BootRefusal.kind BootRefusal.describe
