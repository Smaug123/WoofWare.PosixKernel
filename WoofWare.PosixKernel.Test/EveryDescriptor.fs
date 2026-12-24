namespace WoofWare.PosixKernel.Test

open WoofWare.PosixKernel

/// The descriptors that the probes which ask every kind the same question (`fsync.c`, `pipe-size.c`,
/// `record-lock.c`) name, made on a system of `FcntlWorld`.
[<RequireQualifiedAccess>]
module internal EveryDescriptor =

    /// A number no test opens.
    let private closed : int = 900

    /// The descriptor `label` names, or `None` for one this kernel opens none of: a FIFO, a
    /// connected Unix-domain socket, `/dev/zero`, `/dev/random` and, on Darwin, any device.
    let tryMake
        (label : string)
        (system : UnixSystem<int, string, unit>)
        : (int * UnixSystem<int, string, unit>) option
        =
        let made (kind : string) = Some (FcntlWorld.make kind system)

        let device (path : string) (flags : int) =
            match SimulatedUnixPlatform.flavour (UnixSystem.platform system) with
            | SimulatedUnixFlavour.Linux -> Some (FcntlWorld.openRaw flags path system)
            | SimulatedUnixFlavour.Darwin -> None

        match label with
        | "file-rdwr"
        | "file-rdonly"
        | "file-wronly" -> made label
        | "file-unlinked" ->
            let fd, system = FcntlWorld.make "file-rdwr" system

            match UnixNamespace.tryUnlink (Callers.leader system) (PathArg.ofText "f") system with
            | Ok (SyscallAnswer.Completed 0L, system) -> Some (fd, system)
            | other -> failwith $"unlink: %A{other}"
        | "directory" -> made "dir"
        | "root" -> Some (FcntlWorld.openRaw 0 "/" system)
        | "dev" -> Some (FcntlWorld.openRaw 0 "/dev" system)
        | "dev-null-rdonly" -> device "/dev/null" 0
        | "dev-null-wronly" -> device "/dev/null" 1
        | "dev-null-rdwr" -> device "/dev/null" 2
        | "dev-urandom-rdonly" -> device "/dev/urandom" 0
        | "dev-zero-rdonly"
        | "dev-zero-rdwr"
        | "dev-random-rdonly"
        | "fifo"
        | "unix-connected" -> None
        | "pipe-read" -> made "pipe-r"
        | "pipe-write" -> made "pipe-w"
        | "tcp" -> made "inet-stream"
        | "udp" -> made "inet-dgram"
        | "tcp-listening" -> Some (FcntlWorld.listener 5000us false system)
        | "kqueue"
        | "epoll" -> made "port"
        | "inotify" ->
            match UnixInotify.tryInotifyInit1 (Callers.leader system) 0 system with
            | Ok (DescriptorAnswer.Returned fd, system) -> Some (fd, system)
            | other -> failwith $"inotify_init1: %A{other}"
        | "closed" -> Some (closed, system)
        | "minus-one" -> Some (-1, system)
        | other -> failwith $"unknown descriptor %s{other}"
