namespace WoofWare.PosixKernel.Test

open WoofWare.PosixKernel

/// What epoll reports of one descriptor, asked of an instance made for the
/// purpose, as `rdy` in `tcp-shutdown.c` and `epoll_level` in `tcp-transfer.c`
/// ask it.
[<RequireQualifiedAccess>]
module internal FreshEpoll =

    /// Register `fd` for exactly `events` in a new epoll instance, and answer
    /// what an `epoll_wait` for one event, with a timeout of 0, then reports:
    /// the event's mask, or 0 if there is none. The registration is
    /// level-triggered unless `events` carries `EPOLLET`. The instance is
    /// closed again.
    let report<'Thread, 'Handler when 'Thread : comparison and 'Handler : equality>
        (fd : int)
        (events : uint32)
        (system : UnixSystem<'Thread, 'Handler, unit>)
        : uint32 * UnixSystem<'Thread, 'Handler, unit>
        =
        let caller = Callers.leader system

        let epoll, system =
            match UnixPoll.tryEpollCreate1 caller 0 system with
            | Ok (DescriptorAnswer.Returned epoll, system) -> epoll, system
            | other -> failwith $"epoll_create1: %A{other}"

        let system =
            match UnixPoll.tryEpollCtl caller epoll 1 fd (EpollEventArgument.Readable (events, uint64 fd)) system with
            | Ok (EpollCtlAnswer.Changed, system) -> system
            | other -> failwith $"epoll_ctl: %A{other}"

        let reported, system =
            match UnixPoll.tryEpollWait caller epoll 1 (UserBuffer.Mapped ()) 0 system with
            | Ok (EpollWaitOutcome.Answered [], system) -> 0u, system
            | Ok (EpollWaitOutcome.Answered [ data, reported ], system) when data = uint64 fd -> reported, system
            | other -> failwith $"epoll_wait: %A{other}"

        match UnixDescriptor.tryClose caller epoll system with
        | Ok (SyscallAnswer.Completed 0L, system) -> reported, system
        | other -> failwith $"closing the epoll instance: %A{other}"
