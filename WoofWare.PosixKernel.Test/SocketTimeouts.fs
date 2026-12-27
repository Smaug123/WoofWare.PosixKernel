namespace WoofWare.PosixKernel.Test

open WoofWare.PosixKernel

/// A socket's timeouts set through `setsockopt(2)`, as a fixture that is
/// arranging a scenario rather than testing the call.
[<RequireQualifiedAccess>]
module internal SocketTimeouts =

    /// `setsockopt(fd, SOL_SOCKET, option, &value, sizeof(struct timeval))` of
    /// `milliseconds` through real storage, by the process's leader, failing
    /// the test unless the option is set. 0 is no timeout.
    let private set
        (option : SimulatedUnixPlatform -> int)
        (milliseconds : int)
        (fd : int)
        (system : UnixSystem<'Thread, 'Handler, unit>)
        : UnixSystem<'Thread, 'Handler, unit>
        =
        let platform = UnixSystem.platform system
        let value = OptionValue.ofTimeval (int64 milliseconds * 1000L)

        match
            SockOptCalls.set
                fd
                (SimulatedUnixPlatform.socketOptionLevel platform)
                (option platform)
                (UserBuffer.Mapped ())
                (uint32 value.Length)
                (fun _ -> value)
                system
        with
        | Ok (SetSockOptAnswer.Set, system) -> system
        | Ok (SetSockOptAnswer.Failed error, _) -> failwith $"SocketTimeouts: fd %d{fd} answered %O{error}"
        | Error refusal -> failwith $"SocketTimeouts: %s{SocketOptionRefusal.describe refusal}"

    /// `SO_RCVTIMEO`.
    let setReceive (milliseconds : int) (fd : int) (system : UnixSystem<'Thread, 'Handler, unit>) =
        set SimulatedUnixPlatform.receiveTimeoutOption milliseconds fd system

    /// `SO_SNDTIMEO`.
    let setSend (milliseconds : int) (fd : int) (system : UnixSystem<'Thread, 'Handler, unit>) =
        set SimulatedUnixPlatform.sendTimeoutOption milliseconds fd system
