namespace WoofWare.PosixKernel.Test

open WoofWare.PosixKernel

/// `SO_RCVTIMEO` set through `setsockopt(2)`, as a fixture that is arranging a
/// scenario rather than testing the call.
[<RequireQualifiedAccess>]
module internal ReceiveTimeout =

    /// `setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &value, sizeof(struct timeval))`
    /// of `milliseconds` through real storage, by the process's leader, failing
    /// the test unless the option is set. 0 is no timeout.
    let set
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
                (SimulatedUnixPlatform.receiveTimeoutOption platform)
                (UserBuffer.Mapped ())
                (uint32 value.Length)
                (fun _ -> value)
                system
        with
        | Ok (SetSockOptAnswer.Set, system) -> system
        | Ok (SetSockOptAnswer.Failed error, _) -> failwith $"ReceiveTimeout.set: fd %d{fd} answered %O{error}"
        | Error refusal -> failwith $"ReceiveTimeout.set: %s{SocketOptionRefusal.describe refusal}"
