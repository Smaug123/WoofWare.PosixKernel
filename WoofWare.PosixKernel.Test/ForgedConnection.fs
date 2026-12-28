namespace WoofWare.PosixKernel.Test

open WoofWare.PosixKernel

/// A TCP connection's table entry, for a test that forges its sockets'
/// phases by hand rather than through `connect(2)` and `accept(2)`.
[<RequireQualifiedAccess>]
module internal ForgedConnection =

    /// How a forged end's socket held its port: a client's as connect's own
    /// implicit bind holds one, a server's as an accepted socket holds its
    /// listener's.
    let portHold (connectionEnd : ConnectionEnd) : PortHold =
        match connectionEnd with
        | ConnectionEnd.Client -> PortHold.Connected
        | ConnectionEnd.Server -> PortHold.Reserved

    /// `system` with `connection` in the connection table, between two
    /// loopback ports, its bytes as a fresh connection of `domain` holds them
    /// on this machine (`TcpBufferSizing.newTransfer`), and then each end in
    /// `closed` closed in order (`TcpTransfer.close`): an end whose socket the
    /// test has not forged, or has forged as gone.
    let add<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (connection : ConnectionId)
        (domain : SocketDomain)
        (closed : ConnectionEnd list)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : UnixSystem<'Thread, 'Handler, 'Address>
        =
        let transfer =
            (TcpBufferSizing.newTransfer domain (Kernel.machine system), closed)
            ||> List.fold (fun transfer closer ->
                TcpTransfer.close closer false (portHold closer) UserId.root transfer |> snd
            )

        Kernel.mapMachine
            (fun machine ->
                { machine with
                    Connections =
                        Map.add
                            connection
                            {
                                ClientAddress = Ipv4Endpoint.ofParts Ipv4Address.loopback 40000us
                                FinsExchangedAt = None
                                ServerAddress = Ipv4Endpoint.ofParts Ipv4Address.loopback 80us
                                Transfer = transfer
                            }
                            machine.Connections
                }
            )
            system

    /// `connection` as an accept queue holds it, completed on a listener whose
    /// options were all as `socket(2)` leaves them, and which was not drained.
    let queued (connection : ConnectionId) : QueuedConnection =
        {
            Connection = connection
            ReuseAddress = false
            Options = SocketOptions.initial
            Drained = false
        }
