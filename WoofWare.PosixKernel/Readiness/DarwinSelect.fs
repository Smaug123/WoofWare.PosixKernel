namespace WoofWare.PosixKernel

/// What a Darwin `select(2)` finds when it looks at the descriptors it was asked
/// about: XNU's `selscan`.
///
/// Measured on Darwin 27.3.0 (`docs/probes/darwin-select`). The call remembers
/// nothing from one look to the next: a woken one looks at everything afresh, and
/// sleeps on if nothing is ready.
[<RequireQualifiedAccess>]
module internal DarwinSelect =

    /// Whether the kernel models what a select finds of `target`: it does not of a
    /// kqueue, nor of a Unix-domain socket.
    let models (target : OpenFileTarget) (machine : UnixMachineState) : bool =
        match target with
        | OpenFileTarget.Kqueue _ -> false
        | OpenFileTarget.Socket socketId ->
            let socket = UnixMachineState.socket socketId machine
            DarwinReadiness.modelsSocket socket || SocketTable.receivesDatagrams socket
        | OpenFileTarget.File _
        | OpenFileTarget.Directory _
        | OpenFileTarget.CharacterDevice _
        | OpenFileTarget.Pipe _ -> true
        | OpenFileTarget.Fifo (inode, _) -> ReservedFifo.fail "UnixSelect.select" inode
        | OpenFileTarget.Epoll _
        | OpenFileTarget.Inotify _ ->
            failwith
                $"DarwinSelect.models: a Darwin process has a descriptor onto %A{target}, which only Linux has (this is a bug in this library, or in a caller that assembled the state by hand)."

    /// Whether `target`, which must be one `models` admits, is ready for reading,
    /// for writing, and with an exceptional condition.
    let private readyFor (target : OpenFileTarget) (machine : UnixMachineState) : struct (bool * bool * bool) =
        match target with
        | OpenFileTarget.Socket socketId ->
            // No out-of-band byte is ever sent, `MSG_OOB` being refused, and
            // nothing else is exceptional.
            if SocketTable.receivesDatagrams (UnixMachineState.socket socketId machine) then
                struct (DatagramReceiver.answers (UnixMachineState.datagramReceiver socketId machine), true, false)
            else
                let reports (filter : KqueueFilter) : bool =
                    (DarwinReadiness.ofSocket filter socketId machine).IsSome

                struct (reports KqueueFilter.Read, reports KqueueFilter.Write, false)
        | OpenFileTarget.Pipe (pipeId, pipeEnd) ->
            let reports (filter : KqueueFilter) : bool =
                (DarwinReadiness.ofPipe filter pipeId pipeEnd machine).IsSome

            // A read end is always ready for writing, though its write filter
            // reports nothing until the pipe has lost its other end.
            struct (reports KqueueFilter.Read, pipeEnd = PipeEnd.Read || reports KqueueFilter.Write, false)
        | OpenFileTarget.File _
        | OpenFileTarget.Directory _
        | OpenFileTarget.CharacterDevice _ -> struct (true, true, true)
        | OpenFileTarget.Fifo _
        | OpenFileTarget.Kqueue _
        | OpenFileTarget.Epoll _
        | OpenFileTarget.Inotify _ ->
            failwith
                $"DarwinSelect.readyFor: a select watches %A{target}, whose readiness this kernel does not model, so no select is made of it (this is a bug in this library, or in a caller that assembled the park by hand)."

    /// Each of `selected` with, of the sets it was asked for in, those it is ready
    /// in now.
    let scan (selected : SelectedDescriptor list) (machine : UnixMachineState) : SelectedDescriptor list =
        selected
        |> List.map (fun descriptor ->
            match OpenFileTable.tryFind descriptor.Description machine.OpenFiles with
            | None ->
                failwith
                    $"DarwinSelect.scan: fd %d{descriptor.Fd} of a select names open file description %O{descriptor.Description}, which is not in the table, but a select holds what it watches until it returns (this is a bug in this library, or in a caller that ended a park without its finishing call or assembled the state by hand)."
            | Some description ->

            let struct (read, write, error) = readyFor description.Target machine

            { descriptor with
                ForReading = descriptor.ForReading && read
                ForWriting = descriptor.ForWriting && write
                ForErrors = descriptor.ForErrors && error
            }
        )

    /// How many bits are set in the three sets that `scanned` makes: a
    /// descriptor counts once for each it is in.
    let count (scanned : SelectedDescriptor list) : int =
        let one (isSet : bool) : int = if isSet then 1 else 0

        scanned
        |> List.sumBy (fun descriptor ->
            one descriptor.ForReading + one descriptor.ForWriting + one descriptor.ForErrors
        )

    /// Whether the `select` `thread` is asleep in would find something were it to
    /// look now: what `WakePrimitive.SelectReportable` asks.
    ///
    /// Loudly partial: `thread` must be asleep in a `select`.
    let reportable<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (thread : 'Thread)
        (system : ProcessReading<'Thread, 'Handler, 'Address>)
        : bool
        =
        match UnixThreadTable.parkedFor thread system.Threads with
        | Some (ParkedSyscall.Select select) -> not select.Ended && count (scan select.Selected system.Machine) > 0
        | other ->
            failwith
                $"DarwinSelect.reportable: thread %O{thread} is parked in %A{other}, not in a select (this is a bug in the caller that recorded the park)."
