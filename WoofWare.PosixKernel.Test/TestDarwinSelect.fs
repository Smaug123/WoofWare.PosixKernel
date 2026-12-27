namespace WoofWare.PosixKernel.Test

open System
open System.Collections.Immutable
open System.IO
open System.Reflection
open System.Text.RegularExpressions
open FsCheck
open FsCheck.FSharp
open FsUnitTyped
open NUnit.Framework
open WoofWare.PosixKernel

/// Darwin's `select(2)`: the rows `docs/probes/darwin-select` measured, replayed,
/// and a select of many descriptors held to what it measured of each alone.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestDarwinSelect =

    type private World = UnixSystem<int, string, unit>

    /// The recording, each line split at its tabs.
    let private recorded : Lazy<string list list> =
        lazy
            (use stream =
                Assembly.GetExecutingAssembly().GetManifestResourceStream "WoofWare.PosixKernel.Test.darwin-select.txt"

             use reader = new StreamReader (stream)

             reader.ReadToEnd().Split ('\n', StringSplitOptions.RemoveEmptyEntries)
             |> Array.map (fun line -> line.Split '\t' |> Array.toList)
             |> Array.toList)

    /// Each row tagged `tag`, but for the tag.
    let private rows (tag : string) : string list list =
        recorded.Force ()
        |> List.choose (fun fields ->
            match fields with
            | found :: rest when found = tag -> Some rest
            | _ -> None
        )

    let private sound (system : World) : unit =
        UnixSystem.checkInvariants system |> shouldEqual []

    // ------------------------------------------------------------------
    // Arranging states
    // ------------------------------------------------------------------

    let private sleeper : int = 2
    let private other : int = 3
    let private port : uint16 = 5000us

    let private pipe (system : World) : (int * int) * World = FcntlWorld.pipe 0 system

    let private payload (count : int) : ImmutableArray<byte> =
        ImmutableArray.CreateRange (Seq.replicate count 7uy)

    let private write (fd : int) (count : int) (system : World) : World =
        match
            WriteOutcomes.returned (WriteOutcomes.admitThenWrite 0 fd (UserBuffer.Mapped ()) (payload count) system)
        with
        | Ok (WriteAnswer.Completed written, system) when written = int64 count -> system
        | other -> failwith $"writing %d{count} bytes to fd %d{fd}: %A{other}"

    let private nonBlocking (fd : int) (value : bool) (system : World) : World =
        UnixDescriptor.setNonBlocking (Callers.leader system) fd value system |> snd

    let private fill (fd : int) (system : World) : World =
        let rec go (chunk : int) (system : World) : World =
            match
                WriteOutcomes.returned (WriteOutcomes.admitThenWrite 0 fd (UserBuffer.Mapped ()) (payload chunk) system)
            with
            | Ok (WriteAnswer.Completed _, system) -> go chunk system
            | Ok (WriteAnswer.Failed UnixError.EAGAIN, system) -> if chunk = 1 then system else go 1 system
            | other -> failwith $"filling fd %d{fd}: %A{other}"

        system |> nonBlocking fd true |> go 65536

    /// Read up to `most` bytes of what waits at `fd`.
    let private drain (fd : int) (most : int) (system : World) : World =
        let rec go (left : int) (system : World) : World =
            if left = 0 then
                system
            else

            match ReadOutcomes.read fd (UserBuffer.Mapped ()) (uint64 (min left 65536)) system with
            | Ok (ReadAnswer.Completed bytes, system) when bytes.Length > 0 -> go (left - bytes.Length) system
            | Ok (ReadAnswer.Completed _, system)
            | Ok (ReadAnswer.Failed UnixError.EAGAIN, system) -> system
            | other -> failwith $"draining fd %d{fd}: %A{other}"

        system |> nonBlocking fd true |> go most

    let private shutdown (fd : int) (how : int) (system : World) : World =
        match UnixConnection.tryShutdown (Callers.leader system) fd how system with
        | Ok (_, system) -> system
        | Error refusal -> failwith $"shutdown of fd %d{fd}: %A{refusal}"

    /// A connected pair: the client's descriptor, then the accepted one's.
    let private pair (system : World) : int * int * World =
        let listener, system = KeventWorld.listenerAt port system
        let client, system = KeventWorld.client port system
        let accepted, system = KeventWorld.accept listener system
        client, accepted, KeventWorld.close listener system

    /// `close` of `fd` under `SO_LINGER` {1, 0}.
    let private reset (fd : int) (system : World) : World =
        let platform = UnixSystem.platform system
        let value = OptionValue.ofLinger 1 0

        match
            SockOptCalls.set
                fd
                (SimulatedUnixPlatform.socketOptionLevel platform)
                (SimulatedUnixPlatform.lingerOption platform)
                (UserBuffer.Mapped ())
                (uint32 value.Length)
                (fun _ -> value)
                system
        with
        | Ok (SetSockOptAnswer.Set, system) -> KeventWorld.close fd system
        | other -> failwith $"setting SO_LINGER: %A{other}"

    let private udp (system : World) : int * World =
        NewSocket.create SocketDomain.Inet SocketKind.Datagram SocketProtocol.Udp system

    /// A UDP socket bound at `port`, then one connected to it.
    let private udpPair (system : World) : int * int * World =
        let receiver, system = udp system
        let system = KeventWorld.bind receiver port system
        let sender, system = udp system

        match KeventWorld.connect sender port system with
        | SyscallAnswer.Completed 0L, system -> receiver, sender, system
        | other, _ -> failwith $"connect: %A{other}"

    /// A write to a connected UDP socket, of a datagram of `count` bytes.
    let private sendDatagram (fd : int) (count : int) (system : World) : World =
        match
            WriteOutcomes.returned (
                WriteOutcomes.admitThenSend 0 fd (UserBuffer.Mapped ()) (payload count) 0 system
                |> Result.mapError (fun refusal -> failwith $"send: %s{SendRefusal.describe refusal}")
            )
        with
        | Ok (WriteAnswer.Completed _, system) -> system
        | other -> failwith $"sending a datagram: %A{other}"

    let private opened (access : FileAccessMode) (path : string) (system : World) : int * World =
        FcntlWorld.openWith
            { FcntlWorld.opening access with
                Create = (access <> FileAccessMode.ReadOnly)
            }
            path
            system

    /// A descriptor in the state the probe names `state`, and the machine it is
    /// on; or why the library has no such state.
    let private inState (state : string) : Result<int * World, string> =
        let system = KeventWorld.darwin
        let first (a, _, system) = Ok (a, system)
        let second (_, b, system) = Ok (b, system)

        let withFile (access : FileAccessMode) (count : int) (atEnd : bool) =
            let fd, system = opened FileAccessMode.ReadWrite "/file" system
            let system = write fd count system
            let system = KeventWorld.close fd system
            let fd, system = opened access "/file" system
            Ok (fd, (if atEnd then drain fd count system else system))

        match state with
        | "tcpv4 unbound" -> Ok (KeventWorld.stream true system)
        | "tcpv4 bound" ->
            let fd, system = KeventWorld.stream true system
            Ok (fd, KeventWorld.bind fd port system)
        | "tcpv4 listener empty" -> Ok (KeventWorld.listenerAt port system)
        | "tcpv4 listener queued" ->
            let fd, system = KeventWorld.listenerAt port system
            Ok (fd, snd (KeventWorld.client port system))
        | "tcpv4 connected client" -> first (pair system)
        | "tcpv4 accepted" -> second (pair system)
        | "tcpv4 peer shut down writing" ->
            let c, a, system = pair system
            Ok (c, shutdown a 1 system)
        | "tcpv4 own write side shut down"
        | "tcpv4 own write side shut down, peer alive" ->
            let c, _, system = pair system
            Ok (c, shutdown c 1 system)
        | "tcpv4 own read side shut down" ->
            let c, _, system = pair system
            Ok (c, shutdown c 0 system)
        | "tcpv4 peer closed" ->
            let c, a, system = pair system
            Ok (c, KeventWorld.close a system)
        | "tcpv4 data waiting" ->
            let c, a, system = pair system
            Ok (c, write a 5 system)
        | "tcpv4 reset by peer" ->
            let c, a, system = pair system
            Ok (c, reset a system)
        | "tcpv4 refused, error pending"
        | "tcpv4 refused, error taken" ->
            let fd, system = KeventWorld.stream true system
            let _, system = KeventWorld.connect fd 6000us system

            if state.EndsWith ("taken", StringComparison.Ordinal) then
                Ok (fd, snd (KeventWorld.readSocketError fd system))
            else
                Ok (fd, system)
        | "tcpv4 full" ->
            let _, a, system = pair system
            Ok (a, fill a system)
        | "tcpv4 full, then its peer read 100" ->
            let c, a, system = pair system
            Ok (a, system |> fill a |> drain c 100)
        | "tcpv4 full, then its peer read everything" ->
            let c, a, system = pair system
            Ok (a, system |> fill a |> drain c Int32.MaxValue)
        | "udp fresh" -> Ok (udp system)
        | "udp connected" -> second (udpPair system)
        | "udp holding an empty datagram" ->
            let receiver, sender, system = udpPair system
            Ok (receiver, sendDatagram sender 0 system)
        | "udp, an error pending" ->
            let receiver, sender, system = udpPair system
            Ok (sender, system |> KeventWorld.close receiver |> sendDatagram sender 1)
        | "pipe read end, empty" -> pipe system |> fun ((r, _), system) -> Ok (r, system)
        | "pipe write end, room" -> pipe system |> fun ((_, w), system) -> Ok (w, system)
        | "pipe read end, holding 3" -> pipe system |> fun ((r, w), system) -> Ok (r, write w 3 system)
        | "pipe read end, holding 3, writer closed" ->
            pipe system
            |> fun ((r, w), system) -> Ok (r, system |> write w 3 |> KeventWorld.close w)
        | "pipe read end, empty, writer closed" ->
            pipe system |> fun ((r, w), system) -> Ok (r, KeventWorld.close w system)
        | "pipe write end, full" -> pipe system |> fun ((_, w), system) -> Ok (w, fill w system)
        | "pipe write end, reader closed" -> pipe system |> fun ((r, w), system) -> Ok (w, KeventWorld.close r system)
        | "regular file O_RDONLY, empty" -> withFile FileAccessMode.ReadOnly 0 false
        | "regular file O_WRONLY, 4 bytes" -> withFile FileAccessMode.WriteOnly 4 false
        | "regular file O_RDONLY, 4 bytes, offset 0" -> withFile FileAccessMode.ReadOnly 4 false
        | "regular file O_RDONLY, 4 bytes, at end" -> withFile FileAccessMode.ReadOnly 4 true
        | "regular file O_RDWR" -> withFile FileAccessMode.ReadWrite 4 false
        | "directory" -> Ok (opened FileAccessMode.ReadOnly "/" system)
        | "/dev/null" -> Error "this machine has no /dev/null to open"
        | "udp, then its read side shut down" -> Error "a UDP socket's shutdown is not modelled"
        | "tcpv4 out-of-band byte waiting"
        | "tcpv4 out-of-band byte taken" -> Error "nothing sends an out-of-band byte"
        | state when state.StartsWith ("tcpv6 ", StringComparison.Ordinal) -> Error "no test makes an IPv6 connection"
        | "udpv6 fresh" -> Ok (NewSocket.create SocketDomain.Inet6 SocketKind.Datagram SocketProtocol.Udp system)
        | state when state.StartsWith ("udpv6", StringComparison.Ordinal) -> Error "no test sends an IPv6 datagram"
        | other -> failwith $"no state %s{other}"

    /// The states whose readiness the library refuses to say, as it does each
    /// one's.
    let private refusedState (state : string) : (int * World) option =
        let system = KeventWorld.darwin

        match state with
        | "unix stream pair"
        | "unix stream peer closed" ->
            Some (NewSocket.create SocketDomain.Unix SocketKind.Stream SocketProtocol.Default system)
        | "unix dgram pair" ->
            Some (NewSocket.create SocketDomain.Unix SocketKind.Datagram SocketProtocol.Default system)
        | "kqueue, empty"
        | "kqueue, an event pending" -> Some (KeventWorld.kqueue system)
        | _ -> None

    /// The sets of a name such as `rw`, or `none`.
    let private setsOf (name : string) : bool * bool * bool =
        name.Contains 'r', name.Contains 'w', name.StartsWith 'e' || name.EndsWith 'e' && name <> "none"

    let private nameOf (read : bool, write : bool, error : bool) : string =
        match
            (if read then "r" else "")
            + (if write then "w" else "")
            + (if error then "e" else "")
        with
        | "" -> "none"
        | name -> name

    let private selectOne
        (thread : int)
        (fd : int)
        (asked : string)
        (timeout : (int64 * int) option)
        (system : World)
        : Result<SelectOutcome * World, SelectRefusal>
        =
        let read, write, error = setsOf asked
        let set (isAsked : bool) : int list option = if isAsked then Some [ fd ] else None

        SelectCall.trySelectOf (Callers.thread thread system) (fd + 1) (set read) (set write) (set error) timeout system

    /// The count, and the sets `fd` was left in.
    let private reportOf (fd : int) (answer : SelectAnswer) : int * string =
        match answer with
        | SelectAnswer.Reported (count, sets) ->
            let isIn (set : ImmutableArray<byte>) : bool =
                match SelectCall.descriptorsIn set with
                | [] -> false
                | [ found ] when found = fd -> true
                | other -> failwith $"a select of fd %d{fd} alone reported %A{other}"

            count, nameOf (isIn sets.ReadSet, isIn sets.WriteSet, isIn sets.ErrorSet)
        | SelectAnswer.Failed error -> failwith $"the select failed with %O{error}"

    /// A row of section S: its state, and what the probe saw in `r=`, `w=`, `e=`
    /// and `rwe=`.
    let private states : Lazy<(string * bool * bool * bool * string) list> =
        lazy
            (rows "S"
             |> List.map (fun row ->
                 match row with
                 | [ state ; _ ; seen ] ->
                     let m = Regex.Match (seen, @"^r=([01]) w=([01]) e=([01]) rwe=(\d:\w+)$")
                     let set (group : int) : bool = m.Groups.[group].Value = "1"

                     if not m.Success then
                         failwith $"unread row for %s{state}: %s{seen}"

                     state, set 1, set 2, set 3, m.Groups.[4].Value
                 | other -> failwith $"unread row %A{other}"
             ))

    [<Test>]
    let ``every state is ready in the sets the probe saw it ready in`` () : unit =
        let mutable replayed = 0

        for state, read, write, error, together in states.Force () do
            let failWith (seen : string) (refusal : SelectRefusal) =
                failwith $"%s{state}, asked %s{seen}: refused, %s{SelectRefusal.describe refusal}"

            match refusedState state with
            | Some (fd, system) ->
                match selectOne sleeper fd "rwe" (Some (0L, 0)) system with
                | Error (SelectRefusal.UnmodelledTarget refused) -> refused |> shouldEqual fd
                | other -> failwith $"%s{state}: expected a refusal, got %A{other}"
            | None when state = "closed descriptor" ->
                // Past the end of the real table, and the library cannot say.
                match selectOne sleeper 900 "r" (Some (0L, 0)) KeventWorld.darwin with
                | Error (SelectRefusal.CopyPerhapsBeyondTable 901) -> ()
                | other -> failwith $"%s{state}: expected a refusal, got %A{other}"
            | None ->

            match inState state with
            | Error _ -> ()
            | Ok (fd, system) ->
                replayed <- replayed + 1
                sound system

                let answer (asked : string) : int * string =
                    match selectOne sleeper fd asked (Some (0L, 0)) system with
                    | Ok (SelectOutcome.Answered answer, after) ->
                        after |> shouldEqual system
                        reportOf fd answer
                    | Ok other -> failwith $"%s{state}, asked %s{asked}: %A{other}"
                    | Error refusal -> failWith asked refusal

                for asked, ready in [ "r", read ; "w", write ; "e", error ] do
                    let expected = if ready then 1, asked else 0, "none"

                    if answer asked <> expected then
                        failwith $"%s{state}, asked %s{asked}: expected %A{expected}, got %A{answer asked}"

                let count, sets = answer "rwe"

                if $"%d{count}:%s{sets}" <> together then
                    failwith $"%s{state}, asked rwe: expected %s{together}, got %d{count}:%s{sets}"

        replayed |> shouldEqual 36

    // ------------------------------------------------------------------
    // Several descriptors
    // ------------------------------------------------------------------

    /// A machine holding a descriptor in each of many states, with whether each is
    /// ready for reading, for writing and with an exceptional condition, as section
    /// S has it.
    let private crowd : Lazy<(int * (bool * bool * bool)) list * World> =
        lazy
            (let measured (state : string) : bool * bool * bool =
                states.Force ()
                |> List.pick (fun (found, r, w, e, _) -> if found = state then Some (r, w, e) else None)

             let system = KeventWorld.darwin
             let (emptyRead, roomWrite), system = pipe system
             let (heldRead, heldWrite), system = pipe system
             let system = write heldWrite 3 system
             let (_, fullWrite), system = pipe system
             let system = fill fullWrite system
             let client, accepted, system = pair system
             let system = write accepted 5 system
             let unbound, system = KeventWorld.stream true system
             let fresh, system = udp system
             let file, system = opened FileAccessMode.ReadWrite "/file" system
             let directory, system = opened FileAccessMode.ReadOnly "/" system

             [
                 emptyRead, measured "pipe read end, empty"
                 roomWrite, measured "pipe write end, room"
                 heldRead, measured "pipe read end, holding 3"
                 fullWrite, measured "pipe write end, full"
                 client, measured "tcpv4 data waiting"
                 accepted, measured "tcpv4 accepted"
                 unbound, measured "tcpv4 unbound"
                 fresh, measured "udp fresh"
                 file, measured "regular file O_RDWR"
                 directory, measured "directory"
             ],
             system)

    [<Test>]
    let ``a select of many descriptors reports each as it is alone, and counts a descriptor once for each set``
        ()
        : unit
        =
        let kinds, system = crowd.Force ()
        let fds = kinds |> List.map fst

        let setGen : Gen<int list option> =
            Gen.frequency [ 1, Gen.constant None ; 4, Gen.subListOf fds |> Gen.map (List.ofSeq >> Some) ]

        let caseGen =
            gen {
                let! read = setGen
                let! write = setGen
                let! error = setGen
                // Descriptors from `nfds` up are not looked at, and a real kernel
                // clears them from the words it copies.
                let! nfds = Gen.choose (0, 1 + List.max fds)
                return nfds, read, write, error
            }

        let mutable ready = 0
        let mutable idle = 0

        let property (nfds : int, read : int list option, write : int list option, error : int list option) : unit =
            let expected (pick : bool * bool * bool -> bool) (set : int list option) : int list =
                set
                |> Option.defaultValue []
                |> List.filter (fun fd -> fd < nfds && pick (List.find (fst >> (=) fd) kinds |> snd))
                |> List.sort

            let read' = expected (fun (r, _, _) -> r) read
            let write' = expected (fun (_, w, _) -> w) write
            let error' = expected (fun (_, _, e) -> e) error
            let count = read'.Length + write'.Length + error'.Length

            let call (timeout : (int64 * int) option) =
                SelectCall.trySelectOf (Callers.thread sleeper system) nfds read write error timeout system

            match call (Some (0L, 0)) with
            | Ok (SelectOutcome.Answered (SelectAnswer.Reported (found, sets)), after) ->
                after |> shouldEqual system
                found |> shouldEqual count
                SelectCall.descriptorsIn sets.ReadSet |> shouldEqual read'
                SelectCall.descriptorsIn sets.WriteSet |> shouldEqual write'
                SelectCall.descriptorsIn sets.ErrorSet |> shouldEqual error'

                for given, set in [ read, sets.ReadSet ; write, sets.WriteSet ; error, sets.ErrorSet ] do
                    set.Length
                    |> shouldEqual (if given.IsSome && nfds > 0 then (nfds + 31) / 32 * 4 else 0)
            | other -> failwith $"select: %A{other}"

            // With no timeout, it answers the same, or sleeps.
            match call None with
            | Ok (SelectOutcome.Answered (SelectAnswer.Reported (found, _)), _) when count > 0 ->
                ready <- ready + 1
                found |> shouldEqual count
            | Ok (SelectOutcome.WouldBlock _, after) when count = 0 ->
                idle <- idle + 1
                sound after
                Lone.deadlines after |> shouldEqual []

                UnixWait.satisfied (Callers.thread sleeper after) after
                |> shouldEqual (Some Set.empty)
            | other -> failwith $"select for ever: %A{other}"

        Check.One (Config.QuickThrowOnFailure.WithMaxTest 1000, Prop.forAll (Arb.fromGen caseGen) property)

        ready |> shouldBeGreaterThan 100
        idle |> shouldBeGreaterThan 100

    [<Test>]
    let ``descriptors the process does not hold are EBADF within the table, and refused past what is known of it``
        ()
        : unit
        =
        let (held, _), system = pipe KeventWorld.darwin
        let system = system |> write (held + 1) 3

        let select (fds : int list) (nfds : int) =
            SelectCall.trySelectOf (Callers.thread sleeper system) nfds (Some fds) None None (Some (0L, 0)) system
            |> Result.map fst

        for row in rows "M" do
            match row with
            | [ what ; seen ] ->
                let m = Regex.Match (what, @"^closed descriptor (\d+), none open above 9$")

                if m.Success then
                    let closed = int m.Groups.[1].Value

                    match select [ closed ] (closed + 1), seen.StartsWith ("rv=-1 EBADF", StringComparison.Ordinal) with
                    | Ok (SelectOutcome.Answered (SelectAnswer.Failed UnixError.EBADF)), true
                    | Error (SelectRefusal.ClosedPerhapsBeyondTable _), false -> ()
                    | other, _ -> failwith $"closed descriptor %d{closed}: measured %s{seen}, got %A{other}"
            | other -> failwith $"unread row %A{other}"

        // The table is sure to reach the first word alone.
        for nfds in [ 33 ; 64 ; 900 ; 901 ; 1024 ; 1025 ] do
            select [ held ] nfds
            |> shouldEqual (Error (SelectRefusal.CopyPerhapsBeyondTable nfds))

        // In a word the table is sure to reach.
        match select [ held ; 24 ] 20 with
        | Ok (SelectOutcome.Answered (SelectAnswer.Reported (1, sets))) ->
            SelectCall.descriptorsIn sets.ReadSet |> shouldEqual [ held ]
        | other -> failwith $"%A{other}"

    [<Test>]
    let ``a descriptor above 24 but below the highest open one is EBADF when closed`` () : unit =
        let (r, w), system = pipe KeventWorld.darwin

        let high, system =
            match UnixDescriptor.tryFcntl (Callers.leader system) r 0 100 system with
            | Ok (SyscallAnswer.Completed fd, system) -> int fd, system
            | other -> failwith $"F_DUPFD: %A{other}"

        high |> shouldEqual 100
        let system = write w 1 system

        match selectOne sleeper 60 "r" (Some (0L, 0)) system with
        | Ok (SelectOutcome.Answered (SelectAnswer.Failed UnixError.EBADF), _) -> ()
        | other -> failwith $"%A{other}"

        match selectOne sleeper high "rwe" (Some (0L, 0)) system with
        | Ok (SelectOutcome.Answered answer, _) -> reportOf high answer |> shouldEqual (2, "rw")
        | other -> failwith $"%A{other}"

    // ------------------------------------------------------------------
    // The arguments
    // ------------------------------------------------------------------

    [<Test>]
    let ``of several things wrong with a call, the one the probe saw is reported`` () : unit =
        let (r, w), system = pipe KeventWorld.darwin
        let system = write w 1 system

        let ready, system =
            match UnixDescriptor.tryFcntl (Callers.leader system) r 0 15 system with
            | Ok (SyscallAnswer.Completed fd, system) -> int fd, system
            | other -> failwith $"F_DUPFD: %A{other}"

        let rows = rows "N!"
        rows.Length |> shouldEqual 64

        for row in rows do
            match row with
            | [ wrong ; seen ] ->
                let isWrong (what : string) : bool = wrong.Split ' ' |> Array.contains what

                let fds =
                    [
                        yield ready
                        if isWrong "closed-below" then
                            yield 12
                        if isWrong "closed-above" then
                            yield 20
                    ]

                let timeout =
                    if isWrong "timeout" then
                        TimevalArgument.Unreadable
                    elif isWrong "microseconds" then
                        TimevalArgument.Readable (0L, 1_000_000)
                    else
                        TimevalArgument.Readable (0L, 0)

                let answer =
                    UnixSelect.trySelect
                        (Callers.thread sleeper system)
                        (if isWrong "count" then -1 else 32)
                        (UserBuffer.Mapped ())
                        (UserBuffer.Unmapped (if isWrong "set" then 8UL else 0UL))
                        (UserBuffer.Unmapped 0UL)
                        timeout
                        system
                    |> CallProgress.resumeWith (fun paused ->
                        UnixSelect.trySelectWithSets
                            {
                                ReadSet = SelectCall.setOf (PausedSelect.setBytes paused) fds
                                WriteSet = ImmutableArray.Empty
                                ErrorSet = ImmutableArray.Empty
                            }
                            paused
                    )

                let got =
                    match answer with
                    | Ok (SelectOutcome.Answered (SelectAnswer.Reported (count, _)), _) -> $"rv=%d{count} -"
                    | Ok (SelectOutcome.Answered (SelectAnswer.Failed error), _) -> $"rv=-1 %O{error}"
                    | other -> failwith $"%s{wrong}: %A{other}"

                if got <> seen then
                    failwith $"%s{wrong}: measured %s{seen}, got %s{got}"
            | other -> failwith $"unread row %A{other}"

    [<Test>]
    let ``the timeouts and counts the probe tried answer as it saw`` () : unit =
        let (r, w), system = pipe KeventWorld.darwin
        let system = write w 1 system
        let mutable seenTimeouts = 0

        for row in rows "N" do
            match row with
            | [ what ; seen ] ->
                let timed = Regex.Match (what, @"^(a ready pipe, )?timeout \{(-?\d+), (-?\d+)\}$")
                let counted = Regex.Match (what, @"^nfds (-?\d+), nothing set$")

                if timed.Success then
                    seenTimeouts <- seenTimeouts + 1
                    let timeout = int64 timed.Groups.[2].Value, int timed.Groups.[3].Value

                    let answer =
                        if timed.Groups.[1].Success then
                            selectOne sleeper r "r" (Some timeout) system
                        else
                            SelectCall.trySelectOf
                                (Callers.thread sleeper system)
                                0
                                None
                                None
                                None
                                (Some timeout)
                                system

                    match answer with
                    | Ok (SelectOutcome.Answered (SelectAnswer.Failed error), _) ->
                        $"rv=-1 %O{error}" |> shouldEqual (seen.Trim ())
                    | Ok (SelectOutcome.Answered (SelectAnswer.Reported (count, _)), _) ->
                        $"rv=%d{count} -" |> shouldEqual seen
                    | Ok (SelectOutcome.WouldBlock _, asleep) ->
                        seen |> shouldEqual "rv=0 - in full"
                        sound asleep

                        let seconds, microseconds = timeout

                        Lone.deadlines asleep
                        |> shouldEqual
                            [
                                UnixSystem.nanosecondsSinceBoot system
                                + seconds * 1_000_000_000L
                                + int64 microseconds * 1000L
                            ]
                    | other -> failwith $"%s{what}: %A{other}"
                elif counted.Success then
                    let nfds = int counted.Groups.[1].Value

                    let answer =
                        SelectCall.trySelectOf
                            (Callers.thread sleeper system)
                            nfds
                            (Some [])
                            None
                            None
                            (Some (0L, 0))
                            system

                    match answer with
                    | Ok (SelectOutcome.Answered (SelectAnswer.Failed error), _) ->
                        $"rv=-1 %O{error}" |> shouldEqual seen
                    | Ok (SelectOutcome.Answered (SelectAnswer.Reported (count, _)), _) ->
                        $"rv=%d{count} -" |> shouldEqual seen
                    | Error (SelectRefusal.CopyPerhapsBeyondTable _) when nfds > 32 -> ()
                    | other -> failwith $"%s{what}: %A{other}"
                else
                    failwith $"unread row %s{what}"
            | other -> failwith $"unread row %A{other}"

        seenTimeouts |> shouldEqual 10

    [<Test>]
    let ``a set whose bytes cannot be had is EFAULT or refused, and its length is checked`` () : unit =
        let (r, _), system = pipe KeventWorld.darwin
        let caller = Callers.thread sleeper system
        let nowhere = UserBuffer.Unmapped 0UL
        let zero = TimevalArgument.Readable (0L, 0)

        let select (read : UserBuffer<unit>) (write : UserBuffer<unit>) =
            UnixSelect.trySelect caller (r + 1) read write nowhere zero system

        match select (UserBuffer.Unmapped 8UL) nowhere with
        | Ok (CallProgress.Answered (SelectOutcome.Answered (SelectAnswer.Failed UnixError.EFAULT), _)) -> ()
        | _ -> failwith "an unmapped set"

        match select UserBuffer.Opaque nowhere with
        | Error (SelectRefusal.Buffer _) -> ()
        | _ -> failwith "an opaque set"

        match select UserBuffer.Addressless nowhere with
        | Error (SelectRefusal.Buffer _) -> ()
        | _ -> failwith "an addressless set"

        match select (UserBuffer.Mapped ()) nowhere with
        | Ok (CallProgress.NeedsCopyIn paused) ->
            PausedSelect.setBytes paused |> shouldEqual 4

            for read, write in [ 0, 0 ; 8, 0 ; 4, 4 ] do
                let supply () =
                    UnixSelect.selectWithSets
                        {
                            ReadSet = SelectCall.setOf read []
                            WriteSet = SelectCall.setOf write []
                            ErrorSet = ImmutableArray.Empty
                        }
                        paused
                    |> ignore<SelectOutcome * World>

                Assert.Throws<InvalidOperationException> (TestDelegate supply)
                |> ignore<InvalidOperationException>
        | _ -> failwith "expected the call to stop at the copy"

    [<Test>]
    let ``a set that faults decides the call, whatever the others are`` () : unit =
        let system = KeventWorld.darwin
        let fault = UserBuffer.Unmapped 8UL

        let others =
            [
                UserBuffer.Unmapped 0UL
                UserBuffer.Mapped ()
                UserBuffer.Opaque
                UserBuffer.Addressless
                fault
            ]

        for a in others do
            for b in others do
                for read, write, error in [ fault, a, b ; a, fault, b ; a, b, fault ] do
                    match
                        UnixSelect.trySelect
                            (Callers.thread sleeper system)
                            1
                            read
                            write
                            error
                            (TimevalArgument.Readable (0L, 0))
                            system
                    with
                    | Ok (CallProgress.Answered (SelectOutcome.Answered (SelectAnswer.Failed UnixError.EFAULT), _)) ->
                        ()
                    | Ok _ -> failwith $"%A{(read, write, error)}: the call did not fault"
                    | Error refusal -> failwith $"%A{(read, write, error)}: %A{refusal}"

    [<Test>]
    let ``one buffer given for several sets is left as the last of them stored`` () : unit =
        let rows = rows "O"
        rows.Length |> shouldEqual 8

        for row in rows do
            match row with
            | [ what ; seen ] ->
                let m =
                    Regex.Match (what, @"^the read end of a pipe holding ([01]), in one set for (\w+)$")

                let (r, w), system = pipe KeventWorld.darwin

                let system =
                    if m.Groups.[1].Value = "1" then
                        write w 1 system
                    else
                        system

                match selectOne sleeper r m.Groups.[2].Value (Some (0L, 0)) system with
                | Ok (SelectOutcome.Answered (SelectAnswer.Reported (count, sets)), _) ->
                    // Stored in the order `SelectAnswer.Reported` gives.
                    let left =
                        [ sets.ReadSet ; sets.WriteSet ; sets.ErrorSet ]
                        |> List.filter (fun set -> not set.IsEmpty)
                        |> List.last

                    let state =
                        match SelectCall.descriptorsIn left with
                        | [] -> "clear"
                        | _ -> "set"

                    $"rv=%d{count}, left %s{state}" |> shouldEqual seen
                | other -> failwith $"%s{what}: %A{other}"
            | other -> failwith $"unread row %A{other}"

    [<Test>]
    let ``Linux's select is refused`` () : unit =
        let system =
            UnixSystem.initial SimulatedUnixPlatform.linuxArm64
            |> Launched.boot UnixSystem.pipedStandardStreams 0 (CpuId 0)

        match SelectCall.trySelect (Callers.leader system) [ 0 ] [] [] None system with
        | Error (SelectRefusal.UnmodelledFlavour SimulatedUnixFlavour.Linux) -> ()
        | other -> failwith $"%A{other}"

    // ------------------------------------------------------------------
    // A sleeping select
    // ------------------------------------------------------------------

    let private wake (system : World) : World = snd (UnixWait.wake system)

    let private isWoken (thread : int) (system : World) : bool =
        match Lone.parkOf thread system with
        | Some {
                   State = ParkState.Woken _
               } -> true
        | _ -> false

    let private finish (system : World) : SelectOutcome * World =
        match UnixSelect.tryFinishSelect (Callers.thread sleeper system) system with
        | Ok answer -> answer
        | Error refusal -> failwith $"finishing the select: %s{SelectRefusal.describe refusal}"

    /// The probe's timeout, and its words for how long a call took.
    let private timeout : int64 * int = 0L, 600_000

    /// What a select of `fd` for `asked`, asleep while `event` is made, answers, as
    /// the probe prints it, and the machine after it.
    let private across (fd : int) (asked : string) (event : World -> World) (system : World) : string * World =
        let answered (after : string) (answer : SelectAnswer) : string =
            match answer with
            | SelectAnswer.Reported _ ->
                let count, sets = reportOf fd answer
                $"rv=%d{count} - %s{sets} after %s{after}"
            // The sets of a call that failed stay as they were.
            | SelectAnswer.Failed error -> $"rv=-1 %O{error} %s{asked} after %s{after}"

        match selectOne sleeper fd asked (Some timeout) system with
        | Ok (SelectOutcome.Answered answer, system) -> answered "less than 100 ms" answer, event system
        | Ok (SelectOutcome.WouldBlock condition, asleep) ->
            sound asleep
            WakeCondition.deadlines condition |> shouldEqual (Lone.deadlines asleep)
            let after = event asleep
            sound after
            let after = wake after

            if isWoken sleeper after then
                match finish after with
                | SelectOutcome.Answered answer, after ->
                    sound after
                    answered "the event" answer, after
                | other, _ -> failwith $"%A{other}"
            else

            match Lone.deadlines after with
            | [ deadline ] ->
                let elapsed =
                    after
                    |> UnixSystem.advanceClock (deadline - UnixSystem.nanosecondsSinceBoot after)
                    |> wake

                match finish elapsed with
                | SelectOutcome.Answered answer, after -> answered "the timeout" answer, after
                | other, _ -> failwith $"%A{other}"
            | other -> failwith $"deadlines %A{other}"
        | other -> failwith $"%A{other}"

    [<Test>]
    let ``a sleeping select wakes for what the probe's did`` () : unit =
        let mutable replayed = 0

        for row in rows "W" do
            match row with
            | [ what ; seen ] when what.Contains ", asked " ->
                let split = what.LastIndexOf (", asked ", StringComparison.Ordinal)
                let event = what.Substring (0, split)
                let asked = what.Substring (split + 8)
                let system = KeventWorld.darwin

                let onPair (act : int -> int -> World -> World) =
                    let c, a, system = pair system
                    // Asleep for writing only if full.
                    let system = if asked = "w" then fill c system else system
                    Some (c, act c a, system)

                let full = Regex.Match (event, @"^tcp full: the peer reads (\d+)$")

                let arranged : (int * (World -> World) * World) option =
                    match event with
                    | "a connection reaches a listener" ->
                        let listener, system = KeventWorld.listenerAt port system
                        Some (listener, (fun system -> snd (KeventWorld.client port system)), system)
                    | "tcp: a byte arrives" when asked = "w" ->
                        // The first thing its peer sent, a FIN included, made room
                        // in the probe's full socket, though the peer had read
                        // nothing: but only once. A full connection here is one
                        // refilled since, whose rows are below.
                        None
                    | "tcp refilled: a byte arrives" -> onPair (fun _ a -> write a 1)
                    | "tcp refilled: the peer shuts down writing" -> onPair (fun _ a -> shutdown a 1)
                    | "tcp: a byte arrives" -> onPair (fun _ a -> write a 1)
                    | "tcp: the peer shuts down writing" when asked = "w" -> None
                    | "tcp: the peer shuts down writing" -> onPair (fun _ a -> shutdown a 1)
                    | "tcp: the peer resets" -> onPair (fun _ a -> reset a)
                    | "tcp: own read side is shut down" -> onPair (fun c _ -> shutdown c 0)
                    | "tcp: own write side is shut down" -> onPair (fun c _ -> shutdown c 1)
                    | "tcp: the peer reads everything"
                    | "tcp: the peer reads nothing, there being none" -> onPair (fun _ a -> drain a Int32.MaxValue)
                    | "tcp: an out-of-band byte arrives" -> None
                    | "pipe read end: a byte arrives" ->
                        let (r, w), system = pipe system
                        Some (r, write w 1, system)
                    | "pipe read end: the writer closes" ->
                        let (r, w), system = pipe system
                        Some (r, KeventWorld.close w, system)
                    | "pipe write end, full: the reader empties it" ->
                        let (r, w), system = pipe system
                        Some (w, drain r Int32.MaxValue, fill w system)
                    | "pipe write end, full: the reader closes" ->
                        let (r, w), system = pipe system
                        Some (w, KeventWorld.close r, fill w system)
                    | "udp: a datagram arrives" ->
                        let receiver, sender, system = udpPair system
                        Some (receiver, sendDatagram sender 1, system)
                    | "udp: an error arrives" ->
                        let receiver, sender, system = udpPair system
                        Some (sender, sendDatagram sender 1, KeventWorld.close receiver system)
                    // How much a peer must read to make room follows the buffers'
                    // sizes, which the host's grew and this machine's do not. The
                    // probe saw the same of kqueue's write filter, which says when
                    // a select finds room here (section S).
                    | _ when full.Success -> None
                    | other -> failwith $"no event %s{other}"

                match arranged with
                | None -> ()
                | Some (fd, act, system) ->
                    replayed <- replayed + 1
                    let got, _ = across fd asked act system

                    if got <> seen then
                        failwith $"%s{what}: measured %s{seen}, got %s{got}"
            | _ -> ()

        replayed |> shouldEqual 36

    [<Test>]
    let ``a select that changes nothing hands back the system it was given`` () : unit =
        let (r, w), system = pipe KeventWorld.darwin

        for fd, asked in [ w, "w" ; r, "r" ; 20, "r" ] do
            match selectOne sleeper fd asked (Some (0L, 0)) system with
            | Ok (SelectOutcome.Answered _, after) -> obj.ReferenceEquals (after, system) |> shouldEqual true
            | other -> failwith $"%A{other}"

    [<Test>]
    let ``a select allocates about as much however many descriptors are open`` () : unit =
        let bytes (pipes : int) : int64 =
            let (r, _), system = pipe KeventWorld.darwin

            let system =
                (system, [ 1..pipes ]) ||> List.fold (fun system _ -> snd (pipe system))

            let once () : int64 =
                let before = GC.GetAllocatedBytesForCurrentThread ()

                match selectOne sleeper r "r" (Some (0L, 0)) system with
                | Ok (SelectOutcome.Answered _, _) -> GC.GetAllocatedBytesForCurrentThread () - before
                | other -> failwith $"%A{other}"

            List.init 10 (fun _ -> once ()) |> List.min

        let few = bytes 1
        let many = bytes 100

        if many > few + few / 4L then
            failwith $"%d{few} bytes with a few descriptors open, %d{many} with two hundred"

    [<Test>]
    let ``a select whose byte is taken again before it runs sleeps on to the same deadline`` () : unit =
        let (r, w), system = pipe KeventWorld.darwin

        let asleep =
            match selectOne sleeper r "r" (Some timeout) system with
            | Ok (SelectOutcome.WouldBlock _, asleep) -> asleep
            | other -> failwith $"%A{other}"

        let deadlines = Lone.deadlines asleep
        let woken = asleep |> UnixSystem.advanceClock 1_000_000L |> write w 1 |> wake
        isWoken sleeper woken |> shouldEqual true

        match woken |> drain r 1 |> finish with
        | SelectOutcome.WouldBlock _, again ->
            sound again
            isWoken sleeper again |> shouldEqual false
            Lone.deadlines again |> shouldEqual deadlines

            match again |> write w 1 |> wake |> finish with
            | SelectOutcome.Answered answer, _ -> reportOf r answer |> shouldEqual (1, "r")
            | other, _ -> failwith $"%A{other}"
        | other, _ -> failwith $"%A{other}"

    /// A select of an empty pipe's read end, asleep with a timeout and woken by a
    /// byte that has been read again; and the pipe's write end.
    let private emptiedAgain () : int * World =
        let (r, w), system = pipe KeventWorld.darwin

        match selectOne sleeper r "r" (Some timeout) system with
        | Ok (SelectOutcome.WouldBlock _, asleep) -> w, asleep |> write w 1 |> wake |> drain r 1
        | other -> failwith $"%A{other}"

    [<Test>]
    let ``a select whose byte is taken, and whose deadline passes, before it runs answers 0`` () : unit =
        let _, system = emptiedAgain ()

        for past in [ 0L ; 1L ; 1_000_000_000L ] do
            match system |> UnixSystem.advanceClock (600_000_000L + past) |> finish with
            | SelectOutcome.Answered (SelectAnswer.Reported (0, sets)), after ->
                sound after
                SelectCall.descriptorsIn sets.ReadSet |> shouldEqual []
                sets.ReadSet.Length |> shouldEqual 4
            | other, _ -> failwith $"%A{other}"

    let private usr1 (system : World) : int32 =
        Signal.toRawSignoUnder (SimulatedUnixPlatform.signalNumbering (UnixSystem.platform system)) Signal.SIGUSR1

    let private disposed (disposition : SignalDisposition<string>) (system : World) : World =
        match UnixSignal.sigaction (Callers.leader system) (usr1 system) (Some disposition) system with
        | SigactionAnswer.Completed _, system -> system
        | SigactionAnswer.Failed error, _ -> failwith $"sigaction: %O{error}"

    [<Test>]
    let ``a select woken by a signal that is then ignored is refused, ready or not`` () : unit =
        let (r, w), system = pipe KeventWorld.darwin

        let asleep =
            match
                system
                |> disposed (SignalDisposition.Catch (SignalCatch.ofHandler "h1"))
                |> selectOne sleeper r "r" None
            with
            | Ok (SelectOutcome.WouldBlock _, asleep) -> asleep
            | other -> failwith $"%A{other}"

        let woken =
            match UnixSignal.tryPthreadKill (Callers.leader asleep) sleeper (usr1 asleep) asleep with
            | Ok (ProcessFate.Continues (KillAnswer.Completed _, system)) -> wake system
            | other -> failwith $"%A{other}"

        match finish (write w 1 woken) with
        | SelectOutcome.Interrupted, _ -> ()
        | other, _ -> failwith $"caught: %A{other}"

        let ignored = disposed SignalDisposition.Ignore woken

        for system in [ ignored ; write w 1 ignored ] do
            match UnixSelect.tryFinishSelect (Callers.thread sleeper system) system with
            | Error (SelectRefusal.Interruption SyscallInterruptionRefusal.WakingSignalGone) -> ()
            | other -> failwith $"ignored: %A{other}"

    [<Test>]
    let ``a select copies its sets only where they lie within the table, as far as is known`` () : unit =
        // Section K: a real call that slept writes back whole words, but none past
        // the table's end.
        rows "K"
        |> List.map List.last
        |> shouldEqual
            [
                "rv=1, the first 1 words written, 0 later ones"
                "rv=1, the first 1 words written, 0 later ones"
                "rv=1, the first 1 words written, 0 later ones"
            ]

        let (r, _), system = pipe KeventWorld.darwin

        let select (nfds : int) (set : int list option) =
            SelectCall.trySelectOf (Callers.thread sleeper system) nfds set None None None system
            |> Result.map fst

        for nfds in [ r + 1 ; 25 ; 32 ] do
            match select nfds (Some [ r ]) with
            | Ok (SelectOutcome.WouldBlock _) -> ()
            | other -> failwith $"%d{nfds}: %A{other}"

        for nfds in [ 33 ; 64 ; 1024 ] do
            select nfds (Some [ r ])
            |> shouldEqual (Error (SelectRefusal.CopyPerhapsBeyondTable nfds))

        // With no set there is nothing to copy, nor to look at.
        for nfds in [ 0 ; 33 ; 1024 ; Int32.MaxValue ] do
            match select nfds None with
            | Ok (SelectOutcome.WouldBlock _) -> ()
            | other -> failwith $"%d{nfds}: %A{other}"

    [<Test>]
    let ``a deadline past the end of the clock is refused`` () : unit =
        let system = KeventWorld.darwin
        let late = Int64.MaxValue - 10_000L

        let system =
            UnixSystem.advanceClock (late - UnixSystem.nanosecondsSinceBoot system) system

        let select (microseconds : int) =
            SelectCall.trySelect (Callers.thread sleeper system) [] [] [] (Some (0L, microseconds)) system
            |> Result.map fst

        match select 10 with
        | Ok (SelectOutcome.WouldBlock _) -> ()
        | other -> failwith $"%A{other}"

        select 11
        |> shouldEqual (Error (SelectRefusal.DeadlineBeyondClock (late, 11_000L)))

    [<Test>]
    let ``a select woken by its deadline beside a byte is refused`` () : unit =
        let (r, w), system = pipe KeventWorld.darwin

        match selectOne sleeper r "r" (Some timeout) system with
        | Ok (SelectOutcome.WouldBlock _, asleep) ->
            let woken = asleep |> UnixSystem.advanceClock 600_000_000L |> write w 1 |> wake

            match UnixSelect.tryFinishSelect (Callers.thread sleeper woken) woken with
            | Error (SelectRefusal.Interruption SyscallInterruptionRefusal.DeadlineBesideWake) -> ()
            | other -> failwith $"%A{other}"
        | other -> failwith $"%A{other}"

    // ------------------------------------------------------------------
    // Closes
    // ------------------------------------------------------------------

    /// A descriptor of the probe's kind `kind`, blocking.
    let private kindOf (kind : string) (system : World) : int * World =
        let fd, system =
            match kind with
            | "pipe read end" -> pipe system |> fun ((r, _), system) -> r, system
            | "tcp" -> pair system |> fun (_, a, system) -> a, system
            | "tcp listener" -> KeventWorld.listenerAt port system
            | "udp" -> udpPair system |> fun (receiver, _, system) -> receiver, system
            | other -> failwith $"no kind %s{other}"

        fd, nonBlocking fd false system

    /// `other`'s blocking accept or receive on `fd`, asleep.
    let private taking (kind : string) (fd : int) (system : World) : string option * World =
        let caller = Callers.thread other system

        if kind = "tcp listener" then
            match UnixConnection.tryAccept caller fd (UserBuffer.Unmapped 0UL) None 0 system with
            | Ok (AcceptOutcome.WouldBlock _, system) -> None, system
            | Ok (AcceptOutcome.Failed error, system) -> Some $"-1 %O{error}", system
            | other -> failwith $"accept: %A{other}"
        else
            match UnixReadWrite.tryRead caller fd (UserBuffer.Mapped ()) 1UL system with
            | Ok (ReadOutcome.WouldBlock _, system) -> None, system
            | Ok (ReadOutcome.Answered (ReadAnswer.Failed error), system) -> Some $"-1 %O{error}", system
            | other -> failwith $"read: %A{other}"

    let private taken (kind : string) (system : World) : string =
        let caller = Callers.thread other system

        if kind = "tcp listener" then
            match UnixConnection.tryFinishAccept caller system with
            | Ok (AcceptOutcome.Failed error, _) -> $"-1 %O{error}"
            | other -> failwith $"accept: %A{other}"
        else
            match UnixReadWrite.tryFinishRead caller system with
            | Ok (ReadOutcome.Answered (ReadAnswer.Failed error), _) -> $"-1 %O{error}"
            | other -> failwith $"read: %A{other}"

    [<Test>]
    let ``a close under a sleeping select does what the probe's did`` () : unit =
        let mutable replayed = 0

        let all = rows "C"

        for index, row in List.indexed all do
            match row with
            | [ what ; seen ] ->
                let m =
                    Regex.Match (
                        what,
                        @"^(pipe read end|tcp|tcp listener|udp), (closed|its dup closed|dup2 over it)(, then a blocking (?:receive|accept) through the dup)?$"
                    )

                let elsewhere =
                    Regex.Match (
                        what,
                        @"^(tcp|tcp listener|udp), closed under a sleeping (?:receive|accept), and a select through its dup, asked (\w)$"
                    )

                let drained =
                    Regex.Match (what, @"^(tcp|tcp listener|udp), then a select of the drained socket$")

                if m.Success then
                    replayed <- replayed + 1
                    let kind = m.Groups.[1].Value
                    let fd, system = kindOf kind KeventWorld.darwin
                    let copy, system = KeventWorld.dup fd system

                    let act (system : World) : World =
                        match m.Groups.[2].Value with
                        | "closed" -> KeventWorld.close fd system
                        | "its dup closed" -> KeventWorld.close copy system
                        | _ ->
                            let file, system = opened FileAccessMode.ReadWrite "/over" system

                            match UnixDescriptor.tryDup2 (Callers.leader system) file fd system with
                            | Ok (DescriptorAnswer.Returned _, system) -> system
                            | other -> failwith $"dup2: %A{other}"

                    let answer, after = across fd "r" act system

                    if m.Groups.[3].Success then
                        if kind = "tcp listener" then
                            // The library refuses an accept that would sleep on a
                            // drained listener, which is how it is known to be one.
                            match
                                UnixConnection.tryAccept
                                    (Callers.thread other after)
                                    copy
                                    (UserBuffer.Unmapped 0UL)
                                    None
                                    0
                                    after
                            with
                            | Error (AcceptRefusal.DarwinDrainedListener _) ->
                                seen |> shouldEqual "rv=-1 ECONNABORTED after 100 ms"
                            | answer -> failwith $"%s{what}: %A{answer}"
                        else

                        let got =
                            match taking kind copy after with
                            | Some answer, _ -> $"rv=%s{answer} at once"
                            | None, _ -> "asleep"

                        if got <> seen then
                            failwith $"%s{what}: measured %s{seen}, got %s{got}"
                    else
                        $"%s{answer}; the close answered 0 in no time" |> shouldEqual seen
                elif elsewhere.Success then
                    replayed <- replayed + 1
                    let kind = elsewhere.Groups.[1].Value
                    let asked = elsewhere.Groups.[2].Value
                    let fd, system = kindOf kind KeventWorld.darwin
                    let copy, system = KeventWorld.dup fd system
                    let asleep, system = taking kind fd system
                    asleep |> shouldEqual None

                    let mutable otherAnswer = ""

                    let act (system : World) : World =
                        let system = KeventWorld.close fd system
                        otherAnswer <- taken kind (wake system)
                        system

                    let answer, after = across copy asked act system

                    $"%s{answer}; the other call answered %s{otherAnswer}" |> shouldEqual seen

                    // The row that follows is of this socket.
                    let next =
                        match List.tryItem (index + 1) all with
                        | Some [ then' ; seen ] when then' = $"%s{kind}, then a select of the drained socket" -> seen
                        | other -> failwith $"after %s{what} comes %A{other}"

                    // The other call has yet to be finished; it changes nothing.
                    match selectOne 4 copy "rwe" (Some (0L, 0)) after with
                    | Ok (SelectOutcome.Answered answer, _) ->
                        let count, sets = reportOf copy answer
                        $"rv=%d{count} - %s{sets}" |> shouldEqual next
                    | other -> failwith $"%A{other}"
                elif what.StartsWith ("tcp unconnected, closed, then a ", StringComparison.Ordinal) then
                    replayed <- replayed + 1
                    let _, system = KeventWorld.listenerAt port KeventWorld.darwin
                    let blocking = not (what.Contains "non-blocking")
                    let fd, system = KeventWorld.stream (not blocking) system
                    let copy, system = KeventWorld.dup fd system
                    let answer, after = across fd "r" (KeventWorld.close fd) system
                    answer |> shouldEqual "rv=-1 EBADF r after the event"

                    seen.StartsWith ("the select rv=-1 EBADF; ", StringComparison.Ordinal)
                    |> shouldEqual true

                    // The library refuses the connect, blocking or not.
                    match
                        CopyIn.connectAs
                            (Callers.leader after)
                            copy
                            (UserBuffer.Mapped ())
                            16u
                            (CopyIn.inet (UnixSystem.platform after) (KeventWorld.loopback port))
                            after
                    with
                    | Error (ConnectRefusal.DarwinDrainedSocket _) -> ()
                    | other -> failwith $"%s{what}: %A{other}"
                elif what.EndsWith (", accepted, then a blocking receive", StringComparison.Ordinal) then
                    replayed <- replayed + 1
                    let byAccept = what.Contains "under an accept"
                    let listens = not (what.Contains "before it listened")

                    let fd, system =
                        if listens then
                            KeventWorld.listenerAt port KeventWorld.darwin
                        else
                            KeventWorld.stream false KeventWorld.darwin

                    let system =
                        UnixDescriptor.setNonBlocking (Callers.leader system) fd false system |> snd

                    let copy, system = KeventWorld.dup fd system

                    let asleep =
                        if byAccept then
                            match taking "tcp listener" fd system with
                            | None, asleep -> asleep
                            | other, _ -> failwith $"%A{other}"
                        else
                            // A listener is never ready for writing.
                            match selectOne sleeper fd (if listens then "w" else "r") None system with
                            | Ok (SelectOutcome.WouldBlock _, asleep) -> asleep
                            | other -> failwith $"%A{other}"

                    let connects (system : World) : World = KeventWorld.client port system |> snd

                    let drained =
                        if what.Contains "queued before" then
                            asleep |> connects |> KeventWorld.close fd
                        elif listens then
                            asleep |> KeventWorld.close fd |> connects
                        else
                            asleep
                            |> KeventWorld.close fd
                            |> KeventWorld.bind copy port
                            |> KeventWorld.listen copy
                            |> connects

                    let accepted, system = KeventWorld.accept copy drained

                    let system =
                        UnixDescriptor.setNonBlocking (Callers.leader system) accepted false system
                        |> snd

                    // Thread 4 has made no call. The probe's receive gave up after a
                    // while, where one here sleeps.
                    match
                        UnixReadWrite.tryRead (Callers.thread 4 system) accepted (UserBuffer.Mapped ()) 1UL system
                    with
                    | Ok (ReadOutcome.WouldBlock _, _) -> seen |> shouldEqual "rv=-1 EAGAIN"
                    | Ok (ReadOutcome.Answered (ReadAnswer.Failed error), _) -> seen |> shouldEqual $"rv=-1 %O{error}"
                    | other -> failwith $"%s{what}: %A{other}"
                elif not drained.Success then
                    failwith $"unread row %s{what}"
            | other -> failwith $"unread row %A{other}"

        replayed |> shouldEqual 33

    [<Test>]
    let ``a close under a select that something has woken is refused`` () : unit =
        let (r, w), system = pipe KeventWorld.darwin

        match selectOne sleeper r "r" None system with
        | Ok (SelectOutcome.WouldBlock _, asleep) ->
            for system in [ write w 1 asleep ; wake (write w 1 asleep) ] do
                match UnixDescriptor.tryClose (Callers.leader system) r system with
                | Error (CloseRefusal.DarwinWokenTransfer (_, thread)) -> thread |> shouldEqual sleeper
                | other -> failwith $"%A{other}"
        | other -> failwith $"%A{other}"

    /// A signal that woke a receive, and has gone by the time a close drains the
    /// receive's socket: which of the two a real one answers is unmeasured.
    [<Test>]
    let ``a close that would drain a socket under a receive whose waking signal has gone is refused`` () : unit =
        for kind in [ "udp" ; "tcp" ] do
            let fd, system =
                match kind with
                | "udp" ->
                    let receiver, _, system = udpPair KeventWorld.darwin
                    receiver, system
                | _ ->
                    let c, _, system = pair KeventWorld.darwin
                    c, UnixDescriptor.setNonBlocking (Callers.leader system) c false system |> snd

            let copy, system = KeventWorld.dup fd system

            let disposed (disposition : SignalDisposition<string>) (system : World) : World =
                system
                |> Lone.mapProc (fun proc ->
                    { proc with
                        Signals =
                            SignalState.setDisposition
                                (Kernel.signalNumbering system)
                                Signal.SIGUSR1
                                disposition
                                proc.Signals
                    }
                )

            let system =
                match
                    system
                    |> disposed (SignalDisposition.Catch (SignalCatch.ofHandler "h"))
                    |> taking kind copy
                with
                | None, system -> system
                | answer, _ -> failwith $"%A{answer}"

            let asleep =
                match selectOne sleeper fd "e" None system with
                | Ok (SelectOutcome.WouldBlock _, asleep) -> asleep
                | answer -> failwith $"%A{answer}"

            let usr1 = Signal.toRawSignoUnder (Kernel.signalNumbering asleep) Signal.SIGUSR1

            let woken =
                match UnixSignal.pthreadKill (Callers.leader asleep) other usr1 asleep with
                | ProcessFate.Continues (KillAnswer.Completed _, system) -> wake system
                | answer -> failwith $"%A{answer}"

            isWoken other woken |> shouldEqual true

            for system in [ woken ; disposed SignalDisposition.Ignore woken ] do
                match UnixDescriptor.tryClose (Callers.leader system) fd system with
                | Error (CloseRefusal.DarwinWokenTransfer (_, thread)) -> thread |> shouldEqual other
                | answer -> failwith $"%s{kind}: %A{Result.map fst answer}"

    [<Test>]
    let ``a select holds what it watches, through a close of another descriptor onto it, until it returns`` () : unit =
        // One the process's last descriptor onto the pipe's read end leaves: the
        // select ends, and the pipe's writer has no reader once it has.
        let (r, w), system = pipe KeventWorld.darwin
        let id = KeventWorld.idOf r system

        match selectOne sleeper r "r" None system with
        | Ok (SelectOutcome.WouldBlock _, asleep) ->
            OpenFileTable.holdCount id (UnixSystem.openFiles asleep) |> shouldEqual (Some 1)
            let closed = asleep |> KeventWorld.close r |> wake

            match finish closed with
            | SelectOutcome.Answered (SelectAnswer.Failed UnixError.EBADF), after ->
                sound after
                OpenFileTable.tryFind id (UnixSystem.openFiles after) |> shouldEqual None

                match selectOne sleeper w "w" (Some (0L, 0)) after with
                | Ok (SelectOutcome.Answered answer, _) -> reportOf w answer |> shouldEqual (1, "w")
                | other -> failwith $"%A{other}"
            | other, _ -> failwith $"%A{other}"
        | other -> failwith $"%A{other}"
