namespace WoofWare.PosixKernel.Test

open System.Collections.Immutable
open FsUnitTyped
open NUnit.Framework
open WoofWare.PosixKernel

/// What a `close(2)` does to the calls parked on what it closes, as one table:
/// for each row, whether the close is served or which refusal it answers, what
/// each sleeping call comes to, how many calls still hold the description the
/// closed descriptor named, and which signals the close left pending.
///
/// Each row is a history driven through the library's syscalls: the object,
/// the sleepers (each a thread of its own, through the descriptor closed or a
/// `dup` of it), what happened before the close, the close, and what happens
/// after it. Its expectations are literals, taken from the probe recording it
/// cites, or, where the row expects a refusal, from the reason the refusal
/// gives for the kernel's answer being unmeasured or unmodelled. No expectation
/// is computed by the library.
///
/// Recordings cited, all under `docs/plans/`:
/// - `2026-10-07-tcp-byte-transfer/tcp-close-drain.{darwin-27.0,linux-6.18.5-aarch64}.txt`
/// - `2026-08-23-posix-kernel-extraction/close-ends-call.{darwin-27.0,linux-6.18.5-aarch64}.txt`
/// - `2026-08-23-posix-kernel-extraction/kqueue-kevent.darwin-27.0.txt`
/// - `2026-10-18-udp-data-path/udp-sleepers.{darwin-27.0,linux-6.18.5-aarch64}.txt`
/// - `2026-08-23-posix-kernel-extraction/poll-timeout.c`,
///   `open-file-references.c` and `pipe-blocking.c`, whose results are
///   recorded in their headers
/// - `2026-10-07-tcp-byte-transfer/tcp-blocking.linux-6.18.5-aarch64.txt`
///
/// `poll-timeout.c` polled a UDP socket, whose Darwin poll this library does
/// not model; in the Darwin rows a listener, asked for `POLLIN` with nothing
/// queued, stands in for it, and a connect for the datagram sent to it.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestCloseDecisionTable =

    type private World = UnixSystem<int, string, unit>

    /// What the row closes a descriptor onto.
    [<RequireQualifiedAccess>]
    type private Object =
        /// An empty pipe, closed at its read end.
        | PipeReadEnd
        /// A full pipe, closed at its write end.
        | PipeWriteEnd
        /// A connected loopback TCP pair, closed at the connecting end, whose
        /// buffers towards the peer are full when `full`.
        | Connection of full : bool
        /// A loopback TCP listener.
        | Listener
        /// A UDP socket bound on loopback.
        | Datagram
        /// A kqueue.
        | Kqueue
        /// A file that another open file description, the leader's, holds
        /// `LOCK_EX` on, closed at a second description of it.
        | LockedFile

    /// A sleeper's call, made blocking.
    [<RequireQualifiedAccess>]
    type private Call =
        /// `read` of 16 bytes.
        | Read
        /// `write` of 1000 bytes.
        | Write
        /// `accept`.
        | Accept
        /// `recv` of 16 bytes.
        | Recv
        /// `kevent` with an empty changelist and no timeout.
        | Kevent
        /// `poll` of the descriptor for `POLLIN`, for 300 ms.
        | Poll
        /// `flock(LOCK_EX)`.
        | Flock

    /// The descriptor a sleeper's call is made through.
    [<RequireQualifiedAccess>]
    type private Via =
        /// The descriptor the row closes.
        | Closed
        /// A `dup` of it, which stays open.
        | Dup

    [<RequireQualifiedAccess>]
    type private Event =
        /// Something for a reader: 3 bytes written into the pipe or by the
        /// peer, a 3-byte datagram, or a connect to the listener's port.
        | Fill
        /// Room for a writer: what the pipe or the peer holds, read until
        /// nothing is left.
        | Room
        /// The pipe's other end closed.
        | CloseOther
        /// The call, through the `dup`, by a thread of its own.
        | Later of Call
        /// The clock moved to the deadline of the row's polls: 300 ms after
        /// they were made.
        | Deadline
        /// A new listener, which takes the number the close freed, connected
        /// to.
        | Replace
        /// The holder's `flock(LOCK_UN)` of the file.
        | Release

    /// A sleeper's call, as seen once every woken call has been finished.
    [<RequireQualifiedAccess>]
    type private Seen =
        | Asleep
        /// A read or receive returned this many bytes (0 is end of file).
        | Read of count : int
        | Wrote of count : int64
        | Failed of UnixError
        | Accepted
        /// A `poll` or `kevent` returned this count.
        | Events of count : int
        | Granted

    /// The refusal a close answers, by its case.
    [<RequireQualifiedAccess>]
    type private Refused =
        | DarwinWokenTransfer
        | DarwinFlockedDescriptorWithWaiter
        | DarwinEndedWriteSignalTerminating
        | PolledDescriptor
        | LingeringCloseDeferredToCall

    /// `SIGPIPE`'s disposition through a row.
    [<RequireQualifiedAccess>]
    type private SigPipe =
        | Ignored
        | Default
        /// Caught, and blocked by every thread, so that one raised stays
        /// pending for the process.
        | CaughtAndBlocked

    /// The description the closed descriptor named, after the close.
    [<RequireQualifiedAccess>]
    type private Held =
        | Gone
        /// Still open, held by this many calls.
        | HeldBy of calls : int

    type private Served =
        {
            /// Each sleeper, in order, once the calls the close woke are
            /// finished.
            Sleepers : Seen list
            /// Right after the close, before any call is finished.
            Description : Held
            /// The signals pending for the process as a whole (none for one
            /// thread) right after the close.
            Pending : Signal list
            /// Later events, and every sleeper after each, `Later` ones added
            /// in order after the row's own.
            Then : (Event * Seen list) list
            /// The filters thread 1's sleeping Darwin poll still has registered
            /// right after the close, where the row has such a poll.
            PollRegistered : (int * KqueueFilter) list option
        }

    [<RequireQualifiedAccess>]
    type private Outcome =
        /// The close is refused, naming the thread.
        | Refused of Refused * thread : int
        | Served of Served

    type private Row =
        {
            Name : string
            /// The recording that measured what the row expects.
            Measured : string
            Platform : SimulatedUnixPlatform
            Object : Object
            /// Whether a `dup` of the descriptor closed is made, and kept.
            KeepDup : bool
            /// Whether `SO_LINGER` is on, with a time of 0, on the socket.
            Linger : bool
            /// `SIGPIPE`'s disposition through the row.
            SigPipe : SigPipe
            /// Sleeper `i` is thread `i + 1`.
            Sleepers : (Call * Via) list
            /// What happens between the sleepers falling asleep and the close.
            Before : Event list
            /// The threads `Before` woke.
            WokenBefore : int list
            Outcome : Outcome
        }

    let private darwin : SimulatedUnixPlatform = SimulatedUnixPlatform.macOsArm64
    let private linux : SimulatedUnixPlatform = SimulatedUnixPlatform.linuxArm64

    let private row
        (name : string)
        (measured : string)
        (platform : SimulatedUnixPlatform)
        (object : Object)
        (sleepers : (Call * Via) list)
        (outcome : Outcome)
        : Row
        =
        {
            Name = name
            Measured = measured
            Platform = platform
            Object = object
            KeepDup = sleepers |> List.exists (fun (_, via) -> via = Via.Dup)
            Linger = false
            SigPipe = SigPipe.Ignored
            Sleepers = sleepers
            Before = []
            WokenBefore = []
            Outcome = outcome
        }

    let private served (sleepers : Seen list) (description : Held) : Outcome =
        Outcome.Served
            {
                Sleepers = sleepers
                Description = description
                Pending = []
                Then = []
                PollRegistered = None
            }

    let private pollRegistered (registered : (int * KqueueFilter) list) (outcome : Outcome) : Outcome =
        match outcome with
        | Outcome.Served served ->
            Outcome.Served
                { served with
                    PollRegistered = Some registered
                }
        | Outcome.Refused _ -> failwith "a refused close changes no registration"

    let private thenAlso (events : (Event * Seen list) list) (outcome : Outcome) : Outcome =
        match outcome with
        | Outcome.Served served ->
            Outcome.Served
                { served with
                    Then = events
                }
        | Outcome.Refused _ -> failwith "a refused close has nothing after it"

    /// `r` with the events `events` before the close, which wake `woken`.
    let private before (events : Event list) (woken : int list) (r : Row) : Row =
        { r with
            Before = events
            WokenBefore = woken
        }

    /// `r` with a `dup` of the descriptor closed kept, through which no call
    /// sleeps.
    let private keepingDup (r : Row) : Row =
        { r with
            KeepDup = true
        }

    /// `r` with `SO_LINGER` on.
    let private underLinger (r : Row) : Row =
        { r with
            Linger = true
        }

    let private withSigPipe (sigpipe : SigPipe) (r : Row) : Row =
        { r with
            SigPipe = sigpipe
        }

    let private rows : Row list =
        [
            // ---- Darwin ------------------------------------------------------
            row
                "Darwin socket, only a dup has a sleeping read: closing the original drains nothing"
                "tcp-close-drain.darwin-27.0.txt T1"
                darwin
                (Object.Connection false)
                [ Call.Read, Via.Dup ]
                (served [ Seen.Asleep ] (Held.HeldBy 1)
                 |> thenAlso [ Event.Fill, [ Seen.Read 3 ] ])
            row
                "Darwin socket, only a dup has a sleeping write: closing the original drains nothing"
                "tcp-close-drain.darwin-27.0.txt T13"
                darwin
                (Object.Connection true)
                [ Call.Write, Via.Dup ]
                (served [ Seen.Asleep ] (Held.HeldBy 1)
                 |> thenAlso [ Event.Room, [ Seen.Wrote 1000L ] ])
            row
                "Darwin socket, original and dup both have sleeping reads: the close drains, ending both, and a later read too"
                "tcp-close-drain.darwin-27.0.txt T3 and T7"
                darwin
                (Object.Connection false)
                [ Call.Read, Via.Closed ; Call.Read, Via.Dup ]
                (served [ Seen.Failed UnixError.EBADF ; Seen.Failed UnixError.EBADF ] (Held.HeldBy 0)
                 |> thenAlso
                     [
                         Event.Later Call.Read,
                         [
                             Seen.Failed UnixError.EBADF
                             Seen.Failed UnixError.EBADF
                             Seen.Failed UnixError.EBADF
                         ]
                     ])
            row
                "Darwin socket, original and dup both have sleeping writes: the close drains, ending both"
                "tcp-close-drain.darwin-27.0.txt T14"
                darwin
                (Object.Connection true)
                [ Call.Write, Via.Closed ; Call.Write, Via.Dup ]
                (served [ Seen.Failed UnixError.EBADF ; Seen.Failed UnixError.EBADF ] (Held.HeldBy 0))
            (row
                "Darwin socket, the original's read woken by bytes and awaiting its finish: refused"
                "unmeasured: which of the close's EBADF (tcp-close-drain.darwin-27.0.txt T3) and the bytes a woken read answers"
                darwin
                (Object.Connection false)
                [ Call.Read, Via.Closed ]
                (Outcome.Refused (Refused.DarwinWokenTransfer, 1)))
            |> before [ Event.Fill ] [ 1 ]
            row
                "Darwin pipe with a dup, readers through both: the close ends the read entered through the number closed"
                "tcp-close-drain.darwin-27.0.txt P1; close-ends-call.darwin-27.0.txt P6"
                darwin
                Object.PipeReadEnd
                [ Call.Read, Via.Closed ; Call.Read, Via.Dup ]
                (served [ Seen.Read 0 ; Seen.Asleep ] (Held.HeldBy 1)
                 |> thenAlso [ Event.Fill, [ Seen.Read 0 ; Seen.Read 3 ] ])
            (row
                "Darwin pipe with a dup, writers through both: the close ends the write entered through the number closed, raising SIGPIPE"
                "tcp-close-drain.darwin-27.0.txt P3 (sigpipe 1); close-ends-call.darwin-27.0.txt P7"
                darwin
                Object.PipeWriteEnd
                [ Call.Write, Via.Closed ; Call.Write, Via.Dup ]
                (Outcome.Served
                    {
                        Sleepers = [ Seen.Failed UnixError.EPIPE ; Seen.Asleep ]
                        Description = Held.HeldBy 1
                        Pending = [ Signal.SIGPIPE ]
                        Then = [ Event.Room, [ Seen.Failed UnixError.EPIPE ; Seen.Wrote 1000L ] ]
                        PollRegistered = None
                    }))
            |> withSigPipe SigPipe.CaughtAndBlocked
            (row
                "Darwin pipe, the write the close would end raising a SIGPIPE that would end the process: refused"
                "close-ends-call.darwin-27.0.txt P3 (SIGPIPE raised by the ended write)"
                darwin
                Object.PipeWriteEnd
                [ Call.Write, Via.Closed ]
                (Outcome.Refused (Refused.DarwinEndedWriteSignalTerminating, 1)))
            |> withSigPipe SigPipe.Default
            (row
                "Darwin pipe, the original's read woken by bytes and awaiting its finish: refused"
                "unmeasured: which of the close's end of file (close-ends-call.darwin-27.0.txt P1) and the bytes a woken read answers"
                darwin
                Object.PipeReadEnd
                [ Call.Read, Via.Closed ]
                (Outcome.Refused (Refused.DarwinWokenTransfer, 1)))
            |> before [ Event.Fill ] [ 1 ]
            (row
                "Darwin pipe, the original's read woken by the writer's close and awaiting its finish: served, both answering end of file"
                "close-ends-call.darwin-27.0.txt P1 (the close's end of file, as the last writer's close gives)"
                darwin
                Object.PipeReadEnd
                [ Call.Read, Via.Closed ]
                (served [ Seen.Read 0 ] Held.Gone))
            |> before [ Event.CloseOther ] [ 1 ]
            (row
                "Darwin pipe, the original's write woken by room and awaiting its finish: refused"
                "unmeasured: which of the close's EPIPE (close-ends-call.darwin-27.0.txt P2) and the bytes a woken write moves"
                darwin
                Object.PipeWriteEnd
                [ Call.Write, Via.Closed ]
                (Outcome.Refused (Refused.DarwinWokenTransfer, 1)))
            |> before [ Event.Room ] [ 1 ]
            (row
                "Darwin pipe, the original's write woken by the reader's close and awaiting its finish: served, both answering EPIPE"
                "close-ends-call.darwin-27.0.txt P3 (the close's EPIPE); pipe-blocking.c section E (Darwin: the reader's close, EPIPE either way)"
                darwin
                Object.PipeWriteEnd
                [ Call.Write, Via.Closed ]
                (served [ Seen.Failed UnixError.EPIPE ] Held.Gone))
            |> before [ Event.CloseOther ] [ 1 ]
            row
                "Darwin listener, accepts through the original and a dup: the close ends both"
                "close-ends-call.darwin-27.0.txt A4"
                darwin
                Object.Listener
                [ Call.Accept, Via.Closed ; Call.Accept, Via.Dup ]
                (served [ Seen.Failed UnixError.ECONNABORTED ; Seen.Failed UnixError.ECONNABORTED ] (Held.HeldBy 0))
            row
                "Darwin UDP socket, receives through the original, a dup and the original: the close drains, ending all three"
                "udp-sleepers.darwin-27.0.txt V11"
                darwin
                Object.Datagram
                [ Call.Recv, Via.Closed ; Call.Recv, Via.Dup ; Call.Recv, Via.Closed ]
                (served
                    [
                        Seen.Failed UnixError.EBADF
                        Seen.Failed UnixError.EBADF
                        Seen.Failed UnixError.EBADF
                    ]
                    (Held.HeldBy 0))
            (row
                "Darwin UDP socket, the original's receive woken by a datagram and awaiting its finish: refused"
                "unmeasured: which of the close's EBADF (udp-sleepers.darwin-27.0.txt V11) and the datagram a woken receive answers"
                darwin
                Object.Datagram
                [ Call.Recv, Via.Closed ]
                (Outcome.Refused (Refused.DarwinWokenTransfer, 1)))
            |> before [ Event.Fill ] [ 1 ]
            row
                "Darwin UDP socket, only a dup has a sleeping receive: closing the original drains nothing"
                "udp-sleepers.darwin-27.0.txt V24"
                darwin
                Object.Datagram
                [ Call.Recv, Via.Dup ]
                (served [ Seen.Asleep ] (Held.HeldBy 1)
                 |> thenAlso [ Event.Fill, [ Seen.Read 3 ] ])
            row
                "Darwin kqueue, waits through the original and a dup: the close drains it, ending both and a later wait"
                "kqueue-kevent.darwin-27.0.txt E5 and F"
                darwin
                Object.Kqueue
                [ Call.Kevent, Via.Closed ; Call.Kevent, Via.Dup ]
                (served [ Seen.Failed UnixError.EBADF ; Seen.Failed UnixError.EBADF ] (Held.HeldBy 2)
                 |> thenAlso
                     [
                         Event.Later Call.Kevent,
                         [
                             Seen.Failed UnixError.EBADF
                             Seen.Failed UnixError.EBADF
                             Seen.Failed UnixError.EBADF
                         ]
                     ])
            row
                "Darwin kqueue, only a dup has a sleeping wait: closing the original drains nothing"
                "kqueue-kevent.darwin-27.0.txt E3"
                darwin
                Object.Kqueue
                [ Call.Kevent, Via.Dup ]
                (served [ Seen.Asleep ] (Held.HeldBy 1))
            (row
                "Darwin poll watching the number closed, a dup kept: its registrations go, it holds nothing, and it sleeps to its timeout"
                "poll-timeout.c section E3 (Darwin: rv 0 at the timeout), of a UDP socket"
                darwin
                Object.Listener
                [ Call.Poll, Via.Closed ]
                (served [ Seen.Asleep ] (Held.HeldBy 0)
                 |> pollRegistered []
                 |> thenAlso [ Event.Deadline, [ Seen.Events 0 ] ]))
            |> keepingDup
            row
                "Darwin poll watching the last descriptor of a socket: the socket goes at the close, and a connect to its address wakes nothing"
                "poll-timeout.c section E4 (Darwin: rv 0 at the timeout), of a UDP socket sent a datagram"
                darwin
                Object.Listener
                [ Call.Poll, Via.Closed ]
                (served [ Seen.Asleep ] Held.Gone
                 |> pollRegistered []
                 |> thenAlso [ Event.Fill, [ Seen.Asleep ] ; Event.Deadline, [ Seen.Events 0 ] ])
            row
                "Darwin poll watching the number closed, which a new socket then takes and is connected to: nothing wakes it"
                "poll-timeout.c section E2 (Darwin: rv 0 at the timeout), of a UDP socket sent a datagram"
                darwin
                Object.Listener
                [ Call.Poll, Via.Closed ]
                (served [ Seen.Asleep ] Held.Gone
                 |> pollRegistered []
                 |> thenAlso [ Event.Replace, [ Seen.Asleep ] ; Event.Deadline, [ Seen.Events 0 ] ])
            (row
                "Darwin flock asleep on the description closed, a dup kept: refused"
                "open-file-references.c section D2 (Darwin: the close returns only once the flock has)"
                darwin
                Object.LockedFile
                [ Call.Flock, Via.Closed ]
                (Outcome.Refused (Refused.DarwinFlockedDescriptorWithWaiter, 1)))
            |> keepingDup

            // ---- Linux -------------------------------------------------------
            (row
                "Linux flock asleep on the description closed, a dup kept: served, the flock granted at the holder's release"
                "open-file-references.c section D2 (Linux: the close returned 0 at once, the flock 0 at the release)"
                linux
                Object.LockedFile
                [ Call.Flock, Via.Closed ]
                (served [ Seen.Asleep ] (Held.HeldBy 1)
                 |> thenAlso [ Event.Release, [ Seen.Granted ] ]))
            |> keepingDup
            row
                "Linux socket, reads through the original and a dup: nothing ends, and both hold the description"
                "tcp-close-drain.linux-6.18.5-aarch64.txt T3"
                linux
                (Object.Connection false)
                [ Call.Read, Via.Closed ; Call.Read, Via.Dup ]
                (served [ Seen.Asleep ; Seen.Asleep ] (Held.HeldBy 2))
            row
                "Linux pipe, reads through the original and a dup: nothing ends"
                "tcp-close-drain.linux-6.18.5-aarch64.txt P1; close-ends-call.linux-6.18.5-aarch64.txt P6"
                linux
                Object.PipeReadEnd
                [ Call.Read, Via.Closed ; Call.Read, Via.Dup ]
                (served [ Seen.Asleep ; Seen.Asleep ] (Held.HeldBy 2))
            row
                "Linux pipe, a write through the last descriptor: it holds the write end open, and completes when given room"
                "close-ends-call.linux-6.18.5-aarch64.txt P3; tcp-close-drain.linux-6.18.5-aarch64.txt P3"
                linux
                Object.PipeWriteEnd
                [ Call.Write, Via.Closed ]
                (served [ Seen.Asleep ] (Held.HeldBy 1)
                 |> thenAlso [ Event.Room, [ Seen.Wrote 1000L ] ])
            row
                "Linux listener, accepts through the original and a dup: nothing ends"
                "close-ends-call.linux-6.18.5-aarch64.txt A4"
                linux
                Object.Listener
                [ Call.Accept, Via.Closed ; Call.Accept, Via.Dup ]
                (served [ Seen.Asleep ; Seen.Asleep ] (Held.HeldBy 2))
            row
                "Linux UDP socket, receives through the original, a dup and the original: nothing ends"
                "udp-sleepers.linux-6.18.5-aarch64.txt V11"
                linux
                Object.Datagram
                [ Call.Recv, Via.Closed ; Call.Recv, Via.Dup ; Call.Recv, Via.Closed ]
                (served [ Seen.Asleep ; Seen.Asleep ; Seen.Asleep ] (Held.HeldBy 3))
            (row
                "Linux poll watching the number closed: refused, even with a dup keeping the description"
                "poll-timeout.c section E3 (Linux: POLLNVAL at the timeout, the number looked up again)"
                linux
                Object.Datagram
                [ Call.Poll, Via.Closed ]
                (Outcome.Refused (Refused.PolledDescriptor, 1)))
            |> keepingDup
            (row
                "Linux socket under SO_LINGER, a read through the last descriptor: refused"
                "tcp-blocking.linux-6.18.5-aarch64.txt R-close (the call holds the socket, closed as it returns)"
                linux
                (Object.Connection false)
                [ Call.Read, Via.Closed ]
                (Outcome.Refused (Refused.LingeringCloseDeferredToCall, 1)))
            |> underLinger
            (row
                "Linux socket under SO_LINGER, a poll watching its last descriptor: the poll's refusal is answered"
                "unmeasured: the order between two refusals is the library's; each alone rests on poll-timeout.c E1 and tcp-blocking R-close"
                linux
                (Object.Connection false)
                [ Call.Poll, Via.Closed ]
                (Outcome.Refused (Refused.PolledDescriptor, 1)))
            |> underLinger
        ]

    // ------------------------------------------------------------------
    // Building a row's world
    // ------------------------------------------------------------------

    let private listenerPort : uint16 = 6300us
    let private datagramPort : uint16 = 6301us
    let private senderPort : uint16 = 6302us
    let private replacementPort : uint16 = 6303us

    let private payload (seed : int) (count : int) : ImmutableArray<byte> =
        ImmutableArray.CreateRange (Seq.init count (fun i -> byte ((seed * 37 + i) % 251)))

    let private written : ImmutableArray<byte> = payload 5 1000

    let private nonBlocking (fd : int) (value : bool) (system : World) : World =
        UnixDescriptor.setNonBlocking (Callers.leader system) fd value system |> snd

    /// The leader's system on `platform`, with threads 1 to 6 beside the
    /// leader 0, and `SIGPIPE` as `sigpipe` says.
    let private systemOn (platform : SimulatedUnixPlatform) (sigpipe : SigPipe) : World =
        let run =
            FcntlWorld.runs
            |> List.find (fun run ->
                SimulatedUnixPlatform.flavour run.Platform = SimulatedUnixPlatform.flavour platform
            )

        let system =
            FcntlWorld.system run
            |> fun system -> ([ 1..6 ], system) ||> List.foldBack Threads.ensure

        let numbering = Kernel.signalNumbering system

        let disposition =
            match sigpipe with
            | SigPipe.Ignored -> SignalDisposition.Ignore
            | SigPipe.Default -> SignalDisposition.Default
            | SigPipe.CaughtAndBlocked -> SignalDisposition.Catch (SignalCatch.ofHandler "h")

        let system =
            system
            |> Lone.mapProc (fun proc ->
                { proc with
                    Signals = SignalState.setDisposition numbering Signal.SIGPIPE disposition proc.Signals
                }
            )

        match sigpipe with
        | SigPipe.Ignored
        | SigPipe.Default -> system
        | SigPipe.CaughtAndBlocked ->
            let sigpipe = SignalMask.ofSignals numbering (Set.singleton Signal.SIGPIPE)

            (system, [ 0..6 ])
            ||> List.fold (fun system thread ->
                match
                    UnixSignal.pthreadSigmask
                        (Callers.thread thread system)
                        (MaskHow.block numbering)
                        (Some sigpipe)
                        system
                with
                | SignalMaskAnswer.Completed _, system -> system
                | SignalMaskAnswer.Failed errno, _ -> failwith $"pthread_sigmask: %O{errno}"
            )

    /// `fd`'s buffers full, by the leader's writes or sends through a
    /// non-blocking description, until `EAGAIN`, and the description blocking
    /// again.
    let private filled (pipe : bool) (fd : int) (system : World) : World =
        let rec fill (count : int) (system : World) =
            let step =
                if pipe then
                    WriteOutcomes.admitThenWrite 0 fd (UserBuffer.Mapped ()) (payload 1 count) system
                else
                    WriteOutcomes.admitThenSend 0 fd (UserBuffer.Mapped ()) (payload 1 count) 0 system
                    |> Result.mapError (fun refusal -> failwith $"send refused: %s{SendRefusal.describe refusal}")

            match step with
            | Ok (WriteStep.Returns (WriteAnswer.Completed _, system)) -> fill count system
            | Ok (WriteStep.Returns (WriteAnswer.Failed UnixError.EAGAIN, system)) ->
                if count = 1 then system else fill 1 system
            | other -> failwith $"filling fd %d{fd}: %A{other}"

        system |> nonBlocking fd true |> fill 65536 |> nonBlocking fd false

    /// The leader's reads of `fd` through a non-blocking description, until
    /// `EAGAIN`: every row that empties a buffer keeps a writer's hold on it,
    /// so end of file fails the row.
    let private emptied (fd : int) (system : World) : World =
        let rec empty (system : World) =
            match UnixReadWrite.tryRead (Callers.leader system) fd (UserBuffer.Mapped ()) 65536UL system with
            | Ok (ReadOutcome.Answered (ReadAnswer.Completed bytes), system) when bytes.Length > 0 -> empty system
            | Ok (ReadOutcome.Answered (ReadAnswer.Failed UnixError.EAGAIN), system) -> system
            | other -> failwith $"emptying fd %d{fd}: %A{other}"

        system |> nonBlocking fd true |> empty |> nonBlocking fd false

    /// `SO_LINGER` on `fd`, with a time of 0.
    let private lingering (fd : int) (system : World) : World =
        let platform = UnixSystem.platform system
        let level = SimulatedUnixPlatform.socketOptionLevel platform

        let name =
            match SimulatedUnixPlatform.lingerSecondsOption platform with
            | Some name -> name
            | None -> SimulatedUnixPlatform.lingerOption platform

        let value = OptionValue.ofLinger 1 0
        let length = uint32 value.Length

        match Lone.UnixSocket.tryAdmitSetSockOpt fd level name (UserBuffer.Mapped ()) length system with
        | Ok (SetSockOptAdmission.Transfer count) ->
            let supplied = Some (ImmutableArray.Create (value, 0, count))

            match Lone.UnixSocket.trySetsockoptBytes fd level name (UserBuffer.Mapped ()) length supplied system with
            | Ok (SetSockOptAnswer.Set, system) -> system
            | other -> failwith $"setting SO_LINGER on fd %d{fd}: %A{other}"
        | other -> failwith $"admitting SO_LINGER on fd %d{fd}: %A{other}"

    let private udp (system : World) : int * World =
        NewSocket.create SocketDomain.Inet SocketKind.Datagram SocketProtocol.Udp system

    /// A 3-byte datagram to loopback at `port`, from a socket made, bound and
    /// closed for it.
    let private datagramTo (port : uint16) (system : World) : World =
        let sender, system = udp system
        let system = KeventWorld.bind sender senderPort system
        let bytes = payload 3 3

        let destination =
            CopiedArgument.Readable (
                (),
                ImmutableArray.Create<byte> (
                    CopyIn.blob
                        (UnixSystem.platform system)
                        SimulatedUnixPlatform.internetAddressFamily
                        (KeventWorld.loopback port)
                )
            )

        let system =
            match
                UnixSystem.tryStep
                    (Callers.leader system)
                    (Syscall.SendTo (
                        sender,
                        CopiedArgument.Readable ((), bytes),
                        uint64 bytes.Length,
                        0,
                        destination,
                        16u
                    ))
                    system
            with
            | Ok (SteppedCall.SendTo (ProcessFate.Continues (WriteOutcome.Returns (WriteAnswer.Completed 3L), system))) ->
                ReturnsToUser.untilResumed (Callers.leader system) system
            | other -> failwith $"sendto: %A{other}"

        KeventWorld.close sender system

    /// A row's world before its sleepers: the system, the descriptor the row
    /// closes, and the pipe's other end or the TCP peer.
    type private Fixture =
        {
            System : World
            Closed : int
            Other : int option
        }

    let private build (r : Row) : Fixture =
        let system = systemOn r.Platform r.SigPipe

        let writers = r.Sleepers |> List.exists (fun (call, _) -> call = Call.Write)

        match r.Object with
        | Object.PipeReadEnd ->
            let (reader, writer), system = FcntlWorld.pipe 0 system

            {
                System = system
                Closed = reader
                Other = Some writer
            }
        | Object.PipeWriteEnd ->
            let (reader, writer), system = FcntlWorld.pipe 0 system

            {
                System = filled true writer system
                Closed = writer
                Other = Some reader
            }
        | Object.Connection full ->
            let listener, system = KeventWorld.listenerAt listenerPort system
            let client, system = KeventWorld.stream false system

            let system =
                match KeventWorld.connect client listenerPort system with
                | SyscallAnswer.Completed 0L, system -> system
                | other, _ -> failwith $"connect: %A{other}"

            let server, system = KeventWorld.accept listener system
            let system = KeventWorld.close listener system |> nonBlocking server false
            let system = if full then filled false client system else system
            let system = if r.Linger then lingering client system else system

            if full <> writers then
                failwith $"%s{r.Name}: a connection is full exactly when it has a writer"

            {
                System = system
                Closed = client
                Other = Some server
            }
        | Object.Listener ->
            let listener, system = KeventWorld.listenerAt listenerPort system

            {
                System = system
                Closed = listener
                Other = None
            }
        | Object.Datagram ->
            let socket, system = udp system

            {
                System = KeventWorld.bind socket datagramPort system
                Closed = socket
                Other = None
            }
        | Object.Kqueue ->
            let kqueue, system = KeventWorld.kqueue system

            {
                System = system
                Closed = kqueue
                Other = None
            }
        | Object.LockedFile ->
            let readOnly = FcntlWorld.opening FileAccessMode.ReadOnly
            let holder, system = FcntlWorld.openWith readOnly "f" system
            let requester, system = FcntlWorld.openWith readOnly "f" system

            let system =
                match UnixDescriptor.tryFlock (Callers.leader system) holder 2 system with
                | Ok (SyscallOutcome.Answered (SyscallAnswer.Completed 0L), system) -> system
                | other -> failwith $"the holder's flock: %A{other}"

            {
                System = system
                Closed = requester
                Other = Some holder
            }

    // ------------------------------------------------------------------
    // Calls
    // ------------------------------------------------------------------

    let private ofRead (outcome : Result<ReadOutcome * World, ReadRefusal>) : Seen * World =
        match outcome with
        | Ok (ReadOutcome.Answered (ReadAnswer.Completed bytes), after) -> Seen.Read bytes.Length, after
        | Ok (ReadOutcome.Answered (ReadAnswer.Failed error), after) -> Seen.Failed error, after
        | Ok (ReadOutcome.WouldBlock _, after) -> Seen.Asleep, after
        | other -> failwith $"a read came to %A{other}"

    let private ofWrite (outcome : Result<WriteStep<WriteAnswer, World, int>, WriteRefusal>) : Seen * World =
        match outcome with
        | Ok (WriteStep.Returns (WriteAnswer.Completed n, after)) -> Seen.Wrote n, after
        | Ok (WriteStep.Returns (WriteAnswer.Failed error, after))
        | Ok (WriteStep.ReturnsRaising (WriteAnswer.Failed error, _, after)) -> Seen.Failed error, after
        | Ok (WriteStep.WouldBlock (_, after)) -> Seen.Asleep, after
        | other -> failwith $"a write came to %A{other}"

    let private ofAccept (outcome : Result<AcceptOutcome * World, AcceptRefusal>) : Seen * World =
        match outcome with
        | Ok (AcceptOutcome.Accepted _, after) -> Seen.Accepted, after
        | Ok (AcceptOutcome.Failed error, after) -> Seen.Failed error, after
        | Ok (AcceptOutcome.WouldBlock _, after) -> Seen.Asleep, after
        | other -> failwith $"an accept came to %A{other}"

    let private ofKevent (outcome : Result<KeventOutcome * World, KeventRefusal>) : Seen * World =
        match outcome with
        | Ok (KeventOutcome.Answered events, after) -> Seen.Events events.Length, after
        | Ok (KeventOutcome.Failed error, after) -> Seen.Failed error, after
        | Ok (KeventOutcome.WouldBlock _, after) -> Seen.Asleep, after
        | other -> failwith $"a kevent came to %A{other}"

    let private ofPoll (outcome : Result<PollOutcome * World, PollRefusal>) : Seen * World =
        match outcome with
        | Ok (PollOutcome.Answered (_, count), after) -> Seen.Events count, after
        | Ok (PollOutcome.WouldBlock _, after) -> Seen.Asleep, after
        | other -> failwith $"a poll came to %A{other}"

    let private ofFlock (outcome : Result<SyscallOutcome * World, FLockRefusal>) : Seen * World =
        match outcome with
        | Ok (SyscallOutcome.Answered (SyscallAnswer.Completed 0L), after) -> Seen.Granted, after
        | Ok (SyscallOutcome.Answered (SyscallAnswer.Failed error), after) -> Seen.Failed error, after
        | Ok (SyscallOutcome.WouldBlock _, after) -> Seen.Asleep, after
        | other -> failwith $"a flock came to %A{other}"

    let private pollIn : int16 = 0x0001s

    /// `thread`'s `call` through `fd`.
    let private launch (call : Call) (thread : int) (fd : int) (system : World) : Seen * World =
        let caller = Callers.thread thread system

        match call with
        | Call.Read -> UnixReadWrite.tryRead caller fd (UserBuffer.Mapped ()) 16UL system |> ofRead
        | Call.Write ->
            WriteOutcomes.admitThenWriteAs caller fd (UserBuffer.Mapped ()) written system
            |> ofWrite
        | Call.Accept ->
            UnixConnection.tryAccept caller fd (UserBuffer.Mapped ()) (Some 16u) 0 system
            |> ofAccept
        | Call.Recv ->
            UnixReadWrite.tryRecv caller fd (UserBuffer.Mapped ()) 16UL 0 system
            |> Result.mapError (fun refusal -> failwith $"recv refused: %s{ReceiveRefusal.describe refusal}")
            |> ofRead
        | Call.Kevent ->
            UnixKqueue.tryKevent caller fd 0 [] 1 (UserBuffer.Mapped ()) TimespecArgument.Null system
            |> ofKevent
        | Call.Poll ->
            PollCall.tryPoll
                caller
                [
                    {
                        Fd = fd
                        Events = pollIn
                    }
                ]
                300
                system
            |> ofPoll
        | Call.Flock -> UnixDescriptor.tryFlock caller fd 2 system |> ofFlock

    /// Woken `thread`'s `call` finished.
    let private finish (call : Call) (thread : int) (system : World) : Seen * World =
        let caller = Callers.thread thread system

        match call with
        | Call.Read
        | Call.Recv -> UnixReadWrite.tryFinishRead caller system |> ofRead
        | Call.Write ->
            WriteOutcomes.finishWriteAs caller (fun offset count -> written.Slice (offset, count)) system
            |> ofWrite
        | Call.Accept -> UnixConnection.tryFinishAccept caller system |> ofAccept
        | Call.Kevent -> UnixKqueue.tryFinishKevent caller system |> ofKevent
        | Call.Poll -> UnixPoll.tryFinishPoll caller system |> ofPoll
        | Call.Flock -> UnixDescriptor.tryFlockAcquire caller system |> ofFlock

    /// Every woken sleeper's call finished, in thread order, until none is
    /// woken: those woken already, and those `UnixWait.wake` wakes. No row
    /// expects a wake that finds nothing to answer, so a woken call that
    /// sleeps again fails the row, as does a finished call whose thread is
    /// still parked; each round therefore finishes a sleeper for good, and a
    /// round past the last sleeper fails the row (rather than waking it
    /// forever).
    let private settle (calls : Call list) (seen : Seen list) (system : World) : Seen list * World =
        let rec go (round : int) (seen : Seen list) (system : World) : Seen list * World =
            let wokenAlready =
                [ 1 .. calls.Length ]
                |> List.filter (fun thread ->
                    match Lone.parkOf thread system with
                    | Some {
                               State = ParkState.Woken _
                           } -> true
                    | Some _
                    | None -> false
                )

            let wokenNow, system = Lone.wake system

            match List.distinct (wokenAlready @ List.map fst wokenNow) with
            | [] -> seen, system
            | woken ->
                if round > calls.Length then
                    failwith $"settling woke %A{woken} in round %i{round}, past the last of %i{calls.Length} sleepers"

                let seen, system =
                    ((seen, system), List.sort woken)
                    ||> List.fold (fun (seen, system) thread ->
                        let state, system =
                            match finish calls.[thread - 1] thread system with
                            | Seen.Asleep, _ -> failwith $"thread %i{thread} was woken, and slept again once finished"
                            | finished -> finished

                        match Lone.parkOf thread system with
                        | None -> ()
                        | Some park -> failwith $"thread %i{thread} answered %A{state}, and is still parked: %A{park}"

                        List.updateAt (thread - 1) state seen, system
                    )

                go (round + 1) seen system

        go 1 seen system

    // ------------------------------------------------------------------
    // Running a row
    // ------------------------------------------------------------------

    let private refusedAs (refusal : CloseRefusal<int>) : (Refused * int) option =
        match refusal with
        | CloseRefusal.DarwinWokenTransfer (_, thread) -> Some (Refused.DarwinWokenTransfer, thread)
        | CloseRefusal.DarwinFlockedDescriptorWithWaiter (_, thread) ->
            Some (Refused.DarwinFlockedDescriptorWithWaiter, thread)
        | CloseRefusal.DarwinEndedWriteSignal (thread, EndedWriteSignalRefusal.TerminatesProcess) ->
            Some (Refused.DarwinEndedWriteSignalTerminating, thread)
        | CloseRefusal.PolledDescriptor (_, thread) -> Some (Refused.PolledDescriptor, thread)
        | CloseRefusal.LingeringCloseDeferredToCall (_, thread) -> Some (Refused.LingeringCloseDeferredToCall, thread)
        | CloseRefusal.DarwinEndedWriteSignal _
        | CloseRefusal.DarwinSendFileSource _
        | CloseRefusal.Release _ -> None

    let private run (r : Row) : unit =
        // The row names itself where the test reports the failure.
        let where (what : string) : string = what

        let check (what : string) (expected : 'a) (actual : 'a) : unit =
            if expected <> actual then
                failwith (where $"%s{what}: expected %A{expected}, got %A{actual}")

        let fixture = build r
        let closed = fixture.Closed
        let system = fixture.System

        let dup, system =
            if r.KeepDup then
                let dup, system = KeventWorld.dup closed system
                Some dup, system
            else
                None, system

        let through (via : Via) : int =
            match via, dup with
            | Via.Closed, _ -> closed
            | Via.Dup, Some dup -> dup
            | Via.Dup, None -> failwith (where "a sleeper through a dup the row does not keep")

        let calls = r.Sleepers |> List.map fst
        let pollDeadline = UnixSystem.nanosecondsSinceBoot system + 300_000_000L

        // The fixture: every sleeper asleep, and nothing woken.
        let system =
            (system, List.indexed r.Sleepers)
            ||> List.fold (fun system (index, (call, via)) ->
                let thread = index + 1

                match launch call thread (through via) system with
                | Seen.Asleep, system -> system
                | other, _ -> failwith (where $"thread %d{thread}'s %A{call} did not sleep: %A{other}")
            )

        check "invariants with the sleepers asleep" [] (UnixSystem.checkInvariants system)
        check "the threads woken with the sleepers asleep" [] (Lone.wakes system |> List.map fst)

        // Thread 1's sleeping Darwin poll's registrations, if it has one.
        let registered (system : World) : (int * KqueueFilter) list option =
            match Lone.parkedIn 1 system with
            | Some (ParkedSyscall.KqueuePoll poll) ->
                match UnixSystem.pollQueue poll.Queue system with
                | Some queue -> Some (PollQueue.registered queue)
                | None -> failwith (where "a sleeping Darwin poll whose kqueue the machine does not hold")
            | Some _
            | None -> None

        match registered system with
        | Some filters -> check "the Darwin poll's registrations before the close" [ closed, KqueueFilter.Read ] filters
        | None -> ()

        let description = KeventWorld.idOf closed system

        let other () =
            match fixture.Other with
            | Some other -> other
            | None -> failwith (where "an event that needs the other end of an object that has none")

        let apply (event : Event) (calls : Call list) (seen : Seen list) (system : World) =
            match event with
            | Event.Fill ->
                let system =
                    match r.Object with
                    | Object.PipeReadEnd
                    | Object.Connection _ ->
                        match WriteOutcomes.admitThenWrite 0 (other ()) (UserBuffer.Mapped ()) (payload 9 3) system with
                        | Ok (WriteStep.Returns (WriteAnswer.Completed 3L, system)) -> system
                        | outcome -> failwith (where $"the other end's write: %A{outcome}")
                    | Object.Datagram -> datagramTo datagramPort system
                    | Object.Listener -> KeventWorld.client listenerPort system |> snd
                    | Object.PipeWriteEnd
                    | Object.Kqueue
                    | Object.LockedFile -> failwith (where $"nothing fills %A{r.Object}")

                calls, seen, system
            | Event.Room -> calls, seen, emptied (other ()) system
            | Event.CloseOther -> calls, seen, KeventWorld.close (other ()) system
            | Event.Release ->
                match UnixDescriptor.tryFlock (Callers.leader system) (other ()) 8 system with
                | Ok (SyscallOutcome.Answered (SyscallAnswer.Completed 0L), system) -> calls, seen, system
                | outcome -> failwith (where $"the holder's release: %A{outcome}")
            | Event.Later call ->
                let thread = calls.Length + 1
                let state, system = launch call thread (through Via.Dup) system
                calls @ [ call ], seen @ [ state ], system
            | Event.Deadline ->
                check "the deadlines" [ pollDeadline ] (Lone.deadlines system)
                calls, seen, UnixSystem.advanceClock (pollDeadline - UnixSystem.nanosecondsSinceBoot system) system
            | Event.Replace ->
                let replacement, system = KeventWorld.listenerAt replacementPort system
                check "the number the replacement takes" closed replacement
                let _, system = KeventWorld.client replacementPort system

                // The connection reached the replacement.
                match
                    PollCall.tryPoll
                        (Callers.leader system)
                        [
                            {
                                Fd = replacement
                                Events = pollIn
                            }
                        ]
                        0
                        system
                with
                | Ok (PollOutcome.Answered (revents, 1), _) -> check "the replacement's readiness" [ pollIn ] revents
                | outcome -> failwith (where $"the leader's poll of the replacement: %A{outcome}")

                calls, seen, system

        let seen = List.replicate r.Sleepers.Length Seen.Asleep

        let calls, seen, system =
            ((calls, seen, system), r.Before)
            ||> List.fold (fun (calls, seen, system) event -> apply event calls seen system)

        // Those `Before` woke are woken, awaiting their finish, at the close.
        // The table closes 50 ms after the sleepers' calls (the probes' delays
        // vary; poll-timeout.c's section E is 50 ms), so a poll's deadline
        // kept is told from one restarted.
        let woken, system = Lone.wake system
        check "the threads woken before the close" r.WokenBefore (List.map fst woken)
        let system = UnixSystem.advanceClock 50_000_000L system
        check "the threads woken 50 ms on" [] (Lone.wakes system |> List.map fst)

        match r.Outcome, UnixDescriptor.tryClose (Callers.leader system) closed system with
        | Outcome.Refused (refused, thread), Error refusal ->
            check "the refusal" (Some (refused, thread)) (refusedAs refusal)
        | Outcome.Refused _, Ok (answer, _) -> failwith (where $"expected a refusal, and the close answered %A{answer}")
        | Outcome.Served _, Error refusal ->
            failwith (where $"expected the close served, and it was refused: %s{CloseRefusal.describe refusal}")
        | Outcome.Served expected, Ok (answer, system) ->
            check "the close" (SyscallAnswer.Completed 0L) answer
            check "invariants after the close" [] (UnixSystem.checkInvariants system)

            check
                "the closed descriptor's description"
                None
                (FileDescriptorRegistry.tryFindId closed (Lone.fileDescriptors system))

            match dup with
            | Some dup ->
                check
                    "the dup's description"
                    (Some description)
                    (FileDescriptorRegistry.tryFindId dup (Lone.fileDescriptors system))
            | None -> ()

            let held =
                match OpenFileTable.tryFind description (UnixSystem.openFiles system) with
                | None -> Held.Gone
                | Some _ ->
                    OpenFileTable.holdCount description (UnixSystem.openFiles system)
                    |> Option.defaultWith (fun () -> failwith (where "a description with no hold count"))
                    |> Held.HeldBy

            check "the description" expected.Description held

            let pending =
                SignalState.pending (Lone.proc system).Signals
                |> List.map (fun pending -> pending.Signal, pending.Target)

            check "the signals pending" (expected.Pending |> List.map (fun signal -> signal, ValueNone)) pending
            check "the Darwin poll's registrations" expected.PollRegistered (registered system)

            let seen, system = settle calls seen system
            check "the sleepers" expected.Sleepers seen

            ((calls, seen, system), expected.Then)
            ||> List.fold (fun (calls, seen, system) (event, after) ->
                let calls, seen, system = apply event calls seen system
                let seen, system = settle calls seen system
                check $"invariants after %A{event}" [] (UnixSystem.checkInvariants system)
                check $"the sleepers after %A{event}" after seen
                calls, seen, system
            )
            |> ignore<Call list * Seen list * World>

    [<Test>]
    let ``every row of the close decision table holds`` () : unit =
        let failures =
            [
                for r in rows do
                    try
                        run r
                    with e ->
                        yield $"%s{r.Name} (%s{r.Measured}): %O{e}"
            ]

        for failure in failures do
            printfn "%s" failure

        failures |> shouldEqual []
