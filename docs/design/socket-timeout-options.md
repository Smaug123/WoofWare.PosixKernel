# `SO_RCVTIMEO` and `SO_SNDTIMEO`: options

*Design note, 2026-12-27, at `origin/main` `44986a4c`. The probe is `docs/probes/socket-timeout/socket-timeout.c`, run several times on Darwin 27.3.0 (arm64, uid 501) and Linux 6.18.5 (aarch64, `CONFIG_HZ=250`, root in Apple's `container`); the last run of each is beside it. Between runs only these moved: which of two Darwin UDP receivers got the datagram (T2), the timings of a `sendfile` that sent some, and, on Linux, whether a connection filled for a "full" row had since found room by itself, in which case the call answered at once and its row shows nothing. Linux source is v6.18, XNU source is `apple-oss-distributions/xnu` `main`. Patrick agreed options A of section 3 and "refuse" of section 4 the same day.*

## 1. What was measured

| | Linux | Darwin |
| --- | --- | --- |
| A TCP or UDP receive (`read`, `readv`, `recv`, `MSG_PEEK`, `recvfrom`, `recvmsg`) | `EAGAIN` at the timeout | the same |
| `accept` | `EAGAIN` at the timeout | **ignores the timeout** |
| `write`, `writev`, `send`, `sendmsg`, nothing taken | `EAGAIN` at the timeout | the same |
| the same, some taken | the count, at the timeout | the same |
| What a timeout of 250 ms bounds, for a write the peer makes room for every 100 ms (T1) | **the whole call**: the count, at 250 ms | **each sleep**: still going until 250 ms after the peer stops |
| What it bounds, for a receive woken at 150 ms and beaten to the data (T2) | the whole call: `EAGAIN` at 250 ms (UDP wakes only one receiver) | each sleep: `EAGAIN` about 250 ms after the wake |
| The option changed under a sleeping receive (M) | no effect on that call | no effect on that sleep; the next sleep of the same call uses the new value |
| A caught signal, nothing taken, under `SA_RESTART` (S) | **`EINTR`**: a call with a timeout never restarts | restarts, with a whole new timeout (an accept restarts too) |
| A caught signal, some taken, by a `write` or a `sendmsg` | the count | the count |
| An accepted socket (I) | **has the listener's timeouts, as they were when the connection completed** | has none |
| `getsockopt` | the value **rounded up to a tick**: 1 ms reads back as 4 ms | the value as set |
| A negative `tv_sec` | taken: every later call that would sleep answers `EAGAIN` at once | `EDOM` |
| `tv_usec` outside [0, 1000000) | `EDOM` | `EDOM` |
| {0, 0} | no timeout | the same |

`sendfile` is its own case:

- **Darwin's** is as its write: each sleep is bounded. It fails with `EAGAIN` and reports the count through `len`.
- **Linux's** sends the file as a series of `sendmsg`s of at most sixteen pages, and each has a whole timeout of its own (`splice_to_socket`, `fs/splice.c`). One of those that times out having put some in is followed by another. So a `sendfile` with a timeout of 200 ms and a peer that reads nothing took 813 ms, and how long it takes depends on how the kernel cut the file up.

Which wins when a timeout, and data, room or a signal, have both come before the sleeper runs is `docs/probes/first-wake`, its timed rows. Linux decides from the state when it runs, whatever the order: a receive answers data, then the timeout, then the signal; a write answers the timeout, then the signal, then the room; an accept answers a connection, then the signal, then the timeout. A Darwin receive answers whichever woke the sleeper: one its deadline woke is `EAGAIN` whatever has come since, and one something else woke is not. A Darwin write and `sendfile` do the same with room and a peer's reset, and a Linux write answers a reset ahead of all three.

## 2. What follows for any design

- The instant a sleep ends is fixed when the sleep starts, so it belongs to the park. The socket's option alone cannot say it (M).
- When a woken call sleeps again, Linux keeps that instant, and Darwin takes a new one from the option as it then is.
- Whether a Linux call had a timeout decides `EINTR` against a restart, even where the timeout has not passed.

## 3. Where the instant is kept

### Option A (recommended): a deadline in each socket park's own record

`ParkedAccept`, `ParkedConnectionRead`, `ParkedConnectionWrite`, `ParkedSendFile` and `ParkedDatagramReceive` each gain a `Deadline`, as `ParkedPoll`, `ParkedEpollWait` and the futex and sleep parks have. `WakeCondition.ofPark` adds `DeadlinePassed`, and `SyscallInterruption.ruleOf` reads it for Linux's `EINTR`.

- The same shape as every other park with a timeout, so nothing that reads deadlines changes.
- Breaks clients that build those public records. PawPrint's tests build one.
- The rule for sleeping again is one function, called from each finishing call.

### Option B: one deadline on `ThreadPark`

`ThreadPark` gains the deadline, and the socket records do not change.

- One field, not five.
- Every park could then have two deadlines, its record's and its park's, unless poll, epoll, kqueue, futex, sleep and signal waits move theirs too. That is a refactor of every park for the benefit of five.
- A pipe read, or `flock`, could be given a deadline that no real one has.

### Option C: the client times the call out

The kernel parks with no deadline, and the client's scheduler ends the call.

- The smallest change to the kernel.
- Every client would have to carry the rules of section 1, which are the kernel's: the per-call or per-sleep bound, the inherited option, `EINTR` against a restart. Rejected.

## 4. Linux's `sendfile`

- **Refuse (recommended).** Setting the option is taken, and a `sendfile` that never has to sleep answers as today. One that would sleep under a send timeout is refused, naming the reason.
- **Model it.** It needs the cut into `sendmsg`s, so a model of how the file's pages reach the pipe, and of the small amounts of room a full Linux connection finds by itself, which is what made the probe's timings above vary.

A guest meets the refusal only under Linux, through `Socket.SendFile` on a blocking socket with a `SendTimeout` set, when the file does not fit in the connection's buffers.

## 5. Linux's tick

Linux rounds a timeout up to its tick, which is a choice made when the kernel is built (250 and 1000 a second are both common), and which this library does not model. A tick of 1 ms rounds no whole number of milliseconds. So:

- A deadline is the instant the timeout names, which is the earliest any Linux ends it.
- A `getsockopt` of a whole number of seconds is answered, being the same whatever the tick, and any other is refused. So is a set of a timeout that is not a whole number of milliseconds.
- A set of a negative timeout is refused too, and on both flavours one of more nanoseconds than an `int64` holds.
- .NET meets neither refusal by itself: it sets whole milliseconds and never reads the option back.

## 6. Stages

1. `SO_RCVTIMEO`: the option, what an accepted socket has, receives, and Linux's accept.
2. `SO_SNDTIMEO`: writes, and Darwin's `sendfile`.

Then a release, and PawPrint's `SystemNative_SetReceiveTimeout` and `SystemNative_SetSendTimeout`.
