// What a blocking call answers when two of the things that end its sleep
// reach it one after the other, the first having woken the sleeping thread and
// the second arriving before that thread has run again; and, for a queue whose
// waiters a kernel wakes one at a time, whether a thread a signal has woken
// still stands in the queue for the next wake.
//
// Every trial runs in a fresh forked child. Its thread F makes a blocking call
// (and, in a two-sleeper row, its thread O makes the same call first or after
// it); the main thread M holds the sleepers off the processor, makes two
// events in the row's order, checks that F was woken by the first and had not
// run by the end of the second, and only then lets the sleepers run. The
// calls:
//
//   accept     accept() on a loopback listener with nothing queued
//   flock      flock(LOCK_EX) of a file another open file description holds locked
//   read       read() of 1 byte from an empty pipe whose write end stays open
//   write      a 1-byte write() into a full pipe
//   tcp-read   read() of 1 byte from a connected loopback TCP socket with nothing to read
//   tcp-write  a 1000-byte write() to a connected loopback TCP socket whose
//              send buffer is full
//   sendfile   a sendfile() of the first 1000 bytes of a file to such a socket,
//              none of them sent
//   sendfile-part  a sendfile() of a file of 16 MiB to a connected loopback TCP
//              socket whose peer reads nothing, some of it sent
//   poll       poll() of the empty pipe's read end for POLLIN
//   select     Darwin, and only if named: select() of the empty pipe's read end
//              for reading
//   accept-timed, tcp-read-timed, tcp-write-timed, sendfile-timed  accept,
//              tcp-read, tcp-write and sendfile, the socket with a timeout of
//              150 ms (SO_RCVTIMEO, or SO_SNDTIMEO for the write and sendfile)
//   tcp-write-part-timed  Linux only: tcp-write-timed of 32 MiB, to a socket
//              that had room for some of it
//   udp-read-timed  read() of 1 byte from a bound loopback UDP socket with
//              nothing queued, with the same SO_RCVTIMEO
//   events     Linux: epoll_wait() for 1 event on an epoll instance holding
//              the TCP socket for EPOLLIN; Darwin: kevent() for 1 event on a
//              kqueue holding EVFILT_READ of the TCP socket
//
// The events:
//
//   own       what the call waits for: a connect to the listener, an unlock,
//             a byte into the pipe or from the peer socket, the full pipe or
//             the peer's receive buffer read empty
//   signal    pthread_kill(F, SIGUSR1), caught by a handler installed
//             without SA_RESTART, so that EINTR is seen
//   deadline  the call's timeout passing (poll, select and events, made with a
//             timeout of 100 ms in a row that has this event, and with none
//             otherwise; and the timed calls)
//   drain     Darwin only: close() of the kqueue's only descriptor, which
//             ends a kevent asleep on it (`kqueue-kevent.c` section E)
//   close     the far end going: for read, the pipe's write end closed (end
//             of file); for write, its read end closed (EPIPE, SIGPIPE being
//             ignored); for tcp-read, the peer's shutdown(SHUT_WR) (a FIN);
//             for tcp-write and the sendfiles, the peer closed with bytes
//             unread (a reset)
//   some      a Linux tcp-write-timed only: the peer's receive buffer read
//             only until the sleeper is woken, or for 100 ms, so that bytes are
//             left in the connection
//   shut      the sendfiles only: shutdown(SHUT_WR) of the sleeper's own socket
//
// In a two-sleeper row (`sleepers=2`), F is the sleeper the queue wakes first:
// the first to sleep, but for Linux's epoll_wait, the last (`epoll-wait.c`
// section F). The signal goes to F, and `other-woken` says whether O was
// woken before the sleepers were let go.
//
// How M holds the sleepers off the processor:
//
//   Linux: the sleepers and M share CPU 0 under SCHED_FIFO, the sleepers at
//     priority 10; once they sleep M takes priority 50 and does not sleep
//     again until it lets them go, so nothing it waits for (the deadline, a
//     wake) is waited for but by spinning. `woken` reads the state in
//     /proc/self/task/<tid>/stat (R), and `held` that the sleeper's count of
//     times scheduled in /proc/self/task/<tid>/schedstat did not change from
//     before the first event to after the second.
//   Darwin: the sleepers run at QOS_CLASS_BACKGROUND, and once they sleep M
//     starts twice as many spinning threads as there are processors, at
//     QOS_CLASS_USER_INITIATED, M itself running at QOS_CLASS_USER_INTERACTIVE.
//     `woken` reads thread_info()'s run state (TH_STATE_RUNNING), and `held`
//     that the sleeper's user and system time (THREAD_EXTENDED_INFO, to the
//     microsecond) did not change from before the first event to after the
//     second.
//   Both: `held` also requires that the sleeper had not returned from its call.
//
// `held` also requires that the sleeper was asleep just before the first event.
//
// So a trial with `woken=1 held=1` is one in which the first event woke F and
// the second arrived while F, woken, had not yet run. Where the deadline is
// the second event, `held` also requires that the first woke F before the
// deadline (`woken-by`, in ms since F made its call; `first-at` is when the
// first event was made), as it does in every row of a timed call whose first
// event is not the deadline. Darwin's close of a kqueue, and of a pipe's read end
// under a sleeping writer, waits for the sleeper to leave its call, so for
// those as the second event `held` is read as the close begins; as the first,
// no trial can hold. Each row runs 10 trials; the summary line after them
// counts the answers of the held trials, then of the rest (`unheld:`).
//
// A Linux tcp-write-timed's `front` goes on with `raised`, whether the write,
// from being let go to its return, raised an event of an edge-triggered
// EPOLLOUT watch that M had made before it slept, and emptied since; and with
// `edge`, whether the socket was left marked out of space (SOCK_NOSPACE): once
// the write has returned, M reads the peer empty, having first sent a byte
// without blocking if nothing was queued, and `edge` is 1 if the watch reports
// another event. M asks nothing that would mark a full socket itself: a new
// watch, a poll or a send. A reset socket is not asked. `left` is whether
// anything was queued as the sleeper was let go, and `pushed` that some segment
// was sent between then and the write's return. Bytes queued to a peer with
// room are sent as the write returns; they are there because the event `some`
// makes that room while M holds the processor. A write that pushes so raises
// an event though bytes are left, and leaves no mark
// (measured-linux-6.18.5-aarch64-uid0-timed-some.txt, that row thirty times).
//
// A Linux tcp-write-part-timed that returns a count is `same` if that is what the
// connection had taken by the time the sleeper was let go, `more` or `fewer` if
// not, and `all` if it is everything the write asked for.
//
// After letting the sleepers go, M waits up to 1 s (5 s for a sendfile or a
// timed call, for a loaded machine's sake) for each to return (the
// answer, as the return value or the errno's name, and `h1`, the runs of the
// SIGUSR1 handler); a sleeper still asleep then is reported `asleep`, and the
// child exits.
//
// A sendfile's `front` is the errno (0 for none), what its count had come to
// (`none`, `same` as the connection had taken before the first event, `more`,
// or `all`), `!` if SIGPIPE was raised, and SO_ERROR once it had returned; and
// `OFF` if its peer then read some other number of bytes than the count, which a
// row with a close cannot ask. Darwin's `same` includes fewer: a byte its peer
// holds and has not yet acknowledged is counted twice before the first event.
//
// Bounded: an alarm of 10 s (30 s for a sendfile) in each child, and a fixed list of rows. An
// argument restricts the run to the rows whose label contains it.
//
// Darwin: cc -Wall -O1 -o /tmp/first-wake first-wake.c && /tmp/first-wake
// Linux:  container run --rm --cap-add CAP_SYS_NICE -v "$PWD":/probe gcc:14 sh -c 'gcc -Wall -O1 -pthread -o /tmp/first-wake /probe/first-wake.c && /tmp/first-wake'
//
// Measured 2026-10-17 on Darwin 27.0.0 arm64 (uid 501) and Linux 6.18.5
// aarch64 (Apple `container`, gcc:14 image, root), twice each, the held
// trials giving the same answers in both runs (Darwin's rows without the
// close event in two earlier runs too); the outputs are
// measured-darwin-27.0-uid501.txt and measured-linux-6.18.5-aarch64-uid0.txt.
// Darwin held between 3 and 10 trials of 10 in each row that can hold, on a
// loaded machine; Linux every trial. In the held trials:
//
// The sendfile rows, which run only if the argument names a sendfile, were measured 2026-12-25 on Darwin 27.3.0 and the same
// Linux, run alone with the argument `call=sendfile`; their outputs are
// measured-darwin-27.3-uid501-sendfile.txt and
// measured-linux-6.18.5-aarch64-uid0-sendfile.txt.
//
// The timed rows, which run only if the argument names them, were measured
// 2026-12-27 on Darwin 27.3.0 and the same Linux, with the argument `-timed`;
// their outputs are measured-darwin-27.3-uid501-timed.txt and
// measured-linux-6.18.5-aarch64-uid0-timed.txt. In the held trials:
//
//   Linux: the state as the sleeper runs decides, whatever the order. A read
//     answers its bytes or datagram, then EAGAIN for the deadline, then EINTR.
//     An accept answers the connection, then EINTR, then EAGAIN. A write
//     answers the reset, then EAGAIN for the deadline, then EINTR, and takes
//     the room only with none of them.
//   Darwin, a read, a write or a sendfile: what woke the sleeper decides
//     between the deadline and the rest. Woken by the deadline: EAGAIN,
//     whatever comes after. Woken by its own event, the peer's reset or the
//     signal before the deadline: as with no timeout, however late it runs.
//   Darwin, accept: has no deadline, so no trial with it first held.
//
//   Darwin, accept, flock, read, write, tcp-read, tcp-write: EINTR, in both
//     orders of the call's own event and the signal, and of the far end's
//     close and the signal for read, tcp-read and tcp-write. A woken sleeper
//     that runs with a caught signal pending fails with it, whatever woke it
//     (XNU's `_sleep` looks for a signal after any wake of a PCATCH sleep).
//     The unheld trials in which the sleeper ran before the signal answered
//     the event instead (accept, write, tcp-read, tcp-write own,signal).
//   Darwin, write, close then signal: no trial held; every one answered
//     EPIPE, the sleeper having left its call inside the close. Signal then
//     close: EINTR.
//   Darwin, poll and events: the first wake decides. Own then signal or
//     deadline: 1; signal then own or deadline: EINTR; deadline then own or
//     signal: 0. The drain: own then drain EBADF, deadline then drain 0,
//     signal then drain EINTR; with the drain first no trial held, and every
//     one answered EBADF.
//   Darwin, two sleepers: accept, signal then own: F EINTR, O woken, O
//     accepted. Own then signal: F EINTR, O not woken and still asleep a
//     second later, the connection left queued. read and events: O woken by
//     the event either way (each wakes every sleeper), and answered it.
//   Linux, every call but tcp-write: the call's own event, or the far end's
//     close, in either order with the signal: the event's answer (accept,
//     0 for flock, 1 for read, write, tcp-read, poll and epoll_wait; 0, EPIPE,
//     0 and ECONNRESET for the closes). tcp-write: EINTR either way, and
//     ECONNRESET for the reset either way.
//   Linux, deadlines: poll 1 for own and the deadline in either order, EINTR
//     for the signal and the deadline in either order; epoll_wait 1 and 0
//     respectively.
//   Linux, two sleepers: accept, read and epoll_wait, signal then own: O woken
//     as well as F, F answering the event (and O, for accept and read, then
//     asleep again; for a level-triggered epoll_wait, 1 too). Own then
//     signal: O not woken.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#ifdef __linux__
#include <linux/tcp.h>
#include <stddef.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/sendfile.h>
#include <sys/syscall.h>
#define FLAVOUR "linux"
#else
#include <mach/mach.h>
#include <pthread/qos.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <sys/uio.h>
#define FLAVOUR "darwin"
#endif

static void die(const char *what) { perror(what); _exit(99); }

static int64_t now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

static void sleep_ms(int ms)
{
    struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000L };
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) { }
}

static volatile sig_atomic_t h1_runs = 0;
static void h1(int sig) { (void)sig; h1_runs++; }

static volatile sig_atomic_t pipes_raised = 0;
static void on_sigpipe(int sig) { (void)sig; pipes_raised++; }

static void install(int signo, void (*handler)(int))
{
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = handler;
    sa.sa_flags = 0;
    sigemptyset(&sa.sa_mask);
    if (sigaction(signo, &sa, NULL) != 0) die("sigaction");
}

static void set_nonblocking(int fd, int on)
{
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0) die("F_GETFL");
    if (fcntl(fd, F_SETFL, on ? flags | O_NONBLOCK : flags & ~O_NONBLOCK) != 0) die("F_SETFL");
}

enum call { C_ACCEPT, C_FLOCK, C_READ, C_WRITE, C_TCP_READ, C_TCP_WRITE, C_POLL, C_EVENTS, C_SENDFILE, C_SENDFILE_PART, C_SELECT, C_ACCEPT_TIMED, C_TCP_READ_TIMED, C_UDP_READ_TIMED, C_TCP_WRITE_TIMED, C_SENDFILE_TIMED, C_TCP_WRITE_PART_TIMED };
static const char *call_names[] = { "accept", "flock", "read", "write", "tcp-read", "tcp-write", "poll", "events", "sendfile", "sendfile-part", "select", "accept-timed", "tcp-read-timed", "udp-read-timed", "tcp-write-timed", "sendfile-timed", "tcp-write-part-timed" };

enum event { E_OWN, E_SIGNAL, E_DEADLINE, E_DRAIN, E_CLOSE, E_SHUT, E_SOME };
static const char *event_names[] = { "own", "signal", "deadline", "drain", "close", "shut", "some" };

struct row {
    enum call call;
    int sleepers;
    enum event first;
    enum event second;
};

static int has_deadline(const struct row *row) { return row->first == E_DEADLINE || row->second == E_DEADLINE; }

#define TIMEOUT_MS 100
// A timed socket call's: longer, so that a loaded machine can hold the
// sleepers before it passes.
#define SOCKET_TIMEOUT_MS 150
#define TRIALS 10

// What the calls work on, made before the sleepers start.
static int empty_pipe[2];
static int full_pipe[2];
static int events_fd = -1;
static int lock_holder = -1;
static int lock_waiter = -1;
static int listener = -1;
static struct sockaddr_in listener_address;
static int tcp_mine = -1;
static int tcp_peer = -1;
static int source = -1;
#ifdef __linux__
static int watch = -1;
#endif

#define SOURCE_BYTES (16 << 20)
static int is_timed_write(const struct row *row) { return row->call == C_TCP_WRITE_TIMED || row->call == C_TCP_WRITE_PART_TIMED; }
static int is_sendfile(const struct row *row) { return row->call == C_SENDFILE || row->call == C_SENDFILE_PART || row->call == C_SENDFILE_TIMED; }

struct sleeper {
    pthread_t thread;
    const struct row *row;
    atomic_int entered;
    atomic_int returned;
    int ret;
    int err;
    long long sent;
    int64_t entered_ns;
#ifdef __linux__
    atomic_int tid;
#else
    mach_port_t port;
#endif
};

static struct sleeper sleepers[2];

static int loopback_listener(struct sockaddr_in *address)
{
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) die("socket");
    memset(address, 0, sizeof *address);
    address->sin_family = AF_INET;
    address->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(s, (struct sockaddr *)address, sizeof *address) != 0) die("bind");
    socklen_t length = sizeof *address;
    if (getsockname(s, (struct sockaddr *)address, &length) != 0) die("getsockname");
    if (listen(s, 8) != 0) die("listen");
    return s;
}

static int connect_to(struct sockaddr_in *address)
{
    int c = socket(AF_INET, SOCK_STREAM, 0);
    if (c < 0) die("socket");
    if (connect(c, (struct sockaddr *)address, sizeof *address) != 0) die("connect");
    return c;
}

static void fill(int fd, int times)
{
    static char chunk[4096];
    set_nonblocking(fd, 1);
    // Until a write of one byte has found no room `times` times running, 20 ms
    // apart: a TCP connection goes on moving bytes into the peer's receive
    // buffer for a while after the sender's has filled.
    for (int full = 0; full < times;) {
        int moved = 0;
        for (;;) {
            ssize_t n = write(fd, chunk, sizeof chunk);
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
            if (n < 0) die("fill");
            moved = 1;
        }
        for (;;) {
            ssize_t n = write(fd, chunk, 1);
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
            if (n < 0) die("fill");
            moved = 1;
        }
        full = moved ? 0 : full + 1;
        sleep_ms(20);
    }
    set_nonblocking(fd, 0);
}

// How many bytes drain_spinning has read.
static long long drained = 0;

// Reads `fd` empty without blocking or sleeping, `rounds` times with a
// millisecond's spin between: under Linux's hold, M may not sleep.
static void drain_spinning(int fd, int rounds)
{
    static char chunk[65536];
    set_nonblocking(fd, 1);
    for (int i = 0; i < rounds; i++) {
        ssize_t n;
        while ((n = read(fd, chunk, sizeof chunk)) > 0) drained += n;
        int64_t until = now_ns() + 1000000;
        while (now_ns() < until) { }
    }
}

static void set_timeout(int fd, int option)
{
    struct timeval tv = { 0, SOCKET_TIMEOUT_MS * 1000 };
    if (setsockopt(fd, SOL_SOCKET, option, &tv, sizeof tv) != 0) die("setsockopt timeout");
}

static void set_up(const struct row *row)
{
    if (pipe(empty_pipe) != 0) die("pipe");
    switch (row->call) {
    case C_ACCEPT_TIMED:
        listener = loopback_listener(&listener_address);
        set_timeout(listener, SO_RCVTIMEO);
        break;
    case C_UDP_READ_TIMED: {
        struct sockaddr_in address;
        memset(&address, 0, sizeof address);
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        tcp_mine = socket(AF_INET, SOCK_DGRAM, 0);
        if (tcp_mine < 0) die("socket udp");
        if (bind(tcp_mine, (struct sockaddr *)&address, sizeof address) != 0) die("bind udp");
        socklen_t length = sizeof address;
        if (getsockname(tcp_mine, (struct sockaddr *)&address, &length) != 0) die("getsockname udp");
        tcp_peer = socket(AF_INET, SOCK_DGRAM, 0);
        if (tcp_peer < 0) die("socket udp");
        if (connect(tcp_peer, (struct sockaddr *)&address, sizeof address) != 0) die("connect udp");
        set_timeout(tcp_mine, SO_RCVTIMEO);
        break;
    }
    case C_WRITE:
        if (pipe(full_pipe) != 0) die("pipe");
        fill(full_pipe[1], 3);
        break;
    case C_FLOCK: {
        char path[64];
        snprintf(path, sizeof path, "/tmp/first-wake-lock-%d", (int)getpid());
        lock_holder = open(path, O_RDWR | O_CREAT, 0600);
        lock_waiter = open(path, O_RDWR);
        unlink(path);
        if (lock_holder < 0 || lock_waiter < 0) die("open lock file");
        if (flock(lock_holder, LOCK_EX) != 0) die("flock holder");
        break;
    }
    case C_ACCEPT: listener = loopback_listener(&listener_address); break;
    case C_TCP_READ:
    case C_TCP_READ_TIMED:
    case C_TCP_WRITE:
    case C_TCP_WRITE_TIMED:
    case C_TCP_WRITE_PART_TIMED:
    case C_SENDFILE:
    case C_SENDFILE_PART:
    case C_SENDFILE_TIMED:
    case C_EVENTS: {
        struct sockaddr_in address;
        int l = loopback_listener(&address);
        tcp_mine = connect_to(&address);
        tcp_peer = accept(l, NULL, NULL);
        if (tcp_peer < 0) die("accept");
        close(l);
        if (row->call == C_TCP_WRITE || row->call == C_SENDFILE) fill(tcp_mine, 3);
        // Longer, as Darwin wakes a sleeping writer for each byte that still
        // moves, which starts its timeout again.
        if (row->call == C_TCP_WRITE_TIMED || row->call == C_SENDFILE_TIMED) fill(tcp_mine, 15);
#ifdef __linux__
        if (is_timed_write(row)) {
            watch = epoll_create1(0);
            if (watch < 0) die("epoll_create1");
            struct epoll_event ev = { .events = EPOLLOUT | EPOLLET };
            if (epoll_ctl(watch, EPOLL_CTL_ADD, tcp_mine, &ev) != 0) die("epoll_ctl");
            epoll_wait(watch, &ev, 1, 0);
        }
#endif
        if (row->call == C_TCP_READ_TIMED) set_timeout(tcp_mine, SO_RCVTIMEO);
        if (is_timed_write(row) || row->call == C_SENDFILE_TIMED) set_timeout(tcp_mine, SO_SNDTIMEO);
        if (is_sendfile(row)) {
            char path[64];
            snprintf(path, sizeof path, "/tmp/first-wake-file.XXXXXX");
            source = mkstemp(path);
            if (source < 0) die("mkstemp");
            if (unlink(path) != 0) die("unlink");
            if (ftruncate(source, SOURCE_BYTES) != 0) die("ftruncate");
        }
        if (row->call == C_EVENTS) {
#ifdef __linux__
            events_fd = epoll_create1(0);
            if (events_fd < 0) die("epoll_create1");
            struct epoll_event ev = { .events = EPOLLIN, .data.fd = tcp_mine };
            if (epoll_ctl(events_fd, EPOLL_CTL_ADD, tcp_mine, &ev) != 0) die("epoll_ctl");
#else
            events_fd = kqueue();
            if (events_fd < 0) die("kqueue");
            struct kevent change;
            EV_SET(&change, tcp_mine, EVFILT_READ, EV_ADD, 0, 0, NULL);
            if (kevent(events_fd, &change, 1, NULL, 0, NULL) != 0) die("kevent register");
#endif
        }
        break;
    }
    default: break;
    }
}

static void *sleep_in_call(void *arg)
{
    struct sleeper *s = arg;
    const struct row *row = s->row;
#ifdef __linux__
    atomic_store(&s->tid, (int)syscall(SYS_gettid));
#endif
    char buffer[1000];
    memset(buffer, 'w', sizeof buffer);
    int timeout = has_deadline(row) ? TIMEOUT_MS : -1;
    struct pollfd pfd = { empty_pipe[0], POLLIN, 0 };
    s->entered_ns = now_ns();
    atomic_store(&s->entered, 1);
    int r = 0;
    switch (row->call) {
    case C_ACCEPT_TIMED:
    case C_ACCEPT: r = accept(listener, NULL, NULL); break;
    case C_FLOCK: r = flock(lock_waiter, LOCK_EX); break;
    case C_READ: r = (int)read(empty_pipe[0], buffer, 1); break;
    case C_WRITE: r = (int)write(full_pipe[1], buffer, 1); break;
    case C_TCP_READ_TIMED:
    case C_UDP_READ_TIMED:
    case C_TCP_READ: r = (int)read(tcp_mine, buffer, 1); break;
    case C_TCP_WRITE_PART_TIMED: {
        static char much[32 << 20];
        r = (int)write(tcp_mine, much, sizeof much);
        break;
    }
    case C_TCP_WRITE_TIMED:
    case C_TCP_WRITE: r = (int)write(tcp_mine, buffer, sizeof buffer); break;
    case C_SENDFILE:
    case C_SENDFILE_TIMED:
    case C_SENDFILE_PART: {
        off_t count = row->call == C_SENDFILE_PART ? SOURCE_BYTES : 1000;
#ifdef __linux__
        off_t offset = 0;
        ssize_t n = sendfile(tcp_mine, source, &offset, (size_t)count);
        s->sent = n < 0 ? 0 : n;
        r = n < 0 ? -1 : 0;
#else
        r = sendfile(source, tcp_mine, 0, &count, NULL, 0);
        s->sent = count;
#endif
        break;
    }
    case C_POLL: r = poll(&pfd, 1, timeout); break;
    case C_SELECT: {
        fd_set reading;
        FD_ZERO(&reading);
        FD_SET(empty_pipe[0], &reading);
        struct timeval tv = { 0, timeout * 1000 };
        r = select(empty_pipe[0] + 1, &reading, NULL, NULL, timeout < 0 ? NULL : &tv);
        break;
    }
    case C_EVENTS: {
#ifdef __linux__
        struct epoll_event ev;
        r = epoll_wait(events_fd, &ev, 1, timeout);
#else
        struct kevent ev;
        struct timespec ts = { 0, (long)TIMEOUT_MS * 1000000L };
        r = kevent(events_fd, NULL, 0, &ev, 1, timeout < 0 ? NULL : &ts);
#endif
        break;
    }
    }
    s->err = errno;
    s->ret = r;
    atomic_store(&s->returned, 1);
    return NULL;
}

// Whether `s` is woken (runnable) rather than asleep, and how much it has run.
#ifdef __linux__
static char task_state(int tid)
{
    char path[64];
    snprintf(path, sizeof path, "/proc/self/task/%d/stat", tid);
    FILE *f = fopen(path, "r");
    if (!f) return '?';
    char buf[512];
    size_t n = fread(buf, 1, sizeof buf - 1, f);
    fclose(f);
    buf[n] = 0;
    char *close = strrchr(buf, ')');
    return close && close[1] == ' ' ? close[2] : '?';
}

static int is_woken(struct sleeper *s) { return task_state(atomic_load(&s->tid)) == 'R'; }
static int is_asleep(struct sleeper *s) { return task_state(atomic_load(&s->tid)) == 'S'; }

static unsigned long long times_run(struct sleeper *s)
{
    char path[64];
    snprintf(path, sizeof path, "/proc/self/task/%d/schedstat", atomic_load(&s->tid));
    FILE *f = fopen(path, "r");
    if (!f) return ~0ULL;
    unsigned long long run_ns = 0, wait_ns = 0, slices = 0;
    if (fscanf(f, "%llu %llu %llu", &run_ns, &wait_ns, &slices) != 3) die("schedstat parse");
    fclose(f);
    return slices;
}
#else
// A sleeper that has returned from its call may have exited, and its port
// with it: that is no run state, and as much time run as can be counted.
static int run_state(struct sleeper *s, uint64_t *cpu)
{
    struct thread_extended_info info;
    mach_msg_type_number_t count = THREAD_EXTENDED_INFO_COUNT;
    if (thread_info(s->port, THREAD_EXTENDED_INFO, (thread_info_t)&info, &count) != KERN_SUCCESS) {
        if (cpu) *cpu = UINT64_MAX;
        return -1;
    }
    if (cpu) *cpu = info.pth_user_time + info.pth_system_time;
    return info.pth_run_state;
}

static int is_woken(struct sleeper *s) { return run_state(s, NULL) == TH_STATE_RUNNING; }
static int is_asleep(struct sleeper *s) { return run_state(s, NULL) == TH_STATE_WAITING; }

static unsigned long long times_run(struct sleeper *s)
{
    uint64_t cpu;
    run_state(s, &cpu);
    return cpu;
}
#endif

// Waiting while the sleepers are held: under Linux M spins, since a sleep
// would let them run.
static void pause_held(int64_t ns)
{
#ifdef __linux__
    int64_t until = now_ns() + ns;
    while (now_ns() < until) { }
#else
    struct timespec ts = { (time_t)(ns / 1000000000), (long)(ns % 1000000000) };
    nanosleep(&ts, NULL);
#endif
}

static int wait_until_woken(struct sleeper *s, int64_t ns)
{
    int64_t until = now_ns() + ns;
    while (now_ns() < until) {
        if (is_woken(s)) return 1;
        pause_held(200000);
    }
    return is_woken(s);
}

static void own_event(const struct row *row)
{
    char byte = 'x';
    switch (row->call) {
    case C_ACCEPT_TIMED:
    case C_ACCEPT: connect_to(&listener_address); break;
    case C_FLOCK:
        if (flock(lock_holder, LOCK_UN) != 0) die("unlock");
        break;
    case C_READ:
    case C_POLL:
    case C_SELECT:
        if (write(empty_pipe[1], &byte, 1) != 1) die("write own");
        break;
    case C_WRITE: drain_spinning(full_pipe[0], 1); break;
    case C_TCP_READ:
    case C_TCP_READ_TIMED:
    case C_UDP_READ_TIMED:
    case C_EVENTS:
        if (write(tcp_peer, &byte, 1) != 1) die("send own");
        break;
    case C_SENDFILE:
    case C_SENDFILE_PART:
    case C_TCP_WRITE: drain_spinning(tcp_peer, 30); break;
    // Room for the whole call at the first read, and few rounds, so that the
    // sleeper is held for as short a time as may be.
    case C_SENDFILE_TIMED:
    case C_TCP_WRITE_PART_TIMED:
    case C_TCP_WRITE_TIMED: drain_spinning(tcp_peer, 3); break;
    }
}

static void event(const struct row *row, enum event e, struct sleeper *front, int64_t deadline_ns, int is_first)
{
    switch (e) {
    case E_OWN: own_event(row); break;
    case E_SIGNAL: pthread_kill(front->thread, SIGUSR1); break;
    case E_DEADLINE:
        // As the second event: by the time this returns the deadline has
        // passed. As the first, the caller waits for it to wake the sleeper.
        if (!is_first) {
            int64_t remaining = deadline_ns + 20000000 - now_ns();
            if (remaining > 0) pause_held(remaining);
        }
        break;
    case E_DRAIN:
        if (close(events_fd) != 0) die("close kqueue");
        break;
    case E_CLOSE:
        switch (row->call) {
        case C_READ: close(empty_pipe[1]); break;
        case C_WRITE: close(full_pipe[0]); break;
        case C_TCP_READ:
            if (shutdown(tcp_peer, SHUT_WR) != 0) die("shutdown");
            break;
        case C_SENDFILE:
        case C_SENDFILE_PART:
        case C_SENDFILE_TIMED:
        case C_TCP_WRITE_TIMED:
        case C_TCP_WRITE: close(tcp_peer); break;
        default: die("close event on a call with no far end");
        }
        break;
    case E_SOME: {
        static char some[65536];
        int64_t until = now_ns() + 100000000;
        set_nonblocking(tcp_peer, 1);
        while (!is_woken(front) && now_ns() < until)
        {
            ssize_t n = read(tcp_peer, some, sizeof some);
            if (n > 0) drained += n;
            else pause_held(1000000);
        }
        break;
    }
    case E_SHUT:
        if (shutdown(tcp_mine, SHUT_WR) != 0) die("shutdown");
        break;
    }
}

#ifdef __APPLE__
static atomic_int spin = 0;
static pthread_t spinners[256];
static int spinner_count = 0;

static void *spinner(void *arg)
{
    (void)arg;
    while (atomic_load(&spin)) { }
    return NULL;
}
#endif

#ifdef __linux__
static void pin_fifo(pthread_attr_t *attr, int priority)
{
    cpu_set_t cpus;
    CPU_ZERO(&cpus);
    CPU_SET(0, &cpus);
    struct sched_param param = { .sched_priority = priority };
    if (pthread_attr_setaffinity_np(attr, sizeof cpus, &cpus) != 0) die("setaffinity");
    if (pthread_attr_setinheritsched(attr, PTHREAD_EXPLICIT_SCHED) != 0) die("setinheritsched");
    if (pthread_attr_setschedpolicy(attr, SCHED_FIFO) != 0) die("setschedpolicy");
    if (pthread_attr_setschedparam(attr, &param) != 0) die("setschedparam");
}

static void become_fifo_on_cpu0(int priority)
{
    cpu_set_t cpus;
    CPU_ZERO(&cpus);
    CPU_SET(0, &cpus);
    if (sched_setaffinity(0, sizeof cpus, &cpus) != 0) die("sched_setaffinity");
    struct sched_param param = { .sched_priority = priority };
    if (sched_setscheduler(0, SCHED_FIFO, &param) != 0) die("sched_setscheduler");
}
#endif

static void hold(void)
{
#ifdef __linux__
    become_fifo_on_cpu0(50);
#else
    atomic_store(&spin, 1);
    spinner_count = 2 * (int)sysconf(_SC_NPROCESSORS_ONLN);
    if (spinner_count > 256) spinner_count = 256;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_set_qos_class_np(&attr, QOS_CLASS_USER_INITIATED, 0);
    for (int i = 0; i < spinner_count; i++)
        if (pthread_create(&spinners[i], &attr, spinner, NULL) != 0) die("pthread_create spinner");
    sleep_ms(5);
#endif
}

static void let_go(void)
{
#ifdef __linux__
    struct sched_param param = { .sched_priority = 0 };
    if (sched_setscheduler(0, SCHED_OTHER, &param) != 0) die("sched_setscheduler other");
#else
    atomic_store(&spin, 0);
    for (int i = 0; i < spinner_count; i++) pthread_join(spinners[i], NULL);
#endif
}

static void start_sleeper(struct sleeper *s, const struct row *row)
{
    s->row = row;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
#ifdef __linux__
    pin_fifo(&attr, 10);
#else
    pthread_attr_set_qos_class_np(&attr, QOS_CLASS_BACKGROUND, 0);
#endif
    if (pthread_create(&s->thread, &attr, sleep_in_call, s) != 0) die("pthread_create");
#ifdef __APPLE__
    s->port = pthread_mach_thread_np(s->thread);
#endif
    while (!atomic_load(&s->entered)) sleep_ms(1);
    int64_t limit = is_sendfile(row) ? 10000000000LL : 2000000000LL;
    int64_t until = now_ns() + limit;
    while (!is_asleep(s)) {
        if (now_ns() > until) die("sleeper never slept");
        sleep_ms(1);
    }
    sleep_ms(5);
    if (!is_asleep(s) || atomic_load(&s->returned)) die("sleeper did not stay asleep");
}

// One trial's answer, as the child reports it to the parent.
struct outcome {
    int woken;
    int held;
    int other_woken;
    int front_returned;
    int front_ret;
    int front_errno;
    int other_returned;
    int other_ret;
    int other_errno;
    int h1;
    int first_ms;
    int woken_ms;
    // What the connection had taken: for a sendfile before the first event, and
    // for a Linux tcp-write-part-timed as the sleeper was let go.
    // A sendfile's: its count, the SIGPIPEs raised, and SO_ERROR.
    long long taken;
    long long sent;
    int pipes;
    int so_error;
    int off;
    // A Linux tcp-write-timed's: whether its return raised an event, and whether
    // an edge followed, or -1 for not asked.
    int raised;
    int edge;
    int left;
    int pushed;
};

// How many bytes the connection holds, sent and not read.
static long long connection_holds(void)
{
    int unread = 0;
    if (ioctl(tcp_peer, FIONREAD, &unread) != 0) die("FIONREAD");
    int unsent = 0;
#ifdef __linux__
    if (ioctl(tcp_mine, TIOCOUTQ, &unsent) != 0) die("TIOCOUTQ");
#else
    socklen_t length = sizeof unsent;
    if (getsockopt(tcp_mine, SOL_SOCKET, SO_NWRITE, &unsent, &length) != 0) die("SO_NWRITE");
#endif
    return (long long)unread + unsent;
}

#ifdef __linux__
static struct tcp_info tcp_information(void)
{
    struct tcp_info info;
    memset(&info, 0, sizeof info);
    socklen_t length = sizeof info;
    if (getsockopt(tcp_mine, IPPROTO_TCP, TCP_INFO, &info, &length) != 0) die("TCP_INFO");
    if (length < offsetof(struct tcp_info, tcpi_segs_in)) die("TCP_INFO is short");
    return info;
}
#endif

// How many bytes this end's connection has taken to send, plus a constant: those
// the peer has acknowledged, and those it has not.
static long long connection_took(void)
{
#ifdef __linux__
    long long acknowledged = -1;
    int waiting = 0;
    for (;;) {
        struct tcp_info info = tcp_information();
        long long now = (long long)info.tcpi_bytes_acked;
        // No acknowledgement has come since the queue was asked about.
        if (now == acknowledged) return now + waiting;
        acknowledged = now;
        if (ioctl(tcp_mine, TIOCOUTQ, &waiting) != 0) die("TIOCOUTQ");
    }
#else
    return 0;
#endif
}

static struct outcome run_trial(const struct row *row)
{
    alarm(is_sendfile(row) ? 30 : 10);
    install(SIGUSR1, h1);
    if (is_sendfile(row)) install(SIGPIPE, on_sigpipe);
    else signal(SIGPIPE, SIG_IGN);
#ifdef __APPLE__
    pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
#endif
    set_up(row);

    long long took_before = row->call == C_TCP_WRITE_PART_TIMED ? connection_took() : 0;

    for (int i = 0; i < row->sleepers; i++) start_sleeper(&sleepers[i], row);

#ifdef __linux__
    int front_index = row->call == C_EVENTS ? row->sleepers - 1 : 0;
#else
    int front_index = 0;
#endif
    struct sleeper *front = &sleepers[front_index];
    struct sleeper *other = row->sleepers == 2 ? &sleepers[1 - front_index] : NULL;
    int timeout_ms = row->call >= C_ACCEPT_TIMED ? SOCKET_TIMEOUT_MS : TIMEOUT_MS;
    int64_t deadline_ns = front->entered_ns + (int64_t)timeout_ms * 1000000;

    long long taken = 0;
    if (row->call == C_SENDFILE_PART) {
        // Until the connection has taken nothing more for 60 ms.
        for (int still = 0; still < 3;) {
            long long holds = connection_holds();
            still = holds == taken ? still + 1 : 0;
            taken = holds;
            sleep_ms(20);
        }
    }

    hold();
    unsigned long long before = times_run(front);

    struct outcome o;
    memset(&o, 0, sizeof o);
    o.taken = taken;
    int64_t now_ns1 = now_ns();
    o.first_ms = (int)((now_ns1 - front->entered_ns) / 1000000);
    // Asked just before the first event, so that nothing else woke it.
    int asleep = is_asleep(front);
    event(row, row->first, front, deadline_ns, 1);
    o.woken = wait_until_woken(front, row->first == E_DEADLINE ? 1000000000LL : 200000000LL);
    int64_t now_ns2 = now_ns();
    o.woken_ms = (int)((now_ns2 - front->entered_ns) / 1000000);
    // Darwin's close of a kqueue waits for the sleeper to leave its kevent,
    // and its close of a pipe's read end for a writer asleep on the pipe to
    // leave its write (measured: no trial with that close first held), so
    // that the sleeper runs inside the close: for such a close second,
    // `held` says that the sleeper had not run when the close began.
    int second_waits = row->second == E_DRAIN || (row->second == E_CLOSE && row->call == C_WRITE);
    unsigned long long middle = times_run(front);
    int returned_before_second = atomic_load(&front->returned);
    event(row, row->second, front, deadline_ns, 0);
    pause_held(5000000);
    if (row->call == C_TCP_WRITE_PART_TIMED) {
        // The sleeper is held, so it takes nothing more.
        o.taken = connection_took() - took_before;
    }
    if (other) o.other_woken = wait_until_woken(other, 50000000LL);
    unsigned long long after = times_run(front);
    o.held = before == middle && !returned_before_second
             && (second_waits || (middle == after && !atomic_load(&front->returned)));
    // The first event must have woken the sleeper before its deadline, unless
    // it is the deadline, which must have come.
    int timed = has_deadline(row) || row->call >= C_ACCEPT_TIMED;
    if (row->first == E_DEADLINE ? o.woken_ms < timeout_ms : timed && o.woken_ms >= timeout_ms) o.held = 0;
    if (!asleep) o.held = 0;

#ifdef __linux__
    unsigned segments = 0;
    if (watch >= 0) {
        struct epoll_event ev;
        epoll_wait(watch, &ev, 1, 0);
        int unread = 0;
        if (ioctl(tcp_mine, TIOCOUTQ, &unread) != 0) die("TIOCOUTQ");
        o.left = unread > 0;
        struct tcp_info info = tcp_information();
        segments = info.tcpi_segs_out;
    }
#endif
    let_go();

    int64_t limit = is_sendfile(row) || row->call >= C_ACCEPT_TIMED ? 5000000000LL : 1000000000LL;
    for (int i = 0; i < row->sleepers; i++) {
        int64_t until = now_ns() + limit;
        while (!atomic_load(&sleepers[i].returned) && now_ns() < until) sleep_ms(1);
    }
    o.front_returned = atomic_load(&front->returned);
    o.front_ret = front->ret;
    o.front_errno = front->err;
    if (other) {
        o.other_returned = atomic_load(&other->returned);
        o.other_ret = other->ret;
        o.other_errno = other->err;
    }
    o.h1 = h1_runs;
    o.edge = -1;
#ifdef __linux__
    if (watch >= 0 && o.front_returned) {
        // The watch made before the sleeper slept is the only one, since adding
        // another would mark a full socket out of space.
        struct epoll_event ev;
        // At once, since a marked socket's queue may drain by itself later, which
        // is for `edge` to report.
        o.raised = epoll_wait(watch, &ev, 1, 0);
        struct tcp_info info = tcp_information();
        o.pushed = info.tcpi_segs_out != segments;
        if (row->first != E_CLOSE && row->second != E_CLOSE) {
            int unread = 0;
            if (ioctl(tcp_mine, TIOCOUTQ, &unread) != 0) die("TIOCOUTQ");
            char byte = 'x';
            // With nothing queued the send has room, and so marks nothing.
            if (unread == 0 && send(tcp_mine, &byte, 1, MSG_DONTWAIT) != 1) die("send a byte");
            for (int i = 0; i < 10; i++) {
                drain_spinning(tcp_peer, 1);
                sleep_ms(3);
            }
            o.edge = epoll_wait(watch, &ev, 1, 50);
        }
    }
    if (watch >= 0) close(watch);
#endif
    if (is_sendfile(row) && o.front_returned) {
        o.sent = front->sent;
        o.pipes = pipes_raised;
        socklen_t length = sizeof o.so_error;
        if (getsockopt(tcp_mine, SOL_SOCKET, SO_ERROR, &o.so_error, &length) != 0) die("SO_ERROR");
        if (row->call == C_SENDFILE_PART && row->first != E_CLOSE && row->second != E_CLOSE) {
            for (int i = 0; i < 20; i++) {
                drain_spinning(tcp_peer, 1);
                sleep_ms(5);
            }
            o.off = drained != o.sent;
        }
    }
    return o;
}

static void describe(char *out, size_t size, const struct row *row, int returned, int ret, int err, long long taken)
{
    if (!returned)
        snprintf(out, size, "asleep");
    else if (ret < 0)
        snprintf(out, size, "%s",
                 err == EINTR        ? "EINTR"
                 : err == EAGAIN     ? "EAGAIN"
                 : err == EBADF      ? "EBADF"
                 : err == EPIPE      ? "EPIPE"
                 : err == ECONNRESET ? "ECONNRESET"
                                     : strerror(err));
    else if (row->call == C_ACCEPT || row->call == C_ACCEPT_TIMED)
        snprintf(out, size, "accepted");
    else if (row->call == C_TCP_WRITE_PART_TIMED)
        snprintf(out, size, "%s", ret == 32 << 20 ? "all" : ret == taken ? "same" : ret > taken ? "more" : "fewer");
    else
        snprintf(out, size, "%d", ret);
}

static const char *errno_name(int err)
{
    return err == 0            ? "0"
           : err == EINTR      ? "EINTR"
           : err == EAGAIN     ? "EAGAIN"
           : err == EPIPE      ? "EPIPE"
           : err == ECONNRESET ? "ECONNRESET"
                               : strerror(err);
}

static void describe_sendfile(char *out, size_t size, const struct row *row, const struct outcome *o)
{
    if (!o->front_returned) {
        snprintf(out, size, "asleep");
        return;
    }
    long long whole = row->call == C_SENDFILE_PART ? SOURCE_BYTES : 1000;
    const char *sent = o->sent == 0          ? "none"
                       : o->sent == whole    ? "all"
                       : o->sent == o->taken ? "same"
                       : o->sent > o->taken  ? "more"
#ifdef __APPLE__
                                             : "same";
#else
                                             : "fewer";
#endif
    const char *answer = errno_name(o->front_ret < 0 ? o->front_errno : 0);
    const char *left = errno_name(o->so_error);
    snprintf(out, size, "%s,%s%s,%s%s", answer, sent, o->pipes ? "!" : "", left, o->off ? ",OFF" : "");
}

static const char *only = NULL;

// Prints each distinct answer of `answers` with how many times it occurs.
static void tally(char answers[][160], int count)
{
    int counted[TRIALS] = { 0 };
    for (int i = 0; i < count; i++) {
        if (counted[i]) continue;
        int n = 0;
        for (int j = i; j < count; j++)
            if (!counted[j] && strcmp(answers[i], answers[j]) == 0) {
                counted[j] = 1;
                n++;
            }
        printf(" [%s]x%d", answers[i], n);
    }
}

static void run_row(const struct row *row)
{
    char label[128];
    snprintf(label, sizeof label, "%s call=%s sleepers=%d order=%s,%s", FLAVOUR, call_names[row->call], row->sleepers,
             event_names[row->first], event_names[row->second]);
    if (only && !strstr(label, only)) return;

    // Each held trial's answer, as text, to count them.
    char answers[TRIALS][160];
    int held_count = 0;
    char unheld[TRIALS][160];
    int unheld_count = 0;

    for (int trial = 0; trial < TRIALS; trial++) {
        int channel[2];
        if (pipe(channel) != 0) die("pipe");
        fflush(stdout);
        pid_t child = fork();
        if (child < 0) die("fork");
        if (child == 0) {
            close(channel[0]);
            struct outcome o = run_trial(row);
            if (write(channel[1], &o, sizeof o) != sizeof o) die("report");
            _exit(0);
        }
        close(channel[1]);
        struct outcome o;
        ssize_t got = read(channel[0], &o, sizeof o);
        close(channel[0]);
        int status;
        if (waitpid(child, &status, 0) != child) die("waitpid");
        if (got != sizeof o || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            printf("%s trial=%d failed (status %d)\n", label, trial, status);
            continue;
        }
        char front[64], other[32] = "-";
        if (is_sendfile(row)) describe_sendfile(front, sizeof front, row, &o);
        else describe(front, sizeof front, row, o.front_returned, o.front_ret, o.front_errno, o.taken);
        if (o.edge >= 0) snprintf(front + strlen(front), sizeof front - strlen(front), ",left=%d%s,raised=%d,edge=%d",
                                   o.left, o.pushed ? ",pushed" : "", o.raised, o.edge);
        if (row->sleepers == 2) describe(other, sizeof other, row, o.other_returned, o.other_ret, o.other_errno, o.taken);
        printf("%s trial=%d first-at=%dms woken-by=%dms woken=%d held=%d front=%s h1=%d", label, trial, o.first_ms,
               o.woken_ms, o.woken, o.held, front, o.h1);
        if (row->sleepers == 2) printf(" other-woken=%d other=%s", o.other_woken, other);
        printf("\n");
        char *slot = o.woken && o.held ? answers[held_count++] : unheld[unheld_count++];
        if (row->sleepers == 2)
            snprintf(slot, 160, "front=%s other-woken=%d other=%s", front, o.other_woken, other);
        else
            snprintf(slot, 160, "front=%s", front);
    }

    printf("%s summary held=%d/%d", label, held_count, TRIALS);
    tally(answers, held_count);
    printf(" unheld:");
    tally(unheld, unheld_count);
    printf("\n");
}

int main(int argc, char **argv)
{
    if (argc > 1) only = argv[1];
    setvbuf(stdout, NULL, _IOLBF, 0);
    struct utsname u;
    uname(&u);
    printf("# %s %s %s, uid %d\n", u.sysname, u.release, u.machine, (int)getuid());

    static const enum call single[] = { C_ACCEPT, C_FLOCK, C_READ, C_WRITE, C_TCP_READ, C_TCP_WRITE, C_POLL, C_EVENTS };
    for (size_t i = 0; i < sizeof single / sizeof single[0]; i++) {
        struct row a = { single[i], 1, E_OWN, E_SIGNAL };
        struct row b = { single[i], 1, E_SIGNAL, E_OWN };
        run_row(&a);
        run_row(&b);
    }

    static const enum call far_ends[] = { C_READ, C_WRITE, C_TCP_READ, C_TCP_WRITE };
    for (size_t i = 0; i < 4; i++) {
        struct row a = { far_ends[i], 1, E_CLOSE, E_SIGNAL };
        struct row b = { far_ends[i], 1, E_SIGNAL, E_CLOSE };
        run_row(&a);
        run_row(&b);
    }

    static const enum call timed[] = { C_POLL, C_EVENTS };
    static const enum event against[] = { E_OWN, E_SIGNAL };
    for (size_t i = 0; i < 2; i++)
        for (size_t j = 0; j < 2; j++) {
            struct row a = { timed[i], 1, E_DEADLINE, against[j] };
            struct row b = { timed[i], 1, against[j], E_DEADLINE };
            run_row(&a);
            run_row(&b);
        }

#ifdef __APPLE__
    static const enum event beside_drain[] = { E_DEADLINE, E_OWN, E_SIGNAL };
    for (size_t j = 0; j < 3; j++) {
        struct row a = { C_EVENTS, 1, E_DRAIN, beside_drain[j] };
        struct row b = { C_EVENTS, 1, beside_drain[j], E_DRAIN };
        run_row(&a);
        run_row(&b);
    }
#endif

    static const enum call queued[] = { C_ACCEPT, C_READ, C_EVENTS };
    for (size_t i = 0; i < 3; i++) {
        struct row a = { queued[i], 2, E_SIGNAL, E_OWN };
        struct row b = { queued[i], 2, E_OWN, E_SIGNAL };
        run_row(&a);
        run_row(&b);
    }

    // Only when asked for: their output is another file.
    if (only && strstr(only, "timed")) {
        static const enum call timed_sockets[] = { C_ACCEPT_TIMED, C_TCP_READ_TIMED, C_UDP_READ_TIMED, C_TCP_WRITE_TIMED,
                                                   C_SENDFILE_TIMED };
        static const enum event pairs[][2] = { { E_DEADLINE, E_OWN }, { E_DEADLINE, E_SIGNAL }, { E_OWN, E_SIGNAL },
                                               { E_DEADLINE, E_CLOSE } };
        for (size_t i = 0; i < 5; i++)
            for (size_t j = 0; j < 4; j++) {
                // The far end's going is measured of the sends.
                if (pairs[j][1] == E_CLOSE && i < 3) continue;
                struct row a = { timed_sockets[i], 1, pairs[j][0], pairs[j][1] };
                struct row b = { timed_sockets[i], 1, pairs[j][1], pairs[j][0] };
                run_row(&a);
                run_row(&b);
            }
#ifdef __linux__
        static const enum event beside[] = { E_DEADLINE, E_SIGNAL };
        static const enum call writes[] = { C_TCP_WRITE_TIMED, C_TCP_WRITE_PART_TIMED };
        for (size_t i = 0; i < 2; i++)
            for (size_t j = 0; j < 2; j++) {
                struct row a = { writes[i], 1, E_SOME, beside[j] };
                struct row b = { C_TCP_WRITE_PART_TIMED, 1, i == 0 ? E_OWN : beside[1 - j], beside[j] };
                run_row(&a);
                run_row(&b);
            }
#endif
    }

#ifdef __APPLE__
    if (only && strstr(only, "select")) {
        static const enum event beside_select[][2] = { { E_OWN, E_SIGNAL }, { E_DEADLINE, E_OWN }, { E_DEADLINE, E_SIGNAL } };
        for (size_t j = 0; j < 3; j++) {
            struct row a = { C_SELECT, 1, beside_select[j][0], beside_select[j][1] };
            struct row b = { C_SELECT, 1, beside_select[j][1], beside_select[j][0] };
            run_row(&a);
            run_row(&b);
        }
    }
#endif

    if (!only || !strstr(only, "sendfile")) return 0;

    static const enum call files[] = { C_SENDFILE, C_SENDFILE_PART };
    static const enum event beside_signal[] = { E_OWN, E_CLOSE, E_SHUT };
    for (size_t i = 0; i < 2; i++)
        for (size_t j = 0; j < 3; j++) {
            struct row a = { files[i], 1, beside_signal[j], E_SIGNAL };
            struct row b = { files[i], 1, E_SIGNAL, beside_signal[j] };
            run_row(&a);
            run_row(&b);
        }
    return 0;
}
