// What sendmsg(2) answers on a connected TCP socket: the order in which it
// checks its header, its iovec count, its iovec array, its iovecs, its name,
// its control buffer, its flags and its descriptor; and, once it reaches the
// connection, whether it is send(2) of its iovecs' bytes gathered in order,
// a short count, EAGAIN, a sleep and EPIPE included. The UDP counterpart,
// whose sections T1 and T4 follow, is
// docs/plans/2026-10-18-udp-data-path/udp-msg.c (Y1 and Y4).
//
// Build and run:
//   Darwin: cc -Wall -O0 -o /tmp/tm tcp-sendmsg.c -lpthread && /tmp/tm
//   Linux:  container run --rm -v "$PWD":/probe gcc:14 sh -c
//             'gcc -Wall -O0 -o /tmp/tm /probe/tcp-sendmsg.c -lpthread && /tmp/tm'
//
// Every row starts from a fresh connection over 127.0.0.1, so no row's answer
// depends on another's. Each line is `<section> <key>=<value>...:
// <key>=<value>...`, the inputs before the colon and what was seen after it,
// for a test to parse. SIGPIPE is caught, and counted.
//
// The payload is a pattern: byte i of the buffer is i % 251. The iovecs are
// slices of it that do not follow one another in it, so that the bytes a peer
// receives say which iovec, and which byte of it, each came from. `received`
// is the count the peer read and whether those bytes are the prefix, of that
// length, of the iovecs' bytes gathered in order (`ok`), or not (`bad`).
//
// Sections:
//   T1  sendmsg on a connected socket, the sender in a state (`open`, or
//       `shutwr`: having shut its own sending side), each argument crossed as
//       udp-msg.c's Y1 crosses them: the default of every dimension, then each
//       one changed, then each two of different dimensions changed (the
//       header alone). The name's values are a NULL one, the peer's own
//       address, another address nobody listens at, and the malformed ones.
//       Seen: the answer, SIGPIPEs raised, what the peer received, and
//       SO_ERROR at the sender afterwards. The sender has an SO_SNDTIMEO of
//       300 ms, since the peer reads only once the call returns: a call with
//       more to send than fits (one `huge` iovec whose range Linux finds
//       mapped, which `huge-iovec.c` shows depends on where the payload lies)
//       returns a short count, or EAGAIN, rather than sleeping for good.
//   T4  whether sendmsg reads its header before it looks the descriptor up:
//       a header, an iovec array or a name that faults, an iovec count of
//       1025, an iovec whose length is negative as a `ssize_t`, and a
//       msg_namelen of 0xffffffff, through a closed descriptor, a pipe's read
//       end and a connected TCP socket.
//   T6  sendmsg to a connection with no room, or room for part, non-blocking
//       (O_NONBLOCK, or MSG_DONTWAIT): the sender's buffers are filled with
//       send(2) until EAGAIN, the peer reads `drained` bytes (or the whole
//       filler, if that is less), and after 100 ms
//       sendmsg of three iovecs of `each` bytes is made, under SO_SNDTIMEO of
//       300 ms, so that a call which sleeps (as Darwin's does under
//       MSG_DONTWAIT) returns. Seen: its answer, whether it slept (returned
//       100 ms or more after it was made), and once the peer has read
//       everything, whether the bytes after the filler are the gathered
//       prefix of that length. How much room a drain makes is the kernel's
//       own business (Darwin's counts vary from run to run); the columns
//       that matter are `slept` and the prefix.
//   T7  a blocking sendmsg of three iovecs of `each` bytes on a thread, to a
//       peer that, after 200 ms, reads everything (`reader=all`), reads up to
//       1 MiB and then nothing until the call has returned (`part`), or reads only
//       once the call has returned (`none`); the call interrupted by a SIGUSR1
//       with a handler (no SA_RESTART), sent from a thread of its own, after
//       300 ms (`signal`) or not. `part` with a signal is a call woken by the
//       read, that takes more and sleeps again, then is interrupted: more than
//       `none` with a signal takes, which is what shows the progress. The
//       sender has an SO_SNDTIMEO of 10 s, and a call that runs into it (a
//       signal that came before the call slept) ends the probe, unrecorded. Seen: its answer, whether it slept (returned 100 ms
//       or more after it was made), and what the peer received.
//   T8  the description's status flags (F_GETFL) before and after a sendmsg
//       of three bytes, and after a write(2) of three, through the same
//       descriptor: Darwin marks a description that a write has moved bytes
//       through (FWASWRITTEN, 0x10000), which Linux has no bit for.
//   T9  which memory a sendmsg reads once it is woken: a blocking sendmsg of
//       iovecs of 8 MiB, 8 MiB and 1 MiB, to a peer that reads nothing for
//       200 ms, by which time the call sleeps before reaching the third. Then
//       the third iovec, in the array the header names, is pointed elsewhere
//       (`redirected`), and the bytes at its old base are overwritten with
//       0xFE, a value the pattern never holds (`current`); the peer then
//       reads everything. Seen: the answer, and how many of the third iovec's
//       bytes the peer received as the call found them at its entry
//       (`copied`), as they are at the old base now (`current`), as they are
//       at the new base, or as none of those. The sender has an SO_SNDTIMEO
//       of 10 s, and a call that runs into it (the peer having taken a quiet
//       300 ms as the end) ends the probe, unrecorded.
//
// Sections may be named as arguments (`/tmp/tm T1 T4`); with none, all run.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

// An address nothing maps, hidden from the compiler's own checks.
static void *volatile unmapped = (void *)1;

static volatile sig_atomic_t sigpipes = 0;
static void on_sigpipe(int s) { (void)s; sigpipes++; }
static void on_sigusr1(int s) { (void)s; }

static const char *ename(int e)
{
    switch (e) {
    case EAGAIN: return "EAGAIN";
    case EMSGSIZE: return "EMSGSIZE";
    case EDESTADDRREQ: return "EDESTADDRREQ";
    case EISCONN: return "EISCONN";
    case EINVAL: return "EINVAL";
    case EAFNOSUPPORT: return "EAFNOSUPPORT";
    case ECONNREFUSED: return "ECONNREFUSED";
    case ECONNRESET: return "ECONNRESET";
    case EACCES: return "EACCES";
    case EADDRNOTAVAIL: return "EADDRNOTAVAIL";
    case EFAULT: return "EFAULT";
    case ENOTCONN: return "ENOTCONN";
    case ENAMETOOLONG: return "ENAMETOOLONG";
    case EOPNOTSUPP: return "EOPNOTSUPP";
    case ENOBUFS: return "ENOBUFS";
    case EPIPE: return "EPIPE";
    case EBADF: return "EBADF";
    case ENOTSOCK: return "ENOTSOCK";
    case EINTR: return "EINTR";
    case 0: return "0";
    default: {
        static char buf[32];
        snprintf(buf, sizeof buf, "errno%d", e);
        return buf;
    }
    }
}

static const char *res(ssize_t r, int e)
{
    static char bufs[8][48];
    static int next = 0;
    char *b = bufs[next++ % 8];
    if (r < 0) snprintf(b, 48, "-1 %s", ename(e));
    else snprintf(b, 48, "%zd", r);
    return b;
}

static struct sockaddr_in at(uint32_t host, uint16_t port)
{
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
#ifdef __APPLE__
    a.sin_len = sizeof a;
#endif
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(host);
    a.sin_port = htons(port);
    return a;
}

static uint16_t portof(int s)
{
    struct sockaddr_in a;
    socklen_t len = sizeof a;
    if (getsockname(s, (struct sockaddr *)&a, &len) != 0) return 0;
    return ntohs(a.sin_port);
}

static int listener = -1;

static void make_listener(void)
{
    listener = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = at(INADDR_LOOPBACK, 0);
    if (bind(listener, (struct sockaddr *)&a, sizeof a) != 0) { perror("bind"); exit(1); }
    if (listen(listener, 64) != 0) { perror("listen"); exit(1); }
}

// A fresh connection: the sender's end in `*s`, the peer's in `*p`.
static void connection(int *s, int *p)
{
    *s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in to = at(INADDR_LOOPBACK, portof(listener));
    if (connect(*s, (struct sockaddr *)&to, sizeof to) != 0) { perror("connect"); exit(1); }
    *p = accept(listener, NULL, NULL);
    if (*p < 0) { perror("accept"); exit(1); }
}

// A port nobody holds.
static uint16_t unheld_port(void)
{
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = at(INADDR_LOOPBACK, 0);
    if (bind(s, (struct sockaddr *)&a, sizeof a) != 0) { perror("bind"); exit(1); }
    uint16_t p = portof(s);
    close(s);
    return p;
}

static int sock_error(int s)
{
    int v = -1;
    socklen_t len = sizeof v;
    if (getsockopt(s, SOL_SOCKET, SO_ERROR, &v, &len) != 0) return -errno;
    return v;
}

static void nonblocking(int s) { fcntl(s, F_SETFL, fcntl(s, F_GETFL) | O_NONBLOCK); }

static double now_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000.0 + t.tv_nsec / 1e6;
}

// ---------------------------------------------------------------- the pattern

#define PAYLOAD (64 * 1024 * 1024)
static unsigned char *payload;

static void make_payload(void)
{
    payload = malloc(PAYLOAD);
    if (!payload) { perror("malloc"); exit(1); }
    for (size_t i = 0; i < PAYLOAD; i++) payload[i] = (unsigned char)(i % 251);
}

static struct iovec iovs[2000];

// Whether `got`, `n` bytes, are the first `n` of the iovecs `iovs[0..niovs)`
// gathered in order.
static int is_gathered_prefix(const unsigned char *got, size_t n, const struct iovec *v, int count)
{
    size_t at_ = 0;
    for (int i = 0; i < count && at_ < n; i++) {
        size_t take = v[i].iov_len;
        if (take > n - at_) take = n - at_;
        if (memcmp(got + at_, v[i].iov_base, take) != 0) return 0;
        at_ += take;
    }
    return at_ == n;
}

// Everything the peer `p` can read within `ms` of quiet, into `into` (up to
// `cap` bytes): its count.
static size_t read_all(int p, unsigned char *into, size_t cap, int ms)
{
    size_t n = 0;
    for (;;) {
        struct pollfd q = { p, POLLIN, 0 };
        if (poll(&q, 1, ms) <= 0) break;
        ssize_t r = recv(p, into + n, cap - n, MSG_DONTWAIT);
        if (r <= 0) break;
        n += (size_t)r;
        if (n == cap) break;
    }
    return n;
}

static unsigned char *received;
#define RECEIVED (128 * 1024 * 1024)

// ---------------------------------------------------------------- the crossing

#define MAXDIMS 8

struct dim {
    const char *name;
    int count;
    const char *const *values;
};

static void cross(const struct dim *dims, int ndims, const int *defaults, void (*row)(const int *choice, void *), void *ctx)
{
    int choice[MAXDIMS];
    memcpy(choice, defaults, sizeof(int) * (size_t)ndims);
    row(choice, ctx);
    for (int v = 0; v < dims[0].count; v++) {
        if (v == defaults[0]) continue;
        memcpy(choice, defaults, sizeof(int) * (size_t)ndims);
        choice[0] = v;
        row(choice, ctx);
    }
    for (int d = 1; d < ndims; d++)
        for (int v = 0; v < dims[d].count; v++) {
            if (v == defaults[d]) continue;
            memcpy(choice, defaults, sizeof(int) * (size_t)ndims);
            choice[d] = v;
            row(choice, ctx);
        }
    for (int d = 1; d < ndims; d++)
        for (int e = d + 1; e < ndims; e++)
            for (int v = 0; v < dims[d].count; v++) {
                if (v == defaults[d]) continue;
                for (int w = 0; w < dims[e].count; w++) {
                    if (w == defaults[e]) continue;
                    memcpy(choice, defaults, sizeof(int) * (size_t)ndims);
                    choice[d] = v;
                    choice[e] = w;
                    row(choice, ctx);
                }
            }
}

static int is(const struct dim *dims, const int *choice, int d, const char *value)
{
    return !strcmp(dims[d].values[choice[d]], value);
}

static void print_inputs(const char *section, const char *key, const char *value, const struct dim *dims, int ndims,
                         const int *choice)
{
    printf("%s %s=%s", section, key, value);
    for (int d = 0; d < ndims; d++) printf(" %s=%s", dims[d].name, dims[d].values[choice[d]]);
    printf(":");
}

static void set_iovlen(struct msghdr *m, const char *count)
{
    if (!strcmp(count, "neg")) m->msg_iovlen = (__typeof__(m->msg_iovlen))-1;
    else m->msg_iovlen = (__typeof__(m->msg_iovlen))strtoul(count, NULL, 10);
}

// A page holding a copy of `m`, made read-only.
static struct msghdr *readonly_copy(const struct msghdr *m)
{
    void *page = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (page == MAP_FAILED) { perror("mmap"); exit(1); }
    memcpy(page, m, sizeof *m);
    if (mprotect(page, 4096, PROT_READ) != 0) { perror("mprotect"); exit(1); }
    return page;
}

// ---------------------------------------------------------------- T1

static const char *const t1_headers[] = { "mapped", "unmapped", "readonly" };
static const char *const t1_counts[] = { "2", "0", "1", "1024", "1025", "neg" };
static const char *const t1_arrays[] = { "mapped", "unmapped" };
static const char *const t1_iovecs[] = { "good", "base0", "base1", "neg0", "huge", "empty", "firstempty" };
static const char *const t1_names[] = { "null",     "peer",      "other",  "nulllen16", "len0",
                                        "len8",     "len129",    "unmapped", "family99", "inet6" };
static const char *const t1_controls[] = { "none", "nulllen16", "unmapped16", "zero16" };
static const char *const t1_flags[] = { "0", "nosignal", "dontwait", "oob" };

static const struct dim t1_dims[] = {
    { "header", 3, t1_headers }, { "iovlen", 6, t1_counts },   { "array", 2, t1_arrays },  { "iov", 7, t1_iovecs },
    { "name", 10, t1_names },    { "control", 4, t1_controls }, { "flags", 4, t1_flags },
};
#define T1DIMS 7

static void t1_row(const int *choice, void *ctx)
{
    const char *state = ctx;
    const struct dim *dims = t1_dims;

    int s, p;
    connection(&s, &p);
    struct timeval tv = { 0, 300000 };
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    if (!strcmp(state, "shutwr")) shutdown(s, SHUT_WR);

    memset(iovs, 0, sizeof iovs);
    // Three bytes from two places in the pattern that do not follow one
    // another: bytes 10 and 11, then byte 100.
    iovs[0].iov_base = payload + 10;
    iovs[0].iov_len = 2;
    iovs[1].iov_base = payload + 100;
    iovs[1].iov_len = 1;
    if (is(dims, choice, 3, "base0")) iovs[0].iov_base = unmapped;
    else if (is(dims, choice, 3, "base1")) iovs[1].iov_base = unmapped;
    else if (is(dims, choice, 3, "neg0")) iovs[0].iov_len = (size_t)1 << (sizeof(size_t) * 8 - 1);
    else if (is(dims, choice, 3, "huge")) { iovs[0].iov_len = SIZE_MAX >> 1; iovs[1].iov_len = SIZE_MAX >> 1; }
    else if (is(dims, choice, 3, "empty")) { iovs[0].iov_len = 0; iovs[1].iov_len = 0; }
    else if (is(dims, choice, 3, "firstempty")) iovs[0].iov_len = 0;

    static unsigned char name[512];
    memset(name, 0, sizeof name);
    struct sockaddr_in peer;
    socklen_t peerlen = sizeof peer;
    getpeername(s, (struct sockaddr *)&peer, &peerlen);
    struct sockaddr_in good = peer;
    socklen_t namelen = sizeof good;
    void *namep = name;
    if (is(dims, choice, 4, "null")) { namep = NULL; namelen = 0; }
    else if (is(dims, choice, 4, "other")) { uint16_t other_port = unheld_port(); good.sin_port = htons(other_port); }
    else if (is(dims, choice, 4, "nulllen16")) namep = NULL;
    else if (is(dims, choice, 4, "len0")) namelen = 0;
    else if (is(dims, choice, 4, "len8")) namelen = 8;
    else if (is(dims, choice, 4, "len129")) namelen = 129;
    else if (is(dims, choice, 4, "unmapped")) namep = unmapped;
    else if (is(dims, choice, 4, "family99")) good.sin_family = 99;
    memcpy(name, &good, sizeof good);
    if (is(dims, choice, 4, "inet6")) {
        struct sockaddr_in6 six;
        memset(&six, 0, sizeof six);
#ifdef __APPLE__
        six.sin6_len = sizeof six;
#endif
        six.sin6_family = AF_INET6;
        six.sin6_port = peer.sin_port;
        six.sin6_addr = in6addr_loopback;
        memcpy(name, &six, sizeof six);
        namelen = sizeof six;
    }

    static unsigned char control[64];
    memset(control, 0, sizeof control);
    void *controlp = NULL;
    size_t controllen = 0;
    if (is(dims, choice, 5, "nulllen16")) controllen = 16;
    else if (is(dims, choice, 5, "unmapped16")) { controlp = unmapped; controllen = 16; }
    else if (is(dims, choice, 5, "zero16")) { controlp = control; controllen = 16; }

    struct msghdr m;
    memset(&m, 0, sizeof m);
    m.msg_name = namep;
    m.msg_namelen = namelen;
    m.msg_iov = is(dims, choice, 2, "unmapped") ? unmapped : iovs;
    set_iovlen(&m, dims[1].values[choice[1]]);
    m.msg_control = controlp;
    m.msg_controllen = (__typeof__(m.msg_controllen))controllen;
    m.msg_flags = 0x7fffffff;

    const struct msghdr *mp = &m;
    if (is(dims, choice, 0, "unmapped")) mp = unmapped;
    else if (is(dims, choice, 0, "readonly")) mp = readonly_copy(&m);

    int flags = 0;
    if (is(dims, choice, 6, "nosignal")) flags = MSG_NOSIGNAL;
    else if (is(dims, choice, 6, "dontwait")) flags = MSG_DONTWAIT;
    else if (is(dims, choice, 6, "oob")) flags = MSG_OOB;

    sigpipes = 0;
    ssize_t got = sendmsg(s, mp, flags);
    int e = errno;
    int raised = sigpipes;
    if (is(dims, choice, 0, "readonly")) munmap((void *)mp, 4096);

    size_t n = read_all(p, received, RECEIVED, 30);
    int count = is(dims, choice, 1, "1024") ? 1024 : is(dims, choice, 1, "1") ? 1 : 2;
    print_inputs("T1", "state", state, dims, T1DIMS, choice);
    const char *answer = res(got, e);
    const char *gathered = is_gathered_prefix(received, n, iovs, count) ? "ok" : "bad";
    int error = sock_error(s);
    printf(" answer=%s sigpipe=%d received=%zu/%s error=%d\n", answer, raised, n, gathered, error);
    close(s);
    close(p);
}

static void section_t1(void)
{
    const int defaults[T1DIMS] = { 0, 0, 0, 0, 0, 0, 0 };
    cross(t1_dims, T1DIMS, defaults, t1_row, "open");
    cross(t1_dims, T1DIMS, defaults, t1_row, "shutwr");
}

// ---------------------------------------------------------------- T4

static void section_t4(void)
{
    int fds[2];
    if (pipe(fds) != 0) { perror("pipe"); exit(1); }
    int s, p;
    connection(&s, &p);
    int closed = socket(AF_INET, SOCK_STREAM, 0);
    close(closed);
    struct { const char *name; int fd; } targets[] = { { "closed", closed }, { "pipe", fds[0] }, { "tcp", s } };
    const char *faults[] = { "header", "array", "name", "iovlen1025", "neg0", "namelenffffffff", "base0" };
    static unsigned char buf[16];
    for (size_t i = 0; i < sizeof targets / sizeof *targets; i++)
        for (size_t f = 0; f < sizeof faults / sizeof *faults; f++) {
            const char *fault = faults[f];
            memset(iovs, 0, sizeof iovs);
            iovs[0].iov_base = !strcmp(fault, "base0") ? unmapped : buf;
            iovs[0].iov_len = !strcmp(fault, "neg0") ? (size_t)1 << (sizeof(size_t) * 8 - 1) : sizeof buf;
            struct sockaddr_in to = at(INADDR_LOOPBACK, unheld_port());
            struct msghdr m;
            memset(&m, 0, sizeof m);
            m.msg_name = !strcmp(fault, "name") ? unmapped : (void *)&to;
            m.msg_namelen = !strcmp(fault, "namelenffffffff") ? 0xffffffffu : sizeof to;
            m.msg_iov = !strcmp(fault, "array") ? unmapped : iovs;
            m.msg_iovlen = !strcmp(fault, "iovlen1025") ? 1025 : 1;
            struct msghdr *mp = !strcmp(fault, "header") ? unmapped : &m;
            sigpipes = 0;
            ssize_t got = sendmsg(targets[i].fd, mp, 0);
            int e = errno;
            size_t n = targets[i].fd == s ? read_all(p, received, RECEIVED, 30) : 0;
            const char *name1 = targets[i].name;
            const char *res1 = res(got, e);
            printf("T4 fd=%s fault=%s: answer=%s received=%zu\n", name1, fault, res1, n);
        }
    close(fds[0]);
    close(fds[1]);
    close(s);
    close(p);
}

// ---------------------------------------------------------------- T6

// Fills the sender's buffers, and the peer's, with send(2) until EAGAIN:
// the count sent.
static size_t fill(int s)
{
    int was = fcntl(s, F_GETFL);
    nonblocking(s);
    size_t total = 0;
    for (;;) {
        ssize_t r = send(s, payload, 65536, 0);
        if (r < 0) break;
        total += (size_t)r;
    }
    // Let the loopback settle, and fill again what it freed.
    usleep(50000);
    for (;;) {
        ssize_t r = send(s, payload, 65536, 0);
        if (r < 0) break;
        total += (size_t)r;
    }
    fcntl(s, F_SETFL, was);
    return total;
}

static void section_t6(void)
{
    const char *modes[] = { "nonblock", "dontwait" };
    const size_t drains[] = { 0, 1, 1000, 65536, 400000 };
    const size_t eachs[] = { 100, 50000, 300000 };
    for (size_t md = 0; md < 2; md++)
        for (size_t d = 0; d < sizeof drains / sizeof *drains; d++)
            for (size_t ea = 0; ea < sizeof eachs / sizeof *eachs; ea++) {
                int s, p;
                connection(&s, &p);
                if (md == 0) nonblocking(s);
                size_t filler = fill(s);
                // The peer reads `drained` bytes of the filler.
                size_t drain = drains[d] < filler ? drains[d] : filler;
                size_t drained = 0;
                while (drained < drain) {
                    ssize_t r = recv(p, received, drain - drained, 0);
                    if (r <= 0) break;
                    drained += (size_t)r;
                }
                usleep(100000);
                size_t each = eachs[ea];
                memset(iovs, 0, sizeof iovs);
                iovs[0].iov_base = payload + 1000003;
                iovs[1].iov_base = payload + 7;
                iovs[2].iov_base = payload + 5000011;
                iovs[0].iov_len = each;
                iovs[1].iov_len = each;
                iovs[2].iov_len = each;
                struct msghdr m;
                memset(&m, 0, sizeof m);
                m.msg_iov = iovs;
                m.msg_iovlen = 3;
                struct timeval tv = { 0, 300000 };
                setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
                double start = now_ms();
                ssize_t got = sendmsg(s, &m, md == 1 ? MSG_DONTWAIT : 0);
                int e = errno;
                double took = now_ms() - start;
                // The peer reads the rest of the filler, then what sendmsg sent.
                size_t rest = filler - drained;
                size_t skipped = 0;
                while (skipped < rest) {
                    ssize_t r = recv(p, received, rest - skipped < (size_t)RECEIVED ? rest - skipped : (size_t)RECEIVED, 0);
                    if (r <= 0) break;
                    skipped += (size_t)r;
                }
                size_t n = read_all(p, received, RECEIVED, 100);
                const char *modes1 = modes[md];
                size_t drains1 = drains[d];
                const char *res2 = res(got, e);
                char *is_gathered_prefix1 = is_gathered_prefix(received, n, iovs, 3) ? "ok" : "bad";
                printf("T6 mode=%s drained=%zu each=%zu: answer=%s slept=%s received=%zu/%s\n", modes1, drains1, each,
                       res2, took >= 100 ? "yes" : "no", n, is_gathered_prefix1);
                close(s);
                close(p);
            }
}

// ---------------------------------------------------------------- T7

struct t7 {
    int s;
    size_t each;
    ssize_t got;
    int e;
    double took;
};

static void *t7_sender(void *arg)
{
    struct t7 *t = arg;
    struct msghdr m;
    memset(&m, 0, sizeof m);
    m.msg_iov = iovs;
    m.msg_iovlen = 3;
    double start = now_ms();
    t->got = sendmsg(t->s, &m, 0);
    t->e = errno;
    t->took = now_ms() - start;
    if (t->took >= 9000) {
        fprintf(stderr, "T7: a sendmsg of %zu bytes ran into its SO_SNDTIMEO; the signal came before it slept\n",
                3 * t->each);
        exit(1);
    }
    return NULL;
}

struct t7_signal {
    pthread_t target;
};

static void *t7_signaller(void *arg)
{
    struct t7_signal *t = arg;
    usleep(300000);
    pthread_kill(t->target, SIGUSR1);
    return NULL;
}

static void section_t7(void)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_sigusr1;
    sigaction(SIGUSR1, &sa, NULL);
    const size_t eachs[] = { 1000, 4 * 1024 * 1024, 16 * 1024 * 1024 };
    const char *readers[] = { "none", "all", "part" };
    for (int reader = 0; reader < 3; reader++)
        for (int signal_ = 0; signal_ <= 1; signal_++)
            for (size_t ea = 0; ea < sizeof eachs / sizeof *eachs; ea++) {
                if (reader != 1 && !signal_ && eachs[ea] > 1000) continue; // would sleep for good
                int s, p;
                connection(&s, &p);
                size_t each = eachs[ea];
                memset(iovs, 0, sizeof iovs);
                iovs[0].iov_base = payload + 30000001;
                iovs[1].iov_base = payload + 3;
                iovs[2].iov_base = payload + 10000019;
                iovs[0].iov_len = each;
                iovs[1].iov_len = each;
                iovs[2].iov_len = each;
                struct timeval tv = { 10, 0 };
                setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
                struct t7 t = { s, each, 0, 0, 0 };
                pthread_t th;
                pthread_create(&th, NULL, t7_sender, &t);
                struct t7_signal sig = { th };
                pthread_t signaller;
                if (signal_) pthread_create(&signaller, NULL, t7_signaller, &sig);
                size_t n = 0;
                if (reader == 1) {
                    usleep(200000);
                    n = read_all(p, received, RECEIVED, 300);
                } else if (reader == 2) {
                    usleep(200000);
                    n = read_all(p, received, 1024 * 1024, 50);
                }
                // The signaller names the sender, so it is joined first.
                if (signal_) pthread_join(signaller, NULL);
                pthread_join(th, NULL);
                if (reader != 1) n += read_all(p, received + n, RECEIVED - n, 300);
                const char *readers1 = readers[reader];
                const char *res3 = res(t.got, t.e);
                char *took1 = t.took >= 100 ? "yes" : "no";
                char *is_gathered_prefix2 = is_gathered_prefix(received, n, iovs, 3) ? "ok" : "bad";
                printf("T7 reader=%s signal=%s each=%zu: answer=%s slept=%s received=%zu/%s\n", readers1,
                       signal_ ? "yes" : "no", each, res3, took1, n,
                       is_gathered_prefix2);
                close(s);
                close(p);
            }
}

// ---------------------------------------------------------------- T8

static void section_t8(void)
{
    int s, p;
    connection(&s, &p);
    memset(iovs, 0, sizeof iovs);
    iovs[0].iov_base = payload + 10;
    iovs[0].iov_len = 2;
    iovs[1].iov_base = payload + 100;
    iovs[1].iov_len = 1;
    struct msghdr m;
    memset(&m, 0, sizeof m);
    m.msg_iov = iovs;
    m.msg_iovlen = 2;
    int before = fcntl(s, F_GETFL);
    ssize_t got = sendmsg(s, &m, 0);
    int e = errno;
    int after = fcntl(s, F_GETFL);
    ssize_t wrote = write(s, "abc", 3);
    int afterwrite = fcntl(s, F_GETFL);
    printf("T8 call=sendmsg: answer=%s before=0x%x after=0x%x write=%zd afterwrite=0x%x\n", res(got, e), before, after,
           wrote, afterwrite);
    close(s);
    close(p);
}

// ---------------------------------------------------------------- T9

static void *t9_sender(void *arg)
{
    struct t7 *t = arg;
    struct msghdr m;
    memset(&m, 0, sizeof m);
    m.msg_iov = iovs;
    m.msg_iovlen = 3;
    double start = now_ms();
    t->got = sendmsg(t->s, &m, 0);
    t->e = errno;
    t->took = now_ms() - start;
    if (t->took >= 9000) {
        fprintf(stderr, "T9: the sendmsg ran into its SO_SNDTIMEO; the peer stopped reading before it finished\n");
        exit(1);
    }
    return NULL;
}

static void section_t9(void)
{
    int s, p;
    connection(&s, &p);
    const size_t big = 8 * 1024 * 1024, last = 1024 * 1024;
    const size_t old_base = 50000017, new_base = 60000023;
    memset(iovs, 0, sizeof iovs);
    iovs[0].iov_base = payload + 3;
    iovs[0].iov_len = big;
    iovs[1].iov_base = payload + 20000003;
    iovs[1].iov_len = big;
    iovs[2].iov_base = payload + old_base;
    iovs[2].iov_len = last;
    struct timeval tv = { 10, 0 };
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    struct t7 t = { s, 0, 0, 0, 0 };
    pthread_t th;
    pthread_create(&th, NULL, t9_sender, &t);
    usleep(200000);
    iovs[2].iov_base = payload + new_base;
    memset(payload + old_base, 0xFE, last);
    size_t n = read_all(p, received, RECEIVED, 300);
    pthread_join(th, NULL);
    size_t copied = 0, current = 0, redirected = 0, other = 0;
    for (size_t i = 0; i < last && 2 * big + i < n; i++) {
        unsigned char b = received[2 * big + i];
        if (b == 0xFE) current++;
        else if (b == (unsigned char)((old_base + i) % 251)) copied++;
        else if (b == (unsigned char)((new_base + i) % 251)) redirected++;
        else other++;
    }
    for (size_t i = 0; i < last; i++) payload[old_base + i] = (unsigned char)((old_base + i) % 251);
    const char *res4 = res(t.got, t.e);
    printf("T9 change=both: answer=%s slept=%s received=%zu copied=%zu current=%zu redirected=%zu other=%zu\n",
           res4, t.took >= 100 ? "yes" : "no", n, copied, current, redirected, other);
    close(s);
    close(p);
}

static int wanted(int argc, char **argv, const char *section)
{
    if (argc < 2) return 1;
    for (int i = 1; i < argc; i++)
        if (!strcmp(argv[i], section)) return 1;
    return 0;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_sigpipe;
    sigaction(SIGPIPE, &sa, NULL);
    make_payload();
    received = malloc(RECEIVED);
    if (!received) { perror("malloc"); exit(1); }
    make_listener();
    if (wanted(argc, argv, "T1")) section_t1();
    if (wanted(argc, argv, "T4")) section_t4();
    if (wanted(argc, argv, "T6")) section_t6();
    if (wanted(argc, argv, "T7")) section_t7();
    if (wanted(argc, argv, "T8")) section_t8();
    if (wanted(argc, argv, "T9")) section_t9();
    return 0;
}
