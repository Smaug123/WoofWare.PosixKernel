// What recvmsg(2) answers on a connected TCP socket: the order in which it
// checks its header, its iovec count, its iovec array, its iovecs and its
// descriptor; whether, once it reaches the connection, it is recv(2) into its
// iovecs in order; and what it writes back to its header. The UDP counterpart is
// docs/plans/2026-10-18-udp-data-path/udp-msg.c (Y2 to Y4).
//
// Build and run:
//   Darwin: cc -Wall -O0 -o /tmp/tr tcp-recvmsg.c -lpthread && /tmp/tr
//   Linux:  run-linux.sh
//
// Every row starts from a fresh connection over 127.0.0.1. Each line is
// `<section> <key>=<value>...: <key>=<value>...`, the inputs before the colon
// and what was seen after it. The header's msg_namelen and msg_controllen start
// as the row says, and its msg_flags as 0x5A5A0000, which no call leaves by
// writing them; a header at an address nothing maps shows `-` for each. The
// peer sends bytes 1, 2, 3, ...; every buffer starts as 0xEE.
// In what was seen, `v0` and `v1` are how many bytes, from its start, of each
// iovec changed; `order` whether those bytes are the stream's in order; `name`
// how many of the name's bytes changed; `left` what recv(MSG_DONTWAIT) of the
// socket answers next; and `soerr` SO_ERROR then.
//
// Sections:
//   R1  a non-blocking recvmsg on a connection in a state: `empty`; `data`,
//       five bytes queued; `fin`, the peer closed; `datafin`, both; `reset`. For
//       each state every argument at its default, then each one changed, then
//       each two of different arguments changed.
//   R3  a blocking recvmsg on a socket holding nothing (`tcp`, an empty
//       connection; or `udp`). Once it is seen asleep in the call (Linux:
//       /proc/self/task/<tid>/stat says S and .../syscall names recvmsg; Darwin:
//       its Mach run state is TH_STATE_WAITING, which it can be nowhere else),
//       `mutate` changes nothing (`none`); the iovec array's bases (`bases`);
//       the header's msg_name, msg_namelen and msg_iovlen (`header`); or its
//       msg_namelen alone, to 8 or to 0xffffffff (`namelen8`, `namelenneg`).
//       Then five bytes, a FIN or a reset arrive (`data`, `fin`, `reset`); or a
//       signal does, whose handler was installed with or without SA_RESTART
//       (`restart`, `signal`), and, only if the call goes on to sleep again,
//       five bytes after it. A row whose signal was not handled ends the probe.
//   R4  a header, an iovec array and a count that fail, through a closed
//       descriptor, a pipe, a listener and an unconnected socket.
//   R5  a non-blocking recvmsg whose first iovec is the header's own
//       msg_namelen, so that the bytes received say what it holds: 8, or
//       0xffffffff (`neg`), for a name that is NULL or not.
//   R6  a non-blocking recvmsg whose name faults, with an msg_namelen of 8.
//   R7  a non-blocking recvmsg whose one iovec is the whole header, whose
//       padding held 0x11111111 and 0x22222222, and which receives bytes of
//       0x77 over all of it. Seen: whether msg_iov is as it was, and the padding
//       after msg_namelen and the last there is (Darwin: after msg_iovlen; Linux:
//       after msg_flags).
//   R8  a non-blocking recvmsg of a UDP socket whose name lies in the header:
//       over msg_name and msg_namelen (`at=name`), or over msg_iov and, on Linux
//       8 bytes of msg_iovlen, on Darwin that and its padding (`at=iov`). Seen:
//       whether each field the source's 16 bytes would cover is as it was
//       (`kept`), or holds those bytes (`source`); and msg_namelen.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>
#ifdef __APPLE__
#include <mach/mach.h>
#else
#include <sys/syscall.h>
#endif

static void *volatile unmapped = (void *)1;
#define FLAGS_BEFORE 0x5A5A0000

static void die(const char *what) { perror(what); exit(1); }
static atomic_int handled;
static void on_signal(int s) { (void)s; atomic_fetch_add(&handled, 1); }
static void sleep_ms(int ms) { struct timespec t = { ms / 1000, (ms % 1000) * 1000000L }; while (nanosleep(&t, &t) != 0 && errno == EINTR) {} }

static const char *ename(int e)
{
    switch (e) {
    case EAGAIN: return "EAGAIN";
    case EMSGSIZE: return "EMSGSIZE";
    case EINVAL: return "EINVAL";
    case ECONNRESET: return "ECONNRESET";
    case EFAULT: return "EFAULT";
    case ENOTCONN: return "ENOTCONN";
    case EOPNOTSUPP: return "EOPNOTSUPP";
    case EBADF: return "EBADF";
    case ENOTSOCK: return "ENOTSOCK";
    case EINTR: return "EINTR";
    case ENOBUFS: return "ENOBUFS";
    case ENOMEM: return "ENOMEM";
    default: { static char b[32]; snprintf(b, sizeof b, "errno%d", e); return b; }
    }
}

static void print_result(const char *key, ssize_t r, int e)
{
    if (r < 0) printf(" %s=%s", key, ename(e)); else printf(" %s=%zd", key, r);
}

static int listener = -1;

static void make_listener(void)
{
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    listener = socket(AF_INET, SOCK_STREAM, 0);
    if (listener < 0 || bind(listener, (struct sockaddr *)&a, sizeof a) != 0 || listen(listener, 64) != 0) die("listener");
}

static void connection(int *s, int *p)
{
    struct sockaddr_in a;
    socklen_t len = sizeof a;
    if (getsockname(listener, (struct sockaddr *)&a, &len) != 0) die("getsockname");
    *s = socket(AF_INET, SOCK_STREAM, 0);
    if (*s < 0 || connect(*s, (struct sockaddr *)&a, sizeof a) != 0) die("connect");
    *p = accept(listener, NULL, NULL);
    if (*p < 0) die("accept");
}

// Two UDP sockets, each connected to the other.
static void datagram_pair(int *s, int *p)
{
    struct sockaddr_in a[2];
    int fd[2];
    for (int i = 0; i < 2; i++) {
        socklen_t len = sizeof a[i];
        memset(&a[i], 0, sizeof a[i]);
        a[i].sin_family = AF_INET;
        a[i].sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        fd[i] = socket(AF_INET, SOCK_DGRAM, 0);
        if (fd[i] < 0 || bind(fd[i], (struct sockaddr *)&a[i], sizeof a[i]) != 0 || getsockname(fd[i], (struct sockaddr *)&a[i], &len) != 0) die("udp");
    }
    for (int i = 0; i < 2; i++) if (connect(fd[i], (struct sockaddr *)&a[1 - i], sizeof a[i]) != 0) die("connect");
    *s = fd[0]; *p = fd[1];
}

static void open_pair(const char *sock, int *s, int *p) { if (!strcmp(sock, "udp")) datagram_pair(s, p); else connection(s, p); }

static void send_five(int p)
{
    unsigned char b[5] = { 1, 2, 3, 4, 5 };
    if (send(p, b, 5, 0) != 5) die("send");
}

static void reset(int p)
{
    struct linger l = { 1, 0 };
    if (setsockopt(p, SOL_SOCKET, SO_LINGER, &l, sizeof l) != 0) die("SO_LINGER");
    close(p);
}

// Waits for the peer's FIN, which the bytes ahead of it do not show.
static void settle_fin(int s)
{
#ifdef __APPLE__
    const short fin = POLLHUP;
#else
    const short fin = POLLRDHUP;
#endif
    for (int tries = 0; tries < 2000; tries++) {
        struct pollfd q = { s, fin, 0 };
        if (poll(&q, 1, 0) < 0) die("poll");
        if (q.revents & fin) return;
        sleep_ms(1);
    }
    fprintf(stderr, "no FIN arrived\n");
    exit(1);
}

static void settle(int s)
{
    struct pollfd q = { s, POLLIN, 0 };
    if (poll(&q, 1, 2000) != 1) { fprintf(stderr, "nothing arrived\n"); exit(1); }
    sleep_ms(1);
}

// ------------------------------------------------------------ the arguments

enum { D_HEADER, D_COUNT, D_ARRAY, D_BASE, D_LEN, D_NAME, D_NAMELEN, D_CONTROL, D_CONTROLLEN, D_FLAGS, NDIMS };

static const char *const headers[] = { "ok", "faults", "readonly" };
static const char *const counts[] = { "2", "0", "1", "1024", "1025", "neg" };
static const char *const arrays[] = { "ok", "faults" };
static const char *const bases[] = { "ok", "first", "second" };
static const char *const lens[] = { "2,4", "0,4", "1,2", "0,0", "neg", "intmax", "pair" };
static const char *const names[] = { "null", "buffer", "faults" };
static const char *const namelens[] = { "0", "8", "16", "0x7fffffff", "0xffffffff" };
static const char *const controls[] = { "null", "buffer", "faults" };
static const char *const controllens[] = { "0", "64" };
static const char *const flagses[] = { "0", "PEEK", "DONTWAIT", "TRUNC", "NOSIGNAL", "PEEK|DONTWAIT" };

static const struct { const char *name; int count; const char *const *values; } dims[NDIMS] = {
    { "header", 3, headers }, { "count", 6, counts }, { "array", 2, arrays }, { "base", 3, bases }, { "len", 7, lens },
    { "name", 3, names }, { "namelen", 5, namelens }, { "control", 3, controls }, { "controllen", 2, controllens }, { "flags", 6, flagses },
};

static unsigned char b0[16], b1[16], c0[16], c1[16], name[128], control[64];
static struct iovec vectors[1100];
static struct msghdr *readonly_page;

static int is(const int *c, int d, const char *v) { return strcmp(dims[d].values[c[d]], v) == 0; }

static int flag_word(const int *c)
{
    if (is(c, D_FLAGS, "PEEK")) return MSG_PEEK;
    if (is(c, D_FLAGS, "DONTWAIT")) return MSG_DONTWAIT;
    if (is(c, D_FLAGS, "TRUNC")) return MSG_TRUNC;
    if (is(c, D_FLAGS, "NOSIGNAL")) return MSG_NOSIGNAL;
    if (is(c, D_FLAGS, "PEEK|DONTWAIT")) return MSG_PEEK | MSG_DONTWAIT;
    return 0;
}

static void fill(const int *c, struct msghdr *m)
{
    memset(b0, 0xEE, sizeof b0); memset(b1, 0xEE, sizeof b1); memset(c0, 0xEE, sizeof c0); memset(c1, 0xEE, sizeof c1);
    memset(name, 0xEE, sizeof name); memset(control, 0xEE, sizeof control);
    for (int i = 0; i < 1100; i++) { vectors[i].iov_base = b1; vectors[i].iov_len = 0; }
    vectors[0].iov_base = is(c, D_BASE, "first") ? unmapped : b0;
    vectors[1].iov_base = is(c, D_BASE, "second") ? unmapped : b1;
    size_t l0 = 2, l1 = 4;
    if (is(c, D_LEN, "0,4")) l0 = 0;
    if (is(c, D_LEN, "1,2")) { l0 = 1; l1 = 2; }
    if (is(c, D_LEN, "0,0")) l0 = l1 = 0;
    if (is(c, D_LEN, "neg")) l0 = (size_t)-1;
    if (is(c, D_LEN, "intmax")) l0 = 0x7fffffff;
    if (is(c, D_LEN, "pair")) l0 = l1 = 0x7fffffff;
    vectors[0].iov_len = l0; vectors[1].iov_len = l1;
    memset(m, 0, sizeof *m);
    m->msg_iov = is(c, D_ARRAY, "faults") ? unmapped : vectors;
    m->msg_iovlen = is(c, D_COUNT, "neg") ? (__typeof__(m->msg_iovlen))-1 : (__typeof__(m->msg_iovlen))strtoul(dims[D_COUNT].values[c[D_COUNT]], NULL, 10);
    m->msg_name = is(c, D_NAME, "null") ? NULL : is(c, D_NAME, "faults") ? unmapped : name;
    m->msg_namelen = (socklen_t)strtoul(dims[D_NAMELEN].values[c[D_NAMELEN]], NULL, 0);
    m->msg_control = is(c, D_CONTROL, "null") ? NULL : is(c, D_CONTROL, "faults") ? unmapped : control;
    m->msg_controllen = (__typeof__(m->msg_controllen))strtoul(dims[D_CONTROLLEN].values[c[D_CONTROLLEN]], NULL, 0);
    m->msg_flags = FLAGS_BEFORE;
}

static int changed(const unsigned char *b, int cap) { int n = 0; for (int i = 0; i < cap; i++) if (b[i] != 0xEE) n = i + 1; return n; }

static void print_header(const struct msghdr *m);

static void print_seen(const unsigned char *x0, const unsigned char *x1, const struct msghdr *m)
{
    int n0 = changed(x0, 16), n1 = changed(x1, 16), next = 1, ok = 1;
    for (int i = 0; i < n0; i++) if (x0[i] != next++) ok = 0;
    for (int i = 0; i < n1; i++) if (x1[i] != next++) ok = 0;
    printf(" v0=%d v1=%d order=%s", n0, n1, ok ? "ok" : "bad");
    print_header(m);
}

static void print_header(const struct msghdr *m)
{
    int named = changed(name, 128);
    int controls_ = changed(control, 64);
    printf(" name=%d control=%d", named, controls_);
    if (!m) { printf(" namelen=- controllen=- flags=-"); return; } // A header at no address.
    printf(" namelen=0x%x controllen=0x%llx", (unsigned)m->msg_namelen, (unsigned long long)m->msg_controllen);
    if (m->msg_flags == FLAGS_BEFORE) printf(" flags=kept"); else printf(" flags=0x%x", (unsigned)m->msg_flags);
}

static void print_after(int s)
{
    unsigned char b[64];
    ssize_t r = recv(s, b, sizeof b, MSG_DONTWAIT);
    print_result("left", r, errno);
    int v = -1; socklen_t len = sizeof v;
    if (getsockopt(s, SOL_SOCKET, SO_ERROR, &v, &len) != 0) die("SO_ERROR");
    printf(" soerr=%s", v == 0 ? "0" : ename(v));
}

static void r1_row(const char *state, const int *c)
{
    int s, p;
    connection(&s, &p);
    int status = fcntl(s, F_GETFL);
    if (fcntl(s, F_SETFL, status | O_NONBLOCK) != 0) die("fcntl");
    int peer_open = 1;
    if (!strcmp(state, "data") || !strcmp(state, "datafin")) send_five(p);
    if (!strcmp(state, "fin") || !strcmp(state, "datafin")) { close(p); peer_open = 0; }
    if (!strcmp(state, "reset")) { reset(p); peer_open = 0; }
    if (!strcmp(state, "datafin")) settle_fin(s);
    else if (strcmp(state, "empty")) settle(s);
    struct msghdr m, *use = &m;
    fill(c, &m);
    if (is(c, D_HEADER, "readonly")) {
        if (mprotect(readonly_page, 16384, PROT_READ | PROT_WRITE) != 0) die("mprotect");
        *readonly_page = m;
        if (mprotect(readonly_page, 16384, PROT_READ) != 0) die("mprotect");
        use = readonly_page;
    }
    if (is(c, D_HEADER, "faults")) use = unmapped;
    errno = 0;
    ssize_t r;
    int word = flag_word(c);
    r = recvmsg(s, use, word);
    int e = errno;
    printf("R1 state=%s", state);
    for (int d = 0; d < NDIMS; d++) printf(" %s=%s", dims[d].name, dims[d].values[c[d]]);
    printf(":");
    print_result("r", r, e);
    print_seen(b0, b1, use == unmapped ? NULL : use);
    print_after(s);
    printf("\n");
    close(s);
    if (peer_open) close(p);
}

static void r1(void)
{
    static const char *const states[] = { "empty", "data", "fin", "datafin", "reset" };
    for (int st = 0; st < 5; st++) {
        int c[NDIMS] = { 0 };
        r1_row(states[st], c);
        for (int d = 0; d < NDIMS; d++)
            for (int v = 1; v < dims[d].count; v++) { memset(c, 0, sizeof c); c[d] = v; r1_row(states[st], c); }
        for (int d = 0; d < NDIMS; d++)
            for (int e = d + 1; e < NDIMS; e++)
                for (int v = 1; v < dims[d].count; v++)
                    for (int w = 1; w < dims[e].count; w++) { memset(c, 0, sizeof c); c[d] = v; c[e] = w; r1_row(states[st], c); }
    }
}

// ---------------------------------------------------------------- R3

struct sleeper {
    int s;
    struct msghdr *m;
    ssize_t r;
    int e;
    atomic_int entering;
    atomic_int done;
#ifdef __APPLE__
    mach_port_t thread;
#else
    pid_t tid;
#endif
};

// Whether the thread of `w`, which has set `entering`, is asleep in its recvmsg.
#ifdef __APPLE__
static int asleep(struct sleeper *w)
{
    thread_basic_info_data_t info;
    mach_msg_type_number_t count = THREAD_BASIC_INFO_COUNT;
    if (thread_info(w->thread, THREAD_BASIC_INFO, (thread_info_t)&info, &count) != KERN_SUCCESS) return 0;
    return info.run_state == TH_STATE_WAITING;
}
#else
static int asleep(struct sleeper *w)
{
    char path[64], text[256], state = 0;
    long call = -1;
    snprintf(path, sizeof path, "/proc/self/task/%d/stat", (int)w->tid);
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    size_t n = fread(text, 1, sizeof text - 1, f);
    fclose(f);
    text[n] = 0;
    char *end = strrchr(text, ')');
    if (end) state = end[2];
    snprintf(path, sizeof path, "/proc/self/task/%d/syscall", (int)w->tid);
    f = fopen(path, "r");
    if (!f && errno == ENOENT) return 0; // It has exited since.
    if (!f) die("/proc/self/task/<tid>/syscall");
    if (fscanf(f, "%ld", &call) != 1) call = -1;
    fclose(f);
    return state == 'S' && call == SYS_recvmsg;
}
#endif

static void *sleep_in_recvmsg(void *arg)
{
    struct sleeper *w = arg;
    sigset_t set;
    sigemptyset(&set); sigaddset(&set, SIGUSR1);
    if (pthread_sigmask(SIG_UNBLOCK, &set, NULL) != 0) die("pthread_sigmask");
#ifdef __APPLE__
    w->thread = mach_thread_self();
#else
    w->tid = (pid_t)syscall(SYS_gettid);
#endif
    atomic_store(&w->entering, 1);
    w->r = recvmsg(w->s, w->m, 0);
    w->e = errno;
    atomic_store(&w->done, 1);
    return NULL;
}

static void r3_row(const char *sock, const char *wake, const char *mutate)
{
    int s, p, c[NDIMS] = { 0 }, peer_open = 1;
    open_pair(sock, &s, &p);
    struct msghdr m;
    c[D_NAME] = 1; c[D_NAMELEN] = 2; c[D_CONTROL] = 1; c[D_CONTROLLEN] = 1;
    fill(c, &m);
    int restart = !strcmp(wake, "restart"), signals = restart || !strcmp(wake, "signal");
    if (signals) {
        struct sigaction a;
        memset(&a, 0, sizeof a);
        a.sa_handler = on_signal;
        a.sa_flags = restart ? SA_RESTART : 0;
        if (sigaction(SIGUSR1, &a, NULL) != 0) die("sigaction");
        atomic_store(&handled, 0);
    }
    struct sleeper w = { .s = s, .m = &m };
    pthread_t t;
    if (pthread_create(&t, NULL, sleep_in_recvmsg, &w) != 0) die("pthread_create");
    while (!atomic_load(&w.entering)) sleep_ms(1);
    for (int tries = 0; !asleep(&w); tries++) {
        if (tries == 2000) { fprintf(stderr, "R3: the call never slept\n"); exit(1); }
        sleep_ms(1);
    }
    if (!strcmp(mutate, "bases")) { vectors[0].iov_base = c0; vectors[1].iov_base = c1; }
    if (!strcmp(mutate, "header")) { m.msg_name = NULL; m.msg_namelen = 7; m.msg_iovlen = 1; }
    if (!strcmp(mutate, "namelen8")) m.msg_namelen = 8;
    if (!strcmp(mutate, "namelenneg")) m.msg_namelen = (socklen_t)-1;
    if (signals) {
        int e = pthread_kill(t, SIGUSR1);
        if (e != 0) { errno = e; die("pthread_kill"); }
        for (int tries = 0; tries < 2000 && atomic_load(&handled) != 1; tries++) sleep_ms(1);
        if (atomic_load(&handled) != 1) { fprintf(stderr, "R3: the signal was not handled\n"); exit(1); }
        for (int tries = 0; !asleep(&w) && !atomic_load(&w.done); tries++) {
            if (tries == 2000) { fprintf(stderr, "R3: the call neither ended nor slept again\n"); exit(1); }
            sleep_ms(1);
        }
        // A restarted call may have failed at once, over a header it has read again.
        int interrupted = atomic_load(&w.done) && w.r < 0 && w.e == EINTR;
        if (interrupted == restart) { fprintf(stderr, "R3: SA_RESTART did not decide whether the call restarts\n"); exit(1); }
    }
    if (!atomic_load(&w.done)) {
        if (!strcmp(wake, "fin")) { close(p); peer_open = 0; }
        else if (!strcmp(wake, "reset")) { reset(p); peer_open = 0; }
        else send_five(p);
    }
    pthread_join(t, NULL);
    printf("R3 sock=%s wake=%s mutate=%s:", sock, wake, mutate);
    print_result("r", w.r, w.e);
    int moved = changed(c0, 16) != 0;
    int kept = changed(b0, 16) != 0;
    print_seen(moved ? c0 : b0, moved ? c1 : b1, &m);
    printf(" into=%s iovlen=%llu namenull=%d", moved ? "new" : kept ? "old" : "none", (unsigned long long)m.msg_iovlen, m.msg_name == NULL);
    print_after(s);
    printf("\n");
    close(s);
    if (peer_open) close(p);
}

// ---------------------------------------------------------------- R4

static void r4_row(const char *through, const char *fault)
{
    int fds[2] = { -1, -1 }, fd = -1, c[NDIMS] = { 0 };
    if (!strcmp(through, "closed")) { fd = dup(0); if (fd < 0) fd = open("/dev/null", O_RDONLY); close(fd); }
    if (!strcmp(through, "pipe")) { if (pipe(fds) != 0) die("pipe"); fd = fds[0]; }
    if (!strcmp(through, "listener")) fd = listener;
    if (!strcmp(through, "unconnected")) fd = socket(AF_INET, SOCK_STREAM, 0);
    struct msghdr m, *use = &m;
    if (!strcmp(fault, "count0")) c[D_COUNT] = 1;
    if (!strcmp(fault, "count1025")) c[D_COUNT] = 4;
    if (!strcmp(fault, "array")) c[D_ARRAY] = 1;
    if (!strcmp(fault, "neg")) c[D_LEN] = 4;
    if (!strcmp(fault, "namelen")) { c[D_NAME] = 1; c[D_NAMELEN] = 4; }
    fill(c, &m);
    if (!strcmp(fault, "header")) use = unmapped;
    ssize_t r = recvmsg(fd, use, MSG_DONTWAIT);
    int e = errno;
    printf("R4 through=%s fault=%s:", through, fault);
    print_result("r", r, e);
    print_seen(b0, b1, use == unmapped ? NULL : use);
    printf("\n");
    if (fds[0] >= 0) { close(fds[0]); close(fds[1]); }
    if (!strcmp(through, "unconnected")) close(fd);
}

// ---------------------------------------------------------------- R5

static void r5_row(const char *sock, const char *value, const char *named)
{
    int s, p, c[NDIMS] = { 0 };
    open_pair(sock, &s, &p);
    struct msghdr m;
    c[D_NAME] = !strcmp(named, "null") ? 0 : 1; c[D_NAMELEN] = 2; c[D_CONTROL] = 1; c[D_CONTROLLEN] = 1;
    fill(c, &m);
    vectors[0].iov_base = &m.msg_namelen; vectors[0].iov_len = sizeof m.msg_namelen;
    uint32_t sent = !strcmp(value, "neg") ? 0xffffffffu : 8u;
    if (send(p, &sent, sizeof sent, 0) != sizeof sent) die("send");
    settle(s);
    ssize_t r = recvmsg(s, &m, MSG_DONTWAIT);
    int e = errno;
    printf("R5 sock=%s value=%s name=%s:", sock, value, named);
    print_result("r", r, e);
    print_header(&m);
    print_after(s);
    printf("\n");
    close(s); close(p);
}

// ---------------------------------------------------------------- R6, R7

static void r6_row(const char *sock)
{
    int s, p, c[NDIMS] = { 0 };
    open_pair(sock, &s, &p);
    struct msghdr m;
    c[D_NAME] = 2; c[D_NAMELEN] = 1; c[D_CONTROL] = 1; c[D_CONTROLLEN] = 1;
    fill(c, &m);
    send_five(p);
    settle(s);
    ssize_t r = recvmsg(s, &m, MSG_DONTWAIT);
    int e = errno;
    printf("R6 sock=%s:", sock);
    print_result("r", r, e);
    print_seen(b0, b1, &m);
    print_after(s);
    printf("\n");
    close(s); close(p);
}

static void r7_row(const char *sock)
{
    int s, p, c[NDIMS] = { 0 };
    open_pair(sock, &s, &p);
    union { struct msghdr m; uint32_t words[sizeof(struct msghdr) / 4]; unsigned char bytes[sizeof(struct msghdr)]; } u;
    c[D_COUNT] = 2; c[D_CONTROL] = 1; c[D_CONTROLLEN] = 1;
    fill(c, &u.m);
#ifdef __APPLE__
    const int last = 28 / 4;
#else
    const int last = 52 / 4;
#endif
    u.words[12 / 4] = 0x11111111; u.words[last] = 0x22222222;
    vectors[0].iov_base = &u; vectors[0].iov_len = sizeof u;
    unsigned char payload[sizeof u];
    memset(payload, 0x77, sizeof payload);
    if (send(p, payload, sizeof payload, 0) != (ssize_t)sizeof payload) die("send");
    settle(s);
    ssize_t r = recvmsg(s, &u.m, MSG_DONTWAIT);
    int e = errno;
    printf("R7 sock=%s:", sock);
    printf(" all=%d", r == (ssize_t)sizeof u);
    if (r < 0) printf(" error=%s", ename(e));
    printf(" iov=%s pad1=0x%x pad2=0x%x controllen=0x%llx flags=0x%x\n", u.m.msg_iov == vectors ? "kept" : "lost", u.words[12 / 4],
           u.words[last], (unsigned long long)u.m.msg_controllen, (unsigned)u.m.msg_flags);
    close(s); close(p);
}

// ---------------------------------------------------------------- R8

static const char *held(const unsigned char *now, const unsigned char *before, const unsigned char *source, size_t n)
{
    if (memcmp(now, source, n) == 0) return "source";
    if (memcmp(now, before, n) == 0) return "kept";
    return "other";
}

static void r8_row(const char *at)
{
    int s, p, c[NDIMS] = { 0 };
    open_pair("udp", &s, &p);
    struct sockaddr_in from;
    socklen_t len = sizeof from;
    memset(&from, 0, sizeof from);
    if (getsockname(p, (struct sockaddr *)&from, &len) != 0) die("getsockname");
    union { struct msghdr m; unsigned char bytes[sizeof(struct msghdr)]; } u, before;
    c[D_CONTROL] = 1; c[D_CONTROLLEN] = 1;
    memset(&u, 0, sizeof u);
    fill(c, &u.m);
    size_t offset = !strcmp(at, "iov") ? offsetof(struct msghdr, msg_iov) : 0;
    u.m.msg_name = u.bytes + offset;
    u.m.msg_namelen = 16;
    before = u;
    send_five(p);
    settle(s);
    ssize_t r = recvmsg(s, &u.m, MSG_DONTWAIT);
    int e = errno;
    printf("R8 at=%s:", at);
    print_result("r", r, e);
    const unsigned char *source = (const unsigned char *)&from;
    const char *first = held(u.bytes + offset, before.bytes + offset, source, 8);
    const char *second = held(u.bytes + offset + 8, before.bytes + offset + 8, source + 8, 4);
    printf(" first=%s second=%s namelen=0x%x controllen=0x%llx\n", first, second, (unsigned)u.m.msg_namelen,
           (unsigned long long)u.m.msg_controllen);
    close(s); close(p);
}

int main(void)
{
    signal(SIGPIPE, SIG_IGN);
    setvbuf(stdout, NULL, _IOFBF, 1 << 16);
    readonly_page = mmap(NULL, 16384, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (readonly_page == MAP_FAILED) die("mmap");
    make_listener();
    r1();
    static const char *const wakes[] = { "data", "signal", "restart", "fin", "reset" };
    static const char *const mutates[] = { "none", "bases", "header", "namelen8", "namelenneg" };
    static const char *const socks[] = { "tcp", "udp" };
    for (int k = 0; k < 2; k++)
        for (int i = 0; i < (k == 0 ? 5 : 3); i++) for (int j = 0; j < 5; j++) r3_row(socks[k], wakes[i], mutates[j]);
    static const char *const throughs[] = { "closed", "pipe", "listener", "unconnected" };
    static const char *const faults[] = { "none", "header", "count0", "count1025", "array", "neg", "namelen" };
    for (int i = 0; i < 4; i++) for (int j = 0; j < 7; j++) r4_row(throughs[i], faults[j]);
    for (int k = 0; k < 2; k++)
        for (int i = 0; i < 2; i++) for (int j = 0; j < 2; j++) r5_row(socks[k], i ? "neg" : "8", j ? "buffer" : "null");
    for (int k = 0; k < 2; k++) r6_row(socks[k]);
    for (int k = 0; k < 2; k++) r7_row(socks[k]);
    r8_row("name");
    r8_row("iov");
    return 0;
}
