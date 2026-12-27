// select(2) on Darwin: when a descriptor is ready for each of its three sets, and
// what wakes a sleeping call. `docs/probes/select-park` measured the timeout, the
// signal mask, a close under the call, and Linux; this is what it left out.
//
// Sections:
//   S  for each state below (those of poll-darwin.c, and more): whether select
//      with a zero timeout reports the descriptor in each set asked for alone,
//      and in all three at once (`rwe`, the count and then the sets), beside what
//      kqueue's READ and WRITE filters say of it.
//   M  several descriptors and sets: the count, and a bad descriptor among them.
//   W  a sleeping select, with a timeout of 600 ms, and one event at 100 ms: what
//      it answers, and after how long.
//
// A row's sets are those the call left set, whether or not it failed.
//   C  a sleeping select, with a timeout of 600 ms, and a close at 100 ms: of the
//      descriptor it names, of a dup of it, or of the descriptor by a dup2 over
//      it; and what the dup's socket is like afterwards. Then a select through the
//      dup of a socket that a close drains, another call sleeping through the
//      descriptor closed.
//   K  how much of its sets a call that slept writes back.
//   O  one buffer given for more than one of the sets.
//   F  one of the sets in memory the process can read but not write: what the call
//      answers, and which of the others it stores.
//   N  the number of descriptors, the fields of the timeout, and which of several
//      things wrong with a call it reports.
//
// Darwin only: cc -Wall -Wextra -O1 -o /tmp/ds darwin-select.c -lpthread && /tmp/ds
#define _DARWIN_UNLIMITED_SELECT 1
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static void sleep_ms(int ms)
{
    struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000L };
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) { }
}

static void settle(void) { sleep_ms(30); }

static long long now_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000000LL + ts.tv_nsec / 1000;
}

static const char *ename(int e)
{
    switch (e) {
    case 0: return "-";
    case EBADF: return "EBADF";
    case EINVAL: return "EINVAL";
    case EFAULT: return "EFAULT";
    case EINTR: return "EINTR";
    case EAGAIN: return "EAGAIN";
    case ENOTSUP: return "ENOTSUP";
    case EINPROGRESS: return "EINPROGRESS";
    case ECONNREFUSED: return "ECONNREFUSED";
    case ECONNABORTED: return "ECONNABORTED";
    default: return strerror(e);
    }
}

// What kqueue's `filter` says of `fd` at once: `idle`, `ready`, `eof` (ready,
// with EV_EOF), or why it would not register.
static const char *filter_says(int fd, int16_t filter)
{
    int kq = kqueue();
    struct kevent change, out;
    EV_SET(&change, (uintptr_t)(intptr_t)fd, filter, EV_ADD, 0, 0, NULL);
    struct timespec zero = { 0, 0 };
    errno = 0;
    int rv = kevent(kq, &change, 1, &out, 1, &zero);
    int error = errno;
    close(kq);
    if (rv < 0) return ename(error);
    if (rv == 0) return "idle";
    if (out.flags & EV_ERROR) return ename((int)out.data);
    return (out.flags & EV_EOF) ? "eof" : "ready";
}

enum { R = 1, W = 2, E = 4 };

#define WORDS 64
// `sets` are those whose bit for the descriptor is set once the call has returned,
// whether or not it failed.
struct answer { int rv; int error; int sets; long long us; };

// select over `fd` in the sets of `asked`, for `ms` milliseconds, or for ever if
// that is negative.
static struct answer select_one(int fd, int asked, int ms)
{
    int32_t bits[3][WORDS];
    memset(bits, 0, sizeof bits);
    for (int s = 0; s < 3; s++)
        if (asked & (1 << s)) bits[s][fd / 32] |= (int32_t)(1u << (fd % 32));
    fd_set *sets[3];
    for (int s = 0; s < 3; s++) sets[s] = (asked & (1 << s)) ? (fd_set *)(void *)bits[s] : NULL;
    struct timeval tv = { ms / 1000, (ms % 1000) * 1000 };
    struct answer a = { 0, 0, 0, 0 };
    long long begun = now_us();
    errno = 0;
    a.rv = select(fd + 1, sets[0], sets[1], sets[2], ms < 0 ? NULL : &tv);
    a.error = a.rv < 0 ? errno : 0;
    a.us = now_us() - begun;
    for (int s = 0; s < 3; s++)
        if (bits[s][fd / 32] & (int32_t)(1u << (fd % 32))) a.sets |= 1 << s;
    return a;
}

static const char *sets_name(int sets)
{
    static const char *const names[] = { "none", "r", "w", "rw", "e", "re", "we", "rwe" };
    return names[sets & 7];
}

static void sweep(const char *state, int fd)
{
    if (fd < 0) return;
    const char *read_filter = filter_says(fd, EVFILT_READ);
    const char *write_filter = filter_says(fd, EVFILT_WRITE);
    struct answer r = select_one(fd, R, 0);
    struct answer w = select_one(fd, W, 0);
    struct answer e = select_one(fd, E, 0);
    struct answer all = select_one(fd, R | W | E, 0);
    printf("S\t%s\tREAD=%s WRITE=%s", state, read_filter, write_filter);
    if (r.rv < 0) {
        const char *for_reading = ename(r.error);
        const char *for_writing = ename(w.error);
        const char *for_errors = ename(e.error);
        const char *for_all = ename(all.error);
        printf("\tselect fails: %s %s %s %s\n", for_reading, for_writing, for_errors, for_all);
    } else {
        const char *together = sets_name(all.sets);
        printf("\tr=%d w=%d e=%d rwe=%d:%s\n", r.rv, w.rv, e.rv, all.rv, together);
    }
}

// ---- sockets ------------------------------------------------------------

static socklen_t loopback(int family, struct sockaddr_storage *ss, int port)
{
    memset(ss, 0, sizeof *ss);
    if (family == AF_INET) {
        struct sockaddr_in *a = (struct sockaddr_in *)ss;
        a->sin_family = AF_INET;
        a->sin_len = sizeof *a;
        a->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        a->sin_port = htons(port);
        return sizeof *a;
    }
    struct sockaddr_in6 *a = (struct sockaddr_in6 *)ss;
    a->sin6_family = AF_INET6;
    a->sin6_len = sizeof *a;
    a->sin6_addr = in6addr_loopback;
    a->sin6_port = htons(port);
    return sizeof *a;
}

static int port_of(int s)
{
    struct sockaddr_storage ss;
    socklen_t len = sizeof ss;
    getsockname(s, (struct sockaddr *)&ss, &len);
    return ss.ss_family == AF_INET ? ntohs(((struct sockaddr_in *)&ss)->sin_port)
                                   : ntohs(((struct sockaddr_in6 *)&ss)->sin6_port);
}

static int listener(int family)
{
    int s = socket(family, SOCK_STREAM, 0);
    struct sockaddr_storage ss;
    socklen_t len = loopback(family, &ss, 0);
    if (bind(s, (struct sockaddr *)&ss, len) != 0) { perror("bind"); exit(1); }
    if (listen(s, 8) != 0) { perror("listen"); exit(1); }
    return s;
}

static void set_nonblock(int s) { fcntl(s, F_SETFL, fcntl(s, F_GETFL) | O_NONBLOCK); }

static int connect_to(int s, int family, int port)
{
    struct sockaddr_storage ss;
    socklen_t len = loopback(family, &ss, port);
    errno = 0;
    int rv = connect(s, (struct sockaddr *)&ss, len);
    return rv < 0 ? errno : 0;
}

static int client(int family, int port)
{
    int s = socket(family, SOCK_STREAM, 0);
    set_nonblock(s);
    connect_to(s, family, port);
    return s;
}

static int closed_port(int family)
{
    int l = listener(family);
    int port = port_of(l);
    close(l);
    return port;
}

static void pair(int family, int *c, int *a)
{
    int l = listener(family);
    *c = client(family, port_of(l));
    settle();
    *a = accept(l, NULL, NULL);
    close(l);
}

static void socket_states(int family)
{
    const char *fam = family == AF_INET ? "v4" : "v6";
    char name[96];
#define N(s) (snprintf(name, sizeof name, "tcp%s %s", fam, s), name)
    {
        int s = socket(family, SOCK_STREAM, 0);
        sweep(N("unbound"), s);
        struct sockaddr_storage ss;
        socklen_t len = loopback(family, &ss, 0);
        bind(s, (struct sockaddr *)&ss, len);
        sweep(N("bound"), s);
        close(s);
    }
    {
        int l = listener(family);
        sweep(N("listener empty"), l);
        int c = client(family, port_of(l));
        settle();
        sweep(N("listener queued"), l);
        close(c);
        close(l);
    }
    {
        int c, a;
        pair(family, &c, &a);
        const char *state1 = N("connected client");
        sweep(state1, c);
        const char *state2 = N("accepted");
        sweep(state2, a);
        shutdown(a, SHUT_WR);
        settle();
        const char *state3 = N("peer shut down writing");
        sweep(state3, c);
        const char *state4 = N("own write side shut down");
        sweep(state4, a);
        close(a);
        settle();
        const char *state5 = N("peer closed");
        sweep(state5, c);
        close(c);
    }
    {
        int c, a;
        pair(family, &c, &a);
        const char *shutState = N("own write side shut down, peer alive");
        shutdown(c, SHUT_WR);
        settle();
        sweep(shutState, c);
        close(c);
        close(a);
    }
    {
        int c, a;
        pair(family, &c, &a);
        write(a, "hello", 5);
        settle();
        const char *state6 = N("data waiting");
        sweep(state6, c);
        close(c);
        close(a);
    }
    {
        int c, a;
        pair(family, &c, &a);
        struct linger lg = { 1, 0 };
        setsockopt(a, SOL_SOCKET, SO_LINGER, &lg, sizeof lg);
        close(a);
        settle();
        const char *state7 = N("reset by peer");
        sweep(state7, c);
        close(c);
    }
    {
        int s = socket(family, SOCK_STREAM, 0);
        set_nonblock(s);
        int err = connect_to(s, family, closed_port(family));
        printf("#\t%s connect to closed port: %s\n", fam, ename(err));
        settle();
        sweep(N("refused, error pending"), s);
        int so_error = 0;
        socklen_t len = sizeof so_error;
        getsockopt(s, SOL_SOCKET, SO_ERROR, &so_error, &len);
        printf("#\t%s SO_ERROR=%s\n", fam, ename(so_error));
        sweep(N("refused, error taken"), s);
        close(s);
    }
#undef N
}

static void other_sockets(void)
{
    for (int six = 0; six < 2; six++) {
        int family = six ? AF_INET6 : AF_INET;
        int u = socket(family, SOCK_DGRAM, 0);
        sweep(six ? "udpv6 fresh" : "udp fresh", u);
        struct sockaddr_storage ss;
        socklen_t len = loopback(family, &ss, 9);
        connect(u, (struct sockaddr *)&ss, len);
        sweep(six ? "udpv6 connected" : "udp connected", u);
        close(u);
    }

    int sv[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    sweep("unix stream pair", sv[0]);
    close(sv[1]);
    settle();
    sweep("unix stream peer closed", sv[0]);
    close(sv[0]);
    socketpair(AF_UNIX, SOCK_DGRAM, 0, sv);
    sweep("unix dgram pair", sv[0]);
    close(sv[0]);
    close(sv[1]);
}

// ---- pipes, files, and the rest -----------------------------------------

static void pipes(void)
{
    int p[2];
    pipe(p);
    sweep("pipe read end, empty", p[0]);
    sweep("pipe write end, room", p[1]);
    write(p[1], "abc", 3);
    sweep("pipe read end, holding 3", p[0]);
    close(p[1]);
    sweep("pipe read end, holding 3, writer closed", p[0]);
    char buf[8];
    read(p[0], buf, sizeof buf);
    sweep("pipe read end, empty, writer closed", p[0]);
    close(p[0]);

    pipe(p);
    set_nonblock(p[1]);
    static char block[65536];
    long total = 0;
    for (;;) {
        ssize_t n = write(p[1], block, sizeof block);
        if (n <= 0) break;
        total += n;
    }
    for (;;) {
        ssize_t n = write(p[1], block, 1);
        if (n <= 0) break;
        total += n;
    }
    printf("#\tpipe filled with %ld bytes\n", total);
    sweep("pipe write end, full", p[1]);
    close(p[0]);
    sweep("pipe write end, reader closed", p[1]);
    close(p[1]);
}

static void files(void)
{
    char path[] = "/tmp/darwin-select-XXXXXX";
    int fd = mkstemp(path);
    close(fd);
    fd = open(path, O_RDONLY);
    sweep("regular file O_RDONLY, empty", fd);
    close(fd);
    fd = open(path, O_WRONLY);
    write(fd, "data", 4);
    sweep("regular file O_WRONLY, 4 bytes", fd);
    close(fd);
    fd = open(path, O_RDONLY);
    sweep("regular file O_RDONLY, 4 bytes, offset 0", fd);
    lseek(fd, 0, SEEK_END);
    sweep("regular file O_RDONLY, 4 bytes, at end", fd);
    close(fd);
    fd = open(path, O_RDWR);
    sweep("regular file O_RDWR", fd);
    close(fd);
    unlink(path);

    fd = open("/tmp", O_RDONLY | O_DIRECTORY);
    sweep("directory", fd);
    close(fd);
    fd = open("/dev/null", O_RDWR);
    sweep("/dev/null", fd);
    close(fd);

    int kq = kqueue();
    sweep("kqueue, empty", kq);
    int l = listener(AF_INET);
    int c = client(AF_INET, port_of(l));
    settle();
    struct kevent ch;
    EV_SET(&ch, l, EVFILT_READ, EV_ADD, 0, 0, NULL);
    kevent(kq, &ch, 1, NULL, 0, NULL);
    sweep("kqueue, an event pending", kq);
    close(kq);
    close(c);
    close(l);

    // A number well above any this probe opens, so that the kqueues `observe`
    // makes cannot take it.
    int spare = 900;
    if (fcntl(spare, F_GETFD) != -1) { printf("#\tfd 900 is open\n"); exit(1); }
    sweep("closed descriptor", spare);
    sweep("descriptor -1", -1);
}

// States the poll probe did not have.
static long fill(int fd)
{
    static char block[65536];
    long total = 0;
    set_nonblock(fd);
    // Until nothing more has gone for 300 ms.
    for (int still = 0; still < 15;) {
        ssize_t n = write(fd, block, sizeof block);
        if (n > 0) {
            total += n;
            still = 0;
        } else {
            still++;
            sleep_ms(20);
        }
    }
    return total;
}

static long drain(int fd, long most)
{
    static char block[65536];
    long total = 0;
    set_nonblock(fd);
    while (total < most) {
        long want = most - total < (long)sizeof block ? most - total : (long)sizeof block;
        ssize_t n = read(fd, block, (size_t)want);
        if (n <= 0) break;
        total += n;
    }
    return total;
}

// Read all of the `sent` bytes on their way to `fd`, waiting for those still in the
// sender's buffer.
static void drain_all(int fd, long sent)
{
    long total = 0;
    for (int still = 0; total < sent;) {
        long n = drain(fd, sent - total);
        total += n;
        if (n > 0) still = 0;
        else {
            still++;
            if (still > 200) { printf("only %ld of %ld bytes came\n", total, sent); exit(1); }
            sleep_ms(10);
        }
    }
}

static void more_states(void)
{
    int c, a;
    pair(AF_INET, &c, &a);
    long sent = fill(a);
    sweep("tcpv4 full", a);
    long taken = drain(c, 100);
    settle();
    printf("#\tpeer read %ld\n", taken);
    sweep("tcpv4 full, then its peer read 100", a);
    drain_all(c, sent - taken);
    settle();
    sweep("tcpv4 full, then its peer read everything", a);
    close(a);
    close(c);

    pair(AF_INET, &c, &a);
    shutdown(c, SHUT_RD);
    settle();
    sweep("tcpv4 own read side shut down", c);
    close(a);
    close(c);

    pair(AF_INET, &c, &a);
    int urgent = (int)send(a, "!", 1, MSG_OOB);
    settle();
    printf("#\tsent %d out of band\n", urgent);
    sweep("tcpv4 out-of-band byte waiting", c);
    char byte;
    int got = (int)recv(c, &byte, 1, MSG_OOB | MSG_DONTWAIT);
    printf("#\treceived %d out of band\n", got);
    sweep("tcpv4 out-of-band byte taken", c);
    close(a);
    close(c);

    for (int six = 0; six < 2; six++) {
        int family = six ? AF_INET6 : AF_INET;
        int u = socket(family, SOCK_DGRAM, 0);
        struct sockaddr_storage ss;
        socklen_t len = loopback(family, &ss, 0);
        int bound = bind(u, (struct sockaddr *)&ss, len);
        if (bound != 0) { perror("bind"); exit(1); }
        int to = port_of(u);
        len = loopback(family, &ss, to);
        int v = socket(family, SOCK_DGRAM, 0);
        ssize_t went = sendto(v, "", 0, 0, (struct sockaddr *)&ss, len);
        settle();
        printf("#\tsent a datagram of %zd\n", went);
        sweep(six ? "udpv6 holding an empty datagram" : "udp holding an empty datagram", u);
        close(u);
        connect(v, (struct sockaddr *)&ss, len);
        went = send(v, "x", 1, 0);
        settle();
        printf("#\tsent a datagram of %zd to a closed port\n", went);
        sweep(six ? "udpv6, an error pending" : "udp, an error pending", v);
        shutdown(v, SHUT_RD);
        sweep(six ? "udpv6, then its read side shut down" : "udp, then its read side shut down", v);
        close(v);
    }
}

// ---- M: several descriptors ---------------------------------------------

static void section_m(void)
{
    int p[2], q[2];
    int made = pipe(p);
    if (made != 0) { perror("pipe"); exit(1); }
    made = pipe(q);
    if (made != 0) { perror("pipe"); exit(1); }
    ssize_t wrote = write(p[1], "abc", 3);
    if (wrote != 3) { perror("write"); exit(1); }
    fd_set r, w;
    struct timeval zero = { 0, 0 };
    FD_ZERO(&r);
    FD_ZERO(&w);
    FD_SET(p[0], &r);
    FD_SET(q[0], &r);
    FD_SET(p[1], &w);
    FD_SET(q[1], &w);
    int rv = select(FD_SETSIZE, &r, &w, NULL, &zero);
    int first = FD_ISSET(p[0], &r) != 0;
    int second = FD_ISSET(q[0], &r) != 0;
    int third = FD_ISSET(p[1], &w) != 0;
    int fourth = FD_ISSET(q[1], &w) != 0;
    printf("M\ta pipe holding 3 and an empty one, read ends in r and write ends in w\trv=%d r=%d,%d w=%d,%d\n", rv, first, second, third, fourth);

    int spare = 900;
    for (int which = 0; which < 2; which++) {
        FD_ZERO(&r);
        FD_SET(p[0], &r);
        FD_SET(spare, &r);
        errno = 0;
        rv = select(which == 0 ? spare + 1 : spare, &r, NULL, NULL, &zero);
        int error = rv < 0 ? errno : 0;
        first = FD_ISSET(p[0], &r) != 0;
        second = FD_ISSET(spare, &r) != 0;
        const char *name = ename(error);
        printf("M\ta ready pipe, and closed descriptor 900 %s\trv=%d %s ready=%d closed=%d\n", which == 0 ? "below nfds" : "at nfds", rv, name, first, second);
    }

    // A closed descriptor within the table, whose size is 25 to begin with and
    // is never less than what is open needs.
    for (int closed = 20; closed <= 30; closed++) {
        struct answer a = select_one(closed, R, 0);
        const char *name = ename(a.error);
        printf("M\tclosed descriptor %d, none open above 9\trv=%d %s %s\n", closed, a.rv, name, a.sets ? "left set" : "cleared");
    }

    // A descriptor past FD_SETSIZE.
    struct rlimit limit;
    getrlimit(RLIMIT_NOFILE, &limit);
    limit.rlim_cur = 4096;
    int raised = setrlimit(RLIMIT_NOFILE, &limit);
    int high = fcntl(p[0], F_DUPFD, 2000);
    printf("#\tsetrlimit %d, descriptor %d\n", raised, high);
    if (high >= 0 && high < WORDS * 32) {
        struct answer a = select_one(high, R | W | E, 0);
        const char *name = ename(a.error);
        const char *sets = sets_name(a.sets);
        printf("M\ta ready pipe at descriptor %d\trv=%d %s %s\n", high, a.rv, name, sets);
        close(high);
        a = select_one(high, R, 0);
        name = ename(a.error);
        printf("M\tthe same descriptor, closed\trv=%d %s\n", a.rv, name);
    }
    close(p[0]);
    close(p[1]);
    close(q[0]);
    close(q[1]);
}

// ---- W: a sleeping select -----------------------------------------------

struct sleeper { int fd; int asked; int ms; struct answer answer; };

static void *sleeping(void *p)
{
    struct sleeper *s = p;
    s->answer = select_one(s->fd, s->asked, s->ms);
    return NULL;
}

static void begin(pthread_t *thread, struct sleeper *s, int fd, int asked)
{
    s->fd = fd;
    s->asked = asked;
    s->ms = 600;
    int made = pthread_create(thread, NULL, sleeping, s);
    if (made != 0) { perror("pthread_create"); exit(1); }
    sleep_ms(100);
}

static void end(pthread_t thread, struct sleeper *s, const char *what)
{
    pthread_join(thread, NULL);
    const char *asked = sets_name(s->asked);
    const char *error = ename(s->answer.error);
    const char *sets = sets_name(s->answer.sets);
    printf("W\t%s, asked %s\trv=%d %s %s after %s\n", what, asked, s->answer.rv, error, sets,
           s->answer.us < 95000 ? "less than 100 ms" : s->answer.us < 300000 ? "the event" : "the timeout");
}

static void section_w(void)
{
    pthread_t t;
    struct sleeper s;
    for (int asked = 1; asked <= 7; asked++) {
        if (asked == 3 || asked == 5 || asked == 6) continue;
        int l = listener(AF_INET);
        int to = port_of(l);
        begin(&t, &s, l, asked);
        int c = client(AF_INET, to);
        end(t, &s, "a connection reaches a listener");
        close(c);
        close(l);
    }
    for (int event = 0; event < 7; event++) {
        for (int asked = 1; asked <= 4; asked *= 2) {
            int c, a;
            pair(AF_INET, &c, &a);
            // Asleep for writing only if full.
            long sent = asked == W ? fill(c) : 0;
            begin(&t, &s, c, asked);
            switch (event) {
            case 0: {
                ssize_t n = write(a, "x", 1);
                if (n != 1) { perror("write"); exit(1); }
                end(t, &s, "tcp: a byte arrives");
                break;
            }
            case 1: shutdown(a, SHUT_WR); end(t, &s, "tcp: the peer shuts down writing"); break;
            case 2: {
                struct linger lg = { 1, 0 };
                setsockopt(a, SOL_SOCKET, SO_LINGER, &lg, sizeof lg);
                close(a);
                a = -1;
                end(t, &s, "tcp: the peer resets");
                break;
            }
            case 3: shutdown(c, SHUT_RD); end(t, &s, "tcp: own read side is shut down"); break;
            case 4: shutdown(c, SHUT_WR); end(t, &s, "tcp: own write side is shut down"); break;
            case 5: {
                drain_all(a, sent);
                end(t, &s, asked == W ? "tcp: the peer reads everything" : "tcp: the peer reads nothing, there being none");
                break;
            }
            case 6: {
                ssize_t n = send(a, "!", 1, MSG_OOB);
                if (n != 1) { perror("send"); exit(1); }
                end(t, &s, "tcp: an out-of-band byte arrives");
                break;
            }
            }
            close(c);
            if (a >= 0) close(a);
        }
    }
    // The first thing a full socket's peer sends lets more of what waits to go move
    // across, the peer having read nothing. So fill the socket, have the peer send a
    // byte, and fill it again, until it takes no more.
    for (int event = 0; event < 2; event++) {
        int c, a;
        pair(AF_INET, &c, &a);
        long first = fill(c);
        long more = 1;
        int refills = 0;
        while (more > 0 && refills < 10) {
            ssize_t n = write(a, "x", 1);
            if (n != 1) { perror("write"); exit(1); }
            sleep_ms(50);
            more = fill(c);
            refills++;
            printf("#\tfilled with %ld, refill %d took %ld\n", first, refills, more);
        }
        begin(&t, &s, c, W);
        if (event == 0) {
            ssize_t n = write(a, "x", 1);
            if (n != 1) { perror("write"); exit(1); }
            end(t, &s, "tcp refilled: a byte arrives");
        } else {
            shutdown(a, SHUT_WR);
            end(t, &s, "tcp refilled: the peer shuts down writing");
        }
        close(c);
        close(a);
    }
    // How much the peer must read for a full socket to be writable again.
    static const long reads[] = { 1, 100, 2047, 2048, 4096, 65536, 200000 };
    for (size_t i = 0; i < sizeof reads / sizeof reads[0]; i++) {
        int c, a;
        pair(AF_INET, &c, &a);
        fill(c);
        begin(&t, &s, c, W);
        long n = drain(a, reads[i]);
        char what[80];
        snprintf(what, sizeof what, "tcp full: the peer reads %ld", n);
        sleep_ms(200);
        const char *write_filter = filter_says(c, EVFILT_WRITE);
        end(t, &s, what);
        printf("#\tkqueue's WRITE then: %s\n", write_filter);
        close(c);
        close(a);
    }
    for (int event = 0; event < 4; event++) {
        for (int asked = 1; asked <= 4; asked *= 2) {
            int p[2];
            int made = pipe(p);
            if (made != 0) { perror("pipe"); exit(1); }
            int writing = event >= 2;
            if (writing) fill(p[1]);
            begin(&t, &s, writing ? p[1] : p[0], asked);
            const char *what = "";
            if (event == 0) {
                ssize_t n = write(p[1], "x", 1);
                what = n == 1 ? "pipe read end: a byte arrives" : "failed";
            } else if (event == 1) {
                close(p[1]);
                what = "pipe read end: the writer closes";
            } else if (event == 2) {
                long n = drain(p[0], 1L << 40);
                what = n > 0 ? "pipe write end, full: the reader empties it" : "failed";
            } else {
                close(p[0]);
                what = "pipe write end, full: the reader closes";
            }
            end(t, &s, what);
            if (event != 3) close(p[0]);
            if (event != 1) close(p[1]);
        }
    }
    {
        int u = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_storage ss;
        socklen_t len = loopback(AF_INET, &ss, 0);
        int bound = bind(u, (struct sockaddr *)&ss, len);
        if (bound != 0) { perror("bind"); exit(1); }
        int to = port_of(u);
        len = loopback(AF_INET, &ss, to);
        int v = socket(AF_INET, SOCK_DGRAM, 0);
        begin(&t, &s, u, R);
        ssize_t n = sendto(v, "x", 1, 0, (struct sockaddr *)&ss, len);
        end(t, &s, n == 1 ? "udp: a datagram arrives" : "failed");
        close(u);
        connect(v, (struct sockaddr *)&ss, len);
        begin(&t, &s, v, R);
        n = send(v, "x", 1, 0);
        end(t, &s, n == 1 ? "udp: an error arrives" : "failed");
        close(v);
    }
    // The byte is taken before the sleeper can look, most times: both threads
    // are let run at once, over many trials.
    int slept_on = 0, reported = 0;
    for (int i = 0; i < 200; i++) {
        int p[2];
        int made = pipe(p);
        if (made != 0) { perror("pipe"); exit(1); }
        s.fd = p[0];
        s.asked = R;
        s.ms = 60;
        int begun = pthread_create(&t, NULL, sleeping, &s);
        if (begun != 0) { perror("pthread_create"); exit(1); }
        sleep_ms(10);
        char byte;
        ssize_t wrote = write(p[1], "x", 1);
        ssize_t took = read(p[0], &byte, 1);
        pthread_join(t, NULL);
        if (wrote != 1 || took != 1) { printf("failed\n"); exit(1); }
        if (s.answer.rv == 0 && s.answer.us >= 59000) slept_on++;
        else if (s.answer.rv == 1) reported++;
        close(p[0]);
        close(p[1]);
    }
    printf("W\ta byte written to a pipe and taken again at once, 200 times\t%s reported it, %s slept to the timeout, %s did something else\n",
           reported ? "some" : "none", slept_on ? "some" : "none", reported + slept_on == 200 ? "none" : "some");
}

// ---- C: a close under the call ------------------------------------------

struct connector { int port; int fd; };

static void *connects_later(void *p)
{
    struct connector *c = p;
    sleep_ms(100);
    c->fd = client(AF_INET, c->port);
    return NULL;
}

// Whether the socket at `copy` is drained. A receive that would sleep answers EBADF
// at once if so, and gives up after 100 ms otherwise. An accept that would sleep
// does sleep, and answers ECONNABORTED to a connection that arrives (as
// `close-ends-call.c` A7b found), where any other listener's takes it.
static void drained(const char *kind, const char *way, int accepts, int copy)
{
    int flags = fcntl(copy, F_GETFL);
    fcntl(copy, F_SETFL, flags & ~O_NONBLOCK);
    long long begun = now_us();
    ssize_t rv;
    int error;
    if (!accepts) {
        struct timeval tv = { 0, 100000 };
        setsockopt(copy, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        char byte;
        errno = 0;
        rv = recv(copy, &byte, 1, 0);
        error = rv < 0 ? errno : 0;
    } else {
        struct connector connector = { port_of(copy), -1 };
        pthread_t t;
        int made = pthread_create(&t, NULL, connects_later, &connector);
        if (made != 0) { perror("pthread_create"); exit(1); }
        errno = 0;
        int accepted = accept(copy, NULL, NULL);
        error = accepted < 0 ? errno : 0;
        rv = accepted < 0 ? -1 : 0;
        long long took = now_us() - begun;
        pthread_join(t, NULL);
        if (accepted >= 0) close(accepted);
        close(connector.fd);
        begun = now_us() - took;
    }
    long long took = now_us() - begun;
    const char *name = ename(error);
    printf("C\t%s, %s, then a blocking %s through the dup\trv=%zd %s %s\n", kind, way, accepts ? "accept" : "receive", rv, name,
           took < 50000 ? "at once" : "after 100 ms");
}

struct taker { int fd; int accepts; int rv; int error; };

static void *taking(void *p)
{
    struct taker *t = p;
    char byte;
    errno = 0;
    t->rv = t->accepts ? accept(t->fd, NULL, NULL) : (int)recv(t->fd, &byte, 1, 0);
    t->error = t->rv < 0 ? errno : 0;
    return NULL;
}

static void section_c(void)
{
    // What the descriptor is: 0 a pipe's read end, 1 a connected socket, 2 a
    // listener, 3 a UDP socket. How it goes: 0 closed, 1 its dup closed, 2 a
    // dup2 over it, 3 closed with an idle pipe asked for beside it.
    static const char *const kinds[] = { "pipe read end", "tcp", "tcp listener", "udp" };
    static const char *const ways[] = { "closed", "its dup closed", "dup2 over it" };
    for (int kind = 0; kind < 4; kind++)
        for (int way = 0; way < 3; way++) {
            int fd = -1, other = -1;
            int p[2];
            if (kind == 0) {
                if (pipe(p) != 0) { perror("pipe"); exit(1); }
                fd = p[0];
                other = p[1];
            } else if (kind == 1) pair(AF_INET, &fd, &other);
            else if (kind == 2) fd = listener(AF_INET);
            else fd = socket(AF_INET, SOCK_DGRAM, 0);
            int copy = dup(fd);
            pthread_t t;
            struct sleeper s;
            begin(&t, &s, fd, R);
            long long began = now_us();
            int rv;
            if (way == 0) rv = close(fd);
            else if (way == 1) rv = close(copy);
            else {
                int null = open("/dev/null", O_RDONLY);
                rv = dup2(null, fd);
                close(null);
            }
            long long took = now_us() - began;
            pthread_join(t, NULL);
            const char *error = ename(s.answer.error);
            const char *sets = sets_name(s.answer.sets);
            printf("C\t%s, %s\trv=%d %s %s after %s; the close answered %s in %s\n", kinds[kind], ways[way], s.answer.rv, error, sets,
                   s.answer.us < 300000 ? "the event" : "the timeout", rv < 0 ? "-1" : "0", took < 50000 ? "no time" : "a while");
            if (way != 1 && kind != 0) {
                drained(kinds[kind], ways[way], kind == 2, copy);
            }
            if (way != 1) close(copy);
            if (way != 0) close(fd);
            if (other >= 0) close(other);
        }
}

// A receive or an accept asleep through one descriptor, and a select through a dup:
// the first's descriptor is closed, which drains the socket.
static void section_c_drained_elsewhere(void)
{
    static const char *const kinds[] = { "tcp", "tcp listener", "udp" };
    for (int kind = 0; kind < 3; kind++)
        for (int asked = 1; asked <= 4; asked *= 2) {
            int fd = -1, other = -1;
            if (kind == 0) pair(AF_INET, &other, &fd);
            else if (kind == 1) fd = listener(AF_INET);
            else fd = socket(AF_INET, SOCK_DGRAM, 0);
            int flags = fcntl(fd, F_GETFL);
            fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
            int copy = dup(fd);
            struct taker taker = { fd, kind == 1, 0, 0 };
            pthread_t t, u;
            int made = pthread_create(&u, NULL, taking, &taker);
            if (made != 0) { perror("pthread_create"); exit(1); }
            sleep_ms(50);
            struct sleeper s;
            begin(&t, &s, copy, asked);
            close(fd);
            pthread_join(t, NULL);
            pthread_join(u, NULL);
            const char *error = ename(s.answer.error);
            const char *sets = sets_name(s.answer.sets);
            const char *asked_for = sets_name(asked);
            const char *taken = ename(taker.error);
            printf("C\t%s, closed under a sleeping %s, and a select through its dup, asked %s\trv=%d %s %s after %s; the other call answered %d %s\n",
                   kinds[kind], kind == 1 ? "accept" : "receive", asked_for, s.answer.rv, error, sets,
                   s.answer.us < 95000 ? "less than 100 ms" : s.answer.us < 300000 ? "the event" : "the timeout", taker.rv, taken);
            struct answer after = select_one(copy, R | W | E, 0);
            error = ename(after.error);
            sets = sets_name(after.sets);
            printf("C\t%s, then a select of the drained socket\trv=%d %s %s\n", kinds[kind], after.rv, error, sets);
            close(copy);
            if (other >= 0) close(other);
        }
}

// A TCP socket that is not connected, drained by a close under a select, and then
// a connect through its dup to a listener.
static void section_c_drained_idle(void)
{
    for (int blocking = 1; blocking >= 0; blocking--) {
        int l = listener(AF_INET);
        int to = port_of(l);
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        int copy = dup(fd);
        struct sleeper s;
        pthread_t t;
        begin(&t, &s, fd, R);
        close(fd);
        pthread_join(t, NULL);
        const char *error = ename(s.answer.error);
        if (!blocking) set_nonblock(copy);
        int answer = connect_to(copy, AF_INET, to);
        const char *connected = ename(answer);
        settle();
        struct answer queued = select_one(l, R, 0);
        printf("C\ttcp unconnected, closed, then a %s connect through the dup\tthe select rv=%d %s; the connect %s, the listener %s\n", blocking ? "blocking" : "non-blocking",
               s.answer.rv, error, connected, queued.rv == 1 ? "has a connection" : "has none");
        close(copy);
        close(l);
    }
}

// Whether a blocking receive on the socket the listener `l` next accepts sleeps:
// one on a drained socket answers EBADF at once.
static void accepted_is(const char *what, int l)
{
    int a = accept(l, NULL, NULL);
    if (a < 0) { perror("accept"); exit(1); }
    struct timeval tv = { 0, 100000 };
    setsockopt(a, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    char byte;
    errno = 0;
    ssize_t rv = recv(a, &byte, 1, 0);
    int error = rv < 0 ? errno : 0;
    const char *name = ename(error);
    printf("C\t%s, accepted, then a blocking receive\trv=%zd %s\n", what, rv, name);
    close(a);
}

// A drained listener's connections: ones queued before and after the drain, and
// ones of a socket drained before it listened; by a close under a select, or under
// an accept.
static void section_c_accepted(void)
{
    for (int by_accept = 0; by_accept < 2; by_accept++) {
        int l = listener(AF_INET);
        int to = port_of(l);
        int copy = dup(l);
        pthread_t t;
        struct sleeper s;
        struct taker taker = { l, 1, 0, 0 };
        // Asleep until something is ready to be written, which a listener never is.
        if (!by_accept) begin(&t, &s, l, W);
        else {
            int made = pthread_create(&t, NULL, taking, &taker);
            if (made != 0) { perror("pthread_create"); exit(1); }
            sleep_ms(50);
        }
        int before = by_accept ? -1 : client(AF_INET, to);
        settle();
        close(l);
        pthread_join(t, NULL);
        int after = client(AF_INET, to);
        settle();
        const char *by = by_accept ? "an accept" : "a select";
        char what[128];
        if (!by_accept) {
            snprintf(what, sizeof what, "a connection queued before a close under %s", by);
            accepted_is(what, copy);
        }
        snprintf(what, sizeof what, "a connection queued after a close under %s", by);
        accepted_is(what, copy);
        if (before >= 0) close(before);
        close(after);
        close(copy);
    }
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    int copy = dup(fd);
    struct sleeper s;
    pthread_t t;
    begin(&t, &s, fd, R);
    close(fd);
    pthread_join(t, NULL);
    struct sockaddr_storage ss;
    socklen_t len = loopback(AF_INET, &ss, 0);
    if (bind(copy, (struct sockaddr *)&ss, len) != 0) { perror("bind"); exit(1); }
    if (listen(copy, 8) != 0) { perror("listen"); exit(1); }
    int c = client(AF_INET, port_of(copy));
    settle();
    accepted_is("a connection to a socket drained before it listened", copy);
    close(c);
    close(copy);
}

// ---- K: which words of its sets a call writes back --------------------------

// A select of an empty pipe with an nfds of 1024 asleep, while each later word of
// its set is changed; and then one with an nfds that needs only the first.
static int32_t shared_bits[WORDS];
struct wide { int nfds; int rv; };

static void *wide_sleeper(void *p)
{
    struct wide *w = p;
    struct timeval tv = { 0, 600000 };
    w->rv = select(w->nfds, (fd_set *)(void *)shared_bits, NULL, NULL, &tv);
    return NULL;
}

static void section_k(void)
{
    static const int counts[] = { 32, 64, 1024 };
    for (size_t i = 0; i < sizeof counts / sizeof counts[0]; i++) {
        int p[2];
        if (pipe(p) != 0) { perror("pipe"); exit(1); }
        memset(shared_bits, 0, sizeof shared_bits);
        shared_bits[p[0] / 32] = (int32_t)(1u << (p[0] % 32));
        struct wide w = { counts[i], 0 };
        pthread_t t;
        int made = pthread_create(&t, NULL, wide_sleeper, &w);
        if (made != 0) { perror("pthread_create"); exit(1); }
        sleep_ms(100);
        for (int word = 0; word < 32; word++) shared_bits[word] = -1;
        if (write(p[1], "x", 1) != 1) { perror("write"); exit(1); }
        pthread_join(t, NULL);
        int written = 0;
        while (written < 32 && shared_bits[written] != -1) written++;
        int later = 0;
        for (int word = written; word < 32; word++) later += shared_bits[word] != -1;
        printf("K\tnfds %d, none open above 9, every word of the set changed as it slept\trv=%d, the first %d words written, %d later ones\n", counts[i], w.rv, written, later);
        close(p[0]);
        close(p[1]);
    }
}

// ---- O: sets that are one and the same --------------------------------------

static void section_o(void)
{
    // An empty pipe's read end is ready for writing alone, one holding a byte for
    // reading too, and neither has an exceptional condition.
    for (int held = 0; held < 2; held++)
        for (int shared = 3; shared <= 7; shared++) {
            if (shared == 4) continue;
            int p[2];
            if (pipe(p) != 0) { perror("pipe"); exit(1); }
            if (held && write(p[1], "x", 1) != 1) { perror("write"); exit(1); }
            int32_t bits[WORDS];
            memset(bits, 0, sizeof bits);
            bits[p[0] / 32] = (int32_t)(1u << (p[0] % 32));
            fd_set *set = (fd_set *)(void *)bits;
            struct timeval zero = { 0, 0 };
            int rv = select(p[0] + 1, (shared & R) ? set : NULL, (shared & W) ? set : NULL, (shared & E) ? set : NULL, &zero);
            const char *name = sets_name(shared);
            printf("O\tthe read end of a pipe holding %d, in one set for %s\trv=%d, left %s\n", held, name, rv, bits[p[0] / 32] ? "set" : "clear");
            close(p[0]);
            close(p[1]);
        }
}

// ---- F: a set that cannot be written ------------------------------------

static void section_f(void)
{
    int p[2];
    if (pipe(p) != 0) { perror("pipe"); exit(1); }
    size_t page = (size_t)getpagesize();
    int32_t *fixed = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
    if (fixed == MAP_FAILED) { perror("mmap"); exit(1); }
    static const char *which[] = { "r", "w", "e" };
    int l = listener(AF_INET);
    // Every set holds the empty pipe's read end, which is ready for writing, and an
    // idle listener, which is ready for nothing: so a set that is stored loses the
    // listener at least.
    for (int bad = 0; bad < 3; bad++) {
        int32_t bits[3][WORDS];
        memset(bits, 0, sizeof bits);
        if (mprotect(fixed, page, PROT_READ | PROT_WRITE) != 0) { perror("mprotect"); exit(1); }
        memset(fixed, 0, page);
        int fd = p[0];
        int32_t word = (int32_t)((1u << (fd % 32)) | (1u << (l % 32)));
        for (int i = 0; i < 3; i++) bits[i][0] = word;
        fixed[0] = word;
        if (mprotect(fixed, page, PROT_READ) != 0) { perror("mprotect"); exit(1); }
        fd_set *sets[3];
        for (int i = 0; i < 3; i++) sets[i] = (fd_set *)(void *)(i == bad ? fixed : bits[i]);
        struct timeval zero = { 0, 0 };
        errno = 0;
        int rv = select((l > fd ? l : fd) + 1, sets[0], sets[1], sets[2], &zero);
        int error = rv < 0 ? errno : 0;
        const char *name = ename(error);
        printf("F\tthe set for %s cannot be written\trv=%d %s", which[bad], rv, name);
        for (int i = 0; i < 3; i++) {
            if (i == bad) continue;
            printf(" %s=%s", which[i], bits[i][0] == word ? "kept" : "stored");
        }
        printf("\n");
    }
    munmap(fixed, page);
    close(l);
    close(p[0]);
    close(p[1]);
}

// ---- N: the arguments ---------------------------------------------------

static void timed(const char *what, long sec, int usec)
{
    struct timeval tv = { sec, usec };
    long long begun = now_us();
    errno = 0;
    int rv = select(0, NULL, NULL, NULL, &tv);
    int error = rv < 0 ? errno : 0;
    long long took = now_us() - begun;
    const char *name = ename(error);
    long long asked = sec * 1000000LL + usec;
    printf("N\t%s\trv=%d %s %s\n", what, rv, name, rv < 0 ? "" : took >= asked ? "in full" : "short");
}

static void section_n(void)
{
    timed("timeout {0, 1}", 0, 1);
    timed("timeout {0, 999999}", 0, 999999);
    timed("timeout {0, 50001}", 0, 50001);
    timed("timeout {-1, 0}", -1, 0);
    timed("timeout {0, -1}", 0, -1);
    timed("timeout {0, 1000000}", 0, 1000000);
    static const int counts[] = { -1, 0, 1024, 1025, 4096, 10240, 10241, 1 << 20 };
    static int32_t bits[(1 << 20) / 32];
    struct rlimit limit;
    getrlimit(RLIMIT_NOFILE, &limit);
    printf("#\tRLIMIT_NOFILE %llu\n", (unsigned long long)limit.rlim_cur);
    for (size_t i = 0; i < sizeof counts / sizeof counts[0]; i++) {
        struct timeval zero = { 0, 0 };
        memset(bits, 0, sizeof bits);
        errno = 0;
        int rv = select(counts[i], (fd_set *)(void *)bits, NULL, NULL, &zero);
        int error = rv < 0 ? errno : 0;
        const char *name = ename(error);
        printf("N\tnfds %d, nothing set\trv=%d %s\n", counts[i], rv, name);
    }
}

// Each of these calls has a ready pipe at `fd`, and is wrong in some ways at
// once: its timeout's microseconds, its count, a set nothing can be read from, a
// timeout nothing can be read from, a closed descriptor below the ready one, or
// one above it.
static void wrong(int fd, int below, int above)
{
    for (int what = 0; what < 64; what++) {
        int32_t bits[WORDS];
        memset(bits, 0, sizeof bits);
        bits[fd / 32] |= (int32_t)(1u << (fd % 32));
        if (what & 1) bits[below / 32] |= (int32_t)(1u << (below % 32));
        if (what & 2) bits[above / 32] |= (int32_t)(1u << (above % 32));
        struct timeval tv = { 0, (what & 4) ? 1000000 : 0 };
        errno = 0;
        int rv = select((what & 8) ? -1 : 32, (fd_set *)(void *)bits, (what & 16) ? (fd_set *)8 : NULL, NULL,
                        (what & 32) ? (struct timeval *)8 : &tv);
        int error = rv < 0 ? errno : 0;
        const char *name = ename(error);
        printf("N!\t%s%s%s%s%s%s%s\trv=%d %s\n", what == 0 ? "nothing wrong" : "", (what & 1) ? "closed-below " : "",
               (what & 2) ? "closed-above " : "", (what & 4) ? "microseconds " : "", (what & 8) ? "count " : "",
               (what & 16) ? "set " : "", (what & 32) ? "timeout " : "", rv, name);
    }
    // The longest timeout, with something ready, and so no wait.
    static const long seconds[] = { 99999999, 100000000, 100000001, 0x7fffffffffffffffL };
    for (size_t i = 0; i < sizeof seconds / sizeof seconds[0]; i++) {
        int32_t bits[WORDS];
        memset(bits, 0, sizeof bits);
        bits[fd / 32] |= (int32_t)(1u << (fd % 32));
        struct timeval tv = { seconds[i], 0 };
        errno = 0;
        int rv = select(32, (fd_set *)(void *)bits, NULL, NULL, &tv);
        int error = rv < 0 ? errno : 0;
        const char *name = ename(error);
        printf("N\ta ready pipe, timeout {%ld, 0}\trv=%d %s\n", seconds[i], rv, name);
    }
}

int main(void)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    alarm(180);
    signal(SIGPIPE, SIG_IGN);
    socket_states(AF_INET);
    socket_states(AF_INET6);
    other_sockets();
    pipes();
    files();
    more_states();
    // Before section M opens a descriptor that makes the table grow.
    section_k();
    section_m();
    section_w();
    section_c();
    section_c_drained_elsewhere();
    section_c_drained_idle();
    section_c_accepted();
    section_o();
    section_f();
    section_n();
    int p[2];
    if (pipe(p) != 0) { perror("pipe"); exit(1); }
    if (write(p[1], "x", 1) != 1) { perror("write"); exit(1); }
    int fd = fcntl(p[0], F_DUPFD, 15);
    wrong(fd, 12, 20);
    return 0;
}
