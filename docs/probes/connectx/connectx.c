// connectx(2) on Darwin, beside connect(2) and then writev(2) of the same bytes
// on a socket in the same state: what each returns, and what the connection
// holds afterwards.
//
// Sections:
//   C  a socket connected to a listener: blocking or not, bound or not, by a data
//      length and a flag; what the call returned, the length it reported, what the
//      other end read, and SO_ERROR.
//   S  the same of sockets in other states, and descriptors that are not TCP
//      sockets.
//   E  addresses, iovecs and pointers that are wrong.
//   B  a descriptor that is not open, or no socket, beside another argument that is
//      wrong too.
//   R  what kqueue's write filter says of a socket whose connection was refused,
//      before SO_ERROR is read and after: how much room its send buffer has.
//   G  the room in the send buffer after a blocking call, its data delivered: where the
//      buffer has grown.
//   M  how many bytes each of 200 blocking calls took, for more data than the buffer
//      holds, and how many calls took that many. The counts differ from one run to the
//      next, and more on a busy machine.
//   O  a blocking call with an SO_SNDTIMEO: what each of 24 calls answered, and how
//      many answered that. They can differ from one run to the next.
//   L  how much of its data a call takes, up to 146988 bytes. (For more, see M.)
//   D  a dual-mode socket beside an IPv4 one, the description's flags after the
//      call, and the same call again.
//   T  a blocking call with more data than the buffers hold, its peer reading
//      only after 200 ms.
//
// Darwin only: cc -Wall -Wextra -O1 -o /tmp/cx connectx.c -lpthread && /tmp/cx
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
#include <sys/event.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static void die(const char *what) { perror(what); exit(1); }

static void sleep_ms(int ms)
{
    struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000L };
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) { }
}

// Wait until the connect of `s` that answered `error` is over, if that left it under
// way: until the socket is connected, or refused.
static void await_connect(int s, int error)
{
    if (error != EINPROGRESS) return;
    struct pollfd p = { s, POLLOUT, 0 };
    int n = poll(&p, 1, 5000);
    if (n != 1) { fprintf(stderr, "the connect never ended\n"); exit(1); }
}

static const char *ename(int e)
{
    switch (e) {
    case 0: return "-";
    case EBADF: return "EBADF";
    case EINVAL: return "EINVAL";
    case EFAULT: return "EFAULT";
    case EAGAIN: return "EAGAIN";
    case EPIPE: return "EPIPE";
    case EINPROGRESS: return "EINPROGRESS";
    case EALREADY: return "EALREADY";
    case EISCONN: return "EISCONN";
    case ENOTCONN: return "ENOTCONN";
    case ENOTSOCK: return "ENOTSOCK";
    case EOPNOTSUPP: return "EOPNOTSUPP";
    case ENOTSUP: return "ENOTSUP";
    case EAFNOSUPPORT: return "EAFNOSUPPORT";
    case EADDRNOTAVAIL: return "EADDRNOTAVAIL";
    case ECONNREFUSED: return "ECONNREFUSED";
    case ECONNRESET: return "ECONNRESET";
    case EPROTOTYPE: return "EPROTOTYPE";
    case EMSGSIZE: return "EMSGSIZE";
    default: return strerror(e);
    }
}

static char block[4 << 20];

static struct sockaddr_in at(int port)
{
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_len = sizeof a;
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons((uint16_t)port);
    return a;
}

static int port_of(int s)
{
    struct sockaddr_in a;
    socklen_t len = sizeof a;
    if (getsockname(s, (struct sockaddr *)&a, &len) != 0) die("getsockname");
    return ntohs(a.sin_port);
}

static int listener(void)
{
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = at(0);
    if (bind(s, (struct sockaddr *)&a, sizeof a) != 0) die("bind");
    if (listen(s, 8) != 0) die("listen");
    return s;
}

static int closed_port(void)
{
    int l = listener();
    int port = port_of(l);
    close(l);
    return port;
}

struct answer { int rv; int error; long length; };

// By connectx, or by connect and then writev; -7 is a length nothing wrote.
static struct answer make(int by_connectx, int fd, const struct sockaddr *to, socklen_t to_length, unsigned flags, const struct iovec *v, unsigned count)
{
    struct answer a = { 0, 0, -7 };
    errno = 0;
    if (by_connectx) {
        sa_endpoints_t ends;
        memset(&ends, 0, sizeof ends);
        ends.sae_dstaddr = to;
        ends.sae_dstaddrlen = to_length;
        size_t length = (size_t)-7;
        a.rv = connectx(fd, &ends, SAE_ASSOCID_ANY, flags, v, count, &length, NULL);
        a.error = a.rv < 0 ? errno : 0;
        a.length = (long)length;
        return a;
    }
    a.rv = connect(fd, to, to_length);
    a.error = a.rv < 0 ? errno : 0;
    if ((a.rv == 0 || a.error == EINPROGRESS) && count > 0) {
        await_connect(fd, a.error);
        a.length = writev(fd, v, (int)count);
    }
    return a;
}

static void set_nonblock(int s) { fcntl(s, F_SETFL, fcntl(s, F_GETFL) | O_NONBLOCK); }

static int so_error(int s)
{
    int error = -1;
    socklen_t size = sizeof error;
    if (getsockopt(s, SOL_SOCKET, SO_ERROR, &error, &size) != 0) return -errno;
    return error;
}

// Everything that comes, until nothing has for 50 ms.
static long read_all(int fd)
{
    static char into[1 << 16];
    long total = 0;
    struct pollfd p = { fd, POLLIN, 0 };
    while (poll(&p, 1, 50) == 1) {
        ssize_t n = recv(fd, into, sizeof into, MSG_DONTWAIT);
        if (n <= 0) break;
        total += n;
    }
    return total;
}

static const char *ways[] = { "connect+writev", "connectx" };

static void section_c(void)
{
    static const int lengths[] = { -1, 0, 1, 1000, 100000 };
    static const unsigned flags[] = { 0, CONNECT_DATA_IDEMPOTENT, CONNECT_RESUME_ON_READ_WRITE, CONNECT_DATA_IDEMPOTENT | CONNECT_RESUME_ON_READ_WRITE };
    for (int blocking = 1; blocking >= 0; blocking--)
        for (size_t i = 0; i < 5; i++)
            for (int way = 0; way < 2; way++)
                for (size_t f = 0; f < (way ? 4 : 1); f++) {
                    int l = listener();
                    int s = socket(AF_INET, SOCK_STREAM, 0);
                    if (!blocking) set_nonblock(s);
                    struct sockaddr_in to = at(port_of(l));
                    struct iovec v = { block, lengths[i] < 0 ? 0 : (size_t)lengths[i] };
                    struct answer a = make(way, s, (struct sockaddr *)&to, sizeof to, flags[f], lengths[i] < 0 ? NULL : &v, lengths[i] < 0 ? 0 : 1);
                    int error = so_error(s);
                    struct pollfd p = { l, POLLIN, 0 };
                    int arrived = poll(&p, 1, 50);
                    long got = -1;
                    if (arrived == 1) {
                        int c = accept(l, NULL, NULL);
                        got = read_all(c);
                        close(c);
                    }
                    const char *name = ename(a.error);
                    const char *so_name = ename(error);
                    printf("C\t%s, %s, data %d, flags %u\trv=%d %s length=%ld SO_ERROR=%s connection=%s read=%ld\n", ways[way], blocking ? "blocking" : "non-blocking",
                           lengths[i], flags[f], a.rv, name, a.length, so_name, arrived == 1 ? "yes" : "no", got);
                    close(s);
                    close(l);
                }
}

static void section_s(void)
{
    static const char *const states[] = {
        "refused by the port", "bound", "already connected", "connected, its peer closed", "listening", "refused before", "udp", "udp connected",
        "unix stream", "a pipe", "closed", "a file"
    };
    for (int state = 0; state < 12; state++)
        for (int blocking = 1; blocking >= 0; blocking--)
            for (int length = -1; length <= 3; length += 4)
                for (int way = 0; way < 2; way++) {
                    int l = listener();
                    int port = port_of(l);
                    struct sockaddr_in to = at(port);
                    int s = socket(AF_INET, state == 6 || state == 7 ? SOCK_DGRAM : SOCK_STREAM, 0);
                    int extra = -1, extra2 = -1;
                    struct sockaddr_in none = at(0);
                    if (state == 0) to = at(closed_port());
                    if (state == 1 && bind(s, (struct sockaddr *)&none, sizeof none) != 0) die("bind");
                    if (state == 2 || state == 3) {
                        extra = listener();
                        struct sockaddr_in there = at(port_of(extra));
                        if (connect(s, (struct sockaddr *)&there, sizeof there) != 0) die("connect");
                        extra2 = accept(extra, NULL, NULL);
                        if (state == 3) { close(extra2); extra2 = -1; sleep_ms(5); }
                    }
                    if (state == 4 && listen(s, 1) != 0) die("listen");
                    if (state == 5) {
                        struct sockaddr_in nobody = at(closed_port());
                        connect(s, (struct sockaddr *)&nobody, sizeof nobody);
                    }
                    if (state == 7) {
                        struct sockaddr_in there = at(9);
                        if (connect(s, (struct sockaddr *)&there, sizeof there) != 0) die("connect");
                    }
                    if (state == 8) { close(s); s = socket(AF_UNIX, SOCK_STREAM, 0); }
                    if (state == 9) { close(s); int p[2]; if (pipe(p) != 0) die("pipe"); s = p[0]; extra = p[1]; }
                    if (state == 10) { close(s); s = 900; }
                    if (state == 11) { close(s); s = open("/dev/null", O_RDWR); }
                    if (!blocking && state != 10) set_nonblock(s);
                    struct iovec v = { block, 3 };
                    struct answer a = make(way, s, (struct sockaddr *)&to, sizeof to, 0, length < 0 ? NULL : &v, length < 0 ? 0 : 1);
                    await_connect(s, a.error);
                    // And for the ICMP error that answers a datagram.
                    sleep_ms(20);
                    int error = state >= 9 ? 0 : so_error(s);
                    const char *name = ename(a.error);
                    const char *so_name = ename(error < 0 ? -error : error);
                    int here = state >= 9 || state == 8 ? 0 : port_of(s);
                    printf("S\t%s, %s, %s, %s\trv=%d %s length=%ld then SO_ERROR=%s %s\n", ways[way], states[state], blocking ? "blocking" : "non-blocking",
                           length < 0 ? "no data" : "data 3", a.rv, name, a.length, so_name, here ? "has a port" : "no port");
                    if (state != 10) close(s);
                    if (extra >= 0) close(extra);
                    if (extra2 >= 0) close(extra2);
                    close(l);
                }
}

static void section_e(void)
{
    static const char *const whats[] = {
        "a 15-byte address", "a 17-byte address", "a 0-byte address", "family AF_INET6", "family 99", "port 0", "an unmapped address",
        "an unmapped iovec array", "an unmapped base", "a NULL base of 3 bytes", "two iovecs", "1025 iovecs", "a NULL iovec array counted 1", "a NULL length", "flag 8",
        "an unmapped base, refused by the port", "family AF_UNSPEC", "an array of no iovecs", "a 1-byte address",
        "an empty iovec at NULL, then one of 3 bytes", "2147483648 bytes, non-blocking", "2147483648 bytes in two iovecs, non-blocking",
        "2147483648 bytes, blocking", "an unmapped base, port 0", "an unmapped base, already connected", "an unmapped base, listening",
        "2048 bytes and then 1 at NULL, non-blocking", "2048 bytes and then 1 at the last address, non-blocking",
        "2047 bytes and then 1 at NULL, non-blocking"
    };
    static struct iovec many[1025];
    for (int what = 0; what < 29; what++) {
        int l = listener();
        int s = socket(AF_INET, SOCK_STREAM, 0);
        // Followed by zeros, for a length above its own.
        struct { struct sockaddr_in address; char after[16]; } padded;
        memset(&padded, 0, sizeof padded);
        struct sockaddr_in to = at(what == 15 ? closed_port() : port_of(l));
        socklen_t length = what == 0 ? 15 : what == 1 ? 17 : what == 2 ? 0 : what == 18 ? 1 : sizeof to;
        if (what == 3) to.sin_family = AF_INET6;
        if (what == 4) to.sin_family = 99;
        if (what == 5 || what == 23) to.sin_port = 0;
        if (what == 16) to.sin_family = AF_UNSPEC;
        padded.address = to;
        struct iovec v[2] = { { block, 3 }, { block, 4 } };
        if (what == 8 || what == 15 || (what >= 23 && what <= 25)) v[0].iov_base = (void *)8;
        if (what == 9 || what == 19) v[0].iov_base = NULL;
        if (what == 19) { v[0].iov_len = 0; v[1].iov_len = 3; }
        if (what == 24 && connect(s, (struct sockaddr *)&to, sizeof to) != 0) die("connect");
        if (what == 25 && listen(s, 8) != 0) die("listen");
        if (what >= 26) {
            v[0].iov_len = what == 28 ? 2047 : 2048;
            v[1].iov_base = what == 27 ? (void *)-1 : NULL;
            v[1].iov_len = 1;
            set_nonblock(s);
        }
        if (what >= 20 && what <= 22) {
            // One more than an int holds, all of it real storage.
            size_t half = (size_t)1 << 30;
            char *much = mmap(NULL, 2 * half, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE | MAP_NORESERVE, -1, 0);
            if (much == MAP_FAILED) die("mmap");
            v[0].iov_base = much;
            v[0].iov_len = what == 21 ? half : 2 * half;
            v[1].iov_base = much + half;
            v[1].iov_len = half;
            if (what != 22) set_nonblock(s);
        }
        unsigned count = what == 10 || what == 19 || what == 21 || what >= 26 ? 2 : what == 11 ? 1025 : what == 17 ? 0 : 1;
        for (int i = 0; i < 1025; i++) { many[i].iov_base = block; many[i].iov_len = 1; }
        const struct iovec *vectors = what == 7 ? (const struct iovec *)8 : what == 11 ? many : what == 12 ? NULL : v;
        sa_endpoints_t ends;
        memset(&ends, 0, sizeof ends);
        ends.sae_dstaddr = what == 6 ? (struct sockaddr *)8 : (struct sockaddr *)(void *)&padded;
        ends.sae_dstaddrlen = length;
        size_t sent = (size_t)-7;
        errno = 0;
        int rv = connectx(s, &ends, SAE_ASSOCID_ANY, what == 14 ? 8 : 0, vectors, count, what == 13 ? NULL : &sent, NULL);
        int error = rv < 0 ? errno : 0;
        struct pollfd p = { l, POLLIN, 0 };
        int arrived = poll(&p, 1, 20);
        long got = -1;
        if (arrived == 1) {
            int c = accept(l, NULL, NULL);
            got = read_all(c);
            close(c);
        }
        const char *name = ename(error);
        int left = so_error(s);
        const char *left_name = ename(left < 0 ? -left : left);
        int here = port_of(s);
        if (what >= 20 && what <= 22) munmap(v[0].iov_base, (size_t)1 << 31);
        printf("E\tconnectx, %s\trv=%d %s length=%ld connection=%s read=%ld then SO_ERROR=%s %s\n", whats[what], rv, name, (long)sent, arrived == 1 ? "yes" : "no", got, left_name, here ? "has a port" : "no port");
        close(s);
        close(l);
    }
}

static void section_b(void)
{
    static const char *const whats[] = {
        "nothing else wrong", "an unmapped address", "a NULL address", "an unmapped iovec array", "an unmapped base", "a NULL length", "an unmapped length",
        "an array of no iovecs", "1025 iovecs", "a 0-byte address", "a 1-byte address", "a 256-byte address", "flag 1", "flag 8"
    };
    static struct iovec many[1025];
    static char padded[256];
    for (int file = 0; file < 2; file++)
        for (int what = 0; what < 14; what++) {
            int p[2];
            if (pipe(p) != 0) die("pipe");
            int fd = file ? p[0] : 900;
            struct sockaddr_in to = at(1);
            memcpy(padded, &to, sizeof to);
            for (int i = 0; i < 1025; i++) { many[i].iov_base = what == 4 ? (void *)8 : block; many[i].iov_len = 1; }
            sa_endpoints_t ends;
            memset(&ends, 0, sizeof ends);
            ends.sae_dstaddr = what == 1 ? (struct sockaddr *)8 : what == 2 ? NULL : (struct sockaddr *)(void *)padded;
            ends.sae_dstaddrlen = what == 9 ? 0 : what == 10 ? 1 : what == 11 ? 256 : sizeof to;
            size_t sent = (size_t)-7;
            size_t *length = what == 5 ? NULL : what == 6 ? (size_t *)8 : &sent;
            unsigned count = what == 7 ? 0 : what == 8 ? 1025 : 1;
            errno = 0;
            int rv = connectx(fd, &ends, SAE_ASSOCID_ANY, what == 12 ? 1 : what == 13 ? 8 : 0, what == 3 ? (const struct iovec *)8 : many, count, length, NULL);
            int error = rv < 0 ? errno : 0;
            const char *name = ename(error);
            printf("B\tconnectx, %s, %s\trv=%d %s length=%ld\n", file ? "a pipe" : "closed", whats[what], rv, name, (long)sent);
            close(p[0]);
            close(p[1]);
        }
}

// The room in `fd`'s send buffer, by EVFILT_WRITE; -1 if the filter is not ready.
static long write_room(int fd)
{
    int kq = kqueue();
    if (kq < 0) die("kqueue");
    struct kevent change, event;
    EV_SET(&change, (uintptr_t)fd, EVFILT_WRITE, EV_ADD, 0, 0, NULL);
    struct timespec soon = { 0, 50000000 };
    int n = kevent(kq, &change, 1, &event, 1, &soon);
    if (n < 0) die("kevent");
    close(kq);
    return n == 1 ? (long)event.data : -1;
}

static void section_r(void)
{
    static const int lengths[] = { 0, 1, 3, 2047, 2048, 2049, 5000 };
    for (int six = 0; six < 2; six++)
        for (int blocking = 1; blocking >= 0; blocking--)
            for (size_t i = 0; i < sizeof lengths / sizeof lengths[0]; i++) {
                int port = closed_port();
                int s = socket(six ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
                int off = 0;
                if (six && setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof off) != 0) die("IPV6_V6ONLY");
                if (!blocking) set_nonblock(s);
                struct sockaddr_in to = at(port);
                struct sockaddr_in6 to6;
                memset(&to6, 0, sizeof to6);
                to6.sin6_len = sizeof to6;
                to6.sin6_family = AF_INET6;
                to6.sin6_port = to.sin_port;
                to6.sin6_addr.s6_addr[10] = 0xff;
                to6.sin6_addr.s6_addr[11] = 0xff;
                memcpy(&to6.sin6_addr.s6_addr[12], &to.sin_addr, 4);
                struct iovec v = { block, (size_t)lengths[i] };
                struct answer a = make(1, s, six ? (struct sockaddr *)&to6 : (struct sockaddr *)&to, six ? sizeof to6 : sizeof to, 0, &v, 1);
                await_connect(s, a.error);
                long before = write_room(s);
                int left = so_error(s);
                long after = write_room(s);
                const char *name = ename(a.error);
                const char *left_name = ename(left < 0 ? -left : left);
                printf("R\tconnectx, %s, %s, data %d\trv=%d %s length=%ld room=%ld SO_ERROR=%s room=%ld\n", six ? "dual-mode" : "IPv4", blocking ? "blocking" : "non-blocking", lengths[i], a.rv, name, a.length, before, left_name, after);
                close(s);
            }
}

struct reader { int listener; long got; };

static void *reads_later(void *p)
{
    struct reader *r = p;
    int c = accept(r->listener, NULL, NULL);
    sleep_ms(200);
    r->got = read_all(c);
    close(c);
    return NULL;
}

static void section_t(void)
{
    for (int blocking = 1; blocking >= 0; blocking--)
        for (int way = 0; way < 2; way++) {
            struct reader r = { listener(), 0 };
            int s = socket(AF_INET, SOCK_STREAM, 0);
            if (!blocking) set_nonblock(s);
            struct sockaddr_in to = at(port_of(r.listener));
            pthread_t t;
            if (pthread_create(&t, NULL, reads_later, &r) != 0) die("pthread_create");
            struct iovec v = { block, sizeof block };
            struct timespec begun, ended;
            clock_gettime(CLOCK_MONOTONIC, &begun);
            struct answer a = make(way, s, (struct sockaddr *)&to, sizeof to, 0, &v, 1);
            clock_gettime(CLOCK_MONOTONIC, &ended);
            long ms = (ended.tv_sec - begun.tv_sec) * 1000 + (ended.tv_nsec - begun.tv_nsec) / 1000000;
            pthread_join(t, NULL);
            const char *name = ename(a.error);
            printf("T\t%s, %s, 4 MiB\trv=%d %s length=%s%s read=%s after %s\n", ways[way], blocking ? "blocking" : "non-blocking", a.rv, name,
                   a.length == (long)sizeof block ? "all" : a.length > 0 ? "some" : "none", a.length == r.got ? "" : " (not what was read)", r.got == (long)sizeof block ? "all" : r.got > 0 ? "some" : "none",
                   ms < 100 ? "no time" : "the peer read");
            close(s);
            close(r.listener);
        }
}

static void section_g(void)
{
    static const int lengths[] = { 1, 2048, 5000, 100000, 128614, 130658, 130659, 138237, 146988 };
    for (int blocking = 1; blocking >= 0; blocking--)
        for (size_t i = 0; i < sizeof lengths / sizeof lengths[0]; i++) {
            int l = listener();
            int s = socket(AF_INET, SOCK_STREAM, 0);
            if (!blocking) set_nonblock(s);
            struct sockaddr_in to = at(port_of(l));
            struct iovec v = { block, (size_t)lengths[i] };
            struct answer a = make(1, s, (struct sockaddr *)&to, sizeof to, 0, &v, 1);
            await_connect(s, a.error);
            sleep_ms(20);
            long room = write_room(s);
            printf("G\tconnectx, %s, data %d\tlength=%ld room=%ld\n", blocking ? "blocking" : "non-blocking", lengths[i], a.length, room);
            close(s);
            close(l);
        }
}

static void section_m(void)
{
    static const int lengths[] = { 146989, 200000, 400000, sizeof block };
    for (size_t i = 0; i < sizeof lengths / sizeof lengths[0]; i++) {
        long took[200];
        for (int t = 0; t < 200; t++) {
            int l = listener();
            int s = socket(AF_INET, SOCK_STREAM, 0);
            struct sockaddr_in to = at(port_of(l));
            struct iovec v = { block, (size_t)lengths[i] };
            struct answer a = make(1, s, (struct sockaddr *)&to, sizeof to, 0, &v, 1);
            took[t] = a.length;
            close(s);
            close(l);
        }
        printf("M\tconnectx, blocking, data %d\t", lengths[i]);
        for (int t = 0; t < 200; t++) {
            int same = 0, earlier = 0;
            for (int u = 0; u < 200; u++) {
                same += took[u] == took[t];
                earlier += u < t && took[u] == took[t];
            }
            if (!earlier) printf("%s%ld (%d)", t ? ", " : "", took[t], same);
        }
        printf("\n");
    }
}

static void section_o(void)
{
    static const struct timeval timeouts[] = { { 0, 1 }, { 0, 1000 }, { 10, 0 } };
    static const int lengths[] = { -1, 3, 5000 };
    for (int refused = 0; refused < 2; refused++)
        for (int k = 0; k < 3; k++)
            for (int i = 0; i < 3; i++) {
                struct answer got[24];
                int left[24];
                for (int t = 0; t < 24; t++) {
                    int l = listener();
                    int s = socket(AF_INET, SOCK_STREAM, 0);
                    if (setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &timeouts[k], sizeof timeouts[k]) != 0) die("SO_SNDTIMEO");
                    struct sockaddr_in to = at(refused ? closed_port() : port_of(l));
                    struct iovec v = { block, (size_t)(lengths[i] < 0 ? 0 : lengths[i]) };
                    got[t] = make(1, s, (struct sockaddr *)&to, sizeof to, 0, lengths[i] < 0 ? NULL : &v, lengths[i] < 0 ? 0 : 1);
                    await_connect(s, got[t].error);
                    left[t] = so_error(s);
                    close(s);
                    close(l);
                }
                printf("O\tconnectx, blocking, timeout {%ld, %d}, %s, data %d\t", (long)timeouts[k].tv_sec, (int)timeouts[k].tv_usec, refused ? "refused by the port" : "to a listener", lengths[i]);
                for (int t = 0; t < 24; t++) {
                    int same = 0, earlier = 0;
                    for (int u = 0; u < 24; u++) {
                        int alike = got[u].error == got[t].error && got[u].length == got[t].length && left[u] == left[t];
                        same += alike;
                        earlier += u < t && alike;
                    }
                    if (earlier) continue;
                    const char *name = ename(got[t].error);
                    const char *left_name = ename(left[t]);
                    printf("%srv=%d %s length=%ld SO_ERROR=%s (%d)", t ? ", " : "", got[t].rv, name, got[t].length, left_name, same);
                }
                printf("\n");
            }
}

// How much of its data a call takes, by how much it is given, in one iovec or in
// iovecs of 100 bytes.
static void section_l(void)
{
    static struct iovec pieces[1024];
    for (int blocking = 1; blocking >= 0; blocking--)
        for (int split = 0; split < 2; split++) {
            long last_shape = -99;
            // 146988 is what the send buffer of a connection over IPv4 holds.
            for (int length = 1; length <= (split ? 102400 : 146988); length += length < 5000 ? 1 : length < 20000 ? 37 : !split && length < 146988 && length + 997 > 146988 ? 146988 - length : 997) {
                int l = listener();
                int s = socket(AF_INET, SOCK_STREAM, 0);
                if (!blocking) set_nonblock(s);
                struct sockaddr_in to = at(port_of(l));
                struct iovec one = { block, (size_t)length };
                unsigned count = 0;
                for (int left = length; split && left > 0; left -= 100) {
                    pieces[count].iov_base = block;
                    pieces[count].iov_len = left < 100 ? (size_t)left : 100;
                    count++;
                }
                struct answer a = make(1, s, (struct sockaddr *)&to, sizeof to, 0, split ? pieces : &one, split ? count : 1);
                // All of it, or a count that stays the same as the length grows.
                long shape = (a.length == length ? -1 : a.length) * 1000 + a.error;
                if (shape != last_shape) {
                    const char *name = ename(a.error);
                    printf("L\t%s, %s, from %d bytes\trv=%d %s length=%s", blocking ? "blocking" : "non-blocking", split ? "iovecs of 100" : "one iovec", length, a.rv, name, a.length == length ? "all" : "");
                    if (a.length != length) printf("%ld", a.length);
                    printf("\n");
                    last_shape = shape;
                }
                close(s);
                close(l);
            }
        }
}

// The room in the send buffer of a dual-mode socket connected to a v4-mapped address,
// and a call with that much data.
static void section_l_dual_mode(void)
{
    int l = listener();
    struct sockaddr_in to = at(port_of(l));
    struct sockaddr_in6 to6;
    memset(&to6, 0, sizeof to6);
    to6.sin6_len = sizeof to6;
    to6.sin6_family = AF_INET6;
    to6.sin6_port = to.sin_port;
    to6.sin6_addr.s6_addr[10] = 0xff;
    to6.sin6_addr.s6_addr[11] = 0xff;
    memcpy(&to6.sin6_addr.s6_addr[12], &to.sin_addr, 4);
    long room = 0;
    for (int with_data = 0; with_data < 2; with_data++) {
        int s = socket(AF_INET6, SOCK_STREAM, 0);
        int off = 0;
        if (setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof off) != 0) die("IPV6_V6ONLY");
        struct iovec v = { block, (size_t)room };
        struct answer a = make(1, s, (struct sockaddr *)&to6, sizeof to6, 0, with_data ? &v : NULL, with_data);
        const char *name = ename(a.error);
        if (with_data) printf("L\tblocking, dual-mode, one iovec, %ld bytes\trv=%d %s length=%s\n", room, a.rv, name, a.length == room ? "all" : "some");
        else room = write_room(s);
        close(s);
    }
    close(l);
}

// A dual-mode IPv6 socket, and a v4-mapped address, beside an IPv4 socket; and the
// description's flags afterwards (0x10000 is FWASWRITTEN, which write(2) sets).
static void section_d(void)
{
    for (int six = 0; six < 2; six++)
        for (int blocking = 1; blocking >= 0; blocking--)
            for (int refused = 0; refused < 2; refused++)
                for (int length = -1; length <= 5000; length = length < 0 ? 3 : length == 3 ? 5000 : 5001) {
                    int l = listener();
                    int port = refused ? closed_port() : port_of(l);
                    int s = socket(six ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
                    int off = 0;
                    if (six && setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof off) != 0) die("IPV6_V6ONLY");
                    if (!blocking) set_nonblock(s);
                    struct sockaddr_in to = at(port);
                    struct sockaddr_in6 to6;
                    memset(&to6, 0, sizeof to6);
                    to6.sin6_len = sizeof to6;
                    to6.sin6_family = AF_INET6;
                    to6.sin6_port = htons((uint16_t)port);
                    to6.sin6_addr.s6_addr[10] = 0xff;
                    to6.sin6_addr.s6_addr[11] = 0xff;
                    memcpy(&to6.sin6_addr.s6_addr[12], &to.sin_addr, 4);
                    struct iovec v = { block, length < 0 ? 0 : (size_t)length };
                    struct sockaddr *address = six ? (struct sockaddr *)&to6 : (struct sockaddr *)&to;
                    struct answer a = make(1, s, address, six ? sizeof to6 : sizeof to, CONNECT_DATA_IDEMPOTENT, length < 0 ? NULL : &v, length < 0 ? 0 : 1);
                    await_connect(s, a.error);
                    int flags = fcntl(s, F_GETFL);
                    const char *name = ename(a.error);
                    int error = so_error(s);
                    const char *left = ename(error);
                    struct answer again = make(1, s, address, six ? sizeof to6 : sizeof to, 0, NULL, 0);
                    const char *second = ename(again.error);
                    printf("D\tconnectx, %s, %s, %s, data %d\trv=%d %s length=%ld F_GETFL=0x%x SO_ERROR=%s; again: rv=%d %s length=%ld\n", six ? "dual-mode" : "IPv4",
                           blocking ? "blocking" : "non-blocking", refused ? "refused by the port" : "to a listener", length, a.rv, name, a.length, (unsigned)flags, left, again.rv, second, again.length);
                    close(s);
                    close(l);
                }
}

int main(void)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    signal(SIGPIPE, SIG_IGN);
    alarm(120);
    section_c();
    section_s();
    section_e();
    section_b();
    section_r();
    section_t();
    section_o();
    section_g();
    section_m();
    section_l();
    section_l_dual_mode();
    section_d();
    return 0;
}
