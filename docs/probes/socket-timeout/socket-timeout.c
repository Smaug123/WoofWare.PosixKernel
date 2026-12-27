// How SO_RCVTIMEO and SO_SNDTIMEO bound each call that can sleep on an INET
// socket, on both flavours.
//
// Build and run:
//   Darwin: cc -Wall -o /tmp/st socket-timeout.c -lpthread && /tmp/st
//   Linux:  gcc -Wall -o /tmp/st socket-timeout.c -lpthread && /tmp/st
// An argument names the sections to run, e.g. `RW`.
//
// Sections:
//   O  what setsockopt takes and getsockopt reads back
//   L  the lengths and addresses each takes, on each kind of socket, and which
//      bytes of the timeval it reads and writes
//   I  whether an accepted socket takes its listener's timeouts
//   R  each receiving call, and accept, with nothing to answer and a timeout
//      of 200 ms; a signal ends any still asleep at 1000 ms
//   W  each sending call with a timeout of 200 ms: into a full connection
//      ("full"), and of more than the connection holds ("part")
//   T  whether the timeout bounds the call or each of its sleeps. T1: 250 ms,
//      the peer empties the connection every 100 ms, eight times. T2: two
//      receivers on one socket, 250 ms, and data for one of them at 150 ms
//   P  a write of 100000 bytes into a full connection, with a timeout of
//      300 ms, whose peer reads a few bytes at 150 ms: how long it took, and
//      whether it had taken any
//   M  the option changed under a sleeping receive: 600 ms to 100 ms at 50 ms,
//      with and without another receiver taking data at 200 ms; and the same
//      under a sleeping write, whose peer empties the connection at 200 ms
//   S  a caught signal at 100 ms into a call with a timeout of 300 ms
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/sendfile.h>
#endif

#define BIG (32 * 1024 * 1024)
static char *big;
static int file_fd;

// Lock-free, so that the handler may write it.
static atomic_int handled = 0;
#if ATOMIC_INT_LOCK_FREE != 2
#error "a handler needs a lock-free atomic_int"
#endif
static void on_usr1(int sig) { (void)sig; atomic_fetch_add(&handled, 1); }

static double now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1e3 + ts.tv_nsec / 1e6;
}

static void sleep_ms(int ms)
{
    struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) { }
}

static void install(int restart)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_usr1;
    sa.sa_flags = restart ? SA_RESTART : 0;
    sigaction(SIGUSR1, &sa, NULL);
}

static const char *err_name(int e)
{
    switch (e) {
    case 0: return "0";
    case EAGAIN: return "EAGAIN";
    case EINTR: return "EINTR";
    case EDOM: return "EDOM";
    case EINVAL: return "EINVAL";
    case EFAULT: return "EFAULT";
    case ENOTSOCK: return "ENOTSOCK";
    case ENOPROTOOPT: return "ENOPROTOOPT";
    default: return strerror(e);
    }
}

static void must(int ok, const char *what)
{
    if (!ok) { perror(what); exit(1); }
}

static void set_timeout(int fd, int option, int ms)
{
    struct timeval tv = { ms / 1000, (ms % 1000) * 1000 };
    must(setsockopt(fd, SOL_SOCKET, option, &tv, sizeof tv) == 0, "setsockopt timeout");
}

static int listener(struct sockaddr_in *addr)
{
    int l = socket(AF_INET, SOCK_STREAM, 0);
    must(l >= 0, "socket");
    memset(addr, 0, sizeof *addr);
    addr->sin_family = AF_INET;
    addr->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    must(bind(l, (struct sockaddr *)addr, sizeof *addr) == 0, "bind");
    socklen_t len = sizeof *addr;
    must(getsockname(l, (struct sockaddr *)addr, &len) == 0, "getsockname");
    must(listen(l, 8) == 0, "listen");
    return l;
}

static void tcp_pair(int *a, int *b)
{
    struct sockaddr_in addr;
    int l = listener(&addr);
    int space = 65536;
    must(setsockopt(l, SOL_SOCKET, SO_RCVBUF, &space, sizeof space) == 0, "SO_RCVBUF");
    *a = socket(AF_INET, SOCK_STREAM, 0);
    must(setsockopt(*a, SOL_SOCKET, SO_SNDBUF, &space, sizeof space) == 0, "SO_SNDBUF");
    must(connect(*a, (struct sockaddr *)&addr, sizeof addr) == 0, "connect");
    *b = accept(l, NULL, NULL);
    must(*b >= 0, "accept");
    close(l);
}

static void udp_pair(int *a, int *b)
{
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    *a = socket(AF_INET, SOCK_DGRAM, 0);
    must(bind(*a, (struct sockaddr *)&addr, sizeof addr) == 0, "bind udp");
    socklen_t len = sizeof addr;
    must(getsockname(*a, (struct sockaddr *)&addr, &len) == 0, "getsockname udp");
    *b = socket(AF_INET, SOCK_DGRAM, 0);
    must(connect(*b, (struct sockaddr *)&addr, sizeof addr) == 0, "connect udp");
}

static void drain(int fd)
{
    static char sink[65536];
    while (recv(fd, sink, sizeof sink, MSG_DONTWAIT) > 0) { }
}

// Fills the connection until it has taken nothing for 250 ms. O_NONBLOCK, since
// Darwin's send ignores MSG_DONTWAIT.
static void fill(int fd)
{
    int flags = fcntl(fd, F_GETFL);
    must(fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0, "F_SETFL");
    for (int quiet = 0; quiet < 5; ) {
        ssize_t n = write(fd, big, 65536);
        if (n > 0) quiet = 0;
        else { must(errno == EAGAIN, "fill"); quiet++; sleep_ms(50); }
    }
    must(fcntl(fd, F_SETFL, flags) == 0, "F_SETFL");
}

enum call { READ, READV, RECV, PEEK, RECVFROM, RECVMSG, ACCEPT, WRITE, WRITEV, SEND, SENDMSG, SENDFILE };
static const char *call_name[] = { "read", "readv", "recv", "recv(PEEK)", "recvfrom", "recvmsg", "accept",
                                   "write", "writev", "send", "sendmsg", "sendfile" };

static long perform(enum call call, int fd, size_t count, long *sent)
{
    static __thread char buf[16];
    struct iovec in = { buf, sizeof buf };
    struct iovec out = { big, count };
    struct msghdr msg;
    memset(&msg, 0, sizeof msg);
    msg.msg_iovlen = 1;
    *sent = -1;
    switch (call) {
    case READ: return read(fd, buf, sizeof buf);
    case READV: return readv(fd, &in, 1);
    case RECV: return recv(fd, buf, sizeof buf, 0);
    case PEEK: return recv(fd, buf, sizeof buf, MSG_PEEK);
    case RECVFROM: return recvfrom(fd, buf, sizeof buf, 0, NULL, NULL);
    case RECVMSG: msg.msg_iov = &in; return recvmsg(fd, &msg, 0);
    case ACCEPT: return accept(fd, NULL, NULL);
    case WRITE: return write(fd, big, count);
    case WRITEV: return writev(fd, &out, 1);
    case SEND: return send(fd, big, count, 0);
    case SENDMSG: msg.msg_iov = &out; return sendmsg(fd, &msg, 0);
    default: {
#ifdef __linux__
        off_t offset = 0;
        return sendfile(fd, file_fd, &offset, count);
#else
        off_t length = (off_t)count;
        int r = sendfile(file_fd, fd, 0, &length, NULL, 0);
        *sent = (long)length;
        return r;
#endif
    }
    }
}

struct worker {
    pthread_t thread;
    enum call call;
    int fd;
    size_t count;
    long result, sent;
    int error;
    double started, took;
    atomic_int done;
};

static void *work(void *p)
{
    struct worker *w = p;
    w->started = now_ms();
    errno = 0;
    w->result = perform(w->call, w->fd, w->count, &w->sent);
    w->error = w->result < 0 ? errno : 0;
    double ended = now_ms();
    w->took = ended - w->started;
    atomic_store(&w->done, 1);
    return NULL;
}

static void start(struct worker *w, enum call call, int fd, size_t count)
{
    memset(w, 0, sizeof *w);
    w->call = call;
    w->fd = fd;
    w->count = count;
    must(pthread_create(&w->thread, NULL, work, w) == 0, "pthread_create");
}

// Waits for the call to return, ending it with a signal if it is still going
// `limit` ms after now.
static void finish(struct worker *w, int limit)
{
    double end = now_ms() + limit;
    while (!atomic_load(&w->done) && now_ms() < end) sleep_ms(2);
    if (!atomic_load(&w->done)) {
        install(0);
        while (!atomic_load(&w->done)) { pthread_kill(w->thread, SIGUSR1); sleep_ms(5); }
    }
    pthread_join(w->thread, NULL);
}

static void report(const char *row, struct worker *w)
{
    char result[96];
    if (w->result < 0) snprintf(result, sizeof result, "-1 %s", err_name(w->error));
    else if (w->count == 0) snprintf(result, sizeof result, "%s", w->call == ACCEPT ? "fd" : "bytes");
    else snprintf(result, sizeof result, "%s", w->result == (long)w->count ? "all" : w->result == 0 ? "0" : "part");
    char length[32] = "";
    if (w->sent >= 0)
        snprintf(length, sizeof length, " (len out: %s)",
                 w->sent == 0 ? "0" : w->sent == (long)w->count ? "all" : "part");
    printf("%-34s %s%-*s took_ms=%4.0f\n", row, result, (int)(40 - strlen(result)), length, w->took);
    fflush(stdout);
}

static void show_option(const char *row, int fd, int option, int set, int set_error)
{
    struct timeval tv = { -7, -7 };
    socklen_t len = sizeof tv;
    int got = getsockopt(fd, SOL_SOCKET, option, &tv, &len);
    int got_error = got == 0 ? 0 : errno;
    const char *set_name = err_name(set_error);
    const char *got_name = err_name(got_error);
    printf("%-46s set=%d %s; get=%d %s {%ld, %ld} len=%u\n", row, set, set_name, got, got_name, (long)tv.tv_sec,
           (long)tv.tv_usec, (unsigned)len);
}

static void section_o(void)
{
    printf("O SOL_SOCKET=%#x SO_RCVTIMEO=%#x SO_SNDTIMEO=%#x sizeof(timeval)=%zu\n", SOL_SOCKET, SO_RCVTIMEO,
           SO_SNDTIMEO, sizeof(struct timeval));
    static const struct timeval values[] = {
        { 0, 1 }, { 0, 1000 }, { 0, 3000 }, { 0, 5000 }, { 0, 10000 }, { 0, 999000 }, { 1, 1000 }, { 1, 999999 },
        { 2147483, 647000 }, { 0, 0 }, { -1, 0 }, { 0, -1 }, { 0, 1000000 }, { 0x7fffffffffffffffL, 0 },
    };
    int s = socket(AF_INET, SOCK_STREAM, 0);
    show_option("O tcp default rcv", s, SO_RCVTIMEO, 0, 0);
    show_option("O tcp default snd", s, SO_SNDTIMEO, 0, 0);
    for (size_t i = 0; i < sizeof values / sizeof values[0]; i++) {
        for (int snd = 0; snd < 2; snd++) {
            char row[96];
            int option = snd ? SO_SNDTIMEO : SO_RCVTIMEO;
            set_timeout(s, option, 7000);
            int set = setsockopt(s, SOL_SOCKET, option, &values[i], sizeof values[i]);
            int error = set == 0 ? 0 : errno;
            snprintf(row, sizeof row, "O %s 7s then {%ld, %ld}", snd ? "snd" : "rcv", (long)values[i].tv_sec,
                     (long)values[i].tv_usec);
            show_option(row, s, option, set, error);
        }
    }
    static const socklen_t lengths[] = { 0, 4, 8, 15, 17, 32 };
    for (size_t i = 0; i < sizeof lengths / sizeof lengths[0]; i++) {
        char room[32], row[96];
        memset(room, 0, sizeof room);
        struct timeval tv = { 3, 0 };
        memcpy(room, &tv, sizeof tv);
        set_timeout(s, SO_RCVTIMEO, 7000);
        int set = setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, room, lengths[i]);
        int error = set == 0 ? 0 : errno;
        snprintf(row, sizeof row, "O rcv 7s then {3, 0} at length %u", (unsigned)lengths[i]);
        show_option(row, s, SO_RCVTIMEO, set, error);
        memset(room, 0x55, sizeof room);
        set_timeout(s, SO_RCVTIMEO, 7000);
        socklen_t len = lengths[i];
        int got = getsockopt(s, SOL_SOCKET, SO_RCVTIMEO, room, &len);
        int got_error = got == 0 ? 0 : errno;
        int written = 0;
        for (int j = 0; j < 32; j++) if (room[j] != 0x55) written = j + 1;
        const char *got_name = err_name(got_error);
        printf("O get at length %-29u get=%d %s len=%u wrote=%d\n", (unsigned)lengths[i], got, got_name,
               (unsigned)len, written);
    }
    close(s);
    s = socket(AF_INET, SOCK_DGRAM, 0);
    show_option("O udp default rcv", s, SO_RCVTIMEO, 0, 0);
    show_option("O udp default snd", s, SO_SNDTIMEO, 0, 0);
    close(s);
#ifdef __linux__
    int a, b;
    tcp_pair(&a, &b);
    struct timeval tv = { -1, 0 };
    setsockopt(b, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    struct worker w;
    start(&w, READ, b, 0);
    finish(&w, 500);
    report("O read under {-1, 0}", &w);
    close(a);
    close(b);
#endif
}

static void hex(const unsigned char *bytes, size_t n)
{
    for (size_t i = 0; i < n; i++) printf("%02x", bytes[i]);
}

// getsockopt through syscall(2), with the value and the length cell as plain
// bytes, so that they may overlap: libc declares its own parameters restrict.
// Darwin deprecates syscall(2), which still makes the call.
#ifdef __APPLE__
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#endif
static int get_bytes(int s, int option, unsigned char *value, unsigned char *cell)
{
    return (int)syscall(SYS_getsockopt, s, SOL_SOCKET, option, value, cell);
}

static void section_l(void)
{
    static const struct { const char *name; int domain, type; } kinds[] = {
        { "tcp", AF_INET, SOCK_STREAM }, { "tcp6", AF_INET6, SOCK_STREAM },   { "udp", AF_INET, SOCK_DGRAM },
        { "udp6", AF_INET6, SOCK_DGRAM }, { "unix", AF_UNIX, SOCK_STREAM }, { "unixdg", AF_UNIX, SOCK_DGRAM },
    };
    static const socklen_t lengths[] = { 0, 3, 4, 8, 12, 15, 16, 17, 0x7fffffffu, 0x80000000u, 0xffffffffu };
    static const char *address_name[] = { "real", "null", "unmapped" };
    for (size_t k = 0; k < sizeof kinds / sizeof kinds[0]; k++) {
        for (int address = 0; address < 3; address++) {
            int s = socket(kinds[k].domain, kinds[k].type, 0);
            must(s >= 0, "socket");
            printf("L set %s %s:", kinds[k].name, address_name[address]);
            for (size_t i = 0; i < sizeof lengths / sizeof lengths[0]; i++) {
                struct timeval tv = { 3, 0 }, back = { -1, -1 };
                set_timeout(s, SO_RCVTIMEO, 7000);
                const void *value = address == 0 ? (void *)&tv : address == 1 ? NULL : (void *)8;
                int set = setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, value, lengths[i]);
                int error = set == 0 ? 0 : errno;
                socklen_t len = sizeof back;
                must(getsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &back, &len) == 0, "getsockopt");
                const char *name = err_name(error);
                printf(" %#x=%s/%ld", (unsigned)lengths[i], name, (long)back.tv_sec);
            }
            printf("\nL get %s %s:", kinds[k].name, address_name[address]);
            for (size_t i = 0; i < sizeof lengths / sizeof lengths[0]; i++) {
                unsigned char room[24];
                memset(room, 0xaa, sizeof room);
                void *value = address == 0 ? room : address == 1 ? NULL : (void *)8;
                socklen_t len = lengths[i];
                int got = getsockopt(s, SOL_SOCKET, SO_RCVTIMEO, value, &len);
                int error = got == 0 ? 0 : errno;
                const char *name = err_name(error);
                printf(" %#x=%s/%#x", (unsigned)lengths[i], name, (unsigned)len);
            }
            printf("\n");
            close(s);
        }
    }
    int s = socket(AF_INET, SOCK_STREAM, 0);
    unsigned char room[24], junk[16];
    struct timeval tv = { 3, 500000 };
    memcpy(junk, &tv, sizeof junk);
    memset(junk + 12, 0x01, 4);
    int set = setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, junk, sizeof junk);
    int error = set == 0 ? 0 : errno;
    printf("L the last four bytes set to 01010101: %s\n", err_name(error));
    for (int i = 0; i < 4; i++) {
        int option = i < 2 ? SO_RCVTIMEO : SO_SNDTIMEO;
        must(setsockopt(s, SOL_SOCKET, option, &tv, sizeof tv) == 0, "setsockopt");
        memset(room, 0xaa, sizeof room);
        // With i odd the length cell is the first four bytes of the value.
        socklen_t len = sizeof tv;
        unsigned char apart[sizeof len];
        unsigned char *cell = i % 2 == 0 ? apart : room;
        memcpy(cell, &len, sizeof len);
        int got = get_bytes(s, option, room, cell);
        error = got == 0 ? 0 : errno;
        const char *name = err_name(error);
        printf("L get %s {3, 500000}, %s: %s ", i < 2 ? "rcv" : "snd", i % 2 == 0 ? "apart" : "length cell on the value", name);
        hex(room, sizeof room);
        printf("\n");
    }
    close(s);
    int a, b;
    tcp_pair(&a, &b);
    must(shutdown(a, SHUT_RDWR) == 0 && shutdown(b, SHUT_RDWR) == 0, "shutdown");
    sleep_ms(20);
    set = setsockopt(b, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    error = set == 0 ? 0 : errno;
    show_option("L after both ends shut both ways", b, SO_RCVTIMEO, set, error);
    close(a);
    close(b);
}

static void section_i(void)
{
    struct sockaddr_in addr;
    int l = listener(&addr);
    for (int before = 1; before >= 0; before--) {
        set_timeout(l, SO_RCVTIMEO, before ? 1000 : 3000);
        set_timeout(l, SO_SNDTIMEO, before ? 2000 : 4000);
        int c = socket(AF_INET, SOCK_STREAM, 0);
        must(connect(c, (struct sockaddr *)&addr, sizeof addr) == 0, "connect");
        sleep_ms(20);
        if (before) { set_timeout(l, SO_RCVTIMEO, 5000); set_timeout(l, SO_SNDTIMEO, 6000); }
        int a = accept(l, NULL, NULL);
        must(a >= 0, "accept");
        const char *when = before ? "1s/2s at connect, 5s/6s at accept" : "3s/4s throughout";
        char row[96];
        snprintf(row, sizeof row, "I rcv: %s", when);
        show_option(row, a, SO_RCVTIMEO, 0, 0);
        snprintf(row, sizeof row, "I snd: %s", when);
        show_option(row, a, SO_SNDTIMEO, 0, 0);
        close(a);
        close(c);
    }
    close(l);
}

static void section_r(void)
{
    struct worker w;
    char row[96];
    for (int udp = 0; udp < 2; udp++) {
        for (enum call call = READ; call <= RECVMSG; call++) {
            int a, b;
            if (udp) udp_pair(&b, &a); else tcp_pair(&a, &b);
            set_timeout(b, SO_RCVTIMEO, 200);
            start(&w, call, b, 0);
            finish(&w, 1000);
            snprintf(row, sizeof row, "R %s %s", udp ? "udp" : "tcp", call_name[call]);
            report(row, &w);
            close(a);
            close(b);
        }
    }
    struct sockaddr_in addr;
    int l = listener(&addr);
    set_timeout(l, SO_RCVTIMEO, 200);
    start(&w, ACCEPT, l, 0);
    finish(&w, 1000);
    report("R accept", &w);
    close(l);
    int a, b;
    tcp_pair(&a, &b);
    set_timeout(b, SO_SNDTIMEO, 200);
    start(&w, READ, b, 0);
    finish(&w, 600);
    report("R tcp read under SO_SNDTIMEO alone", &w);
    close(a);
    close(b);
}

static void section_w(void)
{
    struct worker w;
    char row[96];
    for (int part = 0; part < 2; part++) {
        for (enum call call = WRITE; call <= SENDFILE; call++) {
            int a, b;
            tcp_pair(&a, &b);
            if (!part) fill(a);
            set_timeout(a, SO_SNDTIMEO, 200);
            start(&w, call, a, part ? BIG : 4096);
            finish(&w, 1500);
            snprintf(row, sizeof row, "W %s %s", part ? "part" : "full", call_name[call]);
            report(row, &w);
            close(a);
            close(b);
        }
    }
}

static void section_t(void)
{
    struct worker w, v;
    char row[96];
    for (enum call call = WRITE; call <= SENDFILE; call++) {
        if (call == WRITEV || call == SEND) continue;
        int a, b;
        tcp_pair(&a, &b);
        set_timeout(a, SO_SNDTIMEO, 250);
        start(&w, call, a, BIG);
        for (int i = 0; i < 8 && !atomic_load(&w.done); i++) { sleep_ms(100); drain(b); }
        finish(&w, 1500);
        snprintf(row, sizeof row, "T1 %s", call_name[call]);
        report(row, &w);
        close(a);
        close(b);
    }
    for (int udp = 0; udp < 2; udp++) {
        int a, b;
        if (udp) udp_pair(&b, &a); else tcp_pair(&a, &b);
        set_timeout(b, SO_RCVTIMEO, 250);
        start(&w, RECV, b, 0);
        sleep_ms(20);
        start(&v, RECV, b, 0);
        sleep_ms(130);
        must(send(a, "x", 1, 0) == 1, "send");
        finish(&w, 1000);
        finish(&v, 1000);
        snprintf(row, sizeof row, "T2 %s first", udp ? "udp" : "tcp");
        report(row, &w);
        snprintf(row, sizeof row, "T2 %s second, 20 ms later", udp ? "udp" : "tcp");
        report(row, &v);
        close(a);
        close(b);
    }
}

static void section_p(void)
{
    static const size_t reads[] = { 0, 1, 1000, 2047, 2048, 4096, 16384, 65536 };
    struct worker w;
    char row[96];
    static char sink[65536];
    for (size_t i = 0; i < sizeof reads / sizeof reads[0]; i++) {
        int a, b;
        tcp_pair(&a, &b);
        fill(a);
        set_timeout(a, SO_SNDTIMEO, 300);
        start(&w, WRITE, a, 100000);
        sleep_ms(150);
        ssize_t got = reads[i] == 0 ? 0 : recv(b, sink, reads[i], MSG_DONTWAIT);
        finish(&w, 1500);
        snprintf(row, sizeof row, "P the peer reads %zd at 150 ms", got);
        report(row, &w);
        close(a);
        close(b);
    }
}

static void section_m(void)
{
    struct worker w, v;
    char row[96];
    for (int other = 0; other < 2; other++) {
        for (int udp = 0; udp < 2; udp++) {
            int a, b;
            if (udp) udp_pair(&b, &a); else tcp_pair(&a, &b);
            set_timeout(b, SO_RCVTIMEO, 600);
            start(&w, RECV, b, 0);
            sleep_ms(10);
            if (other) start(&v, RECV, b, 0);
            sleep_ms(40);
            set_timeout(b, SO_RCVTIMEO, 100);
            sleep_ms(150);
            if (other) must(send(a, "x", 1, 0) == 1, "send");
            finish(&w, 1000);
            snprintf(row, sizeof row, "M %s%s first", udp ? "udp" : "tcp", other ? ", data for one at 200" : "");
            report(row, &w);
            if (other) {
                finish(&v, 1000);
                snprintf(row, sizeof row, "M %s, data for one at 200 second", udp ? "udp" : "tcp");
                report(row, &v);
            }
            close(a);
            close(b);
        }
    }
}

static void section_m_send(void)
{
    struct worker w;
    int a, b;
    tcp_pair(&a, &b);
    set_timeout(a, SO_SNDTIMEO, 600);
    start(&w, WRITE, a, BIG);
    sleep_ms(50);
    set_timeout(a, SO_SNDTIMEO, 100);
    sleep_ms(150);
    drain(b);
    finish(&w, 1500);
    report("M write, room at 200", &w);
    close(a);
    close(b);
}

static void section_s(void)
{
    static const enum call calls[] = { READ, RECVMSG, ACCEPT, WRITE, SENDMSG, SENDFILE };
    struct worker w;
    char row[96];
    for (int restart = 0; restart < 2; restart++) {
        for (size_t i = 0; i < sizeof calls / sizeof calls[0]; i++) {
            enum call call = calls[i];
            for (int variant = 0; variant < 2; variant++) {
                // For a receive, over TCP and then UDP. For a send, into a full
                // connection and then of more than it holds.
                int sending = call >= WRITE;
                int a, b = -1;
                if (call == ACCEPT) {
                    if (variant) continue;
                    struct sockaddr_in addr;
                    a = listener(&addr);
                    set_timeout(a, SO_RCVTIMEO, 300);
                } else if (sending) {
                    tcp_pair(&a, &b);
                    if (!variant) fill(a);
                    set_timeout(a, SO_SNDTIMEO, 300);
                } else {
                    if (variant) udp_pair(&a, &b); else tcp_pair(&b, &a);
                    set_timeout(a, SO_RCVTIMEO, 300);
                }
                install(restart);
                atomic_store(&handled, 0);
                start(&w, call, a, sending ? (variant ? BIG : 4096) : 0);
                sleep_ms(100);
                pthread_kill(w.thread, SIGUSR1);
                sleep_ms(5);
                int handled_early = atomic_load(&handled);
                finish(&w, 900);
                snprintf(row, sizeof row, "S %s%s%s handled=%d", restart ? "SA_RESTART " : "", call_name[call],
                         call == ACCEPT ? "" : sending ? (variant ? " part" : " full") : (variant ? " udp" : " tcp"),
                         handled_early);
                report(row, &w);
                close(a);
                if (b >= 0) close(b);
            }
        }
    }
}

int main(int argc, char **argv)
{
    const char *which = argc > 1 ? argv[1] : "OLIRWTPMS";
    signal(SIGPIPE, SIG_IGN);
    alarm(60);
    install(0);
    big = calloc(1, BIG);
    must(big != NULL, "calloc");
    char path[] = "/tmp/socket-timeout-XXXXXX";
    file_fd = mkstemp(path);
    must(file_fd >= 0, "mkstemp");
    unlink(path);
    must(ftruncate(file_fd, BIG) == 0, "ftruncate");
    if (strchr(which, 'O')) section_o();
    if (strchr(which, 'L')) section_l();
    if (strchr(which, 'I')) section_i();
    if (strchr(which, 'R')) section_r();
    if (strchr(which, 'W')) section_w();
    if (strchr(which, 'T')) section_t();
    if (strchr(which, 'P')) section_p();
    if (strchr(which, 'M')) { section_m(); section_m_send(); }
    if (strchr(which, 'S')) section_s();
    return 0;
}
