// Measures what a socket says about itself: getsockopt(2) of SO_TYPE,
// SO_ACCEPTCONN and, on Linux, SO_DOMAIN and SO_PROTOCOL; and on Darwin what
// proc_pidfdinfo(PROC_PIDFDSOCKETINFO) reports of its family, type, protocol and
// options.
//
// Sections:
//   G  getsockopt at SOL_SOCKET. Columns: the socket, its state, the option, the
//      answer, the value, and the length stored. The buffer holds 8 bytes, and
//      the length given is 8.
//   T  the same for a short length. Columns: the option, the length given, the
//      answer, the bytes of a buffer that was 55 throughout, and the length
//      stored. The socket is a listening TCP one.
//   N  what is not an open socket. Columns: the descriptor, the option, the
//      answer, and the length stored.
//   Z  null buffers. Columns: the option, which of the value and the length is
//      null, the answer, and the length stored.
//   O  the length cell is the start of the value's buffer, and holds 4. Columns:
//      the option, the answer, and those four bytes afterwards: whichever of
//      the value and the length was stored last.
//   S  setsockopt of each, on an idle TCP socket. Columns: the option, the
//      answer, and what getsockopt reports afterwards.
//   I  Darwin's proc_pidfdinfo. Columns: the descriptor, its state, what the call
//      returned, and family, type, protocol and options (in hexadecimal).
//
//   cc -Wall -O0 -o socket-type socket-type.c && ./socket-type
//
// and, on Linux, in a container as any user:
//
//   container run --rm -v "$PWD/docs/probes/socket-type":/p gcc:14 sh -c \
//     'gcc -Wall -O0 -o /tmp/s /p/socket-type.c && /tmp/s > /p/linux.txt'
//
// It makes nothing outside itself but loopback connections.
//
// Measured 2026-12-23 on Darwin 27.3 arm64 and Linux 6.18.5 aarch64; the outputs
// are beside this file, and WoofWare.PosixKernel.Test/TestSocketType.fs replays
// them.
//
// What it says: each fact is fixed when the socket is made, but for whether it is
// listening. Darwin has SO_TYPE alone of the four options, and answers ENOPROTOOPT
// for SO_ACCEPTCONN though its header defines it; its proc_pidfdinfo has them all.
// Every one is stored before its length is.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/utsname.h>
#include <unistd.h>
#ifdef __APPLE__
#include <libproc.h>
#include <sys/event.h>
#include <sys/proc_info.h>
#else
#include <sys/epoll.h>
#include <sys/inotify.h>
#endif

static void die(const char *what) {
    perror(what);
    exit(2);
}

static const char *name_of(int error) {
    static char other[32];
    switch (error) {
    case EBADF: return "EBADF";
    case EINVAL: return "EINVAL";
    case EFAULT: return "EFAULT";
    case ENOTSOCK: return "ENOTSOCK";
    case ENOPROTOOPT: return "ENOPROTOOPT";
    case ENOTSUP: return "ENOTSUP";
    default: snprintf(other, sizeof other, "errno%d", error); return other;
    }
}

struct option {
    const char *name;
    int number;
};

static const struct option options[] = {
    {"SO_TYPE", SO_TYPE},
    {"SO_ACCEPTCONN", SO_ACCEPTCONN},
#ifdef __linux__
    {"SO_DOMAIN", SO_DOMAIN},
    {"SO_PROTOCOL", SO_PROTOCOL},
#endif
};
enum { OPTIONS = sizeof options / sizeof *options };

static void ask(const char *socket_name, const char *state, int fd) {
    for (int i = 0; i < OPTIONS; i++) {
        int value[2] = {-1, -1};
        socklen_t length = sizeof value;
        int r = getsockopt(fd, SOL_SOCKET, options[i].number, value, &length);
        int error = errno;
        const char *answer = r == 0 ? "0" : name_of(error);
        printf("G %s %s %s %s %d %u%s\n", socket_name, state, options[i].name, answer, value[0], (unsigned)length,
               value[1] == -1 ? "" : " second word written");
    }
#ifdef __APPLE__
    struct socket_fdinfo info;
    memset(&info, 0, sizeof info);
    int pid = getpid();
    errno = 0;
    int n = proc_pidfdinfo(pid, fd, PROC_PIDFDSOCKETINFO, &info, sizeof info);
    printf("I %s %s %s %d %d %d %#x\n", socket_name, state, n == (int)sizeof info ? "all" : "short", info.psi.soi_family,
           info.psi.soi_type, info.psi.soi_protocol, (unsigned)(unsigned short)info.psi.soi_options);
#endif
}

static int make(int domain, int type, int protocol) {
    int fd = socket(domain, type, protocol);
    return fd;
}

static socklen_t loopback(int domain, struct sockaddr_storage *address, int port) {
    memset(address, 0, sizeof *address);
    if (domain == AF_INET) {
        struct sockaddr_in *in = (struct sockaddr_in *)address;
        in->sin_family = AF_INET;
        in->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        in->sin_port = (in_port_t)port;
        return sizeof *in;
    }
    struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)address;
    in6->sin6_family = AF_INET6;
    in6->sin6_addr = in6addr_loopback;
    in6->sin6_port = (in_port_t)port;
    return sizeof *in6;
}

static void section_g(void) {
    static const struct {
        const char *name;
        int domain, type, protocol;
    } sockets[] = {
        {"inet-stream-0", AF_INET, SOCK_STREAM, 0},
        {"inet-stream-tcp", AF_INET, SOCK_STREAM, IPPROTO_TCP},
        {"inet-dgram-0", AF_INET, SOCK_DGRAM, 0},
        {"inet-dgram-udp", AF_INET, SOCK_DGRAM, IPPROTO_UDP},
        {"inet6-stream-0", AF_INET6, SOCK_STREAM, 0},
        {"inet6-stream-tcp", AF_INET6, SOCK_STREAM, IPPROTO_TCP},
        {"inet6-dgram-0", AF_INET6, SOCK_DGRAM, 0},
        {"inet6-dgram-udp", AF_INET6, SOCK_DGRAM, IPPROTO_UDP},
        {"unix-stream-0", AF_UNIX, SOCK_STREAM, 0},
        {"unix-stream-1", AF_UNIX, SOCK_STREAM, 1},
        {"unix-dgram-0", AF_UNIX, SOCK_DGRAM, 0},
        {"unix-raw-0", AF_UNIX, SOCK_RAW, 0},
        {"unix-seqpacket-0", AF_UNIX, SOCK_SEQPACKET, 0},
    };
    for (size_t i = 0; i < sizeof sockets / sizeof *sockets; i++) {
        int fd = make(sockets[i].domain, sockets[i].type, sockets[i].protocol);
        if (fd < 0) {
            int error = errno;
            const char *name = name_of(error);
            printf("# %s: socket: %s\n", sockets[i].name, name);
            continue;
        }
        ask(sockets[i].name, "idle", fd);
        close(fd);
    }
    static const int domains[] = {AF_INET, AF_INET6};
    for (int d = 0; d < 2; d++) {
        const char *tcp = d == 0 ? "inet-stream-0" : "inet6-stream-0";
        const char *udp = d == 0 ? "inet-dgram-0" : "inet6-dgram-0";
        struct sockaddr_storage address;
        socklen_t size = loopback(domains[d], &address, 0);
        int listener = make(domains[d], SOCK_STREAM, 0);
        if (listener < 0) die("socket");
        int r = bind(listener, (struct sockaddr *)&address, size);
        if (r != 0) die("bind");
        ask(tcp, "bound", listener);
        r = listen(listener, 1);
        if (r != 0) die("listen");
        ask(tcp, "listening", listener);
        r = getsockname(listener, (struct sockaddr *)&address, &size);
        if (r != 0) die("getsockname");
        int client = make(domains[d], SOCK_STREAM, 0);
        if (client < 0) die("socket");
        r = connect(client, (struct sockaddr *)&address, size);
        if (r != 0) die("connect");
        ask(tcp, "connected", client);
        int accepted = accept(listener, NULL, NULL);
        if (accepted < 0) die("accept");
        ask(tcp, "accepted", accepted);
        close(accepted);
        close(client);
        close(listener);
        int refused = make(domains[d], SOCK_STREAM, 0);
        if (refused < 0) die("socket");
        r = connect(refused, (struct sockaddr *)&address, size);
        if (r == 0 || errno != ECONNREFUSED) die("connect refused");
        ask(tcp, "refused", refused);
        close(refused);
        int datagram = make(domains[d], SOCK_DGRAM, 0);
        if (datagram < 0) die("socket");
        r = connect(datagram, (struct sockaddr *)&address, size);
        if (r != 0) die("connect udp");
        ask(udp, "connected", datagram);
        close(datagram);
    }
#ifdef __APPLE__
    // Which options that are set show in soi_options.
    static const struct option flags[] = {{"reuseaddr", SO_REUSEADDR}, {"linger", SO_LINGER}, {"nodelay", 0}};
    for (int i = 0; i < 3; i++) {
        int fd = make(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) die("socket");
        int r;
        int one = 1;
        struct linger linger = {1, 5};
        if (i == 0) r = setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        else if (i == 1) r = setsockopt(fd, SOL_SOCKET, SO_LINGER, &linger, sizeof linger);
        else r = setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        if (r != 0) die("setsockopt");
        ask("inet-stream-0", flags[i].name, fd);
        close(fd);
    }
#endif
}

static int listening(void) {
    struct sockaddr_storage address;
    socklen_t size = loopback(AF_INET, &address, 0);
    int fd = make(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) die("socket");
    int r = bind(fd, (struct sockaddr *)&address, size);
    if (r != 0) die("bind");
    r = listen(fd, 1);
    if (r != 0) die("listen");
    return fd;
}

static void section_t(void) {
    int fd = listening();
    static const unsigned lengths[] = {0, 1, 2, 3, 4, 5, 0x7fffffffu, 0x80000000u, 0xffffffffu};
    for (int i = 0; i < OPTIONS; i++)
        for (int l = 0; l < 9; l++) {
            unsigned char value[8];
            memset(value, 0x55, sizeof value);
            socklen_t length = lengths[l];
            int r = getsockopt(fd, SOL_SOCKET, options[i].number, value, &length);
            int error = errno;
            const char *answer = r == 0 ? "0" : name_of(error);
            printf("T %s %#x %s ", options[i].name, lengths[l], answer);
            for (int b = 0; b < 8; b++) printf("%02x", value[b]);
            printf(" %#x\n", (unsigned)length);
        }
    close(fd);
}

static void section_z(void) {
    int fd = listening();
    for (int i = 0; i < OPTIONS; i++) {
        int value = -1;
        socklen_t length = sizeof value;
        int r = getsockopt(fd, SOL_SOCKET, options[i].number, NULL, &length);
        int error = errno;
        const char *answer = r == 0 ? "0" : name_of(error);
        printf("Z %s value %s %u\n", options[i].name, answer, (unsigned)length);
        r = getsockopt(fd, SOL_SOCKET, options[i].number, &value, NULL);
        error = errno;
        answer = r == 0 ? "0" : name_of(error);
        printf("Z %s length %s %d\n", options[i].name, answer, value);
        r = getsockopt(fd, SOL_SOCKET, options[i].number, NULL, NULL);
        error = errno;
        answer = r == 0 ? "0" : name_of(error);
        printf("Z %s both %s %d\n", options[i].name, answer, value);
    }
    close(fd);
}

static void section_o(void) {
    int fd = listening();
    for (int i = 0; i < OPTIONS; i++) {
        union {
            socklen_t length;
            unsigned char bytes[4];
        } both;
        both.length = 4;
        int r = getsockopt(fd, SOL_SOCKET, options[i].number, &both, &both.length);
        int error = errno;
        const char *answer = r == 0 ? "0" : name_of(error);
        printf("O %s %s %02x%02x%02x%02x\n", options[i].name, answer, both.bytes[0], both.bytes[1], both.bytes[2],
               both.bytes[3]);
    }
    close(fd);
}

static void section_n(void) {
    int fds[2];
    int r = pipe(fds);
    if (r != 0) die("pipe");
    int null = open("/dev/null", O_RDWR);
    int directory = open("/", O_RDONLY);
#ifdef __APPLE__
    int queue = kqueue();
#else
    int queue = epoll_create1(0);
#endif
    struct {
        const char *name;
        int fd;
    } others[] = {{"closed", 999}, {"minus-one", -1}, {"pipe", fds[0]}, {"null", null}, {"directory", directory},
                  {"queue", queue}};
    for (int o = 0; o < 6; o++) {
        for (int i = 0; i < OPTIONS; i++) {
            int value = -1;
            socklen_t length = sizeof value;
            r = getsockopt(others[o].fd, SOL_SOCKET, options[i].number, &value, &length);
            int error = errno;
            const char *answer = r == 0 ? "0" : name_of(error);
            printf("N %s %s %s %u\n", others[o].name, options[i].name, answer, (unsigned)length);
        }
#ifdef __APPLE__
        struct socket_fdinfo info;
        int pid = getpid();
        errno = 0;
        int n = proc_pidfdinfo(pid, others[o].fd, PROC_PIDFDSOCKETINFO, &info, sizeof info);
        int error = errno;
        const char *name = name_of(error);
        printf("I %s other %d %s\n", others[o].name, n, name);
#endif
    }
}

static void section_s(void) {
    for (int i = 0; i < OPTIONS; i++) {
        int fd = make(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) die("socket");
        int one = 1;
        int r = setsockopt(fd, SOL_SOCKET, options[i].number, &one, sizeof one);
        int error = errno;
        const char *answer = r == 0 ? "0" : name_of(error);
        int value = -1;
        socklen_t length = sizeof value;
        r = getsockopt(fd, SOL_SOCKET, options[i].number, &value, &length);
        printf("S %s %s %d\n", options[i].name, answer, value);
        close(fd);
    }
}

int main(void) {
    struct utsname u;
    int r = uname(&u);
    if (r != 0) die("uname");
    printf("# socket-type.c: %s %s %s\n", u.sysname, u.release, u.machine);
    for (int i = 0; i < OPTIONS; i++) printf("# %s %#x\n", options[i].name, options[i].number);
    section_g();
    section_t();
    section_z();
    section_o();
    section_n();
    section_s();
    return 0;
}
