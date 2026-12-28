// What the rest of .NET's socket shim asks of the kernel, on both flavours:
//
//   A  ioctl(SIOCATMARK) (`SystemNative_GetAtOutOfBandMark`), to an int and to an
//      address with nothing there; and `A!`, to an address with only so many
//      bytes before one with nothing there
//   F  Linux: getsockopt(TCP_FASTOPEN), which `SystemNative_Connectx` asks before
//      it connects; and `F!`, on a TCP socket, its lengths and its buffers, the
//      last row having the length's cell on the value
//   Q  Linux: recvmsg(MSG_DONTWAIT | MSG_ERRQUEUE) with an empty error queue
//      (`SystemNative_ReceiveSocketError`), and what it leaves in the header; and
//      `Q!`, on a UDP socket and on a TCP connection with data waiting, what the
//      same call answers with one thing wrong or changed
//
// Darwin: cc -Wall -Wextra -o /tmp/se socket-extras.c && /tmp/se
// Linux:  gcc -Wall -Wextra -o /tmp/se socket-extras.c && /tmp/se
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>
#ifdef __APPLE__
#include <sys/event.h>
#include <sys/sockio.h>
#else
#include <sys/epoll.h>
#include <sys/inotify.h>
#include <sys/syscall.h>
#endif

static void settle(void)
{
    struct timespec ts = { 0, 30000000 };
    nanosleep(&ts, NULL);
}

static void die(const char *what) { perror(what); exit(1); }

static const char *ename(int e)
{
    switch (e) {
    case 0: return "-";
    case EBADF: return "EBADF";
    case EINVAL: return "EINVAL";
    case EFAULT: return "EFAULT";
    case EAGAIN: return "EAGAIN";
    case ENOTTY: return "ENOTTY";
    case ENODEV: return "ENODEV";
    case EMSGSIZE: return "EMSGSIZE";
    case ENOTSOCK: return "ENOTSOCK";
    case ENOTCONN: return "ENOTCONN";
    case ENOPROTOOPT: return "ENOPROTOOPT";
    case EOPNOTSUPP: return "EOPNOTSUPP";
    case ECONNREFUSED: return "ECONNREFUSED";
    case ECONNRESET: return "ECONNRESET";
    default: return strerror(e);
    }
}

static void before_a_hole(const char *state, int s)
{
    long page = sysconf(_SC_PAGESIZE);
    char *two = mmap(NULL, (size_t)page * 2, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (two == MAP_FAILED) die("mmap");
    if (mprotect(two + page, (size_t)page, PROT_NONE) != 0) die("mprotect");
    static const int rooms[] = { 0, 3, 4, 39, 40 };
    for (size_t i = 0; i < sizeof rooms / sizeof rooms[0]; i++) {
        errno = 0;
        int rv = ioctl(s, SIOCATMARK, two + page - rooms[i]);
        int error = rv < 0 ? errno : 0;
        const char *name = ename(error);
        printf("A!\t%s, %d bytes there\trv=%d %s\n", state, rooms[i], rv, name);
    }
    munmap(two, (size_t)page * 2);
}

static socklen_t loopback(int family, struct sockaddr_storage *ss, int port)
{
    memset(ss, 0, sizeof *ss);
    if (family == AF_INET) {
        struct sockaddr_in *a = (struct sockaddr_in *)ss;
        a->sin_family = AF_INET;
        a->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        a->sin_port = htons((unsigned short)port);
        return sizeof *a;
    }
    struct sockaddr_in6 *a = (struct sockaddr_in6 *)ss;
    a->sin6_family = AF_INET6;
    a->sin6_addr = in6addr_loopback;
    a->sin6_port = htons((unsigned short)port);
    return sizeof *a;
}

static int port_of(int s)
{
    struct sockaddr_storage ss;
    socklen_t len = sizeof ss;
    if (getsockname(s, (struct sockaddr *)&ss, &len) != 0) die("getsockname");
    return ss.ss_family == AF_INET ? ntohs(((struct sockaddr_in *)&ss)->sin_port) : ntohs(((struct sockaddr_in6 *)&ss)->sin6_port);
}

static void ask(const char *state, int s)
{
    int mark = 0x55;
    errno = 0;
    int rv = ioctl(s, SIOCATMARK, &mark);
    int error = rv < 0 ? errno : 0;
    const char *name = ename(error);
    printf("A\t%s\trv=%d %s mark=%#x\n", state, rv, name, (unsigned)mark);
    errno = 0;
    rv = ioctl(s, SIOCATMARK, (int *)8);
    error = rv < 0 ? errno : 0;
    name = ename(error);
    printf("A\t%s, to address 8\trv=%d %s\n", state, rv, name);
#ifdef __linux__
    int enabled = 1;
    socklen_t len = sizeof enabled;
    errno = 0;
    rv = getsockopt(s, IPPROTO_TCP, TCP_FASTOPEN, &enabled, &len);
    error = rv < 0 ? errno : 0;
    name = ename(error);
    printf("F\t%s\trv=%d %s value=%d length=%u\n", state, rv, name, enabled, (unsigned)len);

    char data[8], control[144];
    struct sockaddr_storage from;
    memset(&from, 0xaa, sizeof from);
    memset(control, 0xaa, sizeof control);
    struct iovec iov = { data, sizeof data };
    struct msghdr header;
    memset(&header, 0, sizeof header);
    header.msg_name = &from;
    header.msg_namelen = sizeof from;
    header.msg_iov = &iov;
    header.msg_iovlen = 1;
    header.msg_control = control;
    header.msg_controllen = sizeof control;
    header.msg_flags = 0x55;
    errno = 0;
    ssize_t got = recvmsg(s, &header, MSG_DONTWAIT | MSG_ERRQUEUE);
    error = got < 0 ? errno : 0;
    int name_touched = 0;
    for (size_t i = 0; i < sizeof from; i++) name_touched |= ((unsigned char *)&from)[i] != 0xaa;
    int control_touched = 0;
    for (size_t i = 0; i < sizeof control; i++) control_touched |= (unsigned char)control[i] != 0xaa;
    name = ename(error);
    printf("Q\t%s\trv=%zd %s namelen=%u controllen=%zu flags=%#x name %s control %s\n", state, got, name,
           (unsigned)header.msg_namelen, (size_t)header.msg_controllen, (unsigned)header.msg_flags,
           name_touched ? "written" : "untouched", control_touched ? "written" : "untouched");
    int pending = 0;
    len = sizeof pending;
    rv = getsockopt(s, SOL_SOCKET, SO_ERROR, &pending, &len);
    name = ename(rv < 0 ? errno : pending);
    printf("Q\t%s\tSO_ERROR then: %s\n", state, name);
#endif
}

#ifdef __linux__
static const char *varied;

static void vary(const char *what, int s, struct msghdr *header, int flags)
{
    errno = 0;
    ssize_t got = recvmsg(s, header, flags | MSG_ERRQUEUE);
    int error = got < 0 ? errno : 0;
    const char *name = ename(error);
    printf("Q!\t%s, %s\trv=%zd %s\n", varied, what, got, name);
}

static void lengths(int s)
{
    static const unsigned given[] = { 0, 1, 3, 4, 5, 0x7fffffff, 0x80000000, 0xffffffff };
    for (size_t i = 0; i <= sizeof given / sizeof given[0]; i++) {
        unsigned char value[8], apart[4];
        memset(value, 0xaa, sizeof value);
        int overlapped = i == sizeof given / sizeof given[0];
        unsigned len = overlapped ? 4 : given[i];
        // As plain bytes, and by syscall(2), so that the two may overlap.
        unsigned char *cell = overlapped ? value : apart;
        memcpy(cell, &len, sizeof len);
        errno = 0;
        long rv = syscall(SYS_getsockopt, s, IPPROTO_TCP, TCP_FASTOPEN, value, cell);
        int error = rv < 0 ? errno : 0;
        const char *name = ename(error);
        unsigned after;
        memcpy(&after, cell, sizeof after);
        printf("F!\t%s%#x\trv=%ld %s cell=%#x value=", overlapped ? "overlapped, " : "length ", len, rv, name, after);
        for (size_t b = 0; b < sizeof value; b++) printf("%02x", value[b]);
        printf("\n");
    }
    int value = 0x55;
    // More than the value's size, which a call that stores the length shows.
    socklen_t len = 8;
    errno = 0;
    long rv = syscall(SYS_getsockopt, s, IPPROTO_TCP, TCP_FASTOPEN, (void *)8, &len);
    const char *name = ename(rv < 0 ? errno : 0);
    printf("F!\tvalue at address 8\trv=%ld %s cell=%#x\n", rv, name, (unsigned)len);
    errno = 0;
    rv = syscall(SYS_getsockopt, s, IPPROTO_TCP, TCP_FASTOPEN, &value, (void *)8);
    name = ename(rv < 0 ? errno : 0);
    printf("F!\tcell at address 8\trv=%ld %s value=%#x\n", rv, name, (unsigned)value);
}

static void variations(int s)
{
    char data[8];
    struct iovec iov = { data, sizeof data };
    struct msghdr plain;
    memset(&plain, 0, sizeof plain);
    plain.msg_iov = &iov;
    plain.msg_iovlen = 1;
    struct msghdr h = plain;
    vary("nothing wrong", s, &h, MSG_DONTWAIT);
    h = plain;
    vary("without MSG_DONTWAIT", s, &h, 0);
    h = plain;
    vary("with MSG_PEEK", s, &h, MSG_DONTWAIT | MSG_PEEK);
    h = plain;
    vary("with MSG_TRUNC", s, &h, MSG_DONTWAIT | MSG_TRUNC);
    h = plain;
    vary("with MSG_NOSIGNAL", s, &h, MSG_DONTWAIT | MSG_NOSIGNAL);
    vary("with MSG_RST", s, &h, MSG_DONTWAIT | MSG_RST);
    vary("a null header", s, NULL, MSG_DONTWAIT);
    h = plain;
    h.msg_iovlen = 0;
    h.msg_iov = NULL;
    vary("no iovecs", s, &h, MSG_DONTWAIT);
    h = plain;
    h.msg_iov = (struct iovec *)8;
    vary("iovecs at address 8", s, &h, MSG_DONTWAIT);
    h = plain;
    h.msg_iovlen = 1025;
    vary("1025 iovecs", s, &h, MSG_DONTWAIT);
    h = plain;
    struct iovec wild = { (void *)8, 8 };
    h.msg_iov = &wild;
    vary("a buffer at address 8", s, &h, MSG_DONTWAIT);
    h = plain;
    struct iovec negative = { data, (size_t)-1 };
    h.msg_iov = &negative;
    vary("an iovec of length -1", s, &h, MSG_DONTWAIT);
    h = plain;
    h.msg_name = data;
    h.msg_namelen = (socklen_t)-1;
    vary("a name of length -1", s, &h, MSG_DONTWAIT);
    h = plain;
    h.msg_name = (void *)8;
    h.msg_namelen = 16;
    vary("a name at address 8", s, &h, MSG_DONTWAIT);
}
#endif

static void tcp(int family)
{
    const char *fam = family == AF_INET ? "tcp4" : "tcp6";
    char name[80];
    struct sockaddr_storage ss;
    int s = socket(family, SOCK_STREAM, 0);
    snprintf(name, sizeof name, "%s unbound", fam);
    ask(name, s);
    socklen_t len = loopback(family, &ss, 0);
    if (bind(s, (struct sockaddr *)&ss, len) != 0) die("bind");
    snprintf(name, sizeof name, "%s bound", fam);
    ask(name, s);
    if (listen(s, 8) != 0) die("listen");
    snprintf(name, sizeof name, "%s listening", fam);
    ask(name, s);
    int port = port_of(s);
    for (int how = 0; how < 5; how++) {
        int c = socket(family, SOCK_STREAM, 0);
        len = loopback(family, &ss, port);
        if (connect(c, (struct sockaddr *)&ss, len) != 0) die("connect");
        int a = accept(s, NULL, NULL);
        if (a < 0) die("accept");
        if (how == 0) {
            snprintf(name, sizeof name, "%s connected", fam);
            ask(name, c);
            snprintf(name, sizeof name, "%s accepted", fam);
            ask(name, a);
        } else if (how == 1) {
            ssize_t n = write(a, "abc", 3);
            if (n != 3) die("write");
            settle();
            snprintf(name, sizeof name, "%s data waiting", fam);
            ask(name, c);
        } else if (how == 2) {
            if (shutdown(a, SHUT_WR) != 0) die("shutdown");
            settle();
            snprintf(name, sizeof name, "%s peer shut down writing", fam);
            ask(name, c);
            snprintf(name, sizeof name, "%s own write side shut down", fam);
            ask(name, a);
        } else if (how == 3) {
            if (shutdown(a, SHUT_RDWR) != 0) die("shutdown");
            // The first shut this end's receive side.
            if (shutdown(c, SHUT_WR) != 0) die("shutdown");
            settle();
            snprintf(name, sizeof name, "%s both ends shut down", fam);
            ask(name, c);
        } else {
            struct linger lg = { 1, 0 };
            if (setsockopt(a, SOL_SOCKET, SO_LINGER, &lg, sizeof lg) != 0) die("SO_LINGER");
            close(a);
            a = -1;
            settle();
            snprintf(name, sizeof name, "%s reset by peer", fam);
            ask(name, c);
        }
        close(c);
        if (a >= 0) close(a);
    }
    close(s);
    int refused = socket(family, SOCK_STREAM, 0);
    len = loopback(family, &ss, port);
    int rv = connect(refused, (struct sockaddr *)&ss, len);
    if (rv == 0) die("connect to a closed port");
    snprintf(name, sizeof name, "%s refused", fam);
    ask(name, refused);
    close(refused);
}

int main(void)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    alarm(60);
    signal(SIGPIPE, SIG_IGN);
#ifdef __linux__
    printf("#\tIPPROTO_TCP=%#x TCP_FASTOPEN=%#x MSG_DONTWAIT=%#x MSG_ERRQUEUE=%#x\n", IPPROTO_TCP, TCP_FASTOPEN, MSG_DONTWAIT, MSG_ERRQUEUE);
    // Whether a listener takes fast opens without being asked to.
    char setting[16] = "unreadable";
    FILE *sysctl = fopen("/proc/sys/net/ipv4/tcp_fastopen", "r");
    if (sysctl != NULL) {
        if (fscanf(sysctl, "%15s", setting) != 1) die("tcp_fastopen");
        fclose(sysctl);
    }
    printf("#\tnet.ipv4.tcp_fastopen=%s\n", setting);
#endif
    tcp(AF_INET);
    tcp(AF_INET6);
    struct sockaddr_storage ss;
    for (int family = AF_INET;; family = AF_INET6) {
        const char *fam = family == AF_INET ? "udp4" : "udp6";
        char name[80];
        int u = socket(family, SOCK_DGRAM, 0);
        snprintf(name, sizeof name, "%s unbound", fam);
        ask(name, u);
        socklen_t len = loopback(family, &ss, 0);
        if (bind(u, (struct sockaddr *)&ss, len) != 0) die("bind");
        int port = port_of(u);
        len = loopback(family, &ss, port);
        int v = socket(family, SOCK_DGRAM, 0);
        ssize_t n = sendto(v, "x", 1, 0, (struct sockaddr *)&ss, len);
        if (n != 1) die("sendto");
        settle();
        snprintf(name, sizeof name, "%s bound, a datagram waiting", fam);
        ask(name, u);
        if (connect(v, (struct sockaddr *)&ss, len) != 0) die("connect");
        snprintf(name, sizeof name, "%s connected", fam);
        ask(name, v);
        close(u);
        n = send(v, "x", 1, 0);
        if (n != 1) die("send");
        settle();
        snprintf(name, sizeof name, "%s an error pending", fam);
        ask(name, v);
        close(v);
        if (family == AF_INET6) break;
    }
    int alone = socket(AF_UNIX, SOCK_STREAM, 0);
    ask("unix stream unconnected", alone);
    alone = socket(AF_UNIX, SOCK_DGRAM, 0);
    ask("unix datagram unconnected", alone);
    alone = socket(AF_INET, SOCK_STREAM, 0);
    before_a_hole("tcp4 unbound", alone);
    alone = socket(AF_INET, SOCK_DGRAM, 0);
    before_a_hole("udp4 unbound", alone);
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0) die("socketpair");
    ask("unix stream pair", pair[0]);
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, pair) != 0) die("socketpair");
    ask("unix datagram pair", pair[0]);
    if (pipe(pair) != 0) die("pipe");
    ask("pipe read end", pair[0]);
    ask("pipe write end", pair[1]);
    int f = open("/tmp", O_RDONLY);
    ask("directory", f);
    f = open("/dev/null", O_RDWR);
    ask("/dev/null", f);
    f = open("/dev/urandom", O_RDONLY);
    ask("/dev/urandom", f);
    char directory[] = "/tmp/socket-extras-XXXXXX";
    if (mkdtemp(directory) == NULL) die("mkdtemp");
    char fifo[64];
    snprintf(fifo, sizeof fifo, "%s/fifo", directory);
    if (mkfifo(fifo, 0600) != 0) die("mkfifo");
    f = open(fifo, O_RDWR);
    ask("fifo", f);
    unlink(fifo);
    rmdir(directory);
#ifdef __APPLE__
    f = kqueue();
    ask("kqueue", f);
#else
    f = epoll_create1(0);
    ask("epoll", f);
    f = inotify_init1(0);
    ask("inotify", f);
    f = socket(AF_INET, SOCK_DGRAM, 0);
    varied = "udp";
    variations(f);
    int l = socket(AF_INET, SOCK_STREAM, 0);
    socklen_t length = loopback(AF_INET, &ss, 0);
    if (bind(l, (struct sockaddr *)&ss, length) != 0) die("bind");
    if (listen(l, 8) != 0) die("listen");
    length = loopback(AF_INET, &ss, port_of(l));
    f = socket(AF_INET, SOCK_STREAM, 0);
    if (connect(f, (struct sockaddr *)&ss, length) != 0) die("connect");
    int a = accept(l, NULL, NULL);
    if (a < 0) die("accept");
    if (write(a, "abc", 3) != 3) die("write");
    settle();
    varied = "tcp";
    variations(f);
    close(a);
    close(f);
    close(l);
    f = socket(AF_INET, SOCK_STREAM, 0);
    lengths(f);
#endif
    char path[] = "/tmp/socket-extras-file-XXXXXX";
    f = mkstemp(path);
    unlink(path);
    ask("regular file", f);
#ifdef __linux__
    f = open("/tmp", O_PATH);
    ask("O_PATH", f);
#endif
    ask("closed descriptor", 900);
    return 0;
}
