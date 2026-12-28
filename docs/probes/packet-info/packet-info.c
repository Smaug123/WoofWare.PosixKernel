// IP_PKTINFO: the control message that says where a datagram was sent and which
// interface it came by. Which datagrams have one, what it holds, how it is cut
// to a short control buffer, and what holding it costs the receiver's buffer.
//
// Sections:
//   O  setsockopt and getsockopt of the option, on UDP and TCP sockets.
//   T  when it is asked for: the option set or cleared before or after the
//      datagram arrives.
//   W  the same, set or cleared while a recvmsg sleeps, before the datagram comes.
//   A  the address it reports, by how the receiver is bound and where the
//      datagram was sent.
//   B  control buffers of every length up to 40: msg_controllen, msg_flags, and
//      the bytes stored.
//   F  the option beside receive flags, a connected socket, and other calls.
//   E  control buffers and names that are NULL or unmapped.
//   G  an unmapped control buffer: what the call has stored, and whether the
//      datagram is still there, by its length, MSG_PEEK and a name.
//   V  buffers that overlap: what is stored last.
//   C  FIONREAD with datagrams held.
//
// Darwin: cc -Wall -Wextra -O1 -o /tmp/pi packet-info.c && /tmp/pi
// Linux:  container run --rm -v "$PWD:/p" gcc:14 sh -c
//           "gcc -Wall -Wextra -O1 -o /tmp/pi /p/packet-info.c && /tmp/pi"
#ifdef __APPLE__
#define __APPLE_USE_RFC_3542 1
#else
#define _GNU_SOURCE
#endif
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#ifdef __APPLE__
#include <mach/mach.h>
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#endif

static void die(const char *what) { perror(what); exit(1); }

static void settle(void)
{
    struct timespec ts = { 0, 5000000 };
    nanosleep(&ts, NULL);
}

static const char *ename(int e)
{
    switch (e) {
    case 0: return "-";
    case EINVAL: return "EINVAL";
    case EFAULT: return "EFAULT";
    case ENOPROTOOPT: return "ENOPROTOOPT";
    case EAGAIN: return "EAGAIN";
    default: return strerror(e);
    }
}

static uint32_t machine_address; // One of the machine's that is not a loopback one, or 0.
static unsigned machine_index;

static void find_machine_address(void)
{
    struct ifaddrs *all;
    if (getifaddrs(&all) != 0) die("getifaddrs");
    for (struct ifaddrs *i = all; i; i = i->ifa_next) {
        if (!i->ifa_addr || i->ifa_addr->sa_family != AF_INET || (i->ifa_flags & IFF_LOOPBACK) || !(i->ifa_flags & IFF_UP)) continue;
        machine_address = ((struct sockaddr_in *)(void *)i->ifa_addr)->sin_addr.s_addr;
        machine_index = if_nametoindex(i->ifa_name);
        break;
    }
    freeifaddrs(all);
}

// An address by name, so that the recording does not say what the machine's is.
static const char *aname(uint32_t a)
{
    static char text[4][INET_ADDRSTRLEN];
    static int next;
    if (a != 0 && a == machine_address) return "machine";
    char *out = text[next++ % 4];
    struct in_addr in = { a };
    inet_ntop(AF_INET, &in, out, INET_ADDRSTRLEN);
    return out;
}

static const char *iname(unsigned index)
{
    static char text[16];
    unsigned loop = if_nametoindex("lo");
    if (loop == 0) loop = if_nametoindex("lo0");
    if (index == loop) { snprintf(text, sizeof text, "loopback(%u)", index); return text; }
    if (index != 0 && index == machine_index) return "machine's";
    snprintf(text, sizeof text, "%u", index);
    return text;
}

static struct sockaddr_in at(uint32_t address, int port)
{
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
#ifdef __APPLE__
    a.sin_len = sizeof a;
#endif
    a.sin_addr.s_addr = address;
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

static int receiver(uint32_t address)
{
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) die("socket");
    struct sockaddr_in a = at(address, 0);
    if (bind(s, (struct sockaddr *)&a, sizeof a) != 0) die("bind");
    return s;
}

static void ask(int s, int on)
{
    if (setsockopt(s, IPPROTO_IP, IP_PKTINFO, &on, sizeof on) != 0) die("setsockopt");
}

// 0, or the errno of the send.
static int try_send_to(uint32_t address, int port, const char *bytes, size_t count)
{
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) die("socket");
    struct sockaddr_in a = at(address, port);
    errno = 0;
    ssize_t sent = sendto(s, bytes, count, 0, (struct sockaddr *)&a, sizeof a);
    int error = sent < 0 ? errno : 0;
    close(s);
    settle();
    return error;
}

static void send_to(uint32_t address, int port, const char *bytes, size_t count)
{
    int error = try_send_to(address, port, bytes, count);
    if (error != 0) { errno = error; die("sendto"); }
}

// recvmsg with `length` bytes of control buffer (a null one if `length` is
// negative) and no flags but `flags`, and what it said.
static void receive_exactly(const char *what, int s, int length, int flags, int bytes_too)
{
    char data[16];
    _Alignas(16) unsigned char control[128];
    memset(control, 0xee, sizeof control);
    struct iovec v = { data, 4 };
    struct msghdr m;
    memset(&m, 0, sizeof m);
    m.msg_iov = &v;
    m.msg_iovlen = 1;
    m.msg_control = length < 0 ? NULL : control;
    m.msg_controllen = length < 0 ? 0 : (socklen_t)length;
    errno = 0;
    ssize_t rv = recvmsg(s, &m, flags);
    int error = rv < 0 ? errno : 0;
    const char *name = ename(error);
    printf("%s\trv=%zd %s", what, rv, name);
    if (rv >= 0) {
        printf(" controllen=%lu flags=0x%x", (unsigned long)m.msg_controllen, m.msg_flags);
        if (bytes_too) {
            printf(" bytes=");
            size_t last = sizeof control;
            while (last > 0 && control[last - 1] == 0xee) last--;
            for (size_t i = 0; i < last; i++) printf("%02x", control[i]);
        } else if (m.msg_controllen >= sizeof(struct cmsghdr))
            for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c)) {
                printf(" [level=%d type=%d len=%lu", c->cmsg_level, c->cmsg_type, (unsigned long)c->cmsg_len);
                if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_PKTINFO && c->cmsg_len == CMSG_LEN(sizeof(struct in_pktinfo))) {
                    struct in_pktinfo info;
                    memcpy(&info, CMSG_DATA(c), sizeof info);
                    const char *index = iname((unsigned)info.ipi_ifindex);
                    const char *spec = aname(info.ipi_spec_dst.s_addr);
                    const char *address = aname(info.ipi_addr.s_addr);
                    printf(" ifindex=%s spec_dst=%s addr=%s", index, spec, address);
                }
                printf("]");
            }
    }
    printf("\n");
}

// The same, without waiting.
static void receive(const char *what, int s, int length, int flags, int bytes_too)
{
    receive_exactly(what, s, length, flags | MSG_DONTWAIT, bytes_too);
}

static void section_o(void)
{
    static const int kinds[] = { SOCK_DGRAM, SOCK_STREAM };
    for (int k = 0; k < 2; k++) {
        const char *kind = k == 0 ? "udp" : "tcp";
        for (int length = 0; length <= 5; length++) {
            int s = socket(AF_INET, kinds[k], 0);
            unsigned char value[8] = { 1, 0, 0, 0, 0, 0, 0, 0 };
            errno = 0;
            int rv = setsockopt(s, IPPROTO_IP, IP_PKTINFO, value, (socklen_t)length);
            int error = rv < 0 ? errno : 0;
            int got = -1;
            socklen_t size = sizeof got;
            errno = 0;
            int read = getsockopt(s, IPPROTO_IP, IP_PKTINFO, &got, &size);
            int read_error = read < 0 ? errno : 0;
            const char *name = ename(error);
            const char *read_name = ename(read_error);
            printf("O\t%s set to 1 in %d bytes\trv=%d %s; get rv=%d %s value=%d size=%u\n", kind, length, rv, name, read, read_name, got, (unsigned)size);
            close(s);
        }
        static const int values[] = { 0, 1, 2, -1, 256 };
        for (int i = 0; i < 5; i++) {
            int s = socket(AF_INET, kinds[k], 0);
            int rv = setsockopt(s, IPPROTO_IP, IP_PKTINFO, &values[i], sizeof(int));
            int got = -1;
            socklen_t size = sizeof got;
            int read = getsockopt(s, IPPROTO_IP, IP_PKTINFO, &got, &size);
            printf("O\t%s set to %d\trv=%d; get rv=%d value=%d\n", kind, values[i], rv, read, got);
            close(s);
        }
        // Which bytes of a short value count: none but the third is set, or none but
        // the second, or the option is on already and the value is all zeros.
        for (int which = 0; which < 3; which++)
            for (int length = 0; length <= 4; length++) {
                int s = socket(AF_INET, kinds[k], 0);
                int on = 1;
                if (which == 2 && setsockopt(s, IPPROTO_IP, IP_PKTINFO, &on, sizeof on) != 0) die("setsockopt");
                unsigned char value[4] = { 0, which == 1, which == 0, 0 };
                errno = 0;
                int rv = setsockopt(s, IPPROTO_IP, IP_PKTINFO, value, (socklen_t)length);
                int error = rv < 0 ? errno : 0;
                int got = -1;
                socklen_t size = sizeof got;
                int read = getsockopt(s, IPPROTO_IP, IP_PKTINFO, &got, &size);
                const char *name = ename(error);
                printf("O\t%s %s to bytes %d,%d,%d,%d in %d\trv=%d %s; get rv=%d value=%d\n", kind, which == 2 ? "on, then set" : "off, then set", value[0], value[1], value[2], value[3], length, rv, name, read, got);
                close(s);
            }
        for (int length = 0; length <= 5; length++) {
            int s = socket(AF_INET, kinds[k], 0);
            if (k == 0) ask(s, 1);
            unsigned char got[8];
            memset(got, 0xee, sizeof got);
            socklen_t size = (socklen_t)length;
            errno = 0;
            int read = getsockopt(s, IPPROTO_IP, IP_PKTINFO, got, &size);
            int error = read < 0 ? errno : 0;
            const char *name = ename(error);
            printf("O\t%s get in %d bytes\trv=%d %s size=%u bytes=%02x%02x%02x%02x%02x\n", kind, length, read, name, (unsigned)size, got[0], got[1], got[2], got[3], got[4]);
            close(s);
        }
        for (int where = 0; where < 2; where++)
            for (int length = -1; length <= 5; length++) {
                int s = socket(AF_INET, kinds[k], 0);
                errno = 0;
                int rv = setsockopt(s, IPPROTO_IP, IP_PKTINFO, where == 0 ? NULL : (void *)8, (socklen_t)length);
                int error = rv < 0 ? errno : 0;
                const char *name = ename(error);
                printf("O\t%s set from %s in %d bytes\trv=%d %s\n", kind, where == 0 ? "NULL" : "an unmapped address", length, rv, name);
                close(s);
            }
        for (int where = 0; where < 2; where++)
            for (int length = -1; length <= 5; length++) {
                int s = socket(AF_INET, kinds[k], 0);
                socklen_t size = (socklen_t)length;
                errno = 0;
                int rv = getsockopt(s, IPPROTO_IP, IP_PKTINFO, where == 0 ? NULL : (void *)8, &size);
                int error = rv < 0 ? errno : 0;
                const char *name = ename(error);
                printf("O\t%s get to %s in %d bytes\trv=%d %s size=%d\n", kind, where == 0 ? "NULL" : "an unmapped address", length, rv, name, (int)size);
                close(s);
            }
        // The value and its length in the same four bytes: which is stored last.
        int s = socket(AF_INET, kinds[k], 0);
        int on = 1;
        if (setsockopt(s, IPPROTO_IP, IP_PKTINFO, &on, sizeof on) != 0) die("setsockopt");
        union { int32_t word; unsigned char bytes[4]; } both = { 4 };
        long rv = syscall(SYS_getsockopt, s, IPPROTO_IP, IP_PKTINFO, both.bytes, both.bytes);
        printf("O\t%s get, the value and its length in one place\trv=%ld left=%d\n", kind, rv, (int)both.word);
        close(s);
    }
}

static void section_t(void)
{
    uint32_t loop = htonl(INADDR_LOOPBACK);
    for (int before = 0; before < 2; before++)
        for (int after = 0; after < 2; after++) {
            int s = receiver(loop);
            if (before) ask(s, 1);
            send_to(loop, port_of(s), "abc", 3);
            // It must have arrived before the option changes.
            struct pollfd arrived = { s, POLLIN, 0 };
            if (poll(&arrived, 1, 5000) != 1) die("the datagram did not arrive");
            if (after != before) ask(s, after);
            char what[96];
            snprintf(what, sizeof what, "T\t%s when it arrives, %s when it is received", before ? "on" : "off", after ? "on" : "off");
            receive(what, s, 128, 0, 0);
            close(s);
        }
}

struct sleeper {
    int s;
    const char *what;
    atomic_int entering;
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
    if (!f) die("/proc/self/task/<tid>/syscall");
    if (fscanf(f, "%ld", &call) != 1) call = -1;
    fclose(f);
    return state == 'S' && call == SYS_recvmsg;
}
#endif

// Wait until `w` is asleep in its recvmsg; give up after 5 s.
static void await_asleep(struct sleeper *w)
{
    for (int tries = 0; tries < 1000; tries++) {
        settle();
        if (!atomic_load(&w->entering)) continue;
        if (asleep(w)) return;
    }
    fprintf(stderr, "the recvmsg never slept\n");
    exit(1);
}

static void *sleeping(void *argument)
{
    struct sleeper *w = argument;
#ifdef __APPLE__
    w->thread = mach_thread_self();
#else
    w->tid = (pid_t)syscall(SYS_gettid);
#endif
    atomic_store(&w->entering, 1);
    receive_exactly(w->what, w->s, 128, 0, 0);
    return NULL;
}

static void section_w(void)
{
    uint32_t loop = htonl(INADDR_LOOPBACK);
    for (int before = 0; before < 2; before++)
        for (int after = 0; after < 2; after++) {
            int s = receiver(loop);
            if (before) ask(s, 1);
            char what[96];
            snprintf(what, sizeof what, "W\t%s when the call sleeps, %s when it arrives", before ? "on" : "off", after ? "on" : "off");
            struct sleeper sleeper = { .s = s, .what = what };
            pthread_t thread;
            if (pthread_create(&thread, NULL, sleeping, &sleeper) != 0) die("pthread_create");
            await_asleep(&sleeper);
            if (after != before) ask(s, after);
            // Nothing but the datagram is to end the sleep.
            if (!asleep(&sleeper)) { fprintf(stderr, "the option woke the recvmsg\n"); exit(1); }
            int port = port_of(s);
            send_to(loop, port, "abc", 3);
            pthread_join(thread, NULL);
            close(s);
        }
}

static void section_a(void)
{
    uint32_t loop = htonl(INADDR_LOOPBACK), any = htonl(INADDR_ANY), second = htonl(INADDR_LOOPBACK + 1);
    struct { const char *what; uint32_t bound, to; } rows[] = {
        { "bound to loopback, sent there", loop, loop },
        { "bound to any, sent to loopback", any, loop },
        { "bound to any, sent to 127.0.0.2", any, second },
        { "bound to 127.0.0.2, sent there", second, second },
        { "bound to any, sent to 0.0.0.0", any, any },
        { "bound to any, sent to the machine's address", any, machine_address },
        { "bound to the machine's address, sent there", machine_address, machine_address },
    };
    for (size_t i = 0; i < sizeof rows / sizeof rows[0]; i++) {
        if (rows[i].what && strstr(rows[i].what, "machine") && machine_address == 0) { printf("#\tno machine address\n"); continue; }
#ifdef __APPLE__
        if (strstr(rows[i].what, "127.0.0.2")) continue; // Not an address of this machine.
#endif
        int s = receiver(rows[i].bound);
        ask(s, 1);
        uint32_t to = rows[i].to;
        int port = port_of(s);
        int error = try_send_to(to, port, "abc", 3);
        char what[96];
        snprintf(what, sizeof what, "A\t%s", rows[i].what);
        if (error == 0) receive(what, s, 128, 0, 0);
        else {
            const char *name = ename(error);
            printf("%s\tthe send fails: %s\n", what, name);
        }
        close(s);
    }
}

static void section_b(void)
{
    uint32_t loop = htonl(INADDR_LOOPBACK);
    for (int length = -1; length <= 40; length++) {
        int s = receiver(loop);
        ask(s, 1);
        send_to(loop, port_of(s), "abc", 3);
        char what[64];
        if (length < 0) snprintf(what, sizeof what, "B\tno control buffer");
        else snprintf(what, sizeof what, "B\t%d bytes of control buffer", length);
        receive(what, s, length, 0, 1);
        close(s);
    }
    int s = receiver(loop);
    send_to(loop, port_of(s), "abc", 3);
    receive("B\tthe option off, 128 bytes", s, 128, 0, 1);
    close(s);
}

static void section_f(void)
{
    uint32_t loop = htonl(INADDR_LOOPBACK);
    int s = receiver(loop);
    ask(s, 1);
    int port = port_of(s);
    send_to(loop, port, "abcdef", 6);
    receive("F\tpeeked at, cut to 4 bytes", s, 128, MSG_PEEK, 0);
    receive("F\tthen peeked at with 20 bytes of control buffer", s, 20, MSG_PEEK, 0);
    receive("F\tthen taken with MSG_TRUNC", s, 128, MSG_TRUNC, 0);
    receive("F\tthen with nothing held", s, 128, 0, 0);
    send_to(loop, port, "", 0);
    receive("F\tan empty datagram", s, 128, 0, 0);
    send_to(loop, port, "abc", 3);
    char byte[4];
    ssize_t n = read(s, byte, sizeof byte);
    printf("F\tread\trv=%zd\n", n);
    close(s);

    int sv = socket(AF_INET, SOCK_DGRAM, 0);
    s = receiver(loop);
    ask(s, 1);
    ask(sv, 1);
    struct sockaddr_in to = at(loop, port_of(s));
    if (connect(sv, (struct sockaddr *)&to, sizeof to) != 0) die("connect");
    to = at(loop, port_of(sv));
    if (connect(s, (struct sockaddr *)&to, sizeof to) != 0) die("connect");
    if (send(sv, "abc", 3, 0) != 3) die("send");
    settle();
    receive("F\tconnected", s, 128, 0, 0);
    close(s);
    close(sv);

    int l = socket(AF_INET, SOCK_STREAM, 0);
    to = at(loop, 0);
    if (bind(l, (struct sockaddr *)&to, sizeof to) != 0) die("bind");
    if (listen(l, 1) != 0) die("listen");
    int c = socket(AF_INET, SOCK_STREAM, 0);
    ask(c, 1);
    to = at(loop, port_of(l));
    if (connect(c, (struct sockaddr *)&to, sizeof to) != 0) die("connect");
    int a = accept(l, NULL, NULL);
    if (write(a, "abc", 3) != 3) die("write");
    settle();
    receive("F\ta tcp socket's bytes", c, 128, 0, 0);
    close(a);
    close(c);
    close(l);
}

// `value` as an offset into `from`, or its bits if it is not one.
static const char *place(const void *value, const unsigned char *from, size_t size)
{
    static char text[4][32];
    static int next;
    char *out = text[next++ % 4];
    uintptr_t at = (uintptr_t)value, base = (uintptr_t)from;
    if (at >= base && at < base + size) snprintf(out, 32, "%lu", (unsigned long)(at - base));
    else snprintf(out, 32, "0x%llx", (unsigned long long)at);
    return out;
}

// The order in which the bytes received, the control message, the name and the
// header are stored: a recvmsg whose buffers overlap, each at an offset into one
// 512-byte buffer of 0xee, in which the header is at 256. A name's port is
// printed as aaaa.
static void section_v(void)
{
    uint32_t loop = htonl(INADDR_LOOPBACK);
    static const struct { int data, name, control; } rows[] = {
        { 448, 0, 0 }, { 448, 8, 0 }, { 448, 0, 8 }, { 448, 0, 256 }, { 448, 0, 248 }, { 448, 0, 240 }, { 0, 448, 0 }, { 16, 448, 0 }, { 448, 264, 0 },
    };
    for (size_t i = 0; i < sizeof rows / sizeof rows[0]; i++) {
        _Alignas(16) static unsigned char b[512];
        memset(b, 0xee, sizeof b);
        int s = receiver(loop);
        ask(s, 1);
        struct sockaddr_in to = at(loop, port_of(s));
        int v = receiver(loop);
        int port = port_of(v);
        if (sendto(v, "abc", 3, 0, (struct sockaddr *)&to, sizeof to) != 3) die("sendto");
        settle();
        struct iovec vector = { b + rows[i].data, 4 };
        struct msghdr *m = (struct msghdr *)(void *)(b + 256);
        memset(m, 0, sizeof *m);
        m->msg_name = b + rows[i].name;
        m->msg_namelen = 16;
        m->msg_iov = &vector;
        m->msg_iovlen = 1;
        m->msg_control = b + rows[i].control;
        m->msg_controllen = 64;
        errno = 0;
        ssize_t rv = recvmsg(s, m, MSG_DONTWAIT);
        int error = rv < 0 ? errno : 0;
        const char *name = ename(error);
        unsigned char *port_at = b + rows[i].name + 2;
        if (port_at[0] == port >> 8 && port_at[1] == (port & 255)) {
            port_at[0] = 0xaa;
            port_at[1] = 0xaa;
        }
        struct msghdr left;
        memcpy(&left, m, sizeof left);
        const char *name_at = place(left.msg_name, b, sizeof b);
        const char *control_at = place(left.msg_control, b, sizeof b);
        printf("V\tdata at %d, name at %d, control at %d\trv=%zd %s name=%s,%u control=%s,%lu flags=0x%x buffer=", rows[i].data, rows[i].name, rows[i].control, rv, name,
               name_at, (unsigned)left.msg_namelen, control_at, (unsigned long)left.msg_controllen, (unsigned)left.msg_flags);
        for (int j = 0; j < 112; j++) printf("%02x", b[j]);
        printf("\n");
        close(s);
        close(v);
    }
}

static void section_c(void)
{
    uint32_t loop = htonl(INADDR_LOOPBACK);
    static const int sizes[] = { 0, 1, 100, 1000 };
    for (int on = 0; on < 2; on++)
        for (size_t i = 0; i < sizeof sizes / sizeof sizes[0]; i++) {
            char block[1000] = { 0 };
            int s = receiver(loop);
            if (on) ask(s, 1);
            int port = port_of(s);
            send_to(loop, port, block, (size_t)sizes[i]);
            int one = -1, two = -1;
            if (ioctl(s, FIONREAD, &one) != 0) die("ioctl");
            send_to(loop, port, block, (size_t)sizes[i]);
            if (ioctl(s, FIONREAD, &two) != 0) die("ioctl");
            close(s);

            printf("C\tdatagrams of %d, the option %s\tFIONREAD %d with one, %d with two\n", sizes[i], on ? "on" : "off", one, two);
        }
}

// What recvmsg does with a control buffer that is NULL, or unmapped, and
// `length` bytes long, and with a name that is.
static void odd_buffers(void)
{
    uint32_t loop = htonl(INADDR_LOOPBACK);
    static const int lengths[] = { 0, 1, 12, 16, 64 };
    for (int unmapped = 0; unmapped < 3; unmapped++)
        for (size_t i = 0; i < sizeof lengths / sizeof lengths[0]; i++) {
            int s = receiver(loop);
            ask(s, 1);
            send_to(loop, port_of(s), "abc", 3);
            char data[16];
            _Alignas(16) unsigned char control[128];
            memset(control, 0xee, sizeof control);
            struct iovec v = { data, sizeof data };
            struct msghdr m;
            memset(&m, 0, sizeof m);
            m.msg_iov = &v;
            m.msg_iovlen = 1;
            m.msg_control = unmapped == 0 ? NULL : unmapped == 1 ? (void *)8 : (void *)control;
            m.msg_controllen = (socklen_t)lengths[i];
            // The third time, it is the name that is unmapped.
            m.msg_name = unmapped == 2 ? (void *)8 : NULL;
            m.msg_namelen = unmapped == 2 ? 16 : 0;
            errno = 0;
            ssize_t rv = recvmsg(s, &m, MSG_DONTWAIT);
            int error = rv < 0 ? errno : 0;
            const char *name = ename(error);
            int stored = 0;
            while (stored < (int)sizeof control && control[stored] != 0xee) stored++;
            errno = 0;
            ssize_t again = recv(s, data, sizeof data, MSG_DONTWAIT);
            int again_error = again < 0 ? errno : 0;
            const char *again_name = ename(again_error);
            static const char *const whats[] = { "a NULL control buffer", "an unmapped control buffer", "an unmapped name and a control buffer" };
            printf("E\t%s of %d bytes\trv=%zd %s controllen=%lu flags=0x%x stored=%d; then a recv: %zd %s\n", whats[unmapped], lengths[i], rv, name,
                   (unsigned long)m.msg_controllen, m.msg_flags, stored, again, again_name);
            close(s);
        }
}

static void section_g(void)
{
    uint32_t loop = htonl(INADDR_LOOPBACK);
    for (int length = 0; length <= 3; length += 3)
        for (int peek = 0; peek < 2; peek++)
            for (int named = 0; named < 2; named++) {
                int s = receiver(loop);
                ask(s, 1);
                int port = port_of(s);
                send_to(loop, port, "abc", (size_t)length);
                char data[16], name[16];
                memset(data, 0xee, sizeof data);
                memset(name, 0xee, sizeof name);
                struct iovec v = { data, sizeof data };
                struct msghdr m;
                memset(&m, 0, sizeof m);
                m.msg_iov = &v;
                m.msg_iovlen = 1;
                m.msg_control = (void *)8;
                m.msg_controllen = 64;
                m.msg_name = named ? name : NULL;
                m.msg_namelen = named ? sizeof name : 0;
                errno = 0;
                ssize_t rv = recvmsg(s, &m, MSG_DONTWAIT | (peek ? MSG_PEEK : 0));
                int error = rv < 0 ? errno : 0;
                const char *answer = ename(error);
                int bytes = 0, address = 0;
                for (size_t i = 0; i < sizeof data; i++) bytes += data[i] != (char)0xee;
                for (size_t i = 0; i < sizeof name; i++) address |= name[i] != (char)0xee;
                errno = 0;
                ssize_t again = recv(s, data, sizeof data, MSG_DONTWAIT);
                int again_error = again < 0 ? errno : 0;
                const char *again_name = ename(again_error);
                printf("G\ta datagram of %d bytes, %s, %s\trv=%zd %s; %d bytes of it stored and %s; then a recv: %zd %s\n", length,
                       peek ? "peeked" : "taken", named ? "a name" : "no name", rv, answer, bytes, address ? "its name" : "no name", again, again_name);
                close(s);
            }
}

int main(void)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    alarm(120);
    find_machine_address();
    printf("#\tIP_PKTINFO=%d cmsghdr=%zu in_pktinfo=%zu\n", IP_PKTINFO, sizeof(struct cmsghdr), sizeof(struct in_pktinfo));
    section_o();
    section_t();
    section_w();
    section_a();
    section_b();
    section_f();
    odd_buffers();
    section_g();
    section_v();
    section_c();
    return 0;
}
