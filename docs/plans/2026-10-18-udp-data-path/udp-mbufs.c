// What Darwin charges a UDP receiver for each datagram, in bytes (sb_cc,
// which FIONREAD reports) and in mbuf memory (sb_mbcnt), read for each socket
// from the net.inet.udp.pcblist_n sysctl as netstat reads it; what a
// receiver's history does to the charge of its next datagram; and whether
// "admitted exactly when both budgets have room for the datagram's bytes"
// predicts every admission; and what the sender's history does to it. Darwin
// only. Plan:
// docs/plans/2026-10-18-udp-data-path.md.
//
// Build and run:
//   cc -Wall -O0 -o /tmp/um udp-mbufs.c && /tmp/um
// `/tmp/um 456` runs the three sections about the sender.
// Either takes `pktinfo` after it, as in `/tmp/um 1234 pktinfo`, for IP_PKTINFO on
// every receiver (docs/probes/packet-info has what that printed).
//
// The pcblist_n records are private to XNU, so their layout is declared here
// from bsd/sys/socketvar.h and bsd/netinet/in_pcb.h (xsockbuf_n, xinpcb_n),
// and section 0 prints what it reads of a fresh socket, so that a wrong
// layout shows.
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <time.h>
#include <unistd.h>

#define XSO_RCVBUF 0x002
#define XSO_INPCB 0x010

struct record_head { uint32_t len; uint32_t kind; };
struct xsockbuf_n {
    uint32_t xsb_len;
    uint32_t xsb_kind;
    uint32_t sb_cc;
    uint32_t sb_hiwat;
    uint32_t sb_mbcnt;
    uint32_t sb_mbmax;
    int32_t sb_lowat;
    short sb_flags;
    short sb_timeo;
};
struct xinpcb_n_head {
    uint32_t xi_len;
    uint32_t xi_kind;
    uint64_t xi_inpp;
    uint16_t inp_fport;
    uint16_t inp_lport;
};

#define ROUNDUP64(x) (((x) + 7) & ~7u)

struct rcvbuf { uint32_t cc, hiwat, mbcnt, mbmax; };

// The receive buffer of the UDP socket bound to `port`, as the kernel reports
// it now. Exits if no such socket is listed.
static struct rcvbuf rcvbuf_of(uint16_t port)
{
    static char *buf = NULL;
    static size_t cap = 0;
    size_t len = 0;
    if (sysctlbyname("net.inet.udp.pcblist_n", NULL, &len, NULL, 0) != 0) { perror("pcblist_n size"); exit(1); }
    len += len / 2 + 4096;
    if (len > cap) { buf = realloc(buf, len); cap = len; }
    if (sysctlbyname("net.inet.udp.pcblist_n", buf, &len, NULL, 0) != 0) { perror("pcblist_n"); exit(1); }
    struct record_head *head = (struct record_head *)buf;
    size_t off = ROUNDUP64(head->len);
    int ours = 0;
    while (off + sizeof(struct record_head) <= len) {
        struct record_head *r = (struct record_head *)(buf + off);
        if (r->len == 0 || r->len < sizeof(struct record_head)) break;
        if (r->kind == XSO_INPCB) {
            struct xinpcb_n_head *in = (struct xinpcb_n_head *)r;
            ours = ntohs(in->inp_lport) == port;
        } else if (r->kind == XSO_RCVBUF && ours) {
            struct xsockbuf_n *sb = (struct xsockbuf_n *)r;
            struct rcvbuf out = { sb->sb_cc, sb->sb_hiwat, sb->sb_mbcnt, sb->sb_mbmax };
            return out;
        }
        off += ROUNDUP64(r->len);
    }
    fprintf(stderr, "no UDP socket at port %u in pcblist_n\n", port);
    exit(1);
}

static char payload[65536];
static int packet_information = 0;

struct pair { int r, s; struct sockaddr_in to; uint16_t port; };

static int udp(void) { return socket(AF_INET, SOCK_DGRAM, 0); }

static struct sockaddr_in lo(uint16_t port)
{
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_len = sizeof a;
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons(port);
    return a;
}

static uint16_t portof(int s)
{
    struct sockaddr_in a;
    socklen_t len = sizeof a;
    getsockname(s, (struct sockaddr *)&a, &len);
    return ntohs(a.sin_port);
}

static struct pair fresh(void)
{
    struct pair p;
    p.r = udp();
    if (packet_information) {
        int on = 1;
        if (setsockopt(p.r, IPPROTO_IP, IP_PKTINFO, &on, sizeof on) != 0) { perror("IP_PKTINFO"); exit(1); }
    }
    struct sockaddr_in a = lo(0);
    if (bind(p.r, (struct sockaddr *)&a, sizeof a) != 0) { perror("bind"); exit(1); }
    p.port = portof(p.r);
    p.to = lo(p.port);
    p.s = udp();
    return p;
}

static void done(struct pair p) { close(p.r); close(p.s); }

// Send a datagram of `size` from `s` to `p` and wait until the receiver's
// byte count moves, or 30 ms pass. Answers whether it arrived, with the
// buffer before and after.
static int send_from(int s, struct pair p, int size, struct rcvbuf *before, struct rcvbuf *after)
{
    *before = rcvbuf_of(p.port);
    // A sender connected to the receiver sends with send(2): Darwin refuses
    // sendto(2) with an address on a connected socket.
    ssize_t sent = sendto(s, payload, size, 0, (struct sockaddr *)&p.to, sizeof p.to);
    if (sent < 0 && errno == EISCONN) sent = send(s, payload, size, 0);
    if (sent != size) { perror("sendto"); exit(1); }
    struct timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (;;) {
        *after = rcvbuf_of(p.port);
        if (after->cc != before->cc || after->mbcnt != before->mbcnt) {
            // The delivery may be partway through updating the buffer: wait
            // until two readings 1 ms apart agree.
            for (;;) {
                usleep(1000);
                struct rcvbuf again = rcvbuf_of(p.port);
                if (again.cc == after->cc && again.mbcnt == after->mbcnt) return 1;
                *after = again;
            }
        }
        struct timespec t;
        clock_gettime(CLOCK_MONOTONIC, &t);
        if ((t.tv_sec - t0.tv_sec) * 1000 + (t.tv_nsec - t0.tv_nsec) / 1000000 > 30) return 0;
        usleep(50);
    }
}

static int send1(struct pair p, int size, struct rcvbuf *before, struct rcvbuf *after)
{
    return send_from(p.s, p, size, before, after);
}

static void take(int r)
{
    char buf[65536];
    if (recv(r, buf, sizeof buf, MSG_DONTWAIT) < 0) { perror("recv"); exit(1); }
}

// Sender histories, for section 5. Each ends with a socket that can send to the
// receiver: a `connect` that ends one is to the receiver, and every other `connect`
// or `send` goes to another socket.
enum history {
    NOTHING, BOUND, BOUND_ANY, CONNECTED, SENT, SENT_EMPTY, SENT_NOBODY, SENT_UNOWNED, SENT_EMSGSIZE, SENT_EFAULT,
    SENT_ANY, SENT_PORT_ZERO, SEND_UNCONNECTED, RECEIVED, CONNECTED_SENT, RECONNECTED, DISCONNECTED,
    BOUND_SENT, BOUND_SENT_ANY, BOUND_SENT_NOBODY, BOUND_CONNECTED, BOUND_DISCONNECTED, BOUND_DISCONNECTED_SENT,
    BOUND_AF_UNSPEC, BOUND_RECONNECTED, BOUND_CONNECT_FAILED, BOUND_CONNECTED_CONNECT_FAILED, BOUND_ANY_SENT,
    SENT_BIND_REFUSED, HISTORIES
};
static const char *histories[HISTORIES] = {
    "nothing", "bind 127.0.0.1", "bind 0.0.0.0", "connect", "send", "send of 0 bytes", "send to a port nobody has",
    "send to 127.0.0.2 (no address of the host)", "send of 9217 bytes (EMSGSIZE)", "send from an unmapped buffer (EFAULT)", "send to 0.0.0.0 (EHOSTUNREACH)",
    "send to port 0 (EADDRNOTAVAIL)", "send(2) unconnected (EDESTADDRREQ)", "a datagram received",
    "connect, send, AF_UNSPEC", "connect, send, connect", "connect, AF_UNSPEC",
    "bind 127.0.0.1, send", "bind 127.0.0.1, send to 0.0.0.0", "bind 127.0.0.1, send to a port nobody has", "bind 127.0.0.1, connect", "bind 127.0.0.1, connect, AF_UNSPEC", "bind 127.0.0.1, connect, AF_UNSPEC, send",
    "bind 127.0.0.1, AF_UNSPEC", "bind 127.0.0.1, connect, connect", "bind 127.0.0.1, connect to port 0", "bind 127.0.0.1, connect, connect to port 0", "bind 0.0.0.0, send",
    "send, bind 127.0.0.1 (refused)"
};

static int try_bind(int s, struct sockaddr_in a) { return bind(s, (struct sockaddr *)&a, sizeof a); }
static int try_connect(int s, struct sockaddr_in a) { return connect(s, (struct sockaddr *)&a, sizeof a); }
static int try_send(int s, int size, struct sockaddr_in a)
{
    return (int)sendto(s, payload, size, 0, (struct sockaddr *)&a, sizeof a);
}

// A step before a history's last, whose failure would leave another history.
static void must(int answer, const char *what)
{
    if (answer < 0) { perror(what); exit(1); }
}

// Dissolve `s`'s association, which Darwin does and answers EAFNOSUPPORT.
static void must_dissolve(int s, struct sockaddr_in unspec)
{
    int answer = try_connect(s, unspec);
    if (answer == 0 || errno != EAFNOSUPPORT) { fprintf(stderr, "AF_UNSPEC: %d errno %d\n", answer, errno); exit(1); }
}

// Put `p`'s sender through `h`, whose last step's errno it returns, or 0.
static int live(enum history h, struct pair p)
{
    int s = p.s;
    int o = udp();
    if (try_bind(o, lo(0)) != 0) { perror("bind"); exit(1); }
    uint16_t taken = portof(o);
    struct sockaddr_in other = lo(taken);
    int gone = udp();
    if (try_bind(gone, lo(0)) != 0) { perror("bind"); exit(1); }
    uint16_t left = portof(gone);
    struct sockaddr_in nobody = lo(left);
    close(gone);
    struct sockaddr_in any = other, unowned = other, unspec = other;
    any.sin_addr.s_addr = 0;
    unowned.sin_addr.s_addr = htonl(0x7f000002);
    unspec.sin_family = AF_UNSPEC;
    struct sockaddr_in any_port = lo(0);
    any_port.sin_addr.s_addr = 0;
    int last = 0;
    errno = 0;
    if (h >= BOUND_SENT && h <= BOUND_CONNECTED_CONNECT_FAILED) must(try_bind(s, lo(0)), "bind");
    switch (h) {
    case NOTHING: break;
    case BOUND: last = try_bind(s, lo(0)); break;
    case BOUND_ANY: last = try_bind(s, any_port); break;
    case CONNECTED: last = try_connect(s, p.to); break;
    case SENT: last = try_send(s, 1, other); break;
    case SENT_EMPTY: last = try_send(s, 0, other); break;
    case SENT_NOBODY: last = try_send(s, 1, nobody); break;
    case SENT_UNOWNED: last = try_send(s, 1, unowned); break;
    case SENT_EMSGSIZE: last = try_send(s, 9217, other); break;
    case SENT_EFAULT: last = (int)sendto(s, (void *)8, 10, 0, (struct sockaddr *)&other, sizeof other); break;
    case SENT_ANY: last = try_send(s, 1, any); break;
    case SENT_PORT_ZERO: last = try_send(s, 1, lo(0)); break;
    case SEND_UNCONNECTED: last = (int)send(s, "x", 1, 0); break;
    case RECEIVED: {
        must(try_bind(s, any_port), "bind");
        uint16_t mine = portof(s);
        last = try_send(o, 1, lo(mine));
        usleep(3000);
        take(s);
        break;
    }
    case CONNECTED_SENT: must(try_connect(s, other), "connect"); must((int)send(s, "x", 1, 0), "send"); last = try_connect(s, unspec); break;
    case RECONNECTED: must(try_connect(s, other), "connect"); must((int)send(s, "x", 1, 0), "send"); last = try_connect(s, p.to); break;
    case DISCONNECTED: must(try_connect(s, other), "connect"); last = try_connect(s, unspec); break;
    case BOUND_SENT: last = try_send(s, 1, other); break;
    case BOUND_SENT_ANY: last = try_send(s, 1, any); break;
    case BOUND_SENT_NOBODY: last = try_send(s, 1, nobody); break;
    case BOUND_CONNECTED: last = try_connect(s, p.to); break;
    case BOUND_DISCONNECTED: must(try_connect(s, other), "connect"); last = try_connect(s, unspec); break;
    case BOUND_DISCONNECTED_SENT: must(try_connect(s, other), "connect"); must_dissolve(s, unspec); last = try_send(s, 1, other); break;
    case BOUND_AF_UNSPEC: last = try_connect(s, unspec); break;
    case BOUND_RECONNECTED: must(try_connect(s, other), "connect"); last = try_connect(s, p.to); break;
    case BOUND_CONNECT_FAILED: last = try_connect(s, lo(0)); break;
    case BOUND_CONNECTED_CONNECT_FAILED: must(try_connect(s, other), "connect"); last = try_connect(s, lo(0)); break;
    case BOUND_ANY_SENT: must(try_bind(s, any_port), "bind"); last = try_send(s, 1, other); break;
    case SENT_BIND_REFUSED: must(try_send(s, 1, other), "sendto"); last = try_bind(s, lo(0)); break;
    case HISTORIES: exit(1);
    }
    int error = last < 0 ? errno : 0;
    // An ICMP error the history earned would answer the send that measures it.
    usleep(500);
    int pending = 0;
    socklen_t length = sizeof pending;
    getsockopt(s, SOL_SOCKET, SO_ERROR, &pending, &length);
    close(o);
    return error;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    memset(payload, 'm', sizeof payload);
    const char *only = argc > 1 ? argv[1] : "0123";
    packet_information = argc > 2;

    if (strchr(only, '0')) {
        struct pair p = fresh();
        struct rcvbuf b = rcvbuf_of(p.port);
        printf("0 a fresh receiver: cc %u hiwat %u mbcnt %u mbmax %u\n", b.cc, b.hiwat, b.mbcnt, b.mbmax);
        struct rcvbuf before, after;
        send1(p, 10, &before, &after);
        int fion = -1;
        ioctl(p.r, FIONREAD, &fion);
        printf("0 one datagram of 10: cc %u mbcnt %u; FIONREAD %d\n", after.cc, after.mbcnt, fion);
        take(p.r);
        b = rcvbuf_of(p.port);
        printf("0 after taking it: cc %u mbcnt %u\n", b.cc, b.mbcnt);
        done(p);
    }

    // 1: the charges of a fresh receiver's first and second datagram, at every
    // size; printed where they change.
    if (strchr(only, '1')) {
        long last[4] = { -1, -1, -1, -1 };
        int lastSize = -1;
        for (int size = 0; size <= 9216; size++) {
            struct pair p = fresh();
            struct rcvbuf b0, b1, b2, b3;
            if (!send1(p, size, &b0, &b1) || !send1(p, size, &b2, &b3)) { fprintf(stderr, "size %d dropped\n", size); exit(1); }
            // The byte charge less the datagram's own bytes, so that a run
            // is a range of sizes with one overhead and one mbuf charge.
            long now[4] = { (long)b1.cc - b0.cc - size, (long)b1.mbcnt - b0.mbcnt, (long)b3.cc - b2.cc - size, (long)b3.mbcnt - b2.mbcnt };
            if (memcmp(now, last, sizeof now) != 0) {
                if (lastSize >= 0) printf("1 sizes %d..%d: first datagram cc +size%+ld mbcnt +%ld; second cc +size%+ld mbcnt +%ld\n", lastSize, size - 1, last[0], last[1], last[2], last[3]);
                memcpy(last, now, sizeof now);
                lastSize = size;
            }
            done(p);
        }
        printf("1 sizes %d..9216: first datagram cc +size%+ld mbcnt +%ld; second cc +size%+ld mbcnt +%ld\n", lastSize, last[0], last[1], last[2], last[3]);
    }

    // 2: what the receiver did before its first datagram, and that
    // datagram's charge (4 bytes).
    if (strchr(only, '2')) {
        static const char *names[] = {
            "nothing", "connect to a bound socket", "connect, then AF_UNSPEC", "sendto another socket",
            "sendto itself (the datagram it then receives)", "getsockname", "SO_REUSEADDR", "a non-blocking recv on its empty queue",
            "poll", "FIONREAD", "connect to the sender, which sends",
            "the sender connected to it first", "a datagram from another sender, taken",
            "sendto another socket, then AF_UNSPEC", "a datagram taken, then AF_UNSPEC",
            "connect, send, then AF_UNSPEC", "bind only (the fresh receiver is bound)",
            "send(2) unconnected (EDESTADDRREQ)", "write(2) unconnected (EDESTADDRREQ)", "sendto of 9217 bytes (EMSGSIZE)",
            "sendto from an unmapped buffer (EFAULT)", "sendto with a 15-byte address (EINVAL)", "sendto to family 99 (EAFNOSUPPORT)",
            "sendto to 0.0.0.0 (EHOSTUNREACH)", "connect to port 0 (EADDRNOTAVAIL)", "sendto to a closed descriptor (EBADF)",
            "send of 0 bytes, connected to the sender", "recv of 0 on its empty queue",
        };
        for (unsigned row = 0; row < sizeof names / sizeof *names; row++) {
            struct pair p = fresh();
            int other = udp();
            struct sockaddr_in oa = lo(0);
            bind(other, (struct sockaddr *)&oa, sizeof oa);
            struct sockaddr_in to_other = lo(portof(other));
            char buf[64];
            int one = 1, fion;
            struct rcvbuf before, after;
            int sender = p.s;
            switch (row) {
            case 1: connect(p.r, (struct sockaddr *)&to_other, sizeof to_other); sender = other; break;
            case 2: {
                connect(p.r, (struct sockaddr *)&to_other, sizeof to_other);
                struct sockaddr un; memset(&un, 0, sizeof un); un.sa_family = AF_UNSPEC;
                connect(p.r, &un, sizeof un);
                break;
            }
            case 3: sendto(p.r, "x", 1, 0, (struct sockaddr *)&to_other, sizeof to_other); break;
            case 4: sender = p.r; break;
            case 5: portof(p.r); break;
            case 6: setsockopt(p.r, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one); break;
            case 7: recv(p.r, buf, sizeof buf, MSG_DONTWAIT); break;
            case 8: { struct pollfd pf = { p.r, POLLIN, 0 }; poll(&pf, 1, 0); break; }
            case 9: ioctl(p.r, FIONREAD, &fion); break;
            case 10: {
                // p.s must be bound for the receiver to connect to it.
                struct sockaddr_in sa = lo(0);
                bind(p.s, (struct sockaddr *)&sa, sizeof sa);
                struct sockaddr_in ts = lo(portof(p.s));
                connect(p.r, (struct sockaddr *)&ts, sizeof ts);
                break;
            }
            case 11: connect(p.s, (struct sockaddr *)&p.to, sizeof p.to); break;
            case 12:
            case 14: {
                struct rcvbuf b0, b1;
                send_from(other, p, 4, &b0, &b1);
                take(p.r);
                if (row == 14) {
                    struct sockaddr un; memset(&un, 0, sizeof un); un.sa_family = AF_UNSPEC;
                    connect(p.r, &un, sizeof un);
                }
                break;
            }
            case 13: {
                sendto(p.r, "x", 1, 0, (struct sockaddr *)&to_other, sizeof to_other);
                struct sockaddr un; memset(&un, 0, sizeof un); un.sa_family = AF_UNSPEC;
                connect(p.r, &un, sizeof un);
                break;
            }
            case 15: {
                connect(p.r, (struct sockaddr *)&to_other, sizeof to_other);
                send(p.r, "x", 1, 0);
                struct sockaddr un; memset(&un, 0, sizeof un); un.sa_family = AF_UNSPEC;
                connect(p.r, &un, sizeof un);
                break;
            }
            case 17: send(p.r, "x", 1, 0); break;
            case 18: write(p.r, "x", 1); break;
            case 19: sendto(p.r, payload, 9217, 0, (struct sockaddr *)&to_other, sizeof to_other); break;
            case 20: sendto(p.r, (void *)1, 5, 0, (struct sockaddr *)&to_other, sizeof to_other); break;
            case 21: sendto(p.r, "x", 1, 0, (struct sockaddr *)&to_other, 15); break;
            case 22: { struct sockaddr_in bad = to_other; bad.sin_family = 99; sendto(p.r, "x", 1, 0, (struct sockaddr *)&bad, sizeof bad); break; }
            case 23: { struct sockaddr_in any = lo(portof(other)); any.sin_addr.s_addr = htonl(INADDR_ANY); sendto(p.r, "x", 1, 0, (struct sockaddr *)&any, sizeof any); break; }
            case 24: { struct sockaddr_in zero = lo(0); connect(p.r, (struct sockaddr *)&zero, sizeof zero); break; }
            case 25: sendto(9999, "x", 1, 0, (struct sockaddr *)&to_other, sizeof to_other); break;
            case 26: {
                struct sockaddr_in sa = lo(0);
                bind(p.s, (struct sockaddr *)&sa, sizeof sa);
                struct sockaddr_in ts = lo(portof(p.s));
                connect(p.r, (struct sockaddr *)&ts, sizeof ts);
                send(p.r, "", 0, 0);
                struct sockaddr un; memset(&un, 0, sizeof un); un.sa_family = AF_UNSPEC;
                connect(p.r, &un, sizeof un);
                break;
            }
            case 27: recv(p.r, buf, 0, MSG_DONTWAIT); break;
            default: break;
            }
            int arrived = send_from(sender, p, 4, &before, &after);
            struct rcvbuf b2, b3;
            int arrived2 = send_from(sender, p, 4, &b2, &b3);
            printf("2 %s: first datagram %s cc +%d mbcnt +%d; the next %s cc +%d mbcnt +%d\n", names[row],
                   arrived ? "arrived," : "did not arrive;", (int)(after.cc - before.cc), (int)(after.mbcnt - before.mbcnt),
                   arrived2 ? "arrived," : "did not arrive;", (int)(b3.cc - b2.cc), (int)(b3.mbcnt - b2.mbcnt));
            close(other);
            done(p);
        }
    }

    // 3: random mixtures: whether each datagram arrived, against the rule
    // "admitted exactly when cc + bytes <= hiwat and mbcnt + bytes <= mbmax",
    // where bytes is what the datagram adds to cc. Each trial stops at its
    // tenth drop.
    if (strchr(only, '3')) {
        for (int trial = 0; trial < 8; trial++) {
            srand(2000 + trial);
            struct pair p = fresh();
            int sent = 0, arrived = 0, drops = 0, broken = 0, takes = 0;
            while (drops < 10 && sent < 20000) {
                int choice = rand() % 10;
                if (choice == 0 && arrived > takes) {
                    take(p.r);
                    takes++;
                    continue;
                }
                int size = choice < 3 ? rand() % 160 : choice < 5 ? 257 + rand() % 160 : choice < 6 ? rand() % 9217 : rand() % 2100;
                struct rcvbuf before, after;
                int got = send1(p, size, &before, &after);
                sent++;
                // The bytes it would add: measured as size + 32 for any but a
                // fresh receiver's first datagram, and 24 more with IP_PKTINFO.
                int bytes = got ? (int)(after.cc - before.cc) : size + 32 + (packet_information ? 24 : 0);
                if (got) arrived++;
                else drops++;
                int predicted = before.cc + (uint32_t)bytes <= before.hiwat && before.mbcnt + (uint32_t)bytes <= before.mbmax;
                if (predicted != got) {
                    broken++;
                    if (broken <= 5)
                        printf("3 trial %d: a datagram of %d (adding %d) %s at cc %u/%u mbcnt %u/%u, against the rule\n", trial, size, bytes,
                               got ? "arrived" : "was dropped", before.cc, before.hiwat, before.mbcnt, before.mbmax);
                }
            }
            struct rcvbuf end = rcvbuf_of(p.port);
            printf("3 trial %d: sent %d, arrived %d, dropped %d, taken %d; arrivals against the rule %d; ended at cc %u mbcnt %u\n",
                   trial, sent, arrived, drops, takes, broken, end.cc, end.mbcnt);
            done(p);
        }
        // The reviewer's case: five of 9216, then 1737 of 257, from an
        // unbound sender.
        struct pair p = fresh();
        struct rcvbuf before, after;
        int arrived = 0;
        for (int k = 0; k < 5; k++) arrived += send1(p, 9216, &before, &after);
        for (int k = 0; k < 1737; k++) arrived += send1(p, 257, &before, &after);
        struct rcvbuf end = rcvbuf_of(p.port);
        printf("3 five of 9216 then 1737 of 257: %d arrived; cc %u mbcnt %u\n", arrived, end.cc, end.mbcnt);
        done(p);
    }
    // 4: as section 1, from a sender that has sent a datagram before, and from
    // one bound to 127.0.0.1.
    if (strchr(only, '4')) {
        for (int which = 0; which < 2; which++) {
            long last[4] = { -1, -1, -1, -1 };
            int lastSize = -1;
            const char *name = which == 0 ? "sent before" : "bound to 127.0.0.1";
            for (int size = 0; size <= 9216; size++) {
                struct pair p = fresh();
                int setup = live(which == 0 ? SENT : BOUND, p);
                if (setup != 0) { fprintf(stderr, "%s: errno %d\n", name, setup); exit(1); }
                struct rcvbuf b0, b1, b2, b3;
                int one = send1(p, size, &b0, &b1);
                int two = send1(p, size, &b2, &b3);
                if (!one || !two) { fprintf(stderr, "size %d dropped\n", size); exit(1); }
                long now[4] = { (long)b1.cc - b0.cc - size, (long)b1.mbcnt - b0.mbcnt, (long)b3.cc - b2.cc - size, (long)b3.mbcnt - b2.mbcnt };
                if (memcmp(now, last, sizeof now) != 0) {
                    if (lastSize >= 0) printf("4 %s, sizes %d..%d: first datagram cc +size%+ld mbcnt +%ld; second cc +size%+ld mbcnt +%ld\n", name, lastSize, size - 1, last[0], last[1], last[2], last[3]);
                    memcpy(last, now, sizeof now);
                    lastSize = size;
                }
                done(p);
            }
            printf("4 %s, sizes %d..9216: first datagram cc +size%+ld mbcnt +%ld; second cc +size%+ld mbcnt +%ld\n", name, lastSize, last[0], last[1], last[2], last[3]);
        }
    }

    // 5: what the sender did before it sent, and the charges of the two datagrams
    // of 300 bytes it then sent.
    if (strchr(only, '5')) {
        for (int h = 0; h < HISTORIES; h++) {
            struct pair p = fresh();
            int error = live((enum history)h, p);
            struct rcvbuf b0, b1, b2, b3;
            int one = send1(p, 300, &b0, &b1);
            int two = send1(p, 300, &b2, &b3);
            if (!one || !two) { fprintf(stderr, "history %d dropped\n", h); exit(1); }
            printf("5 %s, errno %d: first datagram cc +%u mbcnt +%u; second cc +%u mbcnt +%u\n", histories[h], error, b1.cc - b0.cc, b1.mbcnt - b0.mbcnt, b3.cc - b2.cc, b3.mbcnt - b2.mbcnt);
            done(p);
        }
    }
    // 6: a send to 255.255.255.255, which the host's routes decide: from any
    // interface, and from a socket held to the loopback one, which has no route to
    // it. Then, no longer held, the mbufs charged for a datagram of 300 bytes.
    if (strchr(only, '6')) {
        for (int bound = 0; bound < 2; bound++)
            for (int held = 0; held < 2; held++) {
                struct pair p = fresh();
                struct sockaddr_in any = lo(0);
                any.sin_addr.s_addr = 0;
                if (bound) must(try_bind(p.s, any), "bind");
                int interface = held ? (int)if_nametoindex("lo0") : 0;
                if (held) must(setsockopt(p.s, IPPROTO_IP, IP_BOUND_IF, &interface, sizeof interface), "IP_BOUND_IF");
                struct sockaddr_in broadcast = lo(p.port);
                broadcast.sin_addr.s_addr = 0xffffffff;
                int answer = try_send(p.s, 1, broadcast);
                int error = answer < 0 ? errno : 0;
                interface = 0;
                if (held) must(setsockopt(p.s, IPPROTO_IP, IP_BOUND_IF, &interface, sizeof interface), "IP_BOUND_IF");
                struct rcvbuf before, after;
                int got = send1(p, 300, &before, &after);
                if (!got) { fprintf(stderr, "the datagram was dropped\n"); exit(1); }
                printf("6 255.255.255.255 from %s, %s: errno %d; then mbcnt +%u\n", bound ? "0.0.0.0" : "an unbound socket", held ? "held to lo0" : "on any interface", error, after.mbcnt - before.mbcnt);
                done(p);
            }
    }
    return 0;
}
