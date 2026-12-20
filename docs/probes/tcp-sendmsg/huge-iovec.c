// Why tcp-sendmsg.c's T1 rows with one `huge` iovec answer EFAULT on Linux:
// the range a single iovec is screened on is its length cut to one call's
// worth (MAX_RW_COUNT, 0x7ffff000), from the iovec's own address. tcp-sendmsg.c
// mallocs its 64 MiB payload, which Linux places near the top of the address
// space, and from there the cut range runs past it. From a static payload low
// in the address space the same call sends what fits, or answers EPIPE once
// the sender has shut its sending side, as send(2) of the cut count does.
// Darwin answers EINVAL for a length past INT_MAX, ahead of EPIPE, and
// otherwise sends what fits wherever the payload lies.
// TestTcpSendMsgProbe replays every row in the model but Linux's EFAULTs,
// which it requires exactly where the cut range from the payload's printed
// address passes the top of a 48-bit address space.
//
// Each row is a sendmsg of one iovec of `len` bytes from 10 bytes into the
// payload, on a fresh connection over 127.0.0.1 whose peer reads nothing:
// blocking under a 300 ms SO_SNDTIMEO, with MSG_DONTWAIT, or through an
// O_NONBLOCK description; `shut=1` after shutdown(SHUT_WR). Seen: its
// answer, and whether it slept (returned 100 ms or more after it was made).
//
// Build and run (Linux):
//   container run --rm -v "$PWD":/probe gcc:14 sh -c
//     'uname -srm && gcc -Wall -o /tmp/p /probe/huge-iovec.c &&
//      echo "# static payload" && /tmp/p && echo "# heap payload" && HEAP=1 /tmp/p'
// Build and run (macOS):
//   cc -Wall -o /tmp/p huge-iovec.c && { uname -srm; echo "# static payload";
//     /tmp/p; echo "# heap payload"; HEAP=1 /tmp/p; }

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

#define PAYLOAD (64 * 1024 * 1024)
static unsigned char static_payload[PAYLOAD];
static unsigned char *payload;

static void pair(int *s, int *p) {
    int l = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    bind(l, (struct sockaddr *)&a, sizeof a);
    socklen_t n = sizeof a;
    getsockname(l, (struct sockaddr *)&a, &n);
    listen(l, 1);
    *s = socket(AF_INET, SOCK_STREAM, 0);
    connect(*s, (struct sockaddr *)&a, sizeof a);
    *p = accept(l, 0, 0);
    close(l);
}

static double now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000.0 + t.tv_nsec / 1e6;
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    payload = getenv("HEAP") ? malloc(PAYLOAD) : static_payload;
    printf("payload at %p\n", (void *)payload);
    size_t lens[] = { 0x1000000UL, 0x4000000UL - 10, 0x4000000UL, 0x7ffff000UL, 0x7fffffffUL, 0x80000000UL, SIZE_MAX >> 1 };
    for (int shut = 0; shut <= 1; shut++)
    for (int mode = 0; mode < 3; mode++)
    for (size_t i = 0; i < sizeof lens / sizeof lens[0]; i++) {
        int s, p;
        pair(&s, &p);
        if (shut) shutdown(s, SHUT_WR);
        struct timeval tv = { .tv_sec = 0, .tv_usec = 300000 };
        setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
        int flags = 0;
        if (mode == 1) flags = MSG_DONTWAIT;
        if (mode == 2) {
            int fileFlags = fcntl(s, F_GETFL);
            fcntl(s, F_SETFL, fileFlags | O_NONBLOCK);
        }
        struct iovec iov[1] = { { payload + 10, lens[i] } };
        struct msghdr m = { .msg_iov = iov, .msg_iovlen = 1 };
        errno = 0;
        double start = now_ms();
        ssize_t r = sendmsg(s, &m, flags);
        int e = errno;
        double took = now_ms() - start;
        size_t lens1 = lens[i];
        char *r1 = r < 0 ? strerror(e) : "";
        printf("shut=%d mode=%s len=%#zx: sendmsg=%zd %s slept=%s\n", shut, mode == 0 ? "blocking" : mode == 1 ? "dontwait" : "nonblock", lens1, r, r1, took >= 100 ? "yes" : "no");
        close(s);
        close(p);
    }
    return 0;
}
