// Prints facts of the C library's headers which describe the kernel's own
// encodings: the parts of a `dev_t`, `struct sockaddr_un`, the room a control
// message takes, and the unit `times(2)` counts in.
//
// Sections:
//   U  struct sockaddr_un: its size, the offset of sun_path, and the size of
//      sun_path.
//   C  a control message: sizeof(struct cmsghdr), and CMSG_SPACE of 0 to 24
//      bytes of data.
//   P  the packet information a receive may ask for: the size of each struct,
//      and CMSG_SPACE of it.
//   K  sysconf(_SC_CLK_TCK).
//   M  makedev. Columns: the major, the minor, and the dev_t in hexadecimal.
//   D  major and minor. Columns: a dev_t given as 64 bits in hexadecimal and
//      narrowed to a dev_t, and its two parts.
//
//   cc -Wall -O0 -o layouts layouts.c && ./layouts
//
// and, on Linux, in a container:
//
//   container run --rm -v "$PWD/docs/probes/layouts":/p gcc:14 sh -c \
//     'gcc -Wall -O0 -o /tmp/s /p/layouts.c && /tmp/s > /p/linux.txt'
//
// Measured 2026-12-24 on Darwin 27.3 arm64 and Linux 6.18.5 aarch64 (glibc
// 2.41); the outputs are beside this file, and
// WoofWare.PosixKernel.Test/TestLayouts.fs replays them.
#define _GNU_SOURCE
#define __APPLE_USE_RFC_3542
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/utsname.h>
#include <unistd.h>
#ifndef __APPLE__
#include <sys/sysmacros.h>
#endif

static uint64_t state = 0x9E3779B97F4A7C15ULL;
static uint64_t next(void) {
    state ^= state << 13;
    state ^= state >> 7;
    state ^= state << 17;
    return state;
}

// A number of a random width.
static uint64_t number(void) {
    unsigned shift = (unsigned)(next() % 64);
    return next() >> shift;
}

static void make(uint32_t major_, uint32_t minor_) {
    dev_t dev = makedev(major_, minor_);
    printf("M %u %u %llx\n", major_, minor_, (unsigned long long)dev);
}

static void parts(uint64_t given) {
    dev_t dev = (dev_t)given;
    printf("D %llx %u %u\n", (unsigned long long)given, (uint32_t)major(dev), (uint32_t)minor(dev));
}

int main(void) {
    struct utsname u;
    if (uname(&u) != 0) { perror("uname"); return 2; }
    printf("# layouts.c: %s %s %s\n", u.sysname, u.release, u.machine);

    printf("U %zu %zu %zu\n", sizeof(struct sockaddr_un), offsetof(struct sockaddr_un, sun_path),
           sizeof(((struct sockaddr_un *)0)->sun_path));

    printf("C %zu", sizeof(struct cmsghdr));
    for (size_t n = 0; n <= 24; n++) printf(" %zu", (size_t)CMSG_SPACE(n));
    printf("\n");

    printf("P in_pktinfo %zu %zu\n", sizeof(struct in_pktinfo), (size_t)CMSG_SPACE(sizeof(struct in_pktinfo)));
    printf("P in6_pktinfo %zu %zu\n", sizeof(struct in6_pktinfo), (size_t)CMSG_SPACE(sizeof(struct in6_pktinfo)));

    printf("K %ld\n", sysconf(_SC_CLK_TCK));

    static const uint32_t edges[] = {0, 1, 5, 254, 255, 256, 257, 4095, 4096, 65535, 1048575, 1048576,
                                     16777215, 16777216, 2147483647, 2147483648u, 4294967295u};
    const int count = sizeof edges / sizeof edges[0];
    for (int i = 0; i < count; i++)
        for (int j = 0; j < count; j++) make(edges[i], edges[j]);
    for (int i = 0; i < 100; i++) {
        uint32_t major_ = (uint32_t)number();
        uint32_t minor_ = (uint32_t)number();
        make(major_, minor_);
    }

    for (int bit = 0; bit < 64; bit++) {
        parts(1ULL << bit);
        parts((1ULL << bit) - 1);
    }
    parts(~0ULL);
    for (int i = 0; i < 200; i++) parts(number());
    return 0;
}
