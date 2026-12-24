// Measures fsync(2), and Darwin's fcntl(F_FULLFSYNC), on every kind of
// descriptor, and whether either changes what fstat(2) says of a file.
//
// Sections:
//   F  Columns: the descriptor, and the answer of each call: 0, or the errno's
//      name.
//   T  a file written and then given fsync. Columns: the call, its answer, and
//      which of the access (a), modification (m) and status-change (c) times,
//      the size (s) and the descriptor's offset (o) differ afterwards.
//   S  sync(2), which returns nothing: errno, set to 55 before, afterwards.
//
//   cc -Wall -O0 -o fsync fsync.c
//   ./fsync "$(mktemp -d /private/tmp/fsync.XXXXXX)"
//
// and, on Linux, run-linux.sh. It makes files in the directory it is given.
//
// Measured 2026-12-24 on Darwin 27.3 arm64 (uid 501, APFS) and Linux 6.18.5
// aarch64 (uid 1000, tmpfs, glibc 2.41); the outputs are beside this file, and
// WoofWare.PosixKernel.Test/TestFSync.fs replays them.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <unistd.h>
#ifdef __APPLE__
#include <sys/event.h>
#define ATIM st_atimespec
#define MTIM st_mtimespec
#define CTIM st_ctimespec
#else
#include <sys/epoll.h>
#include <sys/inotify.h>
#define ATIM st_atim
#define MTIM st_mtim
#define CTIM st_ctim
#endif

static void die(const char *what) {
    perror(what);
    exit(2);
}

static const char *answer(int result) {
    static char other[32];
    if (result >= 0) {
        snprintf(other, sizeof other, "%d", result);
        return other;
    }
    switch (errno) {
    case EBADF: return "EBADF";
    case EINVAL: return "EINVAL";
    case ENOTSUP: return "ENOTSUP";
    case ENOTTY: return "ENOTTY";
    case EROFS: return "EROFS";
    default: snprintf(other, sizeof other, "errno%d", errno); return other;
    }
}

static void row(const char *name, int fd) {
    printf("F %s", name);
    printf(" %s", answer(fsync(fd)));
#ifdef __APPLE__
    printf(" %s", answer(fcntl(fd, F_FULLFSYNC)));
#endif
    printf("\n");
}

static int opened(const char *path, int flags) {
    int fd = open(path, flags, 0644);
    if (fd < 0) die(path);
    return fd;
}

static int differs(struct timespec a, struct timespec b) {
    return a.tv_sec != b.tv_sec || a.tv_nsec != b.tv_nsec;
}

static void effect(const char *name, int full) {
    int fd = opened("effect", O_RDWR | O_CREAT | O_TRUNC);
    char bytes[5000];
    memset(bytes, 'x', sizeof bytes);
    if (write(fd, bytes, sizeof bytes) != sizeof bytes) die("write");
    struct stat before, after;
    if (fstat(fd, &before) != 0) die("fstat");
    usleep(50000);
#ifdef __APPLE__
    int result = full ? fcntl(fd, F_FULLFSYNC) : fsync(fd);
#else
    (void)full;
    int result = fsync(fd);
#endif
    const char *said = answer(result);
    printf("T %s %s ", name, said);
    if (fstat(fd, &after) != 0) die("fstat");
    if (differs(before.ATIM, after.ATIM)) printf("a");
    if (differs(before.MTIM, after.MTIM)) printf("m");
    if (differs(before.CTIM, after.CTIM)) printf("c");
    if (before.st_size != after.st_size) printf("s");
    if (lseek(fd, 0, SEEK_CUR) != (off_t)sizeof bytes) printf("o");
    printf("-\n");
    close(fd);
}

int main(int argc, char **argv) {
    if (argc != 2 || chdir(argv[1]) != 0) die("usage: fsync DIRECTORY");
    struct utsname u;
    if (uname(&u) != 0) die("uname");
    printf("# fsync.c: %s %s %s\n", u.sysname, u.release, u.machine);

#ifdef __APPLE__
    printf("# F_FULLFSYNC %d\n", F_FULLFSYNC);
#endif

    int fd = opened("file", O_RDWR | O_CREAT);
    if (write(fd, "0123456789", 10) != 10) die("write");
    row("file-rdwr", fd);
    row("file-rdonly", opened("file", O_RDONLY));
    row("file-wronly", opened("file", O_WRONLY));
    int gone = opened("gone", O_RDWR | O_CREAT);
    if (write(gone, "x", 1) != 1 || unlink("gone") != 0) die("gone");
    row("file-unlinked", gone);
    row("directory", opened(".", O_RDONLY));
    row("root", opened("/", O_RDONLY));
    row("dev", opened("/dev", O_RDONLY));
    row("dev-null-rdonly", opened("/dev/null", O_RDONLY));
    row("dev-null-wronly", opened("/dev/null", O_WRONLY));
    row("dev-null-rdwr", opened("/dev/null", O_RDWR));
    row("dev-zero-rdonly", opened("/dev/zero", O_RDONLY));
    row("dev-random-rdonly", opened("/dev/random", O_RDONLY));
    row("dev-urandom-rdonly", opened("/dev/urandom", O_RDONLY));
    int p[2];
    if (pipe(p) != 0) die("pipe");
    row("pipe-read", p[0]);
    row("pipe-write", p[1]);
    if (mkfifo("fifo", 0600) != 0) die("mkfifo");
    row("fifo", opened("fifo", O_RDWR));
    row("tcp", socket(AF_INET, SOCK_STREAM, 0));
    int udp = socket(AF_INET, SOCK_DGRAM, 0);
    row("udp", udp);
    int listening = socket(AF_INET, SOCK_STREAM, 0);
    if (listen(listening, 1) != 0) die("listen");
    row("tcp-listening", listening);
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0) die("socketpair");
    row("unix-connected", pair[0]);
#ifdef __APPLE__
    row("kqueue", kqueue());
#else
    row("epoll", epoll_create1(0));
    row("inotify", inotify_init1(0));
#endif
    row("closed", 900);
    row("minus-one", -1);

    effect("fsync", 0);
#ifdef __APPLE__
    effect("F_FULLFSYNC", 1);
#endif

    errno = 55;
    sync();
    printf("S %d\n", errno);
    return 0;
}
