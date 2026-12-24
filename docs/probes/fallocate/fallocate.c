// Measures giving a file storage ahead of its bytes: Linux's
// fallocate(FALLOC_FL_KEEP_SIZE), and Darwin's fcntl(F_PREALLOCATE) of
// F_ALLOCATEALL from F_PEOFPOSMODE.
//
// Sections:
//   K  each kind of descriptor, for lengths 4096, 0, -1 and INT64_MAX from
//      offset 0. Columns: the descriptor, and each answer: 0 or the errno's name.
//      INT64_MAX is asked only of what is no regular file.
//   A  an empty file. Columns: the length asked for, the answer, st_size, st_blocks,
//      which of the access (a), modification (m) and status-change (c) times
//      moved, and st_blocks again after fsync.
//   B  as A, for a file which already has storage. Columns: how many bytes it was
//      allocated, or if negative the bytes it holds; and then as A.
//   H  a history of calls on one file. Columns: the history, and st_size and
//      st_blocks after each call. The calls: fN allocates N bytes; wN writes N
//      bytes at the descriptor's offset; tN is ftruncate to N; o opens the file
//      again with O_TRUNC.
//   J  Linux: an offset of -1. Columns: the descriptor, and the answers for
//      lengths 4096 and 0.
//   L  Darwin: clonefile(2) of a file, whose st_size and st_blocks are given
//      before it, and then those of the file and of its clone. Columns: the
//      bytes it holds, the bytes it was allocated, those, and whether the
//      file's modification or status-change time moved.
//   M  a file of ten bytes with each mode, in the caller's group. Its mode
//      before, the answer, and its mode after.
//   G  fcntl(F_GETFL) of a descriptor either side of the call through it.
//   N  Linux: a file's mode, the answer, and the inotify events the call raises
//      on the file, in hexadecimal.
//
//   cc -Wall -O0 -o fallocate fallocate.c
//   ./fallocate "$(mktemp -d /private/tmp/fallocate.XXXXXX)"
//
// and, on Linux, run-linux.sh. It makes files in the directory it is given.
//
// Measured 2026-12-24 on Darwin 27.3 arm64 (uid 501, APFS) and Linux 6.18.5
// aarch64 (uid 1000, tmpfs, glibc 2.41); the outputs are beside this file, and
// WoofWare.PosixKernel.Test/TestFAllocate.fs replays them.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <unistd.h>
#ifdef __APPLE__
#include <sys/clonefile.h>
#include <sys/event.h>
#define ATIM st_atimespec
#define MTIM st_mtimespec
#define CTIM st_ctimespec
#else
#include <linux/falloc.h>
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

static const char *named(int error) {
    static char other[32];
    switch (error) {
    case 0: return "0";
    case EBADF: return "EBADF";
    case EINVAL: return "EINVAL";
    case ESPIPE: return "ESPIPE";
    case EISDIR: return "EISDIR";
    case ENODEV: return "ENODEV";
    case EFBIG: return "EFBIG";
    case ENOSPC: return "ENOSPC";
    case EOPNOTSUPP: return "EOPNOTSUPP";
    case ENOTTY: return "ENOTTY";
#ifdef __APPLE__
    case ENOTSUP: return "ENOTSUP";
#endif
    default: snprintf(other, sizeof other, "errno%d", error); return other;
    }
}

static int allocate(int fd, long long length) {
#ifdef __APPLE__
    fstore_t store;
    memset(&store, 0, sizeof store);
    store.fst_flags = F_ALLOCATEALL;
    store.fst_posmode = F_PEOFPOSMODE;
    store.fst_offset = 0;
    store.fst_length = length;
    return fcntl(fd, F_PREALLOCATE, &store) == -1 ? errno : 0;
#else
    return fallocate(fd, FALLOC_FL_KEEP_SIZE, 0, length) == -1 ? errno : 0;
#endif
}

static void row(const char *name, int fd, int regular) {
    static const long long lengths[] = {4096, 0, -1, INT64_MAX};
    printf("K %s", name);
    for (int i = 0; i < (regular ? 3 : 4); i++) printf(" %s", named(allocate(fd, lengths[i])));
    printf("\n");
}

static int opened(const char *path, int flags) {
    int fd = open(path, flags, 0644);
    if (fd < 0) die(path);
    return fd;
}

static struct stat status(int fd) {
    struct stat st;
    if (fstat(fd, &st) != 0) die("fstat");
    return st;
}

static int differs(struct timespec a, struct timespec b) {
    return a.tv_sec != b.tv_sec || a.tv_nsec != b.tv_nsec;
}

static void sized(const char *section, int first, long long length) {
    int fd = opened("sized", O_RDWR | O_CREAT | O_TRUNC);
    static char bytes[10000];
    if (first < 0 && write(fd, bytes, (size_t)-first) != -first) die("write");
    if (first > 0 && allocate(fd, first) != 0) die("allocate");
    struct stat before = status(fd);
    usleep(30000);
    int error = allocate(fd, length);
    struct stat after = status(fd);
    if (fsync(fd) != 0) die("fsync");
    struct stat synced = status(fd);
    if (first != 0) printf("%s %d %lld", section, first, length);
    else printf("%s %lld", section, length);
    printf(" %s %lld %lld ", named(error), (long long)after.st_size, (long long)after.st_blocks);
    if (differs(before.ATIM, after.ATIM)) printf("a");
    if (differs(before.MTIM, after.MTIM)) printf("m");
    if (differs(before.CTIM, after.CTIM)) printf("c");
    printf("- %lld\n", (long long)synced.st_blocks);
    close(fd);
    unlink("sized");
}

static void history(const char *calls) {
    static char bytes[1 << 17];
    char text[128];
    snprintf(text, sizeof text, "%s", calls);
    int fd = opened("history", O_RDWR | O_CREAT | O_TRUNC);
    printf("H %s", calls);
    for (char *call = strtok(text, ","); call != NULL; call = strtok(NULL, ",")) {
        long long n = atoll(call + 1);
        switch (*call) {
        case 'f': {
            int error = allocate(fd, n);
            if (error != 0) printf(" %s", named(error));
            break;
        }
        case 'w':
            memset(bytes, 'x', sizeof bytes);
            if (write(fd, bytes, (size_t)n) != n) die("write");
            break;
        case 't':
            if (ftruncate(fd, n) != 0) die("ftruncate");
            break;
        case 'o': close(opened("history", O_RDWR | O_TRUNC)); break;
        default: die("history");
        }
        struct stat st = status(fd);
        printf(" %lld/%lld", (long long)st.st_size, (long long)st.st_blocks);
    }
    printf("\n");
    close(fd);
    unlink("history");
}

int main(int argc, char **argv) {
    if (argc != 2 || chdir(argv[1]) != 0) die("usage: fallocate DIRECTORY");
    struct utsname u;
    if (uname(&u) != 0) die("uname");
    printf("# fallocate.c: %s %s %s\n", u.sysname, u.release, u.machine);

    int fd = opened("file", O_RDWR | O_CREAT);
    if (write(fd, "0123456789", 10) != 10) die("write");
    row("file-rdwr", fd, 1);
    row("file-rdonly", opened("file", O_RDONLY), 1);
    row("file-wronly", opened("file", O_WRONLY), 1);
    int gone = opened("gone", O_RDWR | O_CREAT);
    if (unlink("gone") != 0) die("unlink");
    row("file-unlinked", gone, 1);
    row("directory", opened(".", O_RDONLY), 0);
    row("dev-null-rdonly", opened("/dev/null", O_RDONLY), 0);
    row("dev-null-wronly", opened("/dev/null", O_WRONLY), 0);
    row("dev-null-rdwr", opened("/dev/null", O_RDWR), 0);
    row("dev-urandom-rdonly", opened("/dev/urandom", O_RDONLY), 0);
    int p[2];
    if (pipe(p) != 0) die("pipe");
    row("pipe-read", p[0], 0);
    row("pipe-write", p[1], 0);
    row("tcp", socket(AF_INET, SOCK_STREAM, 0), 0);
    row("udp", socket(AF_INET, SOCK_DGRAM, 0), 0);
#ifdef __APPLE__
    row("kqueue", kqueue(), 0);
#else
    row("epoll", epoll_create1(0), 0);
    row("inotify", inotify_init1(0), 0);
#endif
    row("closed", 900, 0);
    row("minus-one", -1, 0);

    static const long long lengths[] = {1, 4095, 4096, 4097, 8192, 65536, 1000000, 16777216};
    for (unsigned i = 0; i < sizeof lengths / sizeof lengths[0]; i++) sized("A", 0, lengths[i]);
    // Past what any machine these run on has room for.
    sized("A", 0, 1LL << 50);
    sized("A", 0, INT64_MAX - 4096);
    sized("A", 0, INT64_MAX);
    sized("A", 0, 0);
    sized("A", 0, -1);
    sized("B", 10000, 10000);
    sized("B", 10000, 1);
    sized("B", -5000, 1);
    sized("B", -5000, 0);
    sized("B", -5000, 10000);

    static const char *const histories[] = {
        "f10000,w1,w5000,w20000", "f10000,t0",   "f10000,t1",     "f10000,t10000",   "f10000,t20000,t5000",
        "f10000,o0",              "w5000,f100",  "w5000,f5000",   "w5000,f20000",    "w5000,f20000,t5000",
        "w5000,f20000,t6000",     "t20000,f100", "t20000,f20000", "f10000,f5000",    "f5000,f10000",
        "w5000,t0,f100",          "f10000,w1,t0", "f10000,w1,t1",
        "f10000,t20000,t0",       "f10000,w1,o0", "f10000,w20000,t0",
        "f10000,t0,w1,t0",        "f40000,w1,t9000,w20000",
    };
    for (unsigned i = 0; i < sizeof histories / sizeof histories[0]; i++) history(histories[i]);

#ifdef __APPLE__
    static const int held[] = {0, 1, 5000, 20000};
    for (unsigned i = 0; i < sizeof held / sizeof held[0]; i++) {
        for (int given = 0; given < 2; given++) {
            static char bytes[20000];
            int source = opened("source", O_RDWR | O_CREAT | O_TRUNC);
            ssize_t wrote = write(source, bytes, (size_t)held[i]);
            if (wrote != held[i]) die("write");
            if (given && allocate(source, 10000) != 0) die("allocate");
            struct stat before = status(source);
            if (clonefile("source", "clone", 0) != 0) die("clonefile");
            struct stat after = status(source);
            int clone = opened("clone", O_RDONLY);
            struct stat cloned = status(clone);
            int moved = differs(before.CTIM, after.CTIM);
            if (differs(before.MTIM, after.MTIM)) moved = 1;
            printf("L %d %d %lld/%lld %lld/%lld %lld/%lld %d\n", held[i], given ? 10000 : 0,
                   (long long)before.st_size, (long long)before.st_blocks, (long long)after.st_size,
                   (long long)after.st_blocks, (long long)cloned.st_size, (long long)cloned.st_blocks,
                   moved);
            close(source);
            close(clone);
            unlink("source");
            unlink("clone");
        }
    }
#else
    static const struct {
        const char *name;
        int flags;
    } ways[] = {{"file-rdwr", O_RDWR}, {"file-rdonly", O_RDONLY}, {"closed", -1}};
    for (unsigned i = 0; i < sizeof ways / sizeof ways[0]; i++) {
        int subject = ways[i].flags < 0 ? 900 : opened("file", ways[i].flags);
        int four = fallocate(subject, FALLOC_FL_KEEP_SIZE, -1, 4096) == -1 ? errno : 0;
        int none = fallocate(subject, FALLOC_FL_KEEP_SIZE, -1, 0) == -1 ? errno : 0;
        printf("J %s", ways[i].name);
        printf(" %s", named(four));
        printf(" %s\n", named(none));
    }
#endif

    // The group is made one the caller is in, so that Darwin keeps its bit.
    static const unsigned bits[] = {06755, 06745, 04644, 02755, 0644};
    for (unsigned i = 0; i < sizeof bits / sizeof bits[0]; i++) {
        int modes = opened("modes", O_RDWR | O_CREAT | O_TRUNC);
        if (write(modes, "0123456789", 10) != 10 || fchown(modes, (uid_t)-1, getegid()) != 0) die("modes");
        if (fchmod(modes, (mode_t)bits[i]) != 0) die("fchmod");
        unsigned before = (unsigned)(status(modes).st_mode & 07777);
        int error = allocate(modes, 20000);
        unsigned after = (unsigned)(status(modes).st_mode & 07777);
        printf("M %o %s %o\n", before, named(error), after);
        close(modes);
        unlink("modes");
    }

    int flags = opened("flags", O_RDWR | O_CREAT);
    int first = fcntl(flags, F_GETFL);
    int error = allocate(flags, 20000);
    int second = fcntl(flags, F_GETFL);
    printf("G %s %x %x\n", named(error), first, second);

#ifndef __APPLE__
    for (int marked = 0; marked < 2; marked++) {
        int modes = opened("watched", O_RDWR | O_CREAT);
        if (marked && fchmod(modes, 04755) != 0) die("fchmod");
        int watch = inotify_init1(IN_NONBLOCK);
        if (inotify_add_watch(watch, "watched", IN_ALL_EVENTS) < 0) die("inotify_add_watch");
        printf("N %o %s", marked ? 04755 : 0644, named(allocate(modes, 30000)));
        char events[4096];
        ssize_t n = read(watch, events, sizeof events);
        for (ssize_t at = 0; at < n;) {
            struct inotify_event *event = (struct inotify_event *)(events + at);
            printf(" %x", event->mask);
            at += (ssize_t)(sizeof *event + event->len);
        }
        printf("\n");
        close(watch);
    }
#endif
    return 0;
}
