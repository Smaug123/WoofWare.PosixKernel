// Measures preadv(2) and pwritev(2): what each checks and in which order, what
// it moves, and what a fault part way through its iovecs leaves.
//
// Sections:
//   P  preadv(fd, iovecs, count, offset) for each descriptor (rows' second
//      column), each iovec array (third) and each offset of OFFSETS (one
//      answer each, in order): a count, or the errno's name.
//   W  the same for pwritev. A regular file is rewritten to its ten bytes
//      before each call, and an answer is followed by "/" and the file's length
//      if the length changed.
//   T  what a call moved, for calls through an O_RDWR descriptor of a file of
//      the ten bytes 0123456789 whose times were set to 1000 s (access) and
//      2000 s (modification): the answer, the file's bytes, the iovecs' bytes
//      (each buffer starts as letters), whether the access (a), modification
//      (m) and status-change (c) times moved, and the descriptor's offset, which
//      was 7.
//   N  counts too large for one call, at an offset, on /dev/null, which reads
//      no buffer: each iovec names a mapped page however long it says it is,
//      low enough in the address space that the whole length is below its end.
//   F  pwritev of one iovec, a null pointer of length INT_MAX, at offset 0 of
//      the ten-byte file: the answer and the file's length after.
//
// The iovec arrays, each iovec "base:length", with ok a mapped buffer, null a
// null pointer, prot a page of PROT_NONE and high the address -1:
//   see `shapes`.
//
//   cc -Wall -O0 -o preadv-pwritev preadv-pwritev.c
//   ./preadv-pwritev "$(mktemp -d /private/tmp/preadv-pwritev.XXXXXX)"
//
// and, on Linux, run-linux.sh. It replaces files in the directory it is given, so it refuses
// one that is not empty.
//
// Measured 2026-12-23 on Darwin 27.3 arm64 (uid 501, APFS) and Linux 6.18.5
// aarch64 (uid 1000, tmpfs, glibc 2.41); the outputs are beside this file, and
// WoofWare.PosixKernel.Test/TestVectoredFiles.fs replays them.
//
// What it says: each call is one pread or pwrite of the iovecs' total length,
// but for the order of what comes before. Linux settles the offset and the
// descriptor, then the iovec count (0 to 1024), then copies the array, then
// screens the iovecs, whose total it cuts to one call's worth; a total of 0 is
// 0, even of a directory. Darwin settles the count (1 to 1024) and copies the
// array before it looks at the descriptor, and refuses a total above INT_MAX;
// its pwritev alone looks at the offset before the array. A fault after some
// bytes have moved answers those bytes' count on Linux, and EFAULT on Darwin
// with the bytes moved all the same.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/utsname.h>
#include <unistd.h>
#ifdef __APPLE__
#include <sys/event.h>
#else
#include <sys/epoll.h>
#include <sys/inotify.h>
#endif

static void die(const char *what) {
    perror(what);
    exit(2);
}

static const char *en(int e) {
    switch (e) {
    case EBADF: return "EBADF";
    case EFAULT: return "EFAULT";
    case EINVAL: return "EINVAL";
    case ESPIPE: return "ESPIPE";
    case EISDIR: return "EISDIR";
    case EFBIG: return "EFBIG";
    case EOVERFLOW: return "EOVERFLOW";
    case EMSGSIZE: return "EMSGSIZE";
    case ENXIO: return "ENXIO";
    case ENOMEM: return "ENOMEM";
    case EPERM: return "EPERM";
    case ENODEV: return "ENODEV";
    default: {
        static char buf[32];
        snprintf(buf, sizeof buf, "errno%d", e);
        return buf;
    }
    }
}

static const char TEN[] = "0123456789";
#define MANY 1100

static char *buffers;
static char *protnone;
static char *low;
static struct iovec array[MANY];

static void *ok(int i) { return buffers + 16 * i; }
#define HIGH ((void *)-1)

struct shape {
    const char *name;
    int count;
    struct iovec *vectors;
    int length;
    struct iovec given[4];
};

// `vectors` null means `given`; the rest are filled in by `prepare`.
static struct shape shapes[] = {
    {"none", 0, NULL, 0, {{0}}},
    {"none-null-array", 0, NULL, -1, {{0}}},
    {"count-minus-one", -1, NULL, 0, {{0}}},
    {"count-1024", 1024, NULL, 1024, {{0}}},
    {"count-1025", 1025, NULL, 1025, {{0}}},
    {"null-array", 1, NULL, -1, {{0}}},
    {"prot-array", 1, NULL, -2, {{0}}},
    {"high-array", 1, NULL, -3, {{0}}},
    {"ok:4", 1, NULL, 0, {{0}}},
    {"ok:3,ok:4", 2, NULL, 0, {{0}}},
    {"null:0,ok:3,ok:0,ok:4", 4, NULL, 0, {{0}}},
    {"null:0", 1, NULL, 0, {{0}}},
    {"ok:0,ok:0", 2, NULL, 0, {{0}}},
    {"high:0", 1, NULL, 0, {{0}}},
    {"ok:0,high:0", 2, NULL, 0, {{0}}},
    {"null:4", 1, NULL, 0, {{0}}},
    {"ok:3,null:4", 2, NULL, 0, {{0}}},
    {"null:3,ok:4", 2, NULL, 0, {{0}}},
    {"prot:4", 1, NULL, 0, {{0}}},
    {"ok:3,prot:4", 2, NULL, 0, {{0}}},
    {"high:4", 1, NULL, 0, {{0}}},
    {"ok:3,high:4", 2, NULL, 0, {{0}}},
    {"high:3,ok:4", 2, NULL, 0, {{0}}},
    {"ok:3,high:0", 2, NULL, 0, {{0}}},
    {"ok:2^63", 1, NULL, 0, {{0}}},
    {"ok:3,ok:2^63", 2, NULL, 0, {{0}}},
    {"high:4,ok:2^63", 2, NULL, 0, {{0}}},
    {"ok:2^63-1,ok:2^63-1", 2, NULL, 0, {{0}}},
};
#define SHAPES ((int)(sizeof shapes / sizeof shapes[0]))

static void *base_of(const char *text, int index) {
    if (strncmp(text, "ok", 2) == 0) return ok(index);
    if (strncmp(text, "null", 4) == 0) return NULL;
    if (strncmp(text, "prot", 4) == 0) return protnone;
    if (strncmp(text, "high", 4) == 0) return HIGH;
    die("base");
    return NULL;
}

static size_t length_of(const char *text) {
    if (strcmp(text, "2^63") == 0) return (size_t)1 << 63;
    if (strcmp(text, "2^63-1") == 0) return ((size_t)1 << 63) - 1;
    return (size_t)strtoul(text, NULL, 10);
}

static void prepare(void) {
    for (int i = 0; i < MANY; i++) {
        array[i].iov_base = buffers + 4096 + i;
        array[i].iov_len = 1;
    }
    for (int s = 0; s < SHAPES; s++) {
        struct shape *shape = &shapes[s];
        if (shape->length == -1) {
            shape->vectors = NULL;
            continue;
        }
        if (shape->length == -2) {
            shape->vectors = (struct iovec *)protnone;
            continue;
        }
        if (shape->length == -3) {
            shape->vectors = (struct iovec *)(uintptr_t)-64;
            continue;
        }
        if (shape->length > 0) {
            shape->vectors = array;
            continue;
        }
        shape->vectors = shape->given;
        if (shape->count <= 0) continue;
        char text[64];
        snprintf(text, sizeof text, "%s", shape->name);
        char *rest = text;
        for (int i = 0; i < shape->count; i++) {
            char *item = strsep(&rest, ",");
            char *colon = strchr(item, ':');
            *colon = 0;
            shape->given[i].iov_base = base_of(item, i);
            shape->given[i].iov_len = length_of(colon + 1);
        }
    }
}

static void refill(void) {
    for (int i = 0; i < 4; i++) memset(ok(i), 'a' + i, 16);
}

static void ten(const char *path) {
    int fd = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0644);
    if (fd < 0) die("ten");
    if (write(fd, TEN, 10) != 10) die("ten write");
    close(fd);
}

static const off_t OFFSETS[] = {0, 4, 10, 100, -1, INT64_MAX - 5, INT64_MAX - 3, INT64_MAX};
#define NOFF ((int)(sizeof OFFSETS / sizeof OFFSETS[0]))

static void answer(ssize_t rc, int error) {
    if (rc >= 0)
        printf("%zd", rc);
    else
        printf("%s", en(error));
}

static void row(int writes, const char *name, int fd, struct shape *shape) {
    printf("%s\t%s\t%s\t", writes ? "W" : "P", name, shape->name);
    for (int o = 0; o < NOFF; o++) {
        if (writes) ten("f");
        refill();
        errno = 0;
        ssize_t rc = writes ? pwritev(fd, shape->vectors, shape->count, OFFSETS[o])
                            : preadv(fd, shape->vectors, shape->count, OFFSETS[o]);
        int error = errno;
        answer(rc, error);
        if (writes) {
            struct stat st;
            if (stat("f", &st) != 0) die("stat");
            if (st.st_size != 10) printf("/%lld", (long long)st.st_size);
        }
        printf(o + 1 < NOFF ? " " : "\n");
    }
}

static struct timespec atime_of(const struct stat *st) {
#ifdef __APPLE__
    return st->st_atimespec;
#else
    return st->st_atim;
#endif
}
static struct timespec mtime_of(const struct stat *st) {
#ifdef __APPLE__
    return st->st_mtimespec;
#else
    return st->st_mtim;
#endif
}
static struct timespec ctime_of(const struct stat *st) {
#ifdef __APPLE__
    return st->st_ctimespec;
#else
    return st->st_ctim;
#endif
}

static void show(const char *bytes, int length) {
    for (int i = 0; i < length; i++) {
        if (bytes[i] >= 32 && bytes[i] < 127)
            putchar(bytes[i]);
        else
            printf("\\%d", bytes[i]);
    }
}

static void moved(int writes, struct shape *shape, off_t offset) {
    ten("t");
    int fd = open("t", O_RDWR);
    if (fd < 0) die("open t");
    if (lseek(fd, 7, SEEK_SET) != 7) die("lseek");
    struct timespec times[2] = {{1000, 0}, {2000, 0}};
    if (futimens(fd, times) != 0) die("futimens");
    struct stat before;
    if (fstat(fd, &before) != 0) die("fstat");
    // Linux stamps with a clock that ticks every few milliseconds.
    usleep(20000);
    refill();
    errno = 0;
    ssize_t rc = writes ? pwritev(fd, shape->vectors, shape->count, offset)
                        : preadv(fd, shape->vectors, shape->count, offset);
    int error = errno;
    struct stat after;
    if (fstat(fd, &after) != 0) die("fstat");
    printf("T\t%s\t%s\t%lld\t", writes ? "pwritev" : "preadv", shape->name, (long long)offset);
    answer(rc, error);
    char contents[256];
    ssize_t held = pread(fd, contents, sizeof contents, 0);
    if (held < 0) die("pread");
    printf("\t");
    show(contents, (int)held);
    printf("\t");
    for (int i = 0; i < 4; i++) {
        show(ok(i), 5);
        if (i < 3) printf(",");
    }
    struct timespec a0 = atime_of(&before), a1 = atime_of(&after);
    struct timespec m0 = mtime_of(&before), m1 = mtime_of(&after);
    struct timespec c0 = ctime_of(&before), c1 = ctime_of(&after);
    printf("\t%s%s%s.", a0.tv_sec != a1.tv_sec ? "a" : "", m0.tv_sec != m1.tv_sec ? "m" : "",
           c0.tv_sec != c1.tv_sec || c0.tv_nsec != c1.tv_nsec ? "c" : "");
    off_t at = lseek(fd, 0, SEEK_CUR);
    printf("\t%lld\n", (long long)at);
    close(fd);
    unlink("t");
}

static void large(int writes, int fd, int count, size_t each, off_t offset) {
    for (int i = 0; i < count; i++) {
        array[i].iov_base = low;
        array[i].iov_len = each;
    }
    errno = 0;
    ssize_t rc = writes ? pwritev(fd, array, count, offset) : preadv(fd, array, count, offset);
    int error = errno;
    printf("N\t%s\t%d\t%zu\t%lld\t", writes ? "pwritev" : "preadv", count, each, (long long)offset);
    answer(rc, error);
    printf("\n");
}

static void enter_empty(const char *directory) {
    if (chdir(directory) != 0) die("chdir");
    DIR *stream = opendir(".");
    if (stream == NULL) die("opendir");
    struct dirent *entry;
    while ((entry = readdir(stream)) != NULL) {
        if (strcmp(entry->d_name, ".") != 0 && strcmp(entry->d_name, "..") != 0) {
            fprintf(stderr, "%s is not empty\n", directory);
            exit(2);
        }
    }
    closedir(stream);
}

static struct {
    const char *name;
    int fd;
} fds[20];
static int held;

static void hold(const char *name, int fd) {
    if (held == 20) die("too many descriptors");
    if (fd < 0 && strcmp(name, "minus-one") != 0) die(name);
    fds[held].name = name;
    fds[held].fd = fd;
    held++;
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s <empty-scratch-dir>\n", argv[0]);
        return 2;
    }
    enter_empty(argv[1]);
    setvbuf(stdout, NULL, _IOLBF, 0);
    struct utsname un;
    if (uname(&un) != 0) die("uname");
    printf("# %s %s %s uid %d\n", un.sysname, un.release, un.machine, (int)getuid());
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    printf("# page %zu, IOV_MAX %ld\n", page, sysconf(_SC_IOV_MAX));

    buffers = mmap(NULL, 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    protnone = mmap(NULL, page, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
    low = mmap((void *)(uintptr_t)0x200000000, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (buffers == MAP_FAILED || protnone == MAP_FAILED || low == MAP_FAILED) die("mmap");
    if ((uintptr_t)low >> 40 != 0) die("the low page is not low");
    prepare();
    printf("# OFFSETS");
    for (int o = 0; o < NOFF; o++) printf(" %lld", (long long)OFFSETS[o]);
    printf("\n");

    ten("f");
    int pipes[2];
    if (pipe(pipes) != 0) die("pipe");
    if (mkdir("d", 0755) != 0) die("mkdir");
    hold("rdonly", open("f", O_RDONLY));
    hold("wronly", open("f", O_WRONLY));
    hold("rdwr", open("f", O_RDWR));
    hold("dir", open("d", O_RDONLY));
    hold("not-held", 999);
    hold("minus-one", -1);
    hold("pipe-read", pipes[0]);
    hold("pipe-write", pipes[1]);
    hold("socket", socket(AF_INET, SOCK_STREAM, 0));
#ifdef __APPLE__
    hold("queue", kqueue());
#else
    hold("queue", epoll_create1(0));
    hold("inotify", inotify_init1(0));
#endif
    hold("null", open("/dev/null", O_RDWR));
    hold("null-rdonly", open("/dev/null", O_RDONLY));
    hold("null-wronly", open("/dev/null", O_WRONLY));
    hold("zero", open("/dev/zero", O_RDWR));
    hold("urandom", open("/dev/urandom", O_RDWR));
    for (int writes = 0; writes < 2; writes++)
        for (int f = 0; f < held; f++)
            for (int s = 0; s < SHAPES; s++) row(writes, fds[f].name, fds[f].fd, &shapes[s]);

    static const off_t at[] = {0, 4, 9, 10, 12};
    for (int writes = 0; writes < 2; writes++)
        for (int s = 0; s < SHAPES; s++) {
            if (shapes[s].count < 0 || shapes[s].count > 4) continue;
            for (int o = 0; o < 5; o++) moved(writes, &shapes[s], at[o]);
        }

    // The most Linux moves in one call.
    const off_t most = INT_MAX - 4095;
    int null = open("/dev/null", O_RDWR);
    for (int writes = 0; writes < 2; writes++) {
        large(writes, null, 1, INT_MAX, 0);
        large(writes, null, 1, (size_t)INT_MAX + 1, 0);
        large(writes, null, 1, (size_t)most, 0);
        large(writes, null, 2, (size_t)INT_MAX / 2, 0);
        large(writes, null, 2, (size_t)INT_MAX / 2 + 1, 0);
        large(writes, null, 3, INT_MAX, 0);
        large(writes, null, 1024, INT_MAX, 0);
        large(writes, null, 2, (size_t)1 << 40, 0);
        large(writes, null, 1, INT_MAX, INT64_MAX - most);
        large(writes, null, 1, INT_MAX, INT64_MAX - most + 1);
        large(writes, null, 2, (size_t)INT_MAX / 2, INT64_MAX - most);
        large(writes, null, 2, (size_t)INT_MAX / 2, INT64_MAX - most + 1);
    }
    ten("f");
    int file = open("f", O_WRONLY);
    if (file < 0) die("open f");
    struct iovec nothing = {NULL, INT_MAX};
    errno = 0;
    ssize_t rc = pwritev(file, &nothing, 1, 0);
    int error = errno;
    struct stat st;
    if (fstat(file, &st) != 0) die("fstat f");
    printf("F\tpwritev\tnull:INT_MAX\t0\t");
    answer(rc, error);
    printf("\t%lld\n", (long long)st.st_size);
    return 0;
}
