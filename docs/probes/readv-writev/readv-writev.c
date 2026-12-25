// Measures readv(2) and writev(2): what each checks and in which order, what
// it moves, and how it differs from read(2) and write(2) of the same bytes.
//
// Sections:
//   P  readv(fd, iovecs, count) for each descriptor (rows' second column) and
//      each iovec array (third): a count, or the errno's name. A regular file
//      holds the ten bytes 0123456789 and is read from offset 4; the pipe and
//      the socket holding ten bytes are filled again before each call.
//   W  the same for writev. A regular file is rewritten to its ten bytes before
//      each call and written at offset 4, and an answer is followed by "/" and
//      the file's length if the length changed. SIGPIPE is ignored, and an
//      answer for which one was raised is followed by "!".
//   T  what a call moved through an O_RDWR descriptor of a file of the ten bytes,
//      whose times were set to 1000 s (access) and 2000 s (modification): the
//      call, the iovecs, the offset it began at, the answer, the file's bytes,
//      the iovecs' bytes (each buffer starts as letters), whether the access
//      (a), modification (m) and status-change (c) times moved, and the
//      descriptor's offset afterwards.
//   Q  readv from a pipe holding the ten bytes: the iovecs, the answer, the
//      iovecs' bytes, and how many bytes the pipe holds afterwards.
//   V  writev to an empty non-blocking pipe: the iovecs, the answer, and the
//      bytes the pipe then holds.
//   N  counts too large for one call on /dev/null, which reads no buffer: each
//      iovec names a mapped page however long it says it is, low enough in the
//      address space that the whole length is below its end.
//   S  calls that sleep. A readv of two iovecs from an empty pipe, which is then
//      given three bytes; a writev of four iovecs of 40000 bytes into an empty
//      pipe, which a reader then empties: the answer, and the bytes that came.
//   U  the same shapes through a connected UDP socket: for readv, one holding a
//      datagram of the ten bytes, the answer, the iovecs' bytes, and whether the
//      datagram is still there to read afterwards ("kept", or "gone"); for
//      writev, the answer and the datagram its peer then holds, or "none".
//   K  which iovec array and which memory a sleeping call uses once it is woken.
//      A readv of two iovecs sleeps, the array is then made to name two others,
//      and bytes come: the object, the answer, and all four buffers' bytes. A
//      writev of two iovecs, more than the object holds, sleeps; then the two
//      buffers are overwritten and the array made to name a third; the reader
//      empties it: the object, the answer, how many bytes came, how many of them
//      were the third buffer's, were the first contents after some of the second
//      had come, or were out of the iovecs' order, and whether the first and the
//      second contents came: "both", "first" or "second".
//   E  a null iovec past the bytes there are, or past those there is room for:
//      the call, the object, whether the call slept first ("asleep") or did not
//      ("at-once"), what it was given or had room for, and the answer. A writev
//      to a socket that takes only part answers a number that varies, printed
//      as "part".
//   R  random calls on two non-blocking pipes, one through read and write and
//      the other through readv and writev of the same bytes in random pieces.
//      The seed, how many calls, and how many calls after which the two pipes
//      differed in the answer, the bytes read, the bytes held, or the write
//      end's readiness.
//   C  the same for two non-blocking loopback TCP connections, with transfers
//      that never fill a buffer, each let arrive before the next, and without
//      the last comparison.
//
// The iovec arrays, each iovec "base:length", with ok a mapped buffer, null a
// null pointer, prot a page of PROT_NONE and high the address -1:
//   see `shapes`.
//
//   cc -Wall -O0 -pthread -o readv-writev readv-writev.c
//   ./readv-writev "$(mktemp -d /private/tmp/readv-writev.XXXXXX)"
//
// and, on Linux, run-linux.sh. It replaces files in the directory it is given, so it refuses
// one that is not empty.
//
// Measured 2026-12-24 on Darwin 27.3 arm64 (uid 501, APFS) and Linux 6.18.5
// aarch64 (uid 1000, tmpfs, glibc 2.41); the outputs are beside this file, and
// WoofWare.PosixKernel.Test/TestReadVWriteV.fs replays them.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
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
    case EAGAIN: return "EAGAIN";
    case EPIPE: return "EPIPE";
    case ENOTCONN: return "ENOTCONN";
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

static void answer(ssize_t rc, int error) {
    if (rc >= 0)
        printf("%zd", rc);
    else
        printf("%s", en(error));
}

static volatile sig_atomic_t raised;
static void on_sigpipe(int signo) {
    (void)signo;
    raised = 1;
}

// How each descriptor is made ready for a call.
enum ready { PLAIN, FILE_AT_4, PIPE_OF_TEN, SOCKET_OF_TEN };

struct descriptor {
    const char *name;
    int fd;
    enum ready ready;
    int peer;
};

static void drain(int fd) {
    char into[256];
    int held_now = 0;
    while (ioctl(fd, FIONREAD, &held_now) == 0 && held_now > 0)
        if (read(fd, into, sizeof into) <= 0) die("drain");
}

static void make_ready(const struct descriptor *d) {
    switch (d->ready) {
    case PLAIN: break;
    case FILE_AT_4:
        ten("f");
        if (lseek(d->fd, 4, SEEK_SET) != 4) die("lseek");
        break;
    case PIPE_OF_TEN:
    case SOCKET_OF_TEN:
        drain(d->fd);
        if (write(d->peer, TEN, 10) != 10) die("fill");
        int held_now = 0;
        while (held_now < 10)
            if (ioctl(d->fd, FIONREAD, &held_now) != 0) die("FIONREAD");
        break;
    }
}

static void row(int writes, const struct descriptor *d, struct shape *shape) {
    printf("%s\t%s\t%s\t", writes ? "W" : "P", d->name, shape->name);
    make_ready(d);
    refill();
    errno = 0;
    raised = 0;
    ssize_t rc = writes ? writev(d->fd, shape->vectors, shape->count) : readv(d->fd, shape->vectors, shape->count);
    int error = errno;
    answer(rc, error);
    if (raised) printf("!");
    if (writes) {
        struct stat st;
        if (stat("f", &st) != 0) die("stat");
        if (st.st_size != 10) printf("/%lld", (long long)st.st_size);
    }
    printf("\n");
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
    if (lseek(fd, offset, SEEK_SET) != offset) die("lseek");
    struct timespec times[2] = {{1000, 0}, {2000, 0}};
    if (futimens(fd, times) != 0) die("futimens");
    struct stat before;
    if (fstat(fd, &before) != 0) die("fstat");
    // Linux stamps with a clock that ticks every few milliseconds.
    usleep(20000);
    refill();
    errno = 0;
    ssize_t rc = writes ? writev(fd, shape->vectors, shape->count) : readv(fd, shape->vectors, shape->count);
    int error = errno;
    struct stat after;
    if (fstat(fd, &after) != 0) die("fstat");
    printf("T\t%s\t%s\t%lld\t", writes ? "writev" : "readv", shape->name, (long long)offset);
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

static void show_buffers(void) {
    for (int i = 0; i < 4; i++) {
        show(ok(i), 5);
        if (i < 3) printf(",");
    }
}

static int held_by(int fd) {
    int count = 0;
    if (ioctl(fd, FIONREAD, &count) != 0) die("FIONREAD");
    return count;
}

static void nonblocking_pipe(int p[2]) {
    if (pipe(p) != 0) die("pipe");
    for (int i = 0; i < 2; i++)
        if (fcntl(p[i], F_SETFL, O_NONBLOCK) != 0) die("O_NONBLOCK");
}

static void through_pipe(int writes, struct shape *shape) {
    int p[2];
    nonblocking_pipe(p);
    if (!writes && write(p[1], TEN, 10) != 10) die("fill");
    refill();
    errno = 0;
    ssize_t rc = writes ? writev(p[1], shape->vectors, shape->count) : readv(p[0], shape->vectors, shape->count);
    int error = errno;
    printf("%s\t%s\t", writes ? "V" : "Q", shape->name);
    answer(rc, error);
    printf("\t");
    if (writes) {
        char came[256];
        ssize_t n = read(p[0], came, sizeof came);
        show(came, n > 0 ? (int)n : 0);
    } else {
        show_buffers();
        printf("\t%d", held_by(p[0]));
    }
    printf("\n");
    close(p[0]);
    close(p[1]);
}

static void large(int writes, int fd, int count, size_t each) {
    for (int i = 0; i < count; i++) {
        array[i].iov_base = low;
        array[i].iov_len = each;
    }
    errno = 0;
    ssize_t rc = writes ? writev(fd, array, count) : readv(fd, array, count);
    int error = errno;
    printf("N\t%s\t%d\t%zu\t", writes ? "writev" : "readv", count, each);
    answer(rc, error);
    printf("\n");
}

static struct {
    int writes, fd, count;
    struct iovec vectors[4];
    ssize_t rc;
    int error;
    // Set once `rc` and `error` are.
    atomic_int done;
} slept;

static void *sleeper(void *unused) {
    (void)unused;
    errno = 0;
    slept.rc = slept.writes ? writev(slept.fd, slept.vectors, slept.count) : readv(slept.fd, slept.vectors, slept.count);
    slept.error = errno;
    atomic_store(&slept.done, 1);
    return NULL;
}

static void sleeping(void) {
    int p[2];
    pthread_t thread;
    if (pipe(p) != 0) die("pipe");
    refill();
    slept.writes = 0;
    slept.fd = p[0];
    slept.count = 2;
    slept.vectors[0] = (struct iovec){ok(0), 2};
    slept.vectors[1] = (struct iovec){ok(1), 4};
    if (pthread_create(&thread, NULL, sleeper, NULL) != 0) die("pthread_create");
    usleep(100000);
    if (write(p[1], TEN, 3) != 3) die("write");
    pthread_join(thread, NULL);
    printf("S\treadv\t");
    answer(slept.rc, slept.error);
    printf("\t");
    show_buffers();
    printf("\n");

    static char big[4][40000];
    slept.writes = 1;
    slept.fd = p[1];
    slept.count = 4;
    for (int i = 0; i < 4; i++) {
        memset(big[i], 'a' + i, sizeof big[i]);
        slept.vectors[i] = (struct iovec){big[i], sizeof big[i]};
    }
    if (pthread_create(&thread, NULL, sleeper, NULL) != 0) die("pthread_create");
    usleep(100000);
    static char came[4096];
    int total = 0, wrong = 0;
    while (total < 160000) {
        ssize_t n = read(p[0], came, sizeof came);
        if (n <= 0) die("read");
        for (ssize_t i = 0; i < n; i++) wrong += came[i] != 'a' + (total + (int)i) / 40000;
        total += (int)n;
    }
    pthread_join(thread, NULL);
    printf("S\twritev\t");
    answer(slept.rc, slept.error);
    printf("\t%d\t%d\n", total, wrong);
    close(p[0]);
    close(p[1]);
}

// ------------------------------------------------------------------ U

static void udp_pair(int pair[2]) {
    struct sockaddr_in at[2];
    for (int i = 0; i < 2; i++) {
        memset(&at[i], 0, sizeof at[i]);
        at[i].sin_family = AF_INET;
        at[i].sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        socklen_t length = sizeof at[i];
        pair[i] = socket(AF_INET, SOCK_DGRAM, 0);
        if (pair[i] < 0 || bind(pair[i], (struct sockaddr *)&at[i], length) != 0 ||
            getsockname(pair[i], (struct sockaddr *)&at[i], &length) != 0)
            die("udp bind");
    }
    for (int i = 0; i < 2; i++)
        if (connect(pair[i], (struct sockaddr *)&at[1 - i], sizeof at[0]) != 0) die("udp connect");
}

// Whether something is there to read within `ms`.
static int comes(int fd, int ms) {
    struct pollfd one = {fd, POLLIN, 0};
    int n = poll(&one, 1, ms);
    if (n < 0) die("poll");
    return n;
}

static void through_udp(int writes, struct shape *shape) {
    int pair[2];
    udp_pair(pair);
    if (!writes) {
        if (write(pair[1], TEN, 10) != 10) die("udp fill");
        if (!comes(pair[0], 2000)) die("the datagram never came");
    }
    for (int i = 0; i < 2; i++)
        if (fcntl(pair[i], F_SETFL, O_NONBLOCK) != 0) die("O_NONBLOCK");
    refill();
    errno = 0;
    ssize_t rc = writes ? writev(pair[1], shape->vectors, shape->count) : readv(pair[0], shape->vectors, shape->count);
    int error = errno;
    printf("U\t%s\t%s\t", writes ? "writev" : "readv", shape->name);
    answer(rc, error);
    printf("\t");
    char came[256];
    if (writes) {
        if (comes(pair[0], rc >= 0 ? 2000 : 20)) {
            ssize_t n = read(pair[0], came, sizeof came);
            printf("%zd:", n);
            show(came, n > 0 ? (int)n : 0);
        } else {
            printf("none");
        }
    } else {
        show_buffers();
        printf("\t%s", read(pair[0], came, sizeof came) >= 0 ? "kept" : "gone");
    }
    printf("\n");
    close(pair[0]);
    close(pair[1]);
}

// ------------------------------------------------------------------ K and E

enum object { PIPE, TCP, UDP };
static const char *const objects[] = {"pipe", "tcp", "udp"};

static void connected(int pair[2]);

// Two ends of a blocking object, the first the one to read.
static void blocking_pair(enum object object, int pair[2]) {
    switch (object) {
    case PIPE:
        if (pipe(pair) != 0) die("pipe");
        return;
    case TCP: connected(pair); break;
    case UDP: udp_pair(pair); return;
    }
    for (int i = 0; i < 2; i++)
        if (fcntl(pair[i], F_SETFL, 0) != 0) die("blocking");
}

static void start(pthread_t *thread, int writes, int fd, int count) {
    slept.writes = writes;
    slept.fd = fd;
    slept.count = count;
    atomic_store(&slept.done, 0);
    if (pthread_create(thread, NULL, sleeper, NULL) != 0) die("pthread_create");
    usleep(100000);
    if (atomic_load(&slept.done)) {
        fprintf(stderr, "a call that was to sleep answered %zd\n", slept.rc);
        exit(2);
    }
}

#define PIECE (6 << 20)
static char pieces_of[3][PIECE];

static void woken(void) {
    pthread_t thread;
    int pair[2];
    for (int object = PIPE; object <= UDP; object++) {
        blocking_pair(object, pair);
        refill();
        slept.vectors[0] = (struct iovec){ok(0), 2};
        slept.vectors[1] = (struct iovec){ok(1), 4};
        start(&thread, 0, pair[0], 2);
        slept.vectors[0].iov_base = ok(2);
        slept.vectors[1].iov_base = ok(3);
        if (write(pair[1], TEN, 5) != 5) die("write");
        pthread_join(thread, NULL);
        printf("K\treadv\t%s\t", objects[object]);
        answer(slept.rc, slept.error);
        printf("\t");
        show_buffers();
        printf("\n");
        close(pair[0]);
        close(pair[1]);
    }
    for (int object = PIPE; object <= TCP; object++) {
        blocking_pair(object, pair);
        memset(pieces_of[0], 'a', PIECE);
        memset(pieces_of[1], 'b', PIECE);
        memset(pieces_of[2], 'x', PIECE);
        slept.vectors[0] = (struct iovec){pieces_of[0], PIECE};
        slept.vectors[1] = (struct iovec){pieces_of[1], PIECE};
        start(&thread, 1, pair[1], 2);
        memset(pieces_of[0], 'A', PIECE);
        memset(pieces_of[1], 'B', PIECE);
        slept.vectors[0].iov_base = pieces_of[2];
        slept.vectors[1].iov_base = pieces_of[2];
        static char came[65536];
        size_t total = 0, redirected = 0, stale = 0, disordered = 0;
        int fresh = 0, first = 0;
        while (total < 2 * (size_t)PIECE) {
            ssize_t n = read(pair[0], came, sizeof came);
            if (n <= 0) die("read");
            for (ssize_t i = 0; i < n; i++, total++) {
                char lower = total < PIECE ? 'a' : 'b';
                if (came[i] == 'x') redirected++;
                else if (came[i] == lower) {
                    first = 1;
                    stale += (size_t)fresh;
                }
                else if (came[i] == lower - 'a' + 'A') fresh = 1;
                else disordered++;
            }
        }
        pthread_join(thread, NULL);
        printf("K\twritev\t%s\t", objects[object]);
        answer(slept.rc, slept.error);
        const char *contents = first ? "first" : "second";
        if (first && fresh) contents = "both";
        printf("\t%zu\t%zu\t%zu\t%zu\t%s\n", total, redirected, stale, disordered, contents);
        close(pair[0]);
        close(pair[1]);
    }
}

static void past_the_end(void) {
    pthread_t thread;
    int pair[2];
    for (int object = PIPE; object <= UDP; object++)
        for (int asleep = 0; asleep < 2; asleep++)
            for (int given = 2; given <= 3; given++) {
                blocking_pair(object, pair);
                refill();
                slept.vectors[0] = (struct iovec){ok(0), 2};
                slept.vectors[1] = (struct iovec){NULL, 4};
                if (asleep) start(&thread, 0, pair[0], 2);
                if (write(pair[1], TEN, (size_t)given) != given) die("write");
                if (asleep) {
                    pthread_join(thread, NULL);
                } else {
                    if (!comes(pair[0], 2000)) die("nothing came");
                    slept.writes = 0;
                    slept.fd = pair[0];
                    slept.count = 2;
                    sleeper(NULL);
                }
                printf("E\treadv\t%s\t%s\t%d\t", objects[object], asleep ? "asleep" : "at-once", given);
                answer(slept.rc, slept.error);
                printf("\n");
                close(pair[0]);
                close(pair[1]);
            }

    // The first iovec fills an empty pipe on both, and the second has a byte.
    static const size_t firsts[] = {4096, 65536};
    for (int f = 0; f < 2; f++) {
        nonblocking_pipe(pair);
        slept.writes = 1;
        slept.fd = pair[1];
        slept.count = 2;
        slept.vectors[0] = (struct iovec){pieces_of[0], firsts[f]};
        slept.vectors[1] = (struct iovec){NULL, 1};
        sleeper(NULL);
        printf("E\twritev\tpipe\tat-once\t%zu\t", firsts[f]);
        answer(slept.rc, slept.error);
        printf("\n");
        close(pair[0]);
        close(pair[1]);
    }
    blocking_pair(PIPE, pair);
    slept.vectors[0] = (struct iovec){pieces_of[0], 65536};
    slept.vectors[1] = (struct iovec){NULL, 1};
    start(&thread, 1, pair[1], 2);
    // Until every mapped byte has gone, or the call has returned without them.
    static char came[65536];
    size_t total = 0;
    while (total < 65536) {
        if (atomic_load(&slept.done) && !comes(pair[0], 0)) break;
        if (!comes(pair[0], 100)) continue;
        ssize_t n = read(pair[0], came, sizeof came);
        if (n <= 0) die("read");
        total += (size_t)n;
    }
    pthread_join(thread, NULL);
    printf("E\twritev\tpipe\tasleep\t%zu\t", total);
    answer(slept.rc, slept.error);
    printf("\n");
    close(pair[0]);
    close(pair[1]);

    connected(pair);
    slept.writes = 1;
    slept.fd = pair[1];
    slept.count = 2;
    slept.vectors[0] = (struct iovec){pieces_of[0], PIECE};
    slept.vectors[1] = (struct iovec){NULL, 1};
    sleeper(NULL);
    printf("E\twritev\ttcp\tat-once\t%d\t", PIECE);
    if (slept.rc > 0 && slept.rc < PIECE)
        printf("part");
    else
        answer(slept.rc, slept.error);
    printf("\n");
    close(pair[0]);
    close(pair[1]);
}

static unsigned long long rng;
static unsigned rnd(void) {
    rng ^= rng << 13;
    rng ^= rng >> 7;
    rng ^= rng << 17;
    return (unsigned)(rng >> 11);
}

// `total` bytes from `from`, in up to eight pieces.
static int pieces(struct iovec *into, char *from, size_t total) {
    int count = 1 + (int)(rnd() % 8);
    size_t used = 0;
    for (int i = 0; i < count; i++) {
        size_t length = i == count - 1 ? total - used : rnd() % (total - used + 1);
        into[i].iov_base = from + used;
        into[i].iov_len = length;
        used += length;
    }
    return count;
}

static int same(ssize_t a, int ea, ssize_t b, int eb) { return a == b && (a >= 0 || ea == eb); }

static void compared(const char *section, int seed, int calls, unsigned most, int plain[2], int vectored[2],
                     int readiness) {
    static char sent[1 << 17], one[1 << 17], two[1 << 17];
    struct iovec iov[8];
    rng = 0x9E3779B97F4A7C15ULL * (unsigned long long)seed + 1;
    unsigned char next = 0;
    int differed = 0;
    // What a connection has been sent and not yet read, which loopback delivers
    // in its own time: the comparison waits for it, and keeps it well short of
    // what either buffer holds.
    int outstanding = 0;
    for (int i = 0; i < calls; i++) {
        unsigned bound = rnd() % 4 == 0 ? most : 6000;
        size_t n = rnd() % bound;
        int differs;
        int writes = rnd() % 8 < 5;
        if (!readiness && outstanding + (int)n > 40000) writes = 0;
        if (writes) {
            for (size_t k = 0; k < n; k++) sent[k] = (char)(next + k);
            int count = pieces(iov, sent, n);
            errno = 0;
            ssize_t a = write(plain[1], sent, n);
            int ea = errno;
            errno = 0;
            ssize_t b = writev(vectored[1], iov, count);
            int eb = errno;
            differs = !same(a, ea, b, eb);
            if (a > 0) next = (unsigned char)(next + a);
            if (a > 0) outstanding += (int)a;
        } else {
            int count = pieces(iov, two, n);
            errno = 0;
            ssize_t a = read(plain[0], one, n);
            int ea = errno;
            errno = 0;
            ssize_t b = readv(vectored[0], iov, count);
            int eb = errno;
            differs = !same(a, ea, b, eb) || (a > 0 && memcmp(one, two, (size_t)a) != 0);
            if (a > 0) outstanding -= (int)a;
        }
        if (!readiness)
            for (int waited = 0; waited < 2000; waited++) {
                int arrived = held_by(plain[0]);
                int also = held_by(vectored[0]);
                if (arrived == outstanding && also == outstanding) break;
                usleep(500);
            }
        int first = held_by(plain[0]);
        int second = held_by(vectored[0]);
        if (first != second) differs = 1;
        if (readiness) {
            struct pollfd ready[2] = {{plain[1], POLLOUT, 0}, {vectored[1], POLLOUT, 0}};
            if (poll(ready, 2, 0) < 0) die("poll");
            if (ready[0].revents != ready[1].revents) differs = 1;
        }
        differed += differs;
    }
    printf("%s\t%d\t%d\t%d\n", section, seed, calls, differed);
}

static void connected(int pair[2]) {
    struct sockaddr_in address;
    memset(&address, 0, sizeof address);
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t length = sizeof address;
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    if (listener < 0 || bind(listener, (struct sockaddr *)&address, length) != 0 || listen(listener, 1) != 0 ||
        getsockname(listener, (struct sockaddr *)&address, &length) != 0)
        die("listen");
    pair[1] = socket(AF_INET, SOCK_STREAM, 0);
    if (pair[1] < 0 || connect(pair[1], (struct sockaddr *)&address, length) != 0) die("connect");
    int accepted = accept(listener, NULL, NULL);
    if (accepted < 0) die("accept");
    pair[0] = accepted;
    close(listener);
    for (int i = 0; i < 2; i++)
        if (fcntl(pair[i], F_SETFL, O_NONBLOCK) != 0) die("O_NONBLOCK");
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

static struct descriptor fds[24];
static int held;

static void hold_ready(const char *name, int fd, enum ready ready, int peer) {
    if (held == 24) die("too many descriptors");
    if (fd < 0 && strcmp(name, "minus-one") != 0) die(name);
    fds[held] = (struct descriptor){name, fd, ready, peer};
    held++;
}
static void hold(const char *name, int fd) { hold_ready(name, fd, PLAIN, -1); }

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
    signal(SIGPIPE, on_sigpipe);

    ten("f");
    int empty[2], full[2], ended[2], unread[2], tcp[2];
    nonblocking_pipe(empty);
    nonblocking_pipe(full);
    nonblocking_pipe(ended);
    close(ended[1]);
    nonblocking_pipe(unread);
    close(unread[0]);
    connected(tcp);
    if (mkdir("d", 0755) != 0) die("mkdir");
    hold_ready("rdonly", open("f", O_RDONLY), FILE_AT_4, -1);
    hold_ready("wronly", open("f", O_WRONLY), FILE_AT_4, -1);
    hold_ready("rdwr", open("f", O_RDWR), FILE_AT_4, -1);
    hold("dir", open("d", O_RDONLY));
    hold("not-held", 999);
    hold("minus-one", -1);
    hold("pipe-empty-read", empty[0]);
    hold_ready("pipe-holding-read", full[0], PIPE_OF_TEN, full[1]);
    hold("pipe-ended-read", ended[0]);
    hold("pipe-write", empty[1]);
    hold("pipe-unread-write", unread[1]);
    hold_ready("tcp-holding", tcp[0], SOCKET_OF_TEN, tcp[1]);
    hold("tcp-idle", socket(AF_INET, SOCK_STREAM, 0));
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
            for (int s = 0; s < SHAPES; s++) {
#ifndef __APPLE__
                // It would sleep: an inotify instance with no event.
                if (!writes && strcmp(fds[f].name, "inotify") == 0) continue;
#endif
                row(writes, &fds[f], &shapes[s]);
                if (writes && strcmp(fds[f].name, "pipe-write") == 0) drain(empty[0]);
                if (writes && strcmp(fds[f].name, "tcp-holding") == 0) drain(tcp[1]);
            }

    static const off_t at[] = {0, 4, 9, 10, 12};
    for (int writes = 0; writes < 2; writes++)
        for (int s = 0; s < SHAPES; s++) {
            if (shapes[s].count < 0 || shapes[s].count > 4) continue;
            for (int o = 0; o < 5; o++) moved(writes, &shapes[s], at[o]);
            through_pipe(writes, &shapes[s]);
            through_udp(writes, &shapes[s]);
        }

    // The most Linux moves in one call.
    const size_t most = INT_MAX - 4095;
    int null = open("/dev/null", O_RDWR);
    for (int writes = 0; writes < 2; writes++) {
        large(writes, null, 1, INT_MAX);
        large(writes, null, 1, (size_t)INT_MAX + 1);
        large(writes, null, 1, most);
        large(writes, null, 2, (size_t)INT_MAX / 2);
        large(writes, null, 2, (size_t)INT_MAX / 2 + 1);
        large(writes, null, 1024, INT_MAX);
        large(writes, null, 2, (size_t)1 << 40);
    }

    sleeping();
    woken();
    past_the_end();
    for (int seed = 1; seed <= 20; seed++) {
        int plain[2], vectored[2];
        nonblocking_pipe(plain);
        nonblocking_pipe(vectored);
        compared("R", seed, 1000, 70000, plain, vectored, 1);
        for (int i = 0; i < 2; i++) {
            close(plain[i]);
            close(vectored[i]);
        }
    }
    for (int seed = 1; seed <= 5; seed++) {
        int plain[2], vectored[2];
        connected(plain);
        connected(vectored);
        compared("C", seed, 200, 6000, plain, vectored, 0);
        for (int i = 0; i < 2; i++) {
            close(plain[i]);
            close(vectored[i]);
        }
    }
    return 0;
}
