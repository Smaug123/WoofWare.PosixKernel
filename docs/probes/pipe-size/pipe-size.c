// Measures Linux's fcntl(F_GETPIPE_SZ) and fcntl(F_SETPIPE_SZ).
//
// Sections:
//   G  each kind of descriptor. Columns: the descriptor, F_GETPIPE_SZ's answer,
//      and F_SETPIPE_SZ's for 4096, 0 and -1.
//   R  an empty pipe given each size. Columns: the size asked for, the answer,
//      F_GETPIPE_SZ afterwards, and how many writes of 1 page a non-blocking
//      writer then makes.
//   B  a pipe holding some pages, shrunk or grown. Columns: how many slots hold
//      bytes, the size asked for, the answer, the size afterwards.
//   L  as R, for sizes near the limit on one pipe (/proc/sys/fs/pipe-max-size,
//      printed first) and beyond.
//   U  the limit on one user's pipes (/proc/sys/fs/pipe-user-pages-soft and
//      -hard, printed first). Pipes are made until one is made with fewer than
//      16 pages, or the process may make no more. Columns: how many were made
//      with 16 pages; the size of the next; and, with that many open,
//      F_SETPIPE_SZ's answers on it for one page, for two, for the size it has,
//      and for 16 pages; and once a 16-page pipe has been closed, for 16 pages.
//   W  a writer asleep on a full pipe, which is then given the size it has, and
//      then a larger one. Columns: the change, whether the write returned within
//      a second of it, and what it answered.
//   E  edge-triggered epoll on the write end of a full pipe, its first event
//      taken, and then of an empty one. Columns: what was done, and the events
//      epoll_wait then reports.
//   O  edge-triggered epoll on two write ends, the first asking for EPOLLIN alone
//      until after both pipes have changed size. Each event epoll_wait reports,
//      in order: which pipe, and the events.
//   S  fstat either side of a change of size. Columns: st_blksize before and
//      after, and whether st_ctim stayed.
//   T  random calls on one pipe, as in pipe-buffer-trace.c, with changes of size
//      among them. Columns: the seed, the call (W write, R read, S set size), its
//      argument, "->", the answer, errno, the bytes held, the write end's poll,
//      and F_GETPIPE_SZ.
//
//   gcc -Wall -O0 -pthread -o pipe-size pipe-size.c
//   ./pipe-size SEEDS OPS
//
// or run-linux.sh, which runs it as uid 1000, and as root.
//
// Measured 2026-12-24 on Linux 6.18.5 aarch64 (glibc 2.41); the outputs are
// beside this file, and WoofWare.PosixKernel.Test/TestPipeSize.fs replays them.
// Darwin has neither command.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <unistd.h>

static void die(const char *what) {
    perror(what);
    exit(2);
}

static const char *answer(long result) {
    static char slots[8][32];
    static int turn;
    char *into = slots[turn++ % 8];
    if (result >= 0) {
        snprintf(into, 32, "%ld", result);
        return into;
    }
    switch (errno) {
    case EBADF: return "EBADF";
    case EINVAL: return "EINVAL";
    case EPERM: return "EPERM";
    case EBUSY: return "EBUSY";
    case ENOMEM: return "ENOMEM";
    case EAGAIN: return "EAGAIN";
    default: snprintf(into, 32, "errno%d", errno); return into;
    }
}

static int get(int fd) { return fcntl(fd, F_GETPIPE_SZ); }
static int set(int fd, int size) { return fcntl(fd, F_SETPIPE_SZ, size); }

static void new_pipe(int p[2]) {
    if (pipe2(p, O_NONBLOCK) != 0) die("pipe2");
}

static void kind(const char *name, int fd) {
    if (fd < 0 && strcmp(name, "minus-one") != 0) die(name);
    printf("G %s %s", name, answer(get(fd)));
    printf(" %s", answer(set(fd, 4096)));
    printf(" %s", answer(set(fd, 0)));
    printf(" %s\n", answer(set(fd, -1)));
}

static char page[4096];

static int fill(int fd) {
    int made = 0;
    while (write(fd, page, sizeof page) == (ssize_t)sizeof page) made++;
    return made;
}

static void sized(const char *section, int size) {
    int p[2];
    new_pipe(p);
    const char *said = answer(set(p[0], size));
    int after = get(p[1]);
    int writes = fill(p[1]);
    printf("%s %d %s %d %d\n", section, size, said, after, writes);
    close(p[0]);
    close(p[1]);
}

static void setting(const char *path) {
    FILE *f = fopen(path, "r");
    char line[64];
    if (f == NULL || fgets(line, sizeof line, f) == NULL) die(path);
    fclose(f);
    printf("# %s %s", path, line);
}

// What a writer on a thread of its own did, under `lock`: `tid` is 0 until it is
// about to write.
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pid_t tid;
static int returned;
static ssize_t slept;
static int slept_errno;

static void *writer(void *given) {
    pthread_mutex_lock(&lock);
    tid = (pid_t)syscall(SYS_gettid);
    pthread_mutex_unlock(&lock);
    ssize_t result = write(*(int *)given, page, sizeof page);
    int error = errno;
    pthread_mutex_lock(&lock);
    slept = result;
    slept_errno = error;
    returned = 1;
    pthread_mutex_unlock(&lock);
    return NULL;
}

static int has_returned(void) {
    pthread_mutex_lock(&lock);
    int now = returned;
    pthread_mutex_unlock(&lock);
    return now;
}

// Waits until the writer is asleep in write(2), which /proc names by its number.
static void wait_for_sleep(void) {
    for (int waited = 0; waited < 5000; waited++) {
        pthread_mutex_lock(&lock);
        pid_t thread = tid;
        pthread_mutex_unlock(&lock);
        if (thread != 0) {
            char path[64];
            long call = -1;
            snprintf(path, sizeof path, "/proc/self/task/%d/syscall", (int)thread);
            FILE *f = fopen(path, "r");
            if (f == NULL) die(path);
            int read_one = fscanf(f, "%ld", &call);
            fclose(f);
            if (read_one == 1 && call == SYS_write) return;
        }
        usleep(1000);
    }
    die("the write did not sleep");
}

static unsigned long long rng;
static unsigned rnd(void) {
    rng ^= rng << 13;
    rng ^= rng >> 7;
    rng ^= rng << 17;
    return (unsigned)(rng >> 11);
}

static int count_of(void) {
    static const int exact[] = {4095, 4096, 4097, 8191, 8192, 8193};
    switch (rnd() % 6) {
    case 0: return 1 + rnd() % 8;
    case 1: return 1 + rnd() % 600;
    case 2: return exact[rnd() % 6];
    case 3: return 1 + rnd() % 5000;
    case 4: return 1 + rnd() % 20000;
    default: return 1 + rnd() % 70000;
    }
}

static int size_of(void) {
    static const int pages[] = {1, 2, 3, 4, 8, 16, 17, 32};
    int bytes = pages[rnd() % 8] * 4096;
    return rnd() % 4 == 0 ? bytes - (int)(rnd() % 4096) : bytes;
}

static char wbuf[1 << 17], rbuf[1 << 17];

static void trace(int seeds, int ops) {
    for (int s = 1; s <= seeds; s++) {
        rng = 0x9E3779B97F4A7C15ULL * (unsigned long long)s + 1;
        int p[2];
        new_pipe(p);
        unsigned char next = 0, expect = 0;
        for (int i = 0; i < ops; i++) {
            int held = 0;
            ioctl(p[0], FIONREAD, &held);
            unsigned which = rnd() % 8;
            unsigned level = which == 0 ? 0 : rnd();
            unsigned room = (unsigned)get(p[0]);
            int writes_now = (int)(level % room) >= held;
            char call;
            int argument;
            long r;
            errno = 0;
            if (which == 0) {
                call = 'S';
                argument = size_of();
                r = set(p[rnd() % 2], argument);
            } else if (writes_now) {
                call = 'W';
                argument = count_of();
                for (int k = 0; k < argument; k++) wbuf[k] = (char)(next + k);
                r = write(p[1], wbuf, argument);
                if (r > 0) next = (unsigned char)(next + r);
            } else {
                call = 'R';
                argument = count_of();
                r = read(p[0], rbuf, argument);
                for (long k = 0; k < r; k++)
                    if ((unsigned char)rbuf[k] != (unsigned char)(expect + k)) die("bytes out of order");
                if (r > 0) expect = (unsigned char)(expect + r);
            }
            int error = r < 0 ? errno : 0;
            ioctl(p[0], FIONREAD, &held);
            struct pollfd ready = {p[1], POLLOUT, 0};
            poll(&ready, 1, 0);
            int size = get(p[1]);
            printf("T %d %c %d -> %ld %d %d %d %d\n", s, call, argument, r, error, held,
                   ready.revents != 0, size);
        }
        close(p[0]);
        close(p[1]);
    }
}

int main(int argc, char **argv) {
    if (argc != 3) die("usage: pipe-size SEEDS OPS");
    alarm(100);
    struct utsname u;
    if (uname(&u) != 0) die("uname");
    int uid = (int)getuid();
    long page_size = sysconf(_SC_PAGESIZE);
    printf("# pipe-size.c: %s %s %s, uid %d, page %ld\n", u.sysname, u.release, u.machine, uid, page_size);
    printf("# F_GETPIPE_SZ %d\n", F_GETPIPE_SZ);
    printf("# F_SETPIPE_SZ %d\n", F_SETPIPE_SZ);

    int p[2];
    new_pipe(p);
    kind("pipe-read", p[0]);
    new_pipe(p);
    kind("pipe-write", p[1]);
    char name[] = "/dev/shm/pipe-size.XXXXXX";
    int file = mkstemp(name);
    if (file < 0) die("mkstemp");
    unlink(name);
    kind("file", file);
    kind("directory", open("/dev/shm", O_RDONLY));
    kind("dev-null", open("/dev/null", O_RDWR));
    kind("tcp", socket(AF_INET, SOCK_STREAM, 0));
    kind("epoll", epoll_create1(0));
    kind("inotify", inotify_init1(0));
    kind("closed", 900);
    kind("minus-one", -1);

    static const int sizes[] = {INT_MIN, INT_MIN + 1, -4096, -1, 0, 1, 2, 4095, 4096, 4097, 8191, 8192, 8193,
                                12288, 12289, 16384, 20480, 32768, 32769, 61440, 65535, 65536, 65537,
                                98304, 131072, 131073, 262144, 524287, 524288, 524289};
    for (unsigned i = 0; i < sizeof sizes / sizeof sizes[0]; i++) sized("R", sizes[i]);

    for (int slots = 0; slots <= 16; slots++) {
        for (int pages = 1; pages <= 32; pages *= 2) {
            new_pipe(p);
            for (int i = 0; i < slots; i++)
                if (write(p[1], page, sizeof page) != sizeof page) die("write");
            const char *said = answer(set(p[0], pages * 4096));
            int after = get(p[0]);
            printf("B %d %d %s %d\n", slots, pages * 4096, said, after);
            close(p[0]);
            close(p[1]);
        }
    }

    setting("/proc/sys/fs/pipe-max-size");
    static const int near[] = {1044480, 1048575, 1048576, 1048577, 2097152, 1 << 30, (1 << 30) + 1, INT_MAX};
    for (unsigned i = 0; i < sizeof near / sizeof near[0]; i++) sized("L", near[i]);

    setting("/proc/sys/fs/pipe-user-pages-soft");
    setting("/proc/sys/fs/pipe-user-pages-hard");
    struct rlimit limit = {8192, 8192};
    if (setrlimit(RLIMIT_NOFILE, &limit) != 0 && getrlimit(RLIMIT_NOFILE, &limit) != 0) die("rlimit");
    static int many[4000][2];
    int made = 0, smaller = 0;
    while (made < 4000 && !smaller) {
        if (pipe(many[made]) != 0) {
            printf("U %d %s\n", made, answer(-1));
            break;
        }
        if (get(many[made][0]) != 65536)
            smaller = 1;
        else
            made++;
    }
    if (smaller) {
        int fd = many[made][0];
        printf("U %d %d", made, get(fd));
        printf(" %s", answer(set(fd, 4096)));
        printf(" %s", answer(set(fd, 8192)));
        int same = get(fd);
        printf(" %s", answer(set(fd, same)));
        printf(" %s", answer(set(fd, 65536)));
        close(many[0][0]);
        close(many[0][1]);
        printf(" %s\n", answer(set(fd, 65536)));
        made++;
    }
    for (int i = 0; i < made; i++) {
        close(many[i][0]);
        close(many[i][1]);
    }

    if (pipe(p) != 0) die("pipe");
    fcntl(p[1], F_SETFL, O_NONBLOCK);
    fill(p[1]);
    fcntl(p[1], F_SETFL, 0);
    pthread_t thread;
    if (pthread_create(&thread, NULL, writer, &p[1]) != 0) die("pthread_create");
    wait_for_sleep();
    if (set(p[0], 65536) != 65536) die("same size");
    usleep(200000);
    printf("W same-size %s\n", has_returned() ? "returned" : "asleep");
    if (set(p[0], 131072) != 131072) die("grow");
    for (int waited = 0; waited < 1000 && !has_returned(); waited++) usleep(1000);
    int woken = has_returned();
    if (!woken && read(p[0], rbuf, sizeof rbuf) < 0) die("read");
    pthread_join(thread, NULL);
    if (woken)
        printf("W grown returned %zd %d\n", slept, slept < 0 ? slept_errno : 0);
    else
        printf("W grown asleep\n");
    close(p[0]);
    close(p[1]);

    new_pipe(p);
    fill(p[1]);
    int ep = epoll_create1(0);
    struct epoll_event event = {.events = EPOLLOUT | EPOLLET}, got;
    if (epoll_ctl(ep, EPOLL_CTL_ADD, p[1], &event) != 0) die("epoll_ctl");
    int n = epoll_wait(ep, &got, 1, 100);
    printf("E full %d %x\n", n, n > 0 ? got.events : 0);
    set(p[1], 65536);
    n = epoll_wait(ep, &got, 1, 100);
    printf("E same-size %d %x\n", n, n > 0 ? got.events : 0);
    set(p[1], 131072);
    n = epoll_wait(ep, &got, 1, 100);
    printf("E grown %d %x\n", n, n > 0 ? got.events : 0);
    set(p[1], 262144);
    n = epoll_wait(ep, &got, 1, 100);
    printf("E grown-again %d %x\n", n, n > 0 ? got.events : 0);
    set(p[1], 131072);
    n = epoll_wait(ep, &got, 1, 100);
    printf("E shrunk %d %x\n", n, n > 0 ? got.events : 0);
    while (read(p[0], rbuf, sizeof rbuf) > 0) {}
    while (epoll_wait(ep, &got, 1, 100) > 0) {}
    set(p[1], 131072);
    n = epoll_wait(ep, &got, 1, 100);
    printf("E empty-same-size %d %x\n", n, n > 0 ? got.events : 0);
    set(p[1], -1);
    n = epoll_wait(ep, &got, 1, 100);
    printf("E empty-failed %d %x\n", n, n > 0 ? got.events : 0);

    // Two empty pipes, the first registered for EPOLLIN alone, which its write
    // end never has. Both are given a size, the first first; and then the first
    // is changed to ask for EPOLLOUT. If the wake queued it although it asked for
    // nothing the wake was about, it keeps that place, ahead of the second.
    int q[2][2];
    int order = epoll_create1(0);
    for (int i = 0; i < 2; i++) {
        new_pipe(q[i]);
        struct epoll_event asks = {.events = (i == 0 ? EPOLLIN : EPOLLOUT) | EPOLLET, .data.u32 = (unsigned)i};
        if (epoll_ctl(order, EPOLL_CTL_ADD, q[i][1], &asks) != 0) die("epoll_ctl");
    }
    struct epoll_event both[4];
    while (epoll_wait(order, both, 4, 100) > 0) {}
    set(q[0][1], 131072);
    set(q[1][1], 131072);
    struct epoll_event out = {.events = EPOLLOUT | EPOLLET, .data.u32 = 0};
    if (epoll_ctl(order, EPOLL_CTL_MOD, q[0][1], &out) != 0) die("epoll_ctl");
    n = epoll_wait(order, both, 4, 100);
    printf("O");
    for (int i = 0; i < n; i++) printf(" %u:%x", both[i].data.u32, both[i].events);
    printf("\n");
    close(p[0]);
    close(p[1]);

    new_pipe(p);
    struct stat before, after;
    if (fstat(p[1], &before) != 0) die("fstat");
    usleep(50000);
    set(p[1], 262144);
    if (fstat(p[1], &after) != 0) die("fstat");
    printf("S %d %d %d\n", (int)before.st_blksize, (int)after.st_blksize,
           before.st_ctim.tv_sec == after.st_ctim.tv_sec && before.st_ctim.tv_nsec == after.st_ctim.tv_nsec);
    close(p[0]);
    close(p[1]);

    int seeds = atoi(argv[1]);
    int ops = atoi(argv[2]);
    trace(seeds, ops);
    return 0;
}
