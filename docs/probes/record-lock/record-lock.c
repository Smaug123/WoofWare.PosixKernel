// Measures Linux's record locks: fcntl(F_SETLK), and which calls let a
// process's locks go.
//
// Sections:
//   K  F_SETLK of byte 0 on each kind of descriptor. Columns: the descriptor,
//      how it was opened, and the answers for F_RDLCK, F_WRLCK and F_UNLCK.
//   A  one F_SETLK on a file opened O_RDWR. Columns: l_type, l_whence, l_start,
//      l_len, and the answer.
//   P  a bad pointer, on an open and on a closed descriptor, and a bad type on
//      a closed one.
//   H  one process's locks against another's flock(2), and on a second name of
//      the file.
//   I  two processes and what shares Linux's anonymous inode. Columns: what the
//      parent locks byte 0 of for writing, what the child then tries to, and the
//      child's answer: its own at first, and then once the parent has closed its
//      other inotify instance.
//   T  random calls by three processes on two files. Columns: the trace, the
//      process (0 to 2), the call, its arguments, "->", the answer, and then
//      each file's locks, as a process which holds none reads them with
//      F_GETLK: for each byte from 0 to 11, and one byte far past them, "." for
//      no lock, or the holder and "r" or "w". Each process starts with
//      descriptors 0 and 1 on file 0 and 2 on file 1, each opened by itself,
//      O_RDWR. The calls:
//        L fd type start length   F_SETLK, SEEK_SET; type r, w or u
//        C fd                     close, and then open the same file again
//        D from to                dup2(from, to)
//        O fd                     open the file fd names, and close that
//        F                        the process forks, and the child exits
//        X                        the process exits, and another takes its place
//
//   gcc -Wall -O0 -o record-lock record-lock.c
//   ./record-lock TRACES CALLS "$(mktemp -d /dev/shm/record-lock.XXXXXX)"
//
// or run-linux.sh.
//
// Measured 2026-12-24 on Linux 6.18.5 aarch64 (uid 1000, tmpfs, glibc 2.41); the
// output is beside this file, and WoofWare.PosixKernel.Test/TestRecordLock.fs
// replays it.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/file.h>
#include <sys/inotify.h>
#include <sys/socket.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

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
    case EOVERFLOW: return "EOVERFLOW";
    case EAGAIN: return "EAGAIN";
    case EACCES: return "EACCES";
    case EFAULT: return "EFAULT";
    default: snprintf(other, sizeof other, "errno%d", error); return other;
    }
}

static int setlk(int fd, int type, int whence, long long start, long long length) {
    struct flock lock;
    memset(&lock, 0, sizeof lock);
    lock.l_type = (short)type;
    lock.l_whence = (short)whence;
    lock.l_start = start;
    lock.l_len = length;
    return fcntl(fd, F_SETLK, &lock) == 0 ? 0 : errno;
}

static void kind(const char *name, const char *mode, int fd) {
    if (fd < 0) die(name);
    printf("K %s %s", name, mode);
    printf(" %s", named(setlk(fd, F_RDLCK, SEEK_SET, 0, 1)));
    printf(" %s", named(setlk(fd, F_WRLCK, SEEK_SET, 0, 1)));
    printf(" %s\n", named(setlk(fd, F_UNLCK, SEEK_SET, 0, 1)));
}

static void argument(int fd, int type, int whence, long long start, long long length) {
    printf("A %d %d %lld %lld %s\n", type, whence, start, length, named(setlk(fd, type, whence, start, length)));
    setlk(fd, F_UNLCK, SEEK_SET, 0, 0);
}

#define FAR (LLONG_MAX - 1)

// What a lock on [byte, byte] by the asking process would meet.
static void at(int fd, long long byte, const pid_t pids[3]) {
    struct flock lock;
    memset(&lock, 0, sizeof lock);
    lock.l_type = F_WRLCK;
    lock.l_whence = SEEK_SET;
    lock.l_start = byte;
    lock.l_len = 1;
    if (fcntl(fd, F_GETLK, &lock) != 0) die("F_GETLK");
    if (lock.l_type == F_UNLCK) {
        printf(".");
        return;
    }
    for (int i = 0; i < 3; i++)
        if (pids[i] == lock.l_pid) {
            printf("%d%s", i, lock.l_type == F_RDLCK ? "r" : "w");
            return;
        }
    printf("?");
}

static void table(int fd, const pid_t pids[3]) {
    printf(" ");
    for (int byte = 0; byte < 12; byte++) at(fd, byte, pids);
    at(fd, FAR, pids);
}

static unsigned long long rng;
static unsigned rnd(void) {
    rng ^= rng << 13;
    rng ^= rng >> 7;
    rng ^= rng << 17;
    return (unsigned)(rng >> 11);
}

struct call {
    char what;
    int fd, other, type;
    long long start, length;
};

static const char *files[2] = {"trace0", "trace1"};

// One of the three processes: answers each call it reads until its input ends.
static void serve(int in, int out) {
    int fds[3], on[3] = {0, 0, 1};
    for (int i = 0; i < 3; i++)
        if ((fds[i] = open(files[on[i]], O_RDWR)) < 0) die("open");
    int ready = 0;
    if (write(out, &ready, sizeof ready) != sizeof ready) _exit(2);
    struct call c;
    while (read(in, &c, sizeof c) == sizeof c) {
        int result = 0;
        switch (c.what) {
        case 'L': result = setlk(fds[c.fd], c.type, SEEK_SET, c.start, c.length); break;
        case 'C': {
            if (close(fds[c.fd]) != 0) result = errno;
            int again = open(files[on[c.fd]], O_RDWR);
            if (again < 0) die("open");
            fds[c.fd] = again;
            break;
        }
        case 'D':
            if (dup2(fds[c.fd], fds[c.other]) < 0) result = errno;
            on[c.other] = on[c.fd];
            break;
        case 'O': {
            int again = open(files[on[c.fd]], O_RDONLY);
            if (again < 0 || close(again) != 0) result = errno;
            break;
        }
        case 'F': {
            pid_t child = fork();
            if (child == 0) _exit(0);
            if (child < 0 || waitpid(child, NULL, 0) != child) result = errno;
            break;
        }
        case 'X': _exit(0);
        }
        if (write(out, &result, sizeof result) != sizeof result) _exit(2);
    }
    _exit(0);
}

static int to[3], from[3];
static pid_t pids[3];

static void start(int i) {
    int asks[2], answers[2];
    if (pipe2(asks, O_CLOEXEC) != 0 || pipe2(answers, O_CLOEXEC) != 0) die("pipe2");
    fflush(stdout);
    pids[i] = fork();
    if (pids[i] < 0) die("fork");
    if (pids[i] == 0) {
        close(asks[1]);
        close(answers[0]);
        for (int j = 0; j < 3; j++)
            if (j != i && to[j] > 0) {
                close(to[j]);
                close(from[j]);
            }
        serve(asks[0], answers[1]);
    }
    close(asks[0]);
    close(answers[1]);
    to[i] = asks[1];
    from[i] = answers[0];
    int ready;
    if (read(from[i], &ready, sizeof ready) != sizeof ready) die("start");
}

static void stop(int i) {
    close(to[i]);
    close(from[i]);
    to[i] = from[i] = 0;
    pid_t ended = pids[i];
    pid_t reaped = waitpid(ended, NULL, 0);
    if (reaped != ended) die("waitpid");
}

static int ask(int i, const struct call *c) {
    int result;
    if (write(to[i], c, sizeof *c) != sizeof *c || read(from[i], &result, sizeof result) != sizeof result)
        die("ask");
    return result;
}

static void traces(int count, int calls) {
    int watch[2];
    for (int f = 0; f < 2; f++)
        if ((watch[f] = open(files[f], O_RDWR | O_CREAT | O_CLOEXEC, 0600)) < 0) die("watch");
    for (int t = 1; t <= count; t++) {
        rng = 0x9E3779B97F4A7C15ULL * (unsigned long long)t + 1;
        for (int i = 0; i < 3; i++) start(i);
        for (int n = 0; n < calls; n++) {
            int i = (int)(rnd() % 3);
            struct call c;
            memset(&c, 0, sizeof c);
            unsigned which = rnd() % 40;
            c.fd = (int)(rnd() % 3);
            printf("T %d %d ", t, i);
            int result = 0;
            if (which < 34) {
                static const int types[] = {F_RDLCK, F_WRLCK, F_UNLCK};
                unsigned type = rnd() % 3;
                c.what = 'L';
                c.type = types[type];
                c.start = rnd() % 12;
                c.length = rnd() % 8 == 0 ? 0 : 1 + rnd() % 6;
                // Backwards, as far as the start of the file allows.
                if (c.length != 0 && c.start >= c.length && rnd() % 4 == 0) c.length = -c.length;
                printf("L %d %c %lld %lld", c.fd, "rwu"[type], c.start, c.length);
                result = ask(i, &c);
            } else if (which == 34) {
                c.what = 'C';
                printf("C %d", c.fd);
                result = ask(i, &c);
            } else if (which == 35) {
                c.what = 'D';
                c.other = (int)(rnd() % 3);
                printf("D %d %d", c.fd, c.other);
                result = ask(i, &c);
            } else if (which == 36) {
                c.what = 'O';
                printf("O %d", c.fd);
                result = ask(i, &c);
            } else if (which < 39) {
                c.what = 'F';
                printf("F");
                result = ask(i, &c);
            } else {
                c.what = 'X';
                printf("X");
                if (write(to[i], &c, sizeof c) != sizeof c) die("exit");
                stop(i);
                start(i);
            }
            printf(" -> %s", named(result));
            table(watch[0], pids);
            table(watch[1], pids);
            printf("\n");
        }
        for (int i = 0; i < 3; i++) stop(i);
    }
}

static int opened(const char *path, int flags) {
    int fd = open(path, flags, 0600);
    if (fd < 0) die(path);
    return fd;
}

int main(int argc, char **argv) {
    if (argc != 4 || chdir(argv[3]) != 0) die("usage: record-lock TRACES CALLS DIRECTORY");
    alarm(100);
    struct utsname u;
    if (uname(&u) != 0) die("uname");
    printf("# record-lock.c: %s %s %s\n", u.sysname, u.release, u.machine);
    printf("# F_SETLK %d F_RDLCK %d F_WRLCK %d F_UNLCK %d\n", F_SETLK, F_RDLCK, F_WRLCK, F_UNLCK);

    int file = opened("file", O_RDWR | O_CREAT);
    kind("file", "rdwr", file);
    kind("file", "rdonly", opened("file", O_RDONLY));
    kind("file", "wronly", opened("file", O_WRONLY));
    int gone = opened("gone", O_RDWR | O_CREAT);
    unlink("gone");
    kind("file-unlinked", "rdwr", gone);
    kind("directory", "rdonly", opened(".", O_RDONLY));
    kind("dev-null", "rdonly", opened("/dev/null", O_RDONLY));
    kind("dev-null", "wronly", opened("/dev/null", O_WRONLY));
    kind("dev-null", "rdwr", opened("/dev/null", O_RDWR));
    kind("dev-zero", "rdwr", opened("/dev/zero", O_RDWR));
    kind("dev-urandom", "rdonly", opened("/dev/urandom", O_RDONLY));
    int p[2];
    if (pipe(p) != 0) die("pipe");
    kind("pipe", "read", p[0]);
    kind("pipe", "write", p[1]);
    kind("tcp", "rdwr", socket(AF_INET, SOCK_STREAM, 0));
    kind("udp", "rdwr", socket(AF_INET, SOCK_DGRAM, 0));
    kind("epoll", "rdwr", epoll_create1(0));
    kind("inotify", "rdonly", inotify_init1(0));
    kind("closed", "-", 900);

    static const int types[] = {-1, F_RDLCK, F_WRLCK, F_UNLCK, 3, 4, 32, 256};
    for (int i = 0; i < 8; i++) argument(file, types[i], SEEK_SET, 0, 1);
    static const int whences[] = {-1, SEEK_SET, 3, 4};
    for (int i = 0; i < 4; i++) argument(file, F_RDLCK, whences[i], 0, 1);
    static const long long starts[] = {LLONG_MIN, -1, 0, 1, 5, LLONG_MAX - 1, LLONG_MAX};
    static const long long lengths[] = {LLONG_MIN, -6, -5, -2, -1, 0, 1, 2, LLONG_MAX - 5, LLONG_MAX - 1, LLONG_MAX};
    for (int i = 0; i < 7; i++)
        for (int j = 0; j < 11; j++) argument(file, F_RDLCK, SEEK_SET, starts[i], lengths[j]);
    argument(file, F_UNLCK, SEEK_SET, -1, 1);
    argument(file, F_UNLCK, SEEK_SET, 5, LLONG_MAX);
    argument(file, 3, SEEK_SET, -1, 1);
    argument(file, 3, 9, 5, LLONG_MAX);
    argument(file, 3, SEEK_SET, 5, LLONG_MAX);

    // Raw commands, with a pointer into the top half of the address space.
    struct flock *bad = (struct flock *)-4096L;
    printf("P open %s\n", fcntl(file, F_SETLK, bad) == 0 ? "0" : named(errno));
    printf("P closed %s\n", fcntl(900, F_SETLK, bad) == 0 ? "0" : named(errno));
    printf("P closed-bad-type %s\n", named(setlk(900, 9, SEEK_SET, 0, 1)));
    int readonly = opened("file", O_RDONLY);
    printf("P rdonly-wrlck-bad-type %s\n", named(setlk(readonly, 9, SEEK_SET, 0, 1)));
    printf("P rdonly-wrlck-overflow %s\n", named(setlk(readonly, F_WRLCK, SEEK_SET, 5, LLONG_MAX)));

    // One child, asked through a pipe pair, holds or tries each.
    int first = opened("held", O_RDWR | O_CREAT);
    if (link("held", "held-again") != 0) die("link");
    if (setlk(first, F_WRLCK, SEEK_SET, 0, 0) != 0) die("lock");
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        int mine = opened("held", O_RDWR), again = opened("held-again", O_RDWR);
        printf("H setlk-other %s\n", named(setlk(mine, F_RDLCK, SEEK_SET, 0, 1)));
        printf("H setlk-other-by-second-name %s\n", named(setlk(again, F_RDLCK, SEEK_SET, 0, 1)));
        printf("H setlk-inherited-descriptor %s\n", named(setlk(first, F_RDLCK, SEEK_SET, 0, 1)));
        printf("H flock-ex-against-setlk %s\n", flock(mine, LOCK_EX | LOCK_NB) == 0 ? "0" : named(errno));
        fflush(stdout);
        _exit(0);
    }
    if (waitpid(child, NULL, 0) != child) die("waitpid");

    static const char *const kinds[] = {"epoll", "inotify", "tcp"};
    for (int held = 0; held < 3; held++) {
        for (int tried = 0; tried < 3; tried++) {
            int mine = held == 0 ? epoll_create1(0) : held == 1 ? inotify_init1(0) : socket(AF_INET, SOCK_STREAM, 0);
            int unrelated = inotify_init1(0);
            // An inotify instance is open for reading alone.
            int mode = held == 1 ? F_RDLCK : F_WRLCK;
            int locked = setlk(mine, mode, SEEK_SET, 0, 1);
            if (locked != 0) die("lock");
            int go[2], done[2];
            if (pipe(go) != 0 || pipe(done) != 0) die("pipe");
            fflush(stdout);
            pid_t second = fork();
            if (second == 0) {
                int theirs =
                    tried == 0 ? epoll_create1(0) : tried == 1 ? inotify_init1(0) : socket(AF_INET, SOCK_STREAM, 0);
                int wanted = tried == 1 ? F_RDLCK : F_WRLCK;
                char byte;
                int first_try = setlk(theirs, wanted, SEEK_SET, 0, 1);
                setlk(theirs, F_UNLCK, SEEK_SET, 0, 1);
                if (write(done[1], "x", 1) != 1 || read(go[0], &byte, 1) != 1) _exit(2);
                int second_try = setlk(theirs, wanted, SEEK_SET, 0, 1);
                printf("I %s-%s %s-%s", kinds[held], mode == F_RDLCK ? "read" : "write", kinds[tried],
                       wanted == F_RDLCK ? "read" : "write");
                printf(" %s", named(first_try));
                printf(" %s\n", named(second_try));
                fflush(stdout);
                _exit(0);
            }
            char byte;
            if (read(done[0], &byte, 1) != 1) die("read");
            close(unrelated);
            if (write(go[1], "x", 1) != 1) die("write");
            pid_t reaped_second = waitpid(second, NULL, 0);
            if (reaped_second != second) die("waitpid");
            close(mine);
            for (int i = 0; i < 2; i++) {
                close(go[i]);
                close(done[i]);
            }
        }
    }

    int count = atoi(argv[1]);
    int calls = atoi(argv[2]);
    traces(count, calls);
    return 0;
}
