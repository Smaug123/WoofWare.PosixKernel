// Measures sendfile(2) from an offset given with the call: Linux's
// sendfile(out, in, &offset, count), and Darwin's
// sendfile(in, out, offset, &count, NULL, 0).
//
// An answer is the count sent, or the errno's name; on Darwin, whose count is in
// a cell of the caller's, one that failed having stored in it is the name, "+"
// and what it stored. An answer for which a SIGPIPE was raised is followed by
// "!".
//
// Sections:
//   G  every kind of output with every kind of input: the answers for each
//      offset and count of `asked`, below, in order. The files hold the ten
//      bytes 0123456789, but for the empty one.
//   P  what a call sends: the offset, the count, the answer, the bytes that
//      came, the input descriptor's own offset afterwards (it was 7), and
//      whether the input's access time moved from 1000 s.
//   T  an output and an input: for counts 4 and 0, for 4 from past the file's
//      end, and for -1, the answer and whether the input's access time moved
//      from 1000 s.
//   C  the output's connection: its state, and what T gives, after a first call
//      for 4.
//   F  a file of 8 MiB to a non-blocking socket whose peer reads nothing: how
//      many bytes a write(2) of it all takes on one connection and sendfile on
//      another, in turn until each answers EAGAIN: the answers. Then, with
//      the buffers full, what T gives; and, once the output's send side is shut
//      (F shut), what T gives.
//   W  whole transfers of one size to a non-blocking socket whose peer reads
//      nothing, until one does not fit: the size, whether sendfile made as many
//      as write(2), and how many each made.
//   B  a file of 8 MiB to a blocking socket whose peer reads it all: the answer,
//      how many bytes came, and how many were wrong.
//   R  a file of 8 MiB to a socket, blocking or not, whose peer has closed, so
//      that the call's own bytes reset the connection, ten times over: each
//      different outcome, which is the errno (0 if none), whether the count was
//      none, part or all, whether SIGPIPE was raised, SO_ERROR afterwards, and
//      what a second call for 4 bytes answered. "write" is a write(2) of the
//      same bytes.
//   A  a call for 7 MiB of a file of 8 MiB from offset 12345, asleep on a
//      blocking socket whose peer reads nothing, having sent some of the bytes,
//      or none because the buffers were full: which, what then happened, "close-
//      waits" if a close of the input's descriptor returned only once the call
//      had, "sleeps-on" if it went on until its peer read, the errno (0 if none),
//      whether the count was none, part, all or, if more than was asked for,
//      OVER, whether SIGPIPE was raised, whether the input's access time had
//      moved from 1000 s before the peer read anything, SO_ERROR afterwards, what
//      a second call for 4 bytes answered, and, where the peer could still read,
//      whether as many bytes came in all as the count said, or some number of
//      times it, and whether they were `right`, the file's from the offset on, or
//      half as many of those twice over (`AGAIN`).
//   L  the output's fcntl(F_GETFL) before and after a call that sent 4 bytes,
//      and after a write(2) of 1, in hexadecimal.
//   M  four bytes sent and not read yet, and the file then overwritten with
//      "wxyz": the bytes the peer reads.
//   Z  Linux: how many of every call above left the caller's offset cell at
//      anything but the offset given plus the count answered; and how many of
//      those from /dev/urandom.
//
//   cc -Wall -O0 -pthread -o sendfile sendfile.c
//   ./sendfile "$(mktemp -d /private/tmp/sendfile.XXXXXX)"
//
// and, on Linux, run-linux.sh. It makes files in the directory it is given, and
// loopback connections.
#define _GNU_SOURCE
#include <arpa/inet.h>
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
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/utsname.h>
#include <unistd.h>
#ifdef __APPLE__
#include <sys/event.h>
#else
#include <sys/epoll.h>
#include <sys/inotify.h>
#include <sys/sendfile.h>
#endif

static void die(const char *what) {
    perror(what);
    exit(2);
}

static const char *named(int error) {
    static char other[32];
    switch (error) {
    case EBADF: return "EBADF";
    case EINVAL: return "EINVAL";
    case EAGAIN: return "EAGAIN";
    case ENOTSOCK: return "ENOTSOCK";
    case ENOTCONN: return "ENOTCONN";
    case EPIPE: return "EPIPE";
    case ESPIPE: return "ESPIPE";
    case EOVERFLOW: return "EOVERFLOW";
    case ENOTSUP: return "ENOTSUP";
    case EISDIR: return "EISDIR";
    case ECONNRESET: return "ECONNRESET";
    case EINTR: return "EINTR";
    case EDESTADDRREQ: return "EDESTADDRREQ";
    case EFBIG: return "EFBIG";
    case ENXIO: return "ENXIO";
    default: snprintf(other, sizeof other, "errno%d", error); return other;
    }
}

static volatile sig_atomic_t raised;
static void on_sigpipe(int signo) {
    (void)signo;
    raised = 1;
}

struct answer {
    int error;
    // The count sent, or, beside an error, stored; and whether one was.
    long long sent;
    int stored;
    int raised;
};

#ifndef __APPLE__
// How many calls transfer() has made, and how many left the offset cell at
// anything but the offset given plus the count answered.
// The second of each counts the calls from /dev/urandom, open as random_input.
static atomic_int calls[2];
static atomic_int astray[2];
static int random_input = -1;
#endif

static struct answer transfer(int out, int in, long long offset, long long count) {
    struct answer a;
    raised = 0;
    errno = 0;
#ifdef __APPLE__
    off_t length = count;
    int rc = sendfile(in, out, offset, &length, NULL, 0);
    a.error = rc == 0 ? 0 : errno;
    a.stored = length != count;
    a.sent = rc == 0 || a.stored ? length : 0;
#else
    off_t at = offset;
    ssize_t rc = sendfile(out, in, &at, (size_t)count);
    a.error = rc >= 0 ? 0 : errno;
    a.sent = rc >= 0 ? rc : 0;
    a.stored = 0;
    int random = in == random_input;
    atomic_fetch_add(&calls[random], 1);
    if (at != offset + a.sent) atomic_fetch_add(&astray[random], 1);
#endif
    a.raised = raised;
    return a;
}

static void show(struct answer a) {
    if (a.error == 0)
        printf(" %lld", a.sent);
    else if (a.stored)
        printf(" %s+%lld", named(a.error), a.sent);
    else
        printf(" %s", named(a.error));
    if (a.raised) printf("!");
}

static int opened(const char *path, int flags) {
    int fd = open(path, flags, 0644);
    if (fd < 0) die(path);
    return fd;
}

static void connected(int pair[2]) {
    struct sockaddr_in address;
    memset(&address, 0, sizeof address);
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t length = sizeof address;
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    if (listener < 0 || bind(listener, (struct sockaddr *)&address, length) != 0) die("bind");
    if (listen(listener, 1) != 0 || getsockname(listener, (struct sockaddr *)&address, &length) != 0) die("listen");
    int client = socket(AF_INET, SOCK_STREAM, 0);
    if (client < 0 || connect(client, (struct sockaddr *)&address, length) != 0) die("connect");
    int server = accept(listener, NULL, NULL);
    if (server < 0) die("accept");
    close(listener);
    pair[0] = client;
    pair[1] = server;
}

static void nonblocking(int fd) {
    if (fcntl(fd, F_SETFL, O_NONBLOCK) != 0) die("O_NONBLOCK");
}

// The offsets and counts of the G rows. The last ends exactly at INT64_MAX.
static const long long asked[][2] = {
    {0, 4},  {0, 0},         {-1, 4},        {-1, 0},
    {0, -1}, {INT64_MAX, 4}, {INT64_MAX, 0}, {INT64_MAX - 4, 4},
};

struct kind {
    const char *name;
    int fd;
};

static void aged(const char *path) {
    struct timespec times[2] = {{1000, 0}, {2000, 0}};
    if (utimensat(AT_FDCWD, path, times, 0) != 0) die("utimensat");
}

static int moved(int fd) {
    struct stat st;
    if (fstat(fd, &st) != 0) die("fstat");
    return st.st_atime != 1000;
}

// What T gives, on one line.
static void timed(int out, int in, const char *path, long long end) {
    const long long calls[][2] = {{0, 4}, {0, 0}, {end + 90, 4}, {0, -1}};
    for (int i = 0; i < 4; i++) {
        aged(path);
        struct answer a = transfer(out, in, calls[i][0], calls[i][1]);
        int read_time = moved(in);
        show(a);
        printf(" %d", read_time);
        usleep(50000);
    }
    printf("\n");
}

static void sent(long long offset, long long count) {
    int pair[2];
    connected(pair);
    int in = opened("ten", O_RDONLY);
    aged("ten");
    if (lseek(in, 7, SEEK_SET) != 7) die("lseek");
    struct answer a = transfer(pair[0], in, offset, count);
    if (shutdown(pair[0], SHUT_WR) != 0) die("shutdown");
    char came[64];
    int total = 0;
    ssize_t n;
    while ((n = read(pair[1], came + total, sizeof came - (size_t)total)) > 0) total += (int)n;
    printf("P %lld %lld", offset, count);
    show(a);
    printf(" [%.*s]", total, came);
    long long at = lseek(in, 0, SEEK_CUR);
    int read_time = moved(in);
    printf(" %lld %d\n", at, read_time);
    close(in);
    close(pair[0]);
    close(pair[1]);
}

enum state { OPEN, PEER_CLOSED, PEER_SHUT_WRITE, BOTH_SHUT, PEER_CLOSED_AFTER_SHUT, RESET, SHUT_WRITE, SHUT_WRITE_RESET };

static void state(const char *name, enum state wanted) {
    int pair[2];
    connected(pair);
    int in = opened("ten", O_RDONLY);
    if (wanted == PEER_CLOSED) close(pair[1]);
    if (wanted == PEER_SHUT_WRITE && shutdown(pair[1], SHUT_WR) != 0) die("shutdown");
    if (wanted == BOTH_SHUT || wanted == PEER_CLOSED_AFTER_SHUT) {
        if (shutdown(pair[0], SHUT_WR) != 0) die("shutdown");
        usleep(20000);
        if (wanted == PEER_CLOSED_AFTER_SHUT) close(pair[1]);
        else if (shutdown(pair[1], SHUT_WR) != 0) die("shutdown");
    }
    if (wanted == SHUT_WRITE_RESET && shutdown(pair[0], SHUT_WR) != 0) die("shutdown");
    if (wanted == RESET || wanted == SHUT_WRITE_RESET) {
        struct linger linger = {1, 0};
        if (setsockopt(pair[1], SOL_SOCKET, SO_LINGER, &linger, sizeof linger) != 0) die("SO_LINGER");
        close(pair[1]);
    }
    if (wanted == SHUT_WRITE && shutdown(pair[0], SHUT_WR) != 0) die("shutdown");
    usleep(50000);
    printf("C %s", name);
    aged("ten");
    struct answer a = transfer(pair[0], in, 0, 4);
    int read_time = moved(in);
    show(a);
    printf(" %d", read_time);
    usleep(50000);
    timed(pair[0], in, "ten", 10);
    close(in);
    close(pair[0]);
    if (wanted == OPEN || wanted == SHUT_WRITE || wanted == PEER_SHUT_WRITE || wanted == BOTH_SHUT) close(pair[1]);
}

#define BIG (8 << 20)
static unsigned char big[BIG];

static void *reader(void *given) {
    static long long result[2];
    static unsigned char came[1 << 16];
    int fd = *(int *)given;
    long long total = 0, wrong = 0;
    ssize_t n;
    while ((n = read(fd, came, sizeof came)) > 0) {
        for (ssize_t i = 0; i < n; i++) wrong += came[i] != big[total + i];
        total += n;
    }
    result[0] = total;
    result[1] = wrong;
    return result;
}

// What a call to a peer that has closed comes to, as one word.
static void own_reset(int by_write, int blocking, int large, char *outcome, size_t size) {
    int pair[2];
    connected(pair);
    close(pair[1]);
    usleep(20000);
    if (!blocking) nonblocking(pair[0]);
    struct answer a;
    if (by_write) {
        raised = 0;
        ssize_t n = write(pair[0], big, BIG);
        a.error = n < 0 ? errno : 0;
        a.sent = n < 0 ? 0 : n;
        a.raised = raised;
    } else {
        a = transfer(pair[0], large, 0, BIG);
    }
    usleep(20000);
    int error = 0;
    socklen_t length = sizeof error;
    if (getsockopt(pair[0], SOL_SOCKET, SO_ERROR, &error, &length) != 0) die("SO_ERROR");
    struct answer again = transfer(pair[0], large, 0, 4);
    snprintf(outcome, size, "%s,%s,%d,", a.error == 0 ? "0" : named(a.error),
             a.sent == 0 ? "none" : a.sent == BIG ? "all" : "part", a.raised);
    size_t used = strlen(outcome);
    snprintf(outcome + used, size - used, "%s,", error == 0 ? "0" : named(error));
    used = strlen(outcome);
    snprintf(outcome + used, size - used, "%s%s", again.error == 0 ? "sent" : named(again.error), again.raised ? "!" : "");
    close(pair[0]);
}

static void own_resets(int by_write, int blocking, int large) {
    static char seen[10][128];
    int kinds = 0;
    for (int i = 0; i < 10; i++) {
        char outcome[128];
        own_reset(by_write, blocking, large, outcome, sizeof outcome);
        int known = 0;
        for (int k = 0; k < kinds; k++) known |= strcmp(seen[k], outcome) == 0;
        if (!known) strcpy(seen[kinds++], outcome);
    }
    printf("R %s %s", by_write ? "write" : "sendfile", blocking ? "blocking" : "non-blocking");
    for (int k = 0; k < kinds; k++) printf(" %s", seen[k]);
    printf("\n");
}

static void on_usr1(int signo) { (void)signo; }

#define ASLEEP (7 << 20)
#define ASLEEP_FROM 12345
enum event { SIGNAL, SIGNAL_RESTART, PEER_RESETS, PEER_CLOSES, SHUTS_WRITE, CLOSES, CLOSES_INPUT };

struct sleeper {
    int out;
    int in;
    struct answer answer;
    atomic_int done;
};

static void *asleep_in_call(void *given) {
    struct sleeper *sleeper = given;
    sigset_t usr1;
    sigemptyset(&usr1);
    sigaddset(&usr1, SIGUSR1);
    if (pthread_sigmask(SIG_UNBLOCK, &usr1, NULL) != 0) die("pthread_sigmask");
    sleeper->answer = transfer(sleeper->out, sleeper->in, ASLEEP_FROM, ASLEEP);
    atomic_store(&sleeper->done, 1);
    return NULL;
}

struct closer {
    int fd;
    atomic_int done;
};

static void *closing(void *given) {
    struct closer *closer = given;
    close(closer->fd);
    atomic_store(&closer->done, 1);
    return NULL;
}

// Reads the bytes `fd` holds until `quiet` ms pass with none, into `came_there`:
// how many.
static unsigned char came_there[2 * BIG];
static long long drained(int fd, int quiet) {
    long long total = 0;
    for (;;) {
        struct pollfd waiting = {fd, POLLIN, 0};
        int ready = poll(&waiting, 1, quiet);
        if (ready <= 0) break;
        ssize_t n = read(fd, came_there + total, sizeof came_there - (size_t)total);
        if (n <= 0) break;
        total += n;
    }
    return total;
}

// Which bytes the first `total` of `came_there` are: `right`, those of the file
// from ASLEEP_FROM; `AGAIN`, half as many of them, twice over; or `WRONG`.
static const char *which_bytes(long long total) {
    const unsigned char *file = big + ASLEEP_FROM;
    if (total <= BIG - ASLEEP_FROM && memcmp(came_there, file, (size_t)total) == 0) return "right";
    size_t half = (size_t)(total / 2);
    if (total % 2 == 0 && memcmp(came_there, file, half) == 0 && memcmp(came_there + half, file, half) == 0)
        return "AGAIN";
    return "WRONG";
}

static void asleep(int full, const char *name, enum event event) {
    int large = opened("large", O_RDONLY);
    int pair[2];
    connected(pair);
    long long filled = 0;
    if (full) {
        // Bytes of the file's own beginning, so that what follows is not.
        nonblocking(pair[0]);
        for (int still = 0; still < 5;) {
            ssize_t n = write(pair[0], big, 1 << 16);
            if (n > 0) {
                filled += n;
                still = 0;
            } else {
                usleep(20000);
                still++;
            }
        }
        if (fcntl(pair[0], F_SETFL, 0) != 0) die("F_SETFL");
    }
    struct sigaction action;
    memset(&action, 0, sizeof action);
    action.sa_handler = on_usr1;
    action.sa_flags = event == SIGNAL_RESTART ? SA_RESTART : 0;
    if (sigaction(SIGUSR1, &action, NULL) != 0) die("sigaction");

    aged("large");
    struct closer closer;
    memset(&closer, 0, sizeof closer);
    pthread_t closing_thread;
    struct sleeper sleeper;
    memset(&sleeper, 0, sizeof sleeper);
    sleeper.out = pair[0];
    sleeper.in = large;
    pthread_t thread;
    if (pthread_create(&thread, NULL, asleep_in_call, &sleeper) != 0) die("pthread_create");
    usleep(200000);
    if (atomic_load(&sleeper.done)) die("the call did not sleep");
    int peer_reads = 1;
    switch (event) {
    case SIGNAL:
    case SIGNAL_RESTART:
        if (pthread_kill(thread, SIGUSR1) != 0) die("pthread_kill");
        break;
    case PEER_RESETS: {
        struct linger linger = {1, 0};
        if (setsockopt(pair[1], SOL_SOCKET, SO_LINGER, &linger, sizeof linger) != 0) die("SO_LINGER");
        close(pair[1]);
        peer_reads = 0;
        break;
    }
    case PEER_CLOSES:
        close(pair[1]);
        peer_reads = 0;
        break;
    case SHUTS_WRITE:
        if (shutdown(pair[0], SHUT_WR) != 0) die("shutdown");
        break;
    case CLOSES:
        close(pair[0]);
        break;
    case CLOSES_INPUT:
        closer.fd = large;
        if (pthread_create(&closing_thread, NULL, closing, &closer) != 0) die("pthread_create");
        break;
    }
    usleep(200000);
    int ended = atomic_load(&sleeper.done);
    int path_time;
    {
        struct stat st;
        if (stat("large", &st) != 0) die("stat");
        path_time = st.st_atime != 1000;
    }
    printf("A %s %s", full ? "none" : "some", name);
    if (event == CLOSES_INPUT && !atomic_load(&closer.done)) printf(" close-waits");
    long long came = 0;
    if (!ended) {
        // Only reading its bytes will end it.
        printf(" sleeps-on");
        if (peer_reads) came = drained(pair[1], 1500);
        usleep(100000);
        if (!atomic_load(&sleeper.done)) {
            printf(" for-ever\n");
            exit(1);
        }
    }
    pthread_join(thread, NULL);
    if (event == CLOSES_INPUT) pthread_join(closing_thread, NULL);
    struct answer a = sleeper.answer;
    // Darwin raises SIGPIPE for the process, and may run its handler on this
    // thread, after the call has returned.
    usleep(20000);
    a.raised = raised;
    printf(" %s %s %d %d", a.error == 0 ? "0" : named(a.error), a.sent == 0 ? "none" : a.sent == ASLEEP ? "all" : a.sent > ASLEEP ? "OVER" : "part", a.raised, path_time);
    if (event != CLOSES) {
        int error = 0;
        socklen_t length = sizeof error;
        if (getsockopt(pair[0], SOL_SOCKET, SO_ERROR, &error, &length) != 0) die("SO_ERROR");
        printf(" %s", error == 0 ? "0" : named(error));
        if (event != SIGNAL && event != SIGNAL_RESTART && event != CLOSES_INPUT) {
            struct answer again = transfer(pair[0], large, 0, 4);
            show(again);
        }
    }
    if (peer_reads && ended) came = drained(pair[1], 1500);
    if (peer_reads) {
        printf(" %s", came - filled == a.sent ? "as-many" : came - filled == 2 * a.sent ? "TWICE" : came - filled > a.sent ? "MORE" : "FEWER");
        if (!full) printf(" %s", which_bytes(came));
    }
    printf("\n");
    if (event != CLOSES_INPUT) close(large);
    if (event != CLOSES) close(pair[0]);
    if (peer_reads) close(pair[1]);
}

int main(int argc, char **argv) {
    if (argc != 2 || chdir(argv[1]) != 0) die("usage: sendfile DIRECTORY");
    alarm(120);
    signal(SIGPIPE, on_sigpipe);
    // Only the thread that is to be interrupted takes it.
    sigset_t usr1;
    sigemptyset(&usr1);
    sigaddset(&usr1, SIGUSR1);
    if (pthread_sigmask(SIG_BLOCK, &usr1, NULL) != 0) die("pthread_sigmask");
    struct utsname u;
    if (uname(&u) != 0) die("uname");
    printf("# sendfile.c: %s %s %s\n", u.sysname, u.release, u.machine);

    int ten = opened("ten", O_RDWR | O_CREAT | O_EXCL);
    if (write(ten, "0123456789", 10) != 10) die("write");
    for (int i = 0; i < BIG; i++) big[i] = (unsigned char)((i * 7 + i / 251) % 256);
    int large = opened("large", O_RDWR | O_CREAT | O_EXCL);
    if (write(large, big, BIG) != BIG) die("write large");

    int listening = socket(AF_INET, SOCK_STREAM, 0);
    if (listen(listening, 1) != 0) die("listen");
    int idle = socket(AF_INET, SOCK_STREAM, 0);
    int udp = socket(AF_INET, SOCK_DGRAM, 0);
    int local[2], pipes[2], broken[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, local) != 0) die("socketpair");
    if (pipe(pipes) != 0) die("pipe");
    if (pipe(broken) != 0) die("pipe");
    close(broken[0]);
    int rdonly = opened("ten", O_RDONLY);
    int wronly = opened("ten-too", O_WRONLY | O_CREAT | O_EXCL);
    int empty = opened("empty", O_RDONLY | O_CREAT | O_EXCL);
    if (mkdir("sub", 0755) != 0) die("mkdir");
    int directory = opened("sub", O_RDONLY);
    int null_read = opened("/dev/null", O_RDONLY);
    int null_write = opened("/dev/null", O_WRONLY);
    int urandom = opened("/dev/urandom", O_RDONLY);
#ifndef __APPLE__
    random_input = urandom;
#endif
    int target[2];
    connected(target);
#ifdef __APPLE__
    int queue = kqueue();
#else
    int queue = epoll_create1(0);
    int watches = inotify_init1(0);
#endif
    const struct kind outputs[] = {
        {"tcp-connected", target[0]}, {"tcp-idle", idle},       {"tcp-listening", listening},
        {"udp", udp},                 {"unix-pair", local[0]},  {"pipe-write", pipes[1]},
        {"pipe-read", pipes[0]},      {"pipe-broken", broken[1]}, {"file-wronly", wronly},
        {"file-rdonly", rdonly},      {"directory", directory}, {"dev-null-rdonly", null_read},
        {"dev-null-wronly", null_write}, {"event-queue", queue},
#ifndef __APPLE__
        {"inotify", watches},
#endif
        {"closed", 900},
    };
    const struct kind inputs[] = {
        {"file-rdonly", rdonly},      {"file-rdwr", ten},       {"file-wronly", wronly},
        {"empty", empty},             {"directory", directory}, {"dev-null-rdonly", null_read},
        {"dev-null-wronly", null_write}, {"dev-urandom-rdonly", urandom},
        {"pipe-read", pipes[0]},      {"pipe-write", pipes[1]},
        {"tcp-connected", target[1]}, {"tcp-idle", idle},       {"udp", udp},
        {"event-queue", queue},
#ifndef __APPLE__
        {"inotify", watches},
#endif
        {"closed", 901},
    };
    for (size_t o = 0; o < sizeof outputs / sizeof *outputs; o++)
        for (size_t i = 0; i < sizeof inputs / sizeof *inputs; i++) {
            printf("G %s %s", outputs[o].name, inputs[i].name);
            for (size_t c = 0; c < sizeof asked / sizeof *asked; c++) {
                struct answer a = transfer(outputs[o].fd, inputs[i].fd, asked[c][0], asked[c][1]);
                show(a);
            }
            printf("\n");
        }

    static const char *const outs[] = {"tcp-connected", "tcp-idle", "udp", "event-queue"};
    const int fds[] = {target[0], idle, udp, queue};
    for (int i = 0; i < 4; i++) {
        printf("T %s file", outs[i]);
        timed(fds[i], rdonly, "ten", 10);
        printf("T %s directory", outs[i]);
        timed(fds[i], directory, "sub", 10);
    }

    sent(0, 10);
    sent(0, 4);
    sent(3, 4);
    sent(8, 10);
    sent(10, 4);
    sent(100, 4);
    sent(2, 0);
    sent(0, 1LL << 40);

    state("open", OPEN);
    state("peer-closed", PEER_CLOSED);
    state("peer-shut-write", PEER_SHUT_WRITE);
    state("both-shut-write", BOTH_SHUT);
    state("shut-write-peer-closed", PEER_CLOSED_AFTER_SHUT);
    state("reset", RESET);
    state("shut-write", SHUT_WRITE);
    state("shut-write-reset", SHUT_WRITE_RESET);

    int plain[2], filed[2];
    connected(plain);
    connected(filed);
    nonblocking(plain[0]);
    nonblocking(filed[0]);
    printf("F write");
    long long at = 0;
    for (int i = 0; i < 6 && at < BIG; i++) {
        ssize_t n = write(plain[0], big + at, (size_t)(BIG - at));
        printf(" %s", n < 0 ? named(errno) : "");
        if (n < 0) break;
        printf("%zd", n);
        at += n;
        usleep(20000);
    }
    printf("\nF sendfile");
    at = 0;
    for (int i = 0; i < 6 && at < BIG; i++) {
        struct answer a = transfer(filed[0], large, at, BIG - at);
        show(a);
        at += a.sent;
        if (a.sent == 0) break;
        usleep(20000);
    }
    timed(filed[0], large, "large", BIG);
    if (shutdown(filed[0], SHUT_WR) != 0) die("shutdown");
    printf("F shut");
    timed(filed[0], large, "large", BIG);

    // Whole pieces of a size a buffer has room for many of.
    for (int size = 1000; size <= 100000; size *= 10) {
        int one[2], two[2];
        connected(one);
        connected(two);
        nonblocking(one[0]);
        nonblocking(two[0]);
        int written = 0, transferred = 0;
        while (written < 20000 && write(one[0], big, (size_t)size) == size) written++;
        for (;;) {
            struct answer a = transfer(two[0], large, 0, size);
            if (a.error != 0 || a.sent != size || transferred == 20000) break;
            transferred++;
        }
        printf("W %d %s %d %d\n", size, transferred >= written ? "enough" : "FEWER", written, transferred);
        close(one[0]);
        close(one[1]);
        close(two[0]);
        close(two[1]);
    }

    int blocking[2];
    connected(blocking);
    pthread_t thread;
    if (pthread_create(&thread, NULL, reader, &blocking[1]) != 0) die("pthread_create");
    struct answer whole = transfer(blocking[0], large, 0, BIG);
    if (shutdown(blocking[0], SHUT_WR) != 0) die("shutdown");
    void *result;
    pthread_join(thread, &result);
    printf("B");
    show(whole);
    printf(" %lld %lld\n", ((long long *)result)[0], ((long long *)result)[1]);

    for (int by_write = 0; by_write < 2; by_write++)
        for (int blocks = 0; blocks < 2; blocks++) own_resets(by_write, blocks, large);

    static const struct { const char *name; enum event event; } events[] = {
        {"signal", SIGNAL},           {"signal-restart", SIGNAL_RESTART}, {"peer-resets", PEER_RESETS},
        {"peer-closes", PEER_CLOSES}, {"shuts-write", SHUTS_WRITE},       {"closes", CLOSES},
        {"closes-input", CLOSES_INPUT},
    };
    for (int full = 0; full < 2; full++)
        for (size_t e = 0; e < sizeof events / sizeof *events; e++) asleep(full, events[e].name, events[e].event);

    int unread[2];
    connected(unread);
    int flags_before = fcntl(unread[0], F_GETFL);
    struct answer first = transfer(unread[0], rdonly, 0, 4);
    int flags_after = fcntl(unread[0], F_GETFL);
    if (first.error != 0 || first.sent != 4) die("sendfile");
    if (pwrite(ten, "wxyz", 4, 0) != 4) die("pwrite");
    char came[4];
    if (read(unread[1], came, sizeof came) != sizeof came) die("read");
    if (write(unread[0], "x", 1) != 1) die("write");
    int flags_written = fcntl(unread[0], F_GETFL);
    printf("L %x %x %x\n", flags_before, flags_after, flags_written);
    printf("M %.4s\n", came);
#ifndef __APPLE__
    printf("Z %d of %d\n", atomic_load(&astray[0]), atomic_load(&calls[0]));
    printf("Z /dev/urandom %d of %d\n", atomic_load(&astray[1]), atomic_load(&calls[1]));
#endif
    return 0;
}
