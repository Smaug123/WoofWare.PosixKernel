// Measures Darwin's futimens(3), which its libc makes with fsetattrlist(2),
// against utimensat(2) of the same object, which utimensat-rules.c
// (docs/plans/2026-08-23-posix-kernel-extraction/) measured alone.
//
// Each line is
//
//   <section> <object> <times> <futimens> <moved> <utimensat> <moved>
//
// where an answer is "ok" or an errno's name, and <moved> lists the object's
// timestamps that changed, as utimensat-rules.c prints them: a (access),
// m (modification), c (status change) and b (birth), each with its value, or
// "now" if it lies between 50 ms before the call and 1 ms after its return
// (the clock read here has only microseconds); "now/us" is a "now" with no
// digits below the microsecond. "-" in the last two columns means the object
// has no name to give utimensat.
//
// Sections:
//   FILE    a descriptor on a named object: the caller's f (0644) opened
//           O_RDONLY, O_WRONLY and O_RDWR, ro (0444), none (0200, O_WRONLY),
//           a directory; root's /private/etc/hosts (0644), /private/tmp (1777)
//           and /dev/null (0666); and gone, a file unlinked while open.
//   OTHER   each end of a pipe, a Unix-domain socket, an Internet socket, a
//           kqueue, a descriptor not held, and -1.
//   NSEC    f, with a nanosecond field out of range, or beside a marker.
//   LIBC    /private/tmp by fsetattrlist(2) and setattrlist(2) themselves, with
//           both times now and with or without FSOPT_UTIMES_NULL, which tells
//           the kernel that the times are now. <times> is the option.
//
// Times arguments: NULL (a null pointer), or a pair "access/modification" of
// NOW (UTIME_NOW), OMIT (UTIME_OMIT), X (1500000000.333333333 for access,
// 1600000000.444444444 for modification) or E (1100000000.555555555, before
// every initial time).
//
// Each object is made afresh for each call, with access time
// 1000000000.111111111 and modification time 1200000000.222222222. Root's
// objects cannot be. The rows on /private/tmp by name move its times to now,
// as creating a file there does.
//
//   cc -Wall -O0 -o futimens-darwin futimens-darwin.c
//   ./futimens-darwin "$(mktemp -d /private/tmp/futimens-darwin.XXXXXX)"
//
// Measured 2026-12-22 on Darwin 27.3 arm64 (uid 501, APFS); the output is
// beside this file, and WoofWare.PosixKernel.Test/TestUTimensAt.fs replays it.
// Between runs a status-change time now and then falls on a whole microsecond
// ("now/us"), and other processes write to /dev/null.
//
// What it says: on a file or a directory, futimens stores and moves what
// utimensat does, but always needs the object's owner (EACCES), where
// utimensat lets anyone who may write the object set both times to now. The
// libc makes that difference: it passes FSOPT_UTIMES_NULL for utimensat and
// not for futimens. Both times UTIME_OMIT succeeds on anyone's. Every other
// kind of descriptor is EINVAL whatever the times, and one not held EBADF.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

static void die(const char *what) {
    perror(what);
    exit(2);
}

static const char *en(int e) {
    switch (e) {
    case 0: return "ok";
    case EACCES: return "EACCES";
    case EPERM: return "EPERM";
    case EBADF: return "EBADF";
    case EINVAL: return "EINVAL";
    case EFAULT: return "EFAULT";
    case ENOTSUP: return "ENOTSUP";
    case ENOENT: return "ENOENT";
    default: {
        static char bufs[2][32];
        static int next;
        char *buf = bufs[next];
        next = 1 - next;
        snprintf(buf, 32, "errno%d", e);
        return buf;
    }
    }
}

static long long ns(struct timespec t) { return (long long)t.tv_sec * 1000000000LL + t.tv_nsec; }

static void one(char *out, size_t size, char letter, struct timespec before, struct timespec after,
                long long start, long long end) {
    long long earlier = ns(before);
    long long value = ns(after);
    if (value == earlier) return;
    size_t used = strlen(out);
    if (value >= start - 50000000LL && value <= end + 1000000LL) {
        const char *digits = after.tv_nsec % 1000 == 0 ? "/us" : "";
        snprintf(out + used, size - used, "%s%c=now%s", used ? "," : "", letter, digits);
    } else {
        // The instant, not the two fields: tv_nsec counts forwards from a
        // negative tv_sec.
        long long magnitude = value < 0 ? -value : value;
        snprintf(out + used, size - used, "%s%c=%s%lld.%09lld", used ? "," : "", letter,
                 value < 0 ? "-" : "", magnitude / 1000000000LL, magnitude % 1000000000LL);
    }
}

static void moved(char *out, size_t size, const struct stat *before, const struct stat *after,
                  long long start, long long end) {
    out[0] = '\0';
    one(out, size, 'a', before->st_atimespec, after->st_atimespec, start, end);
    one(out, size, 'm', before->st_mtimespec, after->st_mtimespec, start, end);
    one(out, size, 'c', before->st_ctimespec, after->st_ctimespec, start, end);
    one(out, size, 'b', before->st_birthtimespec, after->st_birthtimespec, start, end);
    if (out[0] == '\0') snprintf(out, size, "none");
}

struct request { const char *name; int null; struct timespec times[2]; };

#define NOW {0, UTIME_NOW}
#define OMIT {0, UTIME_OMIT}
#define XA {1500000000, 333333333}
#define XM {1600000000, 444444444}
#define E {1100000000, 555555555}

static const struct request requests[] = {
    {"NULL", 1, {OMIT, OMIT}},   {"NOW/NOW", 0, {NOW, NOW}},  {"NOW/OMIT", 0, {NOW, OMIT}},
    {"OMIT/NOW", 0, {OMIT, NOW}}, {"X/X", 0, {XA, XM}},        {"X/OMIT", 0, {XA, OMIT}},
    {"OMIT/X", 0, {OMIT, XM}},   {"NOW/X", 0, {NOW, XM}},     {"X/NOW", 0, {XA, NOW}},
    {"E/E", 0, {E, E}},          {"OMIT/E", 0, {OMIT, E}},    {"OMIT/OMIT", 0, {OMIT, OMIT}},
};

static const struct request odd[] = {
    {"BAD/OMIT", 0, {{5, 1000000000}, OMIT}}, {"OMIT/BAD", 0, {OMIT, {5, 1000000000}}},
    {"NEG/OMIT", 0, {{5, -3}, OMIT}},         {"OMIT/NEG", 0, {OMIT, {5, -3}}},
    {"BAD/NOW", 0, {{5, 1000000000}, NOW}},   {"NOW/BAD", 0, {NOW, {5, 1000000000}}},
    {"BIG/OMIT", 0, {{5, 2500000000L}, OMIT}}, {"NEGSEC/OMIT", 0, {{-5, 7}, OMIT}},
    {"OMIT/NEGSEC", 0, {OMIT, {-5, 7}}},
};

struct object { const char *name; const char *path; int mode; int flags; };

static const struct object objects[] = {
    {"f:r", "f", 0644, O_RDONLY},   {"f:w", "f", 0644, O_WRONLY}, {"f:rw", "f", 0644, O_RDWR},
    {"ro:r", "ro", 0444, O_RDONLY}, {"none:w", "none", 0200, O_WRONLY},
    {"d:r", "d", 0755, O_RDONLY},   {"gone:rw", "gone", 0644, O_RDWR},
    {"hosts:r", "/private/etc/hosts", 0, O_RDONLY}, {"tmp:r", "/private/tmp", 0, O_RDONLY},
    {"null:r", "/dev/null", 0, O_RDONLY},
};

static int ours(const struct object *o) { return o->path[0] != '/'; }

static void make(const struct object *o) {
    if (!ours(o)) return;
    unlink(o->path);
    rmdir(o->path);
    if (strcmp(o->path, "d") == 0) {
        if (mkdir("d", 0755) != 0) die("mkdir");
    } else {
        int fd = open(o->path, O_CREAT | O_EXCL | O_WRONLY, 0600);
        if (fd < 0) die("create");
        close(fd);
        if (chmod(o->path, (mode_t)o->mode) != 0) die("chmod");
    }
    struct timespec initial[2] = {{1000000000, 111111111}, {1200000000, 222222222}};
    if (utimensat(AT_FDCWD, o->path, initial, 0) != 0) die("initial times");
}

static long long clock_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_REALTIME, &t);
    return ns(t);
}

// One call on one fresh object: by its descriptor, or by its name.
static void call(const struct object *o, const struct request *r, int by_name, char *answer,
                 size_t answer_size, char *what, size_t what_size) {
    make(o);
    int fd = open(o->path, o->flags);
    if (fd < 0) die(o->name);
    int gone = strcmp(o->path, "gone") == 0;
    if (gone) {
        if (by_name) {
            snprintf(answer, answer_size, "-");
            snprintf(what, what_size, "-");
            close(fd);
            return;
        }
        unlink("gone");
    }
    struct stat before, after;
    if (fstat(fd, &before) != 0) die("fstat before");
    const struct timespec *times = r->null ? NULL : r->times;
    long long start = clock_ns();
    errno = 0;
    int rc = by_name ? utimensat(AT_FDCWD, o->path, times, 0) : futimens(fd, times);
    int error = rc == 0 ? 0 : errno;
    long long end = clock_ns();
    if (fstat(fd, &after) != 0) die("fstat after");
    const char *name = en(error);
    snprintf(answer, answer_size, "%s", name);
    moved(what, what_size, &before, &after, start, end);
    close(fd);
}

static void file_row(const char *section, const struct object *o, const struct request *r) {
    char by_fd[32], fd_moved[256], by_name[32], name_moved[256];
    call(o, r, 0, by_fd, sizeof by_fd, fd_moved, sizeof fd_moved);
    call(o, r, 1, by_name, sizeof by_name, name_moved, sizeof name_moved);
    printf("%s\t%s\t%s\t%s\t%s\t%s\t%s\n", section, o->name, r->name, by_fd, fd_moved, by_name,
           name_moved);
}

static void other_row(const char *object, int fd, const struct request *r) {
    struct stat before, after;
    memset(&before, 0, sizeof before);
    memset(&after, 0, sizeof after);
    int statted = fstat(fd, &before);
    long long start = clock_ns();
    errno = 0;
    int rc = futimens(fd, r->null ? NULL : r->times);
    int error = rc == 0 ? 0 : errno;
    long long end = clock_ns();
    char what[256];
    if (statted == 0) {
        if (fstat(fd, &after) != 0) die("fstat after");
        moved(what, sizeof what, &before, &after, start, end);
    } else {
        snprintf(what, sizeof what, "none");
    }
    const char *name = en(error);
    printf("OTHER\t%s\t%s\t%s\t%s\t-\t-\n", object, r->name, name, what);
}

// Not in the SDK's <sys/attr.h>; xnu's names it.
#ifndef FSOPT_UTIMES_NULL
#define FSOPT_UTIMES_NULL 0x00000400
#endif

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s <empty-scratch-dir>\n", argv[0]);
        return 2;
    }
    if (chdir(argv[1]) != 0) die("chdir");
    umask(0);
    struct utsname u;
    uname(&u);
    int uid = (int)geteuid();
    if (uid == 0) {
        // Root may set any times, and would set those of the real files.
        fprintf(stderr, "run this as an ordinary user\n");
        return 2;
    }
    printf("KERNEL\t%s %s %s\tuid=%d\n", u.sysname, u.release, u.machine, uid);

    size_t request_count = sizeof requests / sizeof *requests;
    size_t odd_count = sizeof odd / sizeof *odd;

    for (size_t o = 0; o < sizeof objects / sizeof *objects; o++)
        for (size_t r = 0; r < request_count; r++) file_row("FILE", &objects[o], &requests[r]);
    for (size_t r = 0; r < odd_count; r++) file_row("NSEC", &objects[0], &odd[r]);

    int fds[2], sockets[2];
    if (pipe(fds) != 0) die("pipe");
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) != 0) die("socketpair");
    int inet = socket(AF_INET, SOCK_STREAM, 0);
    if (inet < 0) die("socket");
    int kq = kqueue();
    if (kq < 0) die("kqueue");
    const struct { const char *name; int fd; } others[] = {
        {"pipe:r", fds[0]}, {"pipe:w", fds[1]}, {"unix", sockets[0]}, {"inet", inet},
        {"kqueue", kq},     {"closed", 4242},   {"minus1", -1},
    };
    for (size_t o = 0; o < sizeof others / sizeof *others; o++) {
        for (size_t r = 0; r < request_count; r++) other_row(others[o].name, others[o].fd, &requests[r]);
        for (size_t r = 0; r < odd_count; r++) other_row(others[o].name, others[o].fd, &odd[r]);
    }
    int shared = open("/private/tmp", O_RDONLY);
    if (shared < 0) die("open /private/tmp");
    struct attrlist attributes;
    memset(&attributes, 0, sizeof attributes);
    attributes.bitmapcount = ATTR_BIT_MAP_COUNT;
    attributes.commonattr = ATTR_CMN_MODTIME | ATTR_CMN_ACCTIME;
    for (int null = 0; null < 2; null++) {
        struct timespec now[2];
        clock_gettime(CLOCK_REALTIME, &now[0]);
        now[1] = now[0];
        unsigned options = null ? FSOPT_UTIMES_NULL : 0;
        errno = 0;
        int by_fd = fsetattrlist(shared, &attributes, now, sizeof now, options);
        int fd_error = by_fd == 0 ? 0 : errno;
        errno = 0;
        int by_name = setattrlist("/private/tmp", &attributes, now, sizeof now, options);
        int name_error = by_name == 0 ? 0 : errno;
        const char *fd_name = en(fd_error);
        const char *name_name = en(name_error);
        printf("LIBC\ttmp\t%s\t%s\t-\t%s\t-\n", null ? "UTIMES_NULL" : "0", fd_name, name_name);
    }
    unlink("f"); unlink("ro"); unlink("none"); unlink("gone"); rmdir("d");
    printf("DONE\n");
    return 0;
}
