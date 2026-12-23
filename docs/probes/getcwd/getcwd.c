// Measures getcwd(3) with a buffer of the caller's: what it answers for every
// permission an owner can hold on the current directory and the two above it,
// for a removed current directory, near PATH_MAX, and with few descriptors to
// spare.
//
// Every row but A's gives one answer for each of these capacities, in order: 0
// to 24, N, N + 1, PATH_MAX - 1, PATH_MAX, PATH_MAX + 1 and 2 * PATH_MAX + 512,
// where N is the path's length without its terminator. An answer is "ok" for the
// whole path, "?" for success with any other, and otherwise the errno's name; one
// that repeats is written once, with "*" and how many there are.
//
// Sections:
//   M  the current directory is <scratch>/g/p/c. Columns: the owner's modes of
//      g, p and c, as one octal digit each.
//   R  the same, with c removed after it was entered. Columns: the modes of p
//      and c; g is 7.
//   U  c's name is 7 characters and p's is 3, which tell apart the levels a
//      capacity is too small at. Columns as M's, over fewer modes.
//   X  the current directory is /, /dev and /dev/fd. Columns: the path.
//   L  paths of about PATH_MAX bytes. Columns: the length, and the owner's mode
//      of the directory above.
//   F  a process with a given number of descriptors to spare, whose current
//      directory is f/c in the scratch directory, or /. Columns: how many, and
//      the modes of f and c, or "/".
//   S  as R, where p also holds something: a file, a directory or a link to a
//      directory. Columns: what, and the modes of p and c.
//   V  only if a second directory is given, which another filesystem is mounted
//      on: the current directory is where it is mounted, or a directory d in
//      it. Columns: which, and the modes of the directory above the mount
//      point, of the mounted root and of d.
//   A  which directories' access times one call moves. Each of g, p and c has
//      an access time before its modification time, so that any read moves it
//      on APFS. Columns: the modes, whether c was removed, and the capacity;
//      then the answer, and of g, p and c the letters of those that moved.
//
//   cc -Wall -O0 -o getcwd getcwd.c
//   ./getcwd "$(mktemp -d /private/tmp/getcwd.XXXXXX)" [<mount point>]
//
// and, on Linux, run-linux.sh. It works in the directories it is given and leaves
// what it made there. Run it as an ordinary user: root ignores modes. For
// section V on macOS, with owners enforced, which an image otherwise ignores:
//
//   d=$(mktemp -d /private/tmp/getcwd-mount.XXXXXX) && mkdir -p "$d/above/mnt"
//   hdiutil create -size 2m -fs HFS+ -volname getcwdprobe "$d/i.dmg"
//   hdiutil attach -nobrowse -owners on -mountpoint "$d/above/mnt" "$d/i.dmg"
//
// Measured 2026-12-23 on Darwin 27.3 arm64 (uid 501, APFS; section V's image is
// HFS+) and Linux 6.18.5 aarch64 (uid 1000, tmpfs, glibc 2.41); the outputs are
// beside this file, and WoofWare.PosixKernel.Test/TestGetCwd.fs replays them.
//
// What it says: Linux's is a system call which asks for no permission, but for a
// path longer than PATH_MAX, which glibc finds by reading each directory above.
// Darwin's is a library routine. It opens "." and asks where that is, which
// answers up to PATH_MAX bytes, then looks the answer up again; where any of that
// fails it reads each directory above instead, from the current one upwards. So it
// fails with EACCES for a current directory it may not search, and for any above it
// may neither search nor read.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <unistd.h>

static void die(const char *what) {
    perror(what);
    exit(2);
}

static const char *name_of(int error) {
    switch (error) {
    case EACCES: return "EACCES";
    case EINVAL: return "EINVAL";
    case EMFILE: return "EMFILE";
    case ENAMETOOLONG: return "ENAMETOOLONG";
    case ENOENT: return "ENOENT";
    case ERANGE: return "ERANGE";
    default: {
        static char other[32];
        snprintf(other, sizeof other, "errno%d", error);
        return other;
    }
    }
}

static char scratch[256];
static char buffer[16384];

// One answer, for the current directory, whose path is `expected`.
static const char *answer(const char *expected, size_t capacity) {
    memset(buffer, 0x55, sizeof buffer);
    errno = 0;
    char *got = getcwd(buffer, capacity);
    int error = errno;
    if (got == NULL) return name_of(error);
    int same = strcmp(got, expected) == 0;
    return same ? "ok" : "?";
}

static void answers(const char *expected) {
    size_t n = strlen(expected);
    size_t capacities[31];
    for (size_t i = 0; i <= 24; i++) capacities[i] = i;
    capacities[25] = n;
    capacities[26] = n + 1;
    capacities[27] = PATH_MAX - 1;
    capacities[28] = PATH_MAX;
    capacities[29] = PATH_MAX + 1;
    capacities[30] = 2 * PATH_MAX + 512;
    char last[32] = "";
    int count = 0;
    for (int i = 0; i <= 31; i++) {
        const char *now = i < 31 ? answer(expected, capacities[i]) : "";
        int same = strcmp(now, last) == 0;
        if (!same && count > 0) printf(count > 1 ? " %s*%d" : " %s", last, count);
        if (!same) count = 0;
        count++;
        snprintf(last, sizeof last, "%s", now);
    }
    printf("\n");
}

static void enter(const char *path) {
    int r = chdir(path);
    if (r != 0) die(path);
}

static void make(const char *path) {
    int r = mkdir(path, 0700);
    if (r != 0) die(path);
}

static void mode(const char *path, int digit) {
    int r = chmod(path, (mode_t)(digit << 6));
    if (r != 0) die(path);
}

// Three nested directories in the scratch directory, and the paths of each.
struct nest {
    char g[300], p[320], c[340];
};

static void nest(struct nest *n, const char *g, const char *p, const char *c) {
    enter(scratch);
    snprintf(n->g, sizeof n->g, "%s/%s", scratch, g);
    snprintf(n->p, sizeof n->p, "%s/%s", n->g, p);
    snprintf(n->c, sizeof n->c, "%s/%s", n->p, c);
    make(n->g);
    make(n->p);
    make(n->c);
    enter(n->c);
}

static void set_modes(const struct nest *n, int g, int p, int c) {
    // From the inside out, since each is reached through those above it.
    mode(n->g, 7);
    mode(n->p, 7);
    mode(n->c, c);
    mode(n->p, p);
    mode(n->g, g);
}

static void put_back(const struct nest *n) {
    mode(n->g, 7);
    mode(n->p, 7);
    mode(n->c, 7);
}

static void section_m(void) {
    struct nest n;
    nest(&n, "g", "p", "c");
    for (int g = 0; g < 8; g++)
        for (int p = 0; p < 8; p++)
            for (int c = 0; c < 8; c++) {
                set_modes(&n, g, p, c);
                printf("M %d%d%d", g, p, c);
                answers(n.c);
            }
    put_back(&n);
}

static void section_r(void) {
    for (int p = 0; p < 8; p++)
        for (int c = 0; c < 8; c++) {
            struct nest n;
            char g[16];
            snprintf(g, sizeof g, "r%d%d", p, c);
            nest(&n, g, "p", "c");
            mode(n.c, c);
            int r = rmdir(n.c);
            if (r != 0) die("rmdir");
            mode(n.p, p);
            printf("R %d%d", p, c);
            answers(n.c);
            mode(n.p, 7);
        }
}

static void section_u(void) {
    static const int digits[] = {0, 1, 4, 5};
    struct nest n;
    nest(&n, "uuuuu", "ppp", "ccccccc");
    for (int g = 0; g < 4; g++)
        for (int p = 0; p < 4; p++)
            for (int c = 0; c < 4; c++) {
                set_modes(&n, digits[g], digits[p], digits[c]);
                printf("U %d%d%d", digits[g], digits[p], digits[c]);
                answers(n.c);
            }
    put_back(&n);
}

static void section_x(void) {
    static const char *paths[] = {"/", "/dev"};
    for (int i = 0; i < 2; i++) {
        enter(paths[i]);
        printf("X %s", paths[i]);
        answers(paths[i]);
    }
}

static void section_l(void) {
    static char path[2 * PATH_MAX];
    for (int length = PATH_MAX - 4; length <= PATH_MAX + 3; length++) {
        enter(scratch);
        char top[16];
        snprintf(top, sizeof top, "l%d", length);
        make(top);
        enter(top);
        snprintf(path, sizeof path, "%s/%s", scratch, top);
        size_t have = strlen(path);
        // Leaves two names, of at least 100 characters, for the last two.
        while ((size_t)length - have > 500) {
            char name[202];
            memset(name, 'd', 200);
            name[200] = 0;
            make(name);
            enter(name);
            strcat(path, "/");
            strcat(path, name);
            have += 201;
        }
        size_t left = (size_t)length - have - 2;
        char first[256];
        char second[256];
        size_t half = left / 2;
        memset(first, 'e', half);
        first[half] = 0;
        memset(second, 'f', left - half);
        second[left - half] = 0;
        make(first);
        enter(first);
        make(second);
        enter(second);
        strcat(path, "/");
        strcat(path, first);
        strcat(path, "/");
        strcat(path, second);
        static const int digits[] = {7, 1, 4};
        for (int i = 0; i < 3; i++) {
            int r = chmod("..", (mode_t)(digits[i] << 6));
            // Mode 4 bars the way to "..", so it is set last and left.
            if (r != 0) die("chmod ..");
            printf("L %d %d", length, digits[i]);
            answers(path);
        }
    }
}

static void section_f(void) {
    struct rlimit before;
    int r = getrlimit(RLIMIT_NOFILE, &before);
    if (r != 0) die("getrlimit");
    char above[300];
    char inner[320];
    snprintf(above, sizeof above, "%s/f", scratch);
    snprintf(inner, sizeof inner, "%s/c", above);
    make(above);
    make(inner);
    static const int modes[][2] = {{5, 5}, {5, 1}, {4, 5}, {4, 1}, {1, 1}};
    for (int spare = 0; spare <= 3; spare++)
        for (int m = 0; m <= 5; m++) {
            // Each descriptor below the limit is open but for the last `spare`.
            struct rlimit limit = before;
            limit.rlim_cur = 20;
            r = setrlimit(RLIMIT_NOFILE, &limit);
            if (r != 0) die("setrlimit");
            if (m < 5) {
                enter(inner);
                mode(inner, modes[m][1]);
                mode(above, modes[m][0]);
            } else {
                enter("/");
            }
            int fds[32];
            int count = 0;
            for (;;) {
                int fd = dup(0);
                int error = errno;
                if (fd < 0 && error != EMFILE) die("dup");
                if (fd < 0) break;
                fds[count] = fd;
                count++;
            }
            if (count < spare) {
                fprintf(stderr, "getcwd: only %d descriptors to spare\n", count);
                exit(2);
            }
            for (int i = 0; i < spare; i++) {
                count--;
                close(fds[count]);
            }
            if (m < 5) {
                printf("F %d %d%d", spare, modes[m][0], modes[m][1]);
                answers(inner);
            } else {
                printf("F %d /", spare);
                answers("/");
            }
            while (count > 0) {
                count--;
                close(fds[count]);
            }
            mode(above, 7);
            mode(inner, 7);
            r = setrlimit(RLIMIT_NOFILE, &before);
            if (r != 0) die("setrlimit back");
        }
}

static void section_s(void) {
    static const char *kinds[] = {"file", "directory", "link"};
    static const int digits[] = {4, 5, 7};
    for (int k = 0; k < 3; k++)
        for (int p = 0; p < 3; p++)
            for (int c = 1; c < 8; c += 4) {
                struct nest n;
                char g[24];
                snprintf(g, sizeof g, "s%d%d%d", k, p, c);
                nest(&n, g, "p", "c");
                char beside[400];
                snprintf(beside, sizeof beside, "%s/beside", n.p);
                if (k == 0) {
                    int fd = open(beside, O_CREAT | O_WRONLY, 0600);
                    if (fd < 0) die(beside);
                    close(fd);
                } else if (k == 1) {
                    make(beside);
                } else {
                    int r = symlink("/", beside);
                    if (r != 0) die(beside);
                }
                mode(n.c, c);
                int r = rmdir(n.c);
                if (r != 0) die("rmdir");
                mode(n.p, digits[p]);
                printf("S %s %d%d", kinds[k], digits[p], c);
                answers(n.c);
                mode(n.p, 7);
            }
}

static void section_v(const char *given) {
    char mounted[PATH_MAX];
    char *real = realpath(given, mounted);
    if (real == NULL) die(given);
    char above[PATH_MAX];
    snprintf(above, sizeof above, "%s", mounted);
    char *last = strrchr(above, '/');
    *last = 0;
    char inside[PATH_MAX];
    snprintf(inside, sizeof inside, "%s/d", mounted);
    make(inside);
    static const int digits[] = {1, 4, 5};
    for (int a = 0; a < 3; a++)
        for (int m = 0; m < 3; m++)
            for (int d = 0; d < 3; d++) {
                enter(mounted);
                mode(inside, digits[d]);
                mode(mounted, digits[m]);
                mode(above, digits[a]);
                if (d == 0) {
                    printf("V mounted %d%d-", digits[a], digits[m]);
                    answers(mounted);
                }
                mode(above, 7);
                mode(mounted, 7);
                mode(inside, 7);
                enter(inside);
                mode(inside, digits[d]);
                mode(mounted, digits[m]);
                mode(above, digits[a]);
                printf("V d %d%d%d", digits[a], digits[m], digits[d]);
                answers(inside);
                mode(above, 7);
                mode(mounted, 7);
                mode(inside, 7);
            }
}

static void age(const char *path) {
    struct timespec times[2] = {{.tv_sec = 1000, .tv_nsec = 0}, {.tv_sec = 2000, .tv_nsec = 0}};
    int r = utimensat(AT_FDCWD, path, times, 0);
    if (r != 0) die(path);
}

static int moved(const char *path) {
    struct stat st;
    int r = stat(path, &st);
    if (r != 0) die(path);
#ifdef __APPLE__
    return st.st_atimespec.tv_sec != 1000;
#else
    return st.st_atim.tv_sec != 1000;
#endif
}

static void section_a(void) {
    static const int modes[][3] = {{7, 7, 7}, {7, 7, 1}, {7, 7, 0}, {7, 1, 1}, {1, 7, 1}, {7, 4, 1}, {7, 7, 5}};
    static const int capacities[] = {1, 2, 3, 4, 5, 6, 7, 1024, 4096};
    for (int m = 0; m < 7; m++)
        for (int removed = 0; removed < 2; removed++)
            for (int i = 0; i < 9; i++) {
                struct nest n;
                char g[24];
                snprintf(g, sizeof g, "a%d%d%d", m, removed, i);
                nest(&n, g, "p", "c");
                if (removed) {
                    int r = rmdir(n.c);
                    if (r != 0) die("rmdir");
                } else {
                    age(n.c);
                    mode(n.c, modes[m][2]);
                }
                age(n.p);
                age(n.g);
                mode(n.p, modes[m][1]);
                mode(n.g, modes[m][0]);
                printf("A %d%d%d %s %d", modes[m][0], modes[m][1], modes[m][2], removed ? "removed" : "present",
                       capacities[i]);
                const char *got = answer(n.c, (size_t)capacities[i]);
                printf(" %s", got);
                // Asking needs only that each directory above can be searched.
                mode(n.g, 7);
                mode(n.p, 7);
                int g_moved = moved(n.g);
                int p_moved = moved(n.p);
                int c_moved = removed ? 0 : moved(n.c);
                printf(" %s%s%s\n", g_moved ? "g" : "-", p_moved ? "p" : "-", c_moved ? "c" : "-");
                if (!removed) mode(n.c, 7);
            }
}

int main(int argc, char **argv) {
    if (argc != 2 && argc != 3) {
        fprintf(stderr, "usage: getcwd <empty directory> [<mount point>]\n");
        return 2;
    }
    char *real = realpath(argv[1], NULL);
    if (real == NULL) die(argv[1]);
    // Every fixture's path below fits the arrays that hold it if this does.
    size_t length = strlen(real);
    if (length > 200) {
        fprintf(stderr, "getcwd: %s: its path is longer than 200 bytes\n", real);
        return 2;
    }
    memcpy(scratch, real, length + 1);
    free(real);
    struct utsname u;
    int r = uname(&u);
    if (r != 0) die("uname");
    int uid = (int)getuid();
    printf("# getcwd.c: %s %s %s, uid %d, PATH_MAX %d\n", u.sysname, u.release, u.machine, uid, PATH_MAX);
    printf("# SCRATCH %s\n", scratch);
    section_m();
    section_r();
    section_u();
    section_x();
    section_l();
    section_f();
    section_s();
    section_a();
    if (argc == 3) section_v(argv[2]);
    return 0;
}
