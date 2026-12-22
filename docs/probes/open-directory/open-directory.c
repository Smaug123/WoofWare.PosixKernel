// Measures which errno open(2) answers when O_DIRECTORY is combined with an
// access mode that writes, O_TRUNC, O_NOFOLLOW or O_EXCL, over every object
// each of those flags could refuse for a reason of its own. opendir-word.c
// measured O_DIRECTORY as opendir(3) passes it, and open-flags.c only one and
// two bits at a time.
//
// The kernel's own entry point is called, not the C library's: openat(2)
// through syscall(2) on Linux, and libc's open(2) on Darwin, which passes the
// word to the kernel unchanged.
//
// Every scratch object is made afresh for each open, so no row sees another's
// effects. An OPEN line is
//
//   OPEN <access>[+T][+N][+X] <object> <answer> <after>
//
// where T, N and X are O_TRUNC, O_NOFOLLOW and O_EXCL, <answer> is the errno's
// name or "ok/<F_GETFL>", and <after> says what the regular file holds
// afterwards ("kept", "emptied"). WORD lines repeat each word without
// O_DIRECTORY, as a control: the two differ wherever O_DIRECTORY acts.
//
// Objects, the digits being the mode of what the path finally names:
//   dNNNN      a directory            dNNNN/     the same, trailing separator
//   fNNNN      a regular file         fNNNN/     the same, trailing separator
//   ld, ld/    a link to a directory  lf, lf/    a link to a regular file
//   dangling   a link to nothing      loop       a link to itself
//   missing    no such name           null       /dev/null
//   under      a name inside a file   shut       a name in a directory without
//                                                search permission
//
// Linux aarch64, as root and as uid 1000:
//   container run --rm -v "$PWD":/probe gcc:14 sh -c
//     'gcc -Wall -O0 -o /tmp/p /probe/open-directory.c &&
//      /tmp/p "$(mktemp -d)" &&
//      setpriv --reuid 1000 --regid 1000 --clear-groups sh -c
//        "/tmp/p \$(mktemp -d)"'
// Darwin:
//   cc -Wall -O0 -o open-directory open-directory.c
//   ./open-directory "$(mktemp -d /private/tmp/open-directory.XXXXXX)"
//
// Measured 2026-12-22 on Linux 6.18.5 aarch64 (root, and uid 1000) and Darwin
// 27.3 arm64 (uid 501); the output of each is beside this file.
// WoofWare.PosixKernel.Test/TestOpenDirectory.fs holds the library to it.
//
// What they say, both kernels agreeing in every row: anything but a directory
// is ENOTDIR, a final link under O_NOFOLLOW included; then a directory is
// EISDIR if the word writes or truncates; then its read bit decides. O_EXCL
// does nothing, and no open with O_DIRECTORY empties a file.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <unistd.h>

static int raw_open(const char *path, int flags) {
#ifdef __linux__
    return (int)syscall(SYS_openat, AT_FDCWD, path, flags, 0);
#else
    return open(path, flags, 0);
#endif
}

static const char *en(int e) {
    switch (e) {
    case ENOENT: return "ENOENT";
    case ENOTDIR: return "ENOTDIR";
    case EISDIR: return "EISDIR";
    case EINVAL: return "EINVAL";
    case EACCES: return "EACCES";
    case ELOOP: return "ELOOP";
    case EPERM: return "EPERM";
    default: {
        static char buf[32];
        snprintf(buf, sizeof buf, "errno%d", e);
        return buf;
    }
    }
}

static void die(const char *what) {
    perror(what);
    exit(2);
}

// A directory's or file's mode is the digits after its letter.
static void make(const char *name) {
    char path[32];
    snprintf(path, sizeof path, "%s", name);
    size_t length = strlen(path);
    if (length > 0 && path[length - 1] == '/') path[length - 1] = '\0';

    if (path[0] == 'd' && path[1] == '0') {
        mode_t mode = (mode_t)strtol(path + 1, NULL, 8);
        if (mkdir(path, 0700) != 0) die("mkdir");
        if (chmod(path, mode) != 0) die("chmod directory");
        return;
    }
    if (path[0] == 'f' && path[1] == '0') {
        mode_t mode = (mode_t)strtol(path + 1, NULL, 8);
        int fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0600);
        if (fd < 0) die("create file");
        if (write(fd, "hello", 5) != 5) die("write file");
        close(fd);
        if (chmod(path, mode) != 0) die("chmod file");
        return;
    }
    if (strcmp(path, "ld") == 0) {
        make("d0755");
        if (symlink("d0755", "ld") != 0) die("symlink ld");
        return;
    }
    if (strcmp(path, "lf") == 0) {
        make("f0644");
        if (symlink("f0644", "lf") != 0) die("symlink lf");
        return;
    }
    if (strcmp(path, "dangling") == 0) {
        if (symlink("nothing", "dangling") != 0) die("symlink dangling");
        return;
    }
    if (strcmp(path, "loop") == 0) {
        if (symlink("loop", "loop") != 0) die("symlink loop");
        return;
    }
    if (strcmp(path, "under") == 0) {
        make("f0644");
        return;
    }
    if (strcmp(path, "shut") == 0) {
        if (mkdir("closed", 0700) != 0) die("mkdir closed");
        if (mkdir("closed/x", 0700) != 0) die("mkdir closed/x");
        if (chmod("closed", 0600) != 0) die("chmod closed");
        return;
    }
}

static const char *files[] = {"f0644", "f0444", "f0200", "f0000"};

// The file's length, which no open here changes but by truncating it.
static const char *after(void) {
    for (size_t i = 0; i < sizeof files / sizeof *files; i++) {
        struct stat st;
        if (lstat(files[i], &st) == 0) return st.st_size == 5 ? "kept" : "emptied";
    }
    return "-";
}

static void clear(void) {
    static const char *names[] = {"d0755", "d0555", "d0333", "d0000"};
    for (size_t i = 0; i < sizeof names / sizeof *names; i++) rmdir(names[i]);
    for (size_t i = 0; i < sizeof files / sizeof *files; i++) unlink(files[i]);
    unlink("ld");
    unlink("lf");
    unlink("dangling");
    unlink("loop");
    chmod("closed", 0700);
    rmdir("closed/x");
    rmdir("closed");
}

static const char *path_of(const char *object) {
    if (strcmp(object, "null") == 0) return "/dev/null";
    if (strcmp(object, "under") == 0) return "f0644/x";
    if (strcmp(object, "shut") == 0) return "closed/x";
    return object;
}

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
    printf("KERNEL\t%s %s %s\tuid=%d\n", u.sysname, u.release, u.machine, uid);

    static const char *objects[] = {
        "d0755", "d0555", "d0333", "d0000", "d0755/", "d0000/",
        "f0644", "f0444", "f0200", "f0000", "f0644/",
        "ld", "ld/", "lf", "lf/", "dangling", "loop",
        "missing", "missing/", "null", "under", "shut",
    };
    static const struct { const char *name; int flag; } accesses[] = {
        {"RDONLY", O_RDONLY}, {"WRONLY", O_WRONLY}, {"RDWR", O_RDWR},
    };

    for (int directory = 1; directory >= 0; directory--) {
        for (size_t a = 0; a < sizeof accesses / sizeof *accesses; a++) {
            for (int bits = 0; bits < 8; bits++) {
                int word = accesses[a].flag;
                if (directory) word |= O_DIRECTORY;
                if (bits & 1) word |= O_TRUNC;
                if (bits & 2) word |= O_NOFOLLOW;
                if (bits & 4) word |= O_EXCL;
                const char *truncate_name = bits & 1 ? "+T" : "";
                const char *nofollow_name = bits & 2 ? "+N" : "";
                const char *exclusive_name = bits & 4 ? "+X" : "";

                for (size_t o = 0; o < sizeof objects / sizeof *objects; o++) {
                    make(objects[o]);
                    errno = 0;
                    int fd = raw_open(path_of(objects[o]), word);
                    int error = errno;
                    char answer[32];
                    if (fd < 0) {
                        const char *name = en(error);
                        snprintf(answer, sizeof answer, "%s", name);
                    } else {
                        unsigned status = (unsigned)fcntl(fd, F_GETFL);
                        snprintf(answer, sizeof answer, "ok/0x%x", status);
                        close(fd);
                    }
                    const char *state = after();
                    printf("%s\t%s%s%s%s\t%s\t%s\t%s\n", directory ? "OPEN" : "WORD",
                           accesses[a].name, truncate_name, nofollow_name, exclusive_name,
                           objects[o], answer, state);
                    clear();
                }
            }
        }
    }
    printf("DONE\n");
    return 0;
}
