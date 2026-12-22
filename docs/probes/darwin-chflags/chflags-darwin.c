// Measures Darwin's chflags(2) family: chflags, lchflags and fchflags. Darwin
// alone has them.
//
// Sections:
//   BIT    lchflags(f, bit) for every single bit of the 32-bit word, on a
//          fresh file of the caller's: the answer and the st_flags after.
//   WORD   the same for a few words of several bits.
//   KEEP   lchflags(f, 0) of a file holding UF_HIDDEN, and what each of rename,
//          link, chmod, a write, truncate, clonefile and copying by hand leaves
//          in st_flags; and what a new directory and a new file inside a hidden
//          one get.
//   TIMES  which of st_ctime, st_mtime and st_atime move, for a call that
//          changes the word and one that does not.
//   WHO    objects of root's, /private/tmp (1777) and /tmp (a link), given the
//          flags each already has. The first succeeds, and moves the status-
//          change time as creating a file there does; so do not aim this at any
//          file whose times matter. Whether another word would be EPERM, as the
//          manual page says, is not measured: a call that succeeded would leave
//          it set.
//   PATH   each call on a file, a directory, a FIFO, a link to a file, a dangling link,
//          a link loop, a trailing separator, a missing name, a name under a
//          file and in an unsearchable directory, NULL and "".
//   FD     fchflags on descriptors opened O_RDONLY and O_WRONLY, of a file, a
//          directory, an unlinked file, a pipe, a socket, a kqueue, /dev/null, a
//          number not held and -1.
//
//   cc -Wall -O0 -o chflags-darwin chflags-darwin.c
//   ./chflags-darwin "$(mktemp -d /private/tmp/chflags-darwin.XXXXXX)"
//
// It removes and replaces files in the directory it is given, so it refuses one
// that is not empty.
//
// Measured 2026-12-22 on Darwin 27.3 arm64 (uid 501, APFS); the output is
// beside this file, and WoofWare.PosixKernel.Test/TestFileFlags.fs replays it.
//
// What it says: the caller may give its own object any of bits 0 to 15 but bit
// 7; bits 30 and 31 are ignored; a word with bit 7 or any of bits 16 to 29 is
// EPERM. The path's errors come first. The status-change time always moves, and
// no other. The flags belong to the inode, and clonefile copies them.
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/clonefile.h>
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
    case EPERM: return "EPERM";
    case ENOENT: return "ENOENT";
    case EBADF: return "EBADF";
    case EACCES: return "EACCES";
    case EFAULT: return "EFAULT";
    case ENOTDIR: return "ENOTDIR";
    case EINVAL: return "EINVAL";
    case ELOOP: return "ELOOP";
    case ENOTSUP: return "ENOTSUP";
    default: {
        static char buf[32];
        snprintf(buf, sizeof buf, "errno%d", e);
        return buf;
    }
    }
}

static unsigned flags_of(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) die(path);
    return st.st_flags;
}

static void fresh(const char *path) {
    lchflags(path, 0);
    unlink(path);
    int fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0644);
    if (fd < 0) die("create");
    if (write(fd, "hello", 5) != 5) die("write");
    close(fd);
}

static void word_row(const char *section, uint32_t word) {
    fresh("f");
    errno = 0;
    int rc = lchflags("f", word);
    int error = rc == 0 ? 0 : errno;
    unsigned after = flags_of("f");
    const char *name = en(error);
    printf("%s\t0x%08x\t%s\t0x%08x\n", section, word, name, after);
    lchflags("f", 0);
}

static void keep_row(const char *what, const char *path) {
    unsigned left = flags_of(path);
    printf("KEEP\t%s\t0x%08x\n", what, left);
}

static void hidden(const char *path) {
    fresh(path);
    if (lchflags(path, UF_HIDDEN) != 0) die("hide");
}

static void times_row(const char *what, uint32_t first, uint32_t second) {
    fresh("f");
    if (lchflags("f", first) != 0) die("lchflags first");
    struct stat before, after;
    if (lstat("f", &before) != 0) die("lstat");
    usleep(20000);
    if (lchflags("f", second) != 0) die("lchflags second");
    if (lstat("f", &after) != 0) die("lstat");
    int c = before.st_ctimespec.tv_sec != after.st_ctimespec.tv_sec || before.st_ctimespec.tv_nsec != after.st_ctimespec.tv_nsec;
    int m = before.st_mtimespec.tv_sec != after.st_mtimespec.tv_sec || before.st_mtimespec.tv_nsec != after.st_mtimespec.tv_nsec;
    int a = before.st_atimespec.tv_sec != after.st_atimespec.tv_sec || before.st_atimespec.tv_nsec != after.st_atimespec.tv_nsec;
    printf("TIMES\t%s\tctime=%s\tmtime=%s\tatime=%s\n", what, c ? "moved" : "same", m ? "moved" : "same", a ? "moved" : "same");
}

static void path_row(const char *label, const char *path, uint32_t word) {
    errno = 0;
    int followed = chflags(path, word);
    int followed_error = followed == 0 ? 0 : errno;
    const char *followed_name = en(followed_error);
    printf("PATH\t%s\tchflags=%s", label, followed_name);
    errno = 0;
    int direct = lchflags(path, word);
    int direct_error = direct == 0 ? 0 : errno;
    const char *direct_name = en(direct_error);
    printf("\tlchflags=%s\n", direct_name);
}

static void who_row(const char *path) {
    unsigned has = flags_of(path);
    errno = 0;
    int rc = lchflags(path, has);
    int error = rc == 0 ? 0 : errno;
    const char *name = en(error);
    printf("WHO\t%s\thas=0x%08x\tlchflags(same)=%s\n", path, has, name);
}

static void fd_row(const char *label, int fd, uint32_t word) {
    errno = 0;
    int rc = fchflags(fd, word);
    int error = rc == 0 ? 0 : errno;
    struct stat st;
    int statted = fstat(fd, &st);
    const char *name = en(error);
    printf("FD\t%s\t%s\t0x%08x\n", label, name, statted == 0 ? st.st_flags : 0);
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

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s <empty-scratch-dir>\n", argv[0]);
        return 2;
    }
    struct utsname u;
    uname(&u);
    int uid = (int)geteuid();
    if (uid == 0) {
        fprintf(stderr, "run this as an ordinary user\n");
        return 2;
    }
    enter_empty(argv[1]);
    printf("KERNEL\t%s %s %s\tuid=%d\n", u.sysname, u.release, u.machine, uid);
    umask(022);

    word_row("WORD", 0);
    for (int bit = 0; bit < 32; bit++) word_row("BIT", (uint32_t)1 << bit);
    static const uint32_t words[] = {0x8001, 0x8040, 0x18000, 0x8100, 0xffff, 0xffffffff, 0x48000};
    for (size_t w = 0; w < sizeof words / sizeof *words; w++) word_row("WORD", words[w]);

    hidden("f");
    keep_row("hidden", "f");
    if (rename("f", "g") != 0) die("rename");
    keep_row("rename", "g");
    if (link("g", "h") != 0) die("link");
    keep_row("link", "h");
    if (chmod("g", 0600) != 0) die("chmod");
    keep_row("chmod", "g");
    int fd = open("g", O_WRONLY | O_TRUNC);
    if (fd < 0) die("open g");
    if (write(fd, "bye", 3) != 3) die("write g");
    close(fd);
    keep_row("truncate+write", "g");
    if (clonefile("g", "clone", 0) != 0) die("clonefile");
    keep_row("clonefile", "clone");
    if (lchflags("g", 0) != 0) die("clear");
    keep_row("cleared", "h");
    if (mkdir("hd", 0755) != 0) die("mkdir");
    if (lchflags("hd", UF_HIDDEN) != 0) die("hide hd");
    fd = open("hd/new", O_CREAT | O_WRONLY, 0644);
    close(fd);
    keep_row("file in hidden directory", "hd/new");
    if (mkdir("hd/sub", 0755) != 0) die("mkdir sub");
    keep_row("directory in hidden directory", "hd/sub");

    times_row("0 to hidden", 0, UF_HIDDEN);
    times_row("hidden to 0", UF_HIDDEN, 0);
    times_row("hidden to hidden", UF_HIDDEN, UF_HIDDEN);
    times_row("0 to 0", 0, 0);

    who_row("/private/tmp");
    who_row("/tmp");

    fresh("f");
    if (mkdir("d", 0755) != 0) die("mkdir d");
    if (mkfifo("p", 0644) != 0) die("mkfifo p");
    if (symlink("f", "lf") != 0) die("symlink lf");
    if (symlink("d", "ld") != 0) die("symlink ld");
    if (symlink("nx", "dang") != 0) die("symlink dang");
    if (symlink("cyc", "cyc") != 0) die("symlink cyc");
    if (mkdir("shut", 0700) != 0) die("mkdir shut");
    if (mkdir("shut/x", 0700) != 0) die("mkdir shut/x");
    if (chmod("shut", 0600) != 0) die("chmod shut");
    static const char *paths[] = {"f", "f/", "d", "d/", "p", "lf", "lf/", "ld", "ld/", "dang", "dang/", "cyc", "nx", "f/x", "shut/x", ""};
    for (size_t p = 0; p < sizeof paths / sizeof *paths; p++) path_row(paths[p], paths[p], UF_HIDDEN);
    path_row("NULL", NULL, UF_HIDDEN);
    // Which error comes first, against a word this caller may not set.
    path_row("nx (SF_ARCHIVED)", "nx", 0x10000);
    path_row("NULL (SF_ARCHIVED)", NULL, 0x10000);

    // lchflags of a link alone, and chflags through it.
    lchflags("f", 0);
    lchflags("lf", 0);
    if (lchflags("lf", UF_HIDDEN) != 0) die("lchflags lf");
    unsigned link_flags = flags_of("lf"), target_flags = flags_of("f");
    printf("LINK\tlchflags\tlink=0x%08x\ttarget=0x%08x\n", link_flags, target_flags);
    lchflags("lf", 0);
    if (chflags("lf", UF_HIDDEN) != 0) die("chflags lf");
    link_flags = flags_of("lf");
    target_flags = flags_of("f");
    printf("LINK\tchflags\tlink=0x%08x\ttarget=0x%08x\n", link_flags, target_flags);

    fresh("f");
    int r = open("f", O_RDONLY), w = open("f", O_WRONLY), d = open("d", O_RDONLY), n = open("/dev/null", O_RDONLY);
    fd_row("file O_RDONLY", r, UF_HIDDEN);
    fd_row("file O_WRONLY", w, 0);
    // The PATH rows hid it.
    if (lchflags("d", 0) != 0) die("clear d");
    unsigned directory_flags = flags_of("d");
    if (directory_flags != 0) die("d still has flags");
    fd_row("directory", d, UF_HIDDEN);
    fd_row("/dev/null", n, 0);
    fresh("gone");
    int gone = open("gone", O_RDONLY);
    if (gone < 0) die("open gone");
    if (unlink("gone") != 0) die("unlink gone");
    struct stat unlinked;
    if (fstat(gone, &unlinked) != 0) die("fstat gone");
    if (unlinked.st_nlink != 0) die("gone still has a name");
    fd_row("unlinked", gone, UF_HIDDEN);
    int ends[2], pair[2];
    if (pipe(ends) != 0) die("pipe");
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0) die("socketpair");
    int kq = kqueue();
    fd_row("pipe", ends[0], UF_HIDDEN);
    fd_row("socket", pair[0], UF_HIDDEN);
    fd_row("kqueue", kq, UF_HIDDEN);
    fd_row("not held", 4242, UF_HIDDEN);
    fd_row("-1", -1, UF_HIDDEN);
    printf("DONE\n");
    return 0;
}
