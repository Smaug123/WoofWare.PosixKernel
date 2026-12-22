// Measures what mkfifo(2) makes and what the calls that name an inode do to a
// FIFO, never opening one: fifo-open.c measured opens, and mknodat-rules.c
// (docs/plans/2026-08-23-posix-kernel-extraction/) every pathname, dirfd and
// order row of mknod(S_IFIFO), which are open(O_CREAT|O_EXCL)'s on both
// flavours.
//
// Each line gives the FIFO's answer and then a regular file's, for comparison.
//
//   MODE <dir> <mode> <umask> <fifo> <file>
//       mkfifo(dir/n, mode) and open(dir/n, O_CREAT|O_EXCL, mode): the
//       permission bits made, and whose group the inode has ("parent" its
//       directory's, "egid" the caller's, "both").
//       own/ (0777) and ownsg/ (02777) have the caller's group; far/ and
//       farsg/ one the caller is not in.
//   CALL <call> <fifo> <file>
//       A call on an object of the caller's group and of mode 0644, or of the mode after an "@", made
//       afresh: "ok" or the errno's name, then what lstat reports after it.
//       Before the call the object's access time is set to 1000000000 and its
//       modification time to 1200000000, and those of the file and directory
//       beside it to 1000000001 and 1200000001; "now" is a time the call set
//       from the clock.
//
//   ORDER <path> <mode> <fifo> <left>
//       mkfifo under umask 0 of pathnames that fail for a reason of their own,
//       in a directory whose group the caller is not in, with and without a
//       set-group-ID bit in the mode; and whether lstat finds anything there
//       afterwards. far/shut is a directory of mode 0555, far/d one of mode
//       0777, far/f a file, and "far/<ff>" a name that is one byte 0xff.
//
// On Linux far/ and farsg/ must exist, mode 0777 and 02777, before the probe
// runs, with a group the caller is not in. Darwin gives a directory the group
// of the one it is made in, so under /private/tmp, whose group is wheel, the
// probe makes them itself; there chmod drops farsg/'s set-group-ID bit, which
// changes nothing, since every Darwin directory hands its group on.
//
// Linux aarch64, as uid 1000 and as root (ext4 at /tmp):
//   container run --rm -v "$PWD":/probe gcc:14 sh /probe/run-linux.sh
// Darwin:
//   cc -Wall -O0 -o fifo-inode fifo-inode.c
//   (cd "$(mktemp -d /private/tmp/fifo-inode.XXXXXX)" && /path/to/fifo-inode)
//
// Measured 2026-12-22 on Linux 6.18.5 aarch64 (root, and uid 1000) and Darwin
// 27.3 arm64 (uid 501); the output of each is beside this file.
// WoofWare.PosixKernel.Test/TestFifoInode.fs holds the library to it.
//
// What they say: on Linux a FIFO has the mode a file made by the same call
// would have. On Darwin it keeps every permission bit the umask leaves, where
// a file loses the set-ID and sticky bits, but a set-group-ID bit left in a
// group the caller is not in is EPERM, after every other check but EILSEQ's,
// and makes nothing. After that a FIFO answers every call here as a file does, but
// truncate and clonefile, which are EINVAL.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <unistd.h>
#ifdef __APPLE__
#include <sys/clonefile.h>
#define ATIME st_atimespec
#define MTIME st_mtimespec
#else
#define ATIME st_atim
#define MTIME st_mtim
#endif

static void die(const char *what) {
    perror(what);
    exit(2);
}

static const char *en(int e) {
    switch (e) {
    case 0: return "ok";
    case EPERM: return "EPERM";
    case ENOENT: return "ENOENT";
    case EACCES: return "EACCES";
    case EEXIST: return "EEXIST";
    case ENOTDIR: return "ENOTDIR";
    case EISDIR: return "EISDIR";
    case EINVAL: return "EINVAL";
    case EILSEQ: return "EILSEQ";
    case ELOOP: return "ELOOP";
    case ENXIO: return "ENXIO";
    case ESPIPE: return "ESPIPE";
    case ENOTSUP: return "ENOTSUP";
    default: {
        static char buf[32];
        snprintf(buf, sizeof buf, "errno%d", e);
        return buf;
    }
    }
}

// Makes a FIFO or a file called `name`, answering the errno or 0.
static int make(int fifo, const char *name, mode_t mode) {
    if (fifo) {
        int rc = mkfifo(name, mode);
        return rc == 0 ? 0 : errno;
    }
    int fd = open(name, O_CREAT | O_EXCL | O_WRONLY, mode);
    if (fd < 0) return errno;
    close(fd);
    return 0;
}

static void mode_answer(int fifo, const char *dir, mode_t mode, char *out, size_t size) {
    char path[64];
    snprintf(path, sizeof path, "%s/n", dir);
    int error = make(fifo, path, mode);
    if (error != 0) {
        const char *name = en(error);
        snprintf(out, size, "%s", name);
        return;
    }
    struct stat made, parent;
    if (lstat(path, &made) != 0) die("lstat made");
    if (stat(dir, &parent) != 0) die("stat parent");
    gid_t mine = getegid();
    const char *group;
    if (made.st_gid == parent.st_gid) {
        group = made.st_gid == mine ? "both" : "parent";
    } else {
        group = made.st_gid == mine ? "egid" : "other";
    }
    snprintf(out, size, "%04o/%s", (unsigned)(made.st_mode & 07777), group);
    unlink(path);
}

struct call { const char *name; mode_t mode; };

static const struct call calls[] = {
    {"stat", 0644}, {"chmod7777", 0644}, {"chmod2755", 0644}, {"chmod1644", 0644},
    {"chown-self@6755", 06755}, {"chown-self@2644", 02644}, {"chgrp-self@6755", 06755},
    {"access-r", 0644}, {"access-w", 0644}, {"access-x", 0644}, {"access-x@0755", 0755},
    {"access-x@0010", 0010}, {"access-rw@0200", 0200}, {"access-r@0000", 0000},
    {"access-w@0000", 0000}, {"utimes", 0644}, {"utimes@0000", 0000}, {"link", 0644},
    {"rename", 0644}, {"rename-over-file", 0644}, {"file-over", 0644},
    {"rename-over-dir", 0644}, {"dir-over", 0644}, {"unlink", 0000}, {"rmdir", 0644},
    {"mkdir", 0644}, {"symlink", 0644}, {"readlink", 0644}, {"chdir", 0644},
    {"opendir", 0644}, {"truncate", 0644}, {"stat-under", 0644}, {"stat-slash", 0644},
    {"creat-excl", 0644}, {"open-directory", 0644}, {"open-nofollow-directory", 0644},
    {"clonefile", 0644}, {"d_type", 0644},
};

static int starts(const char *name, const char *with) { return strncmp(name, with, strlen(with)) == 0; }

// Makes the call `n` of "p". Says where the object is afterwards in `*look`.
static int make_call(const char *n, const char **look, char *extra, size_t extra_size) {
    struct stat st;
    if (strcmp(n, "stat") == 0) return stat("p", &st);
    if (strcmp(n, "chmod7777") == 0) return chmod("p", 07777);
    if (strcmp(n, "chmod2755") == 0) return chmod("p", 02755);
    if (strcmp(n, "chmod1644") == 0) return chmod("p", 01644);
    if (starts(n, "chown-self")) return chown("p", geteuid(), (gid_t)-1);
    if (starts(n, "chgrp-self")) return chown("p", (uid_t)-1, getegid());
    if (starts(n, "access-rw")) return access("p", R_OK | W_OK);
    if (starts(n, "access-r")) return access("p", R_OK);
    if (starts(n, "access-w")) return access("p", W_OK);
    if (starts(n, "access-x")) return access("p", X_OK);
    if (starts(n, "utimes")) {
        struct timespec times[2] = {{1500000000, 0}, {1600000000, 0}};
        return utimensat(AT_FDCWD, "p", times, 0);
    }
    if (strcmp(n, "link") == 0) return link("p", "q");
    if (strcmp(n, "rename") == 0) {
        *look = "q";
        return rename("p", "q");
    }
    if (strcmp(n, "rename-over-file") == 0) {
        *look = "other";
        return rename("p", "other");
    }
    if (strcmp(n, "file-over") == 0) return rename("other", "p");
    if (strcmp(n, "rename-over-dir") == 0) return rename("p", "dir");
    if (strcmp(n, "dir-over") == 0) return rename("dir", "p");
    if (strcmp(n, "unlink") == 0) return unlink("p");
    if (strcmp(n, "rmdir") == 0) return rmdir("p");
    if (strcmp(n, "mkdir") == 0) return mkdir("p", 0755);
    if (strcmp(n, "symlink") == 0) return symlink("x", "p");
    if (strcmp(n, "readlink") == 0) {
        char target[8];
        ssize_t length = readlink("p", target, sizeof target);
        return length < 0 ? -1 : 0;
    }
    if (strcmp(n, "chdir") == 0) return chdir("p");
    if (strcmp(n, "opendir") == 0) {
        DIR *stream = opendir("p");
        return stream == NULL ? -1 : 0;
    }
    if (strcmp(n, "truncate") == 0) return truncate("p", 0);
    if (strcmp(n, "stat-under") == 0) return stat("p/x", &st);
    if (strcmp(n, "stat-slash") == 0) return stat("p/", &st);
    if (strcmp(n, "creat-excl") == 0) return open("p", O_CREAT | O_EXCL | O_RDONLY | O_NONBLOCK, 0644);
    if (strcmp(n, "open-directory") == 0) return open("p", O_DIRECTORY | O_RDONLY | O_NONBLOCK);
    if (strcmp(n, "open-nofollow-directory") == 0)
        return open("p", O_DIRECTORY | O_NOFOLLOW | O_RDWR | O_NONBLOCK);
#ifdef __APPLE__
    if (strcmp(n, "clonefile") == 0) return clonefile("p", "q", 0);
#endif
    if (strcmp(n, "d_type") == 0) {
        DIR *stream = opendir(".");
        if (stream == NULL) die("opendir .");
        struct dirent *entry;
        while ((entry = readdir(stream)) != NULL) {
            if (strcmp(entry->d_name, "p") == 0) snprintf(extra, extra_size, ",d_type=%d", (int)entry->d_type);
        }
        closedir(stream);
        return 0;
    }
    fprintf(stderr, "no call %s\n", n);
    exit(2);
}

// A time the probe set, or "now" for any later one.
static void seconds(char *out, size_t size, struct timespec time) {
    if (time.tv_sec > 1700000000) {
        snprintf(out, size, "now");
    } else {
        snprintf(out, size, "%lld", (long long)time.tv_sec);
    }
}

static void call_answer(int fifo, const struct call *c, char *out, size_t size) {
    int error = make(fifo, "p", 0600);
    if (error != 0) {
        errno = error;
        die("make p");
    }
    // Darwin gives "p" its directory's group, which the caller may not be in,
    // and chmod would then drop a set-group-ID bit.
    if (chown("p", (uid_t)-1, getegid()) != 0) die("chgrp p");
    if (chmod("p", c->mode) != 0) die("chmod p");
    struct stat made;
    if (lstat("p", &made) != 0) die("lstat p");
    if ((made.st_mode & 07777) != c->mode) {
        fprintf(stderr, "%s: p has mode %o\n", c->name, (unsigned)(made.st_mode & 07777));
        exit(2);
    }
    error = make(0, "other", 0644);
    if (error != 0) {
        errno = error;
        die("make other");
    }
    if (mkdir("dir", 0755) != 0) die("mkdir dir");
    struct timespec mine[2] = {{1000000000, 0}, {1200000000, 0}}, beside[2] = {{1000000001, 0}, {1200000001, 0}};
    if (utimensat(AT_FDCWD, "p", mine, 0) != 0) die("times of p");
    if (utimensat(AT_FDCWD, "other", beside, 0) != 0) die("times of other");
    if (utimensat(AT_FDCWD, "dir", beside, 0) != 0) die("times of dir");
    struct stat after;

    const char *look = "p";
    char extra[32] = "";
    errno = 0;
    int rc = make_call(c->name, &look, extra, sizeof extra);
    int call_error = rc < 0 ? errno : 0;
    if (rc > 2) close(rc);
    const char *answer = en(call_error);
    if (lstat(look, &after) != 0) {
        snprintf(out, size, "%s:gone", answer);
    } else {
        char atime[32], mtime[32];
        seconds(atime, sizeof atime, after.ATIME);
        seconds(mtime, sizeof mtime, after.MTIME);
        snprintf(out, size, "%s:type=%o,mode=%04o,nlink=%d,size=%lld,blocks=%lld,blksize=%ld,rdev=%lld,atime=%s,mtime=%s%s",
                 answer, (unsigned)(after.st_mode >> 12), (unsigned)(after.st_mode & 07777), (int)after.st_nlink,
                 (long long)after.st_size, (long long)after.st_blocks, (long)after.st_blksize,
                 (long long)after.st_rdev, atime, mtime, extra);
    }
    unlink("p");
    unlink("q");
    unlink("other");
    rmdir("p");
    rmdir("dir");
}

int main(void) {
    struct utsname u;
    uname(&u);
    int uid = (int)geteuid();
    printf("KERNEL\t%s %s %s\tuid=%d\n", u.sysname, u.release, u.machine, uid);
    umask(0);
    if (mkdir("own", 0777) != 0) die("mkdir own");
    if (mkdir("ownsg", 0777) != 0) die("mkdir ownsg");
#ifdef __APPLE__
    if (mkdir("far", 0777) != 0) die("mkdir far");
    if (mkdir("farsg", 0777) != 0) die("mkdir farsg");
    if (chmod("farsg", 02777) != 0) die("chmod farsg");
#endif
    gid_t mine = getegid();
    if (chown("own", (uid_t)-1, mine) != 0) die("chgrp own");
    if (chown("ownsg", (uid_t)-1, mine) != 0) die("chgrp ownsg");
    if (chmod("ownsg", 02777) != 0) die("chmod ownsg");

    static const char *dirs[] = {"own", "ownsg", "far", "farsg"};
    for (size_t d = 0; d < sizeof dirs / sizeof *dirs; d++) {
        struct stat st;
        if (stat(dirs[d], &st) != 0) die(dirs[d]);
        const char *group = st.st_gid == mine ? "the caller's" : "another";
        printf("DIR\t%s\t%04o\t%s\n", dirs[d], (unsigned)(st.st_mode & 07777), group);
    }

    static const mode_t modes[] = {0, 0644, 0777, 01777, 02777, 04777, 07777, 02644, 02010, 06000};
    static const mode_t umasks[] = {022, 0, 077, 0111, 0777, 02000, 07000};
    for (size_t d = 0; d < sizeof dirs / sizeof *dirs; d++) {
        for (size_t m = 0; m < sizeof modes / sizeof *modes; m++) {
            for (size_t k = 0; k < sizeof umasks / sizeof *umasks; k++) {
                char fifo[64], file[64];
                umask(umasks[k]);
                mode_answer(1, dirs[d], modes[m], fifo, sizeof fifo);
                mode_answer(0, dirs[d], modes[m], file, sizeof file);
                printf("MODE\t%s\t%05o\t%04o\t%s\t%s\n", dirs[d], (unsigned)modes[m], (unsigned)umasks[k], fifo,
                       file);
            }
        }
    }
    umask(0);
    if (mkdir("far/shut", 0555) != 0) die("mkdir far/shut");
    if (mkdir("far/d", 0777) != 0) die("mkdir far/d");
    int seeded = make(0, "far/f", 0644);
    if (seeded != 0) die("make far/f");
    static const char *paths[] = {"far/n", "far/n/", "far/f", "far/f/", "far/d", "far/shut/n", "far/none/n", "far/f/n", "far/\xff"};
    static const mode_t order_modes[] = {0644, 02644, 02755};
    for (size_t p = 0; p < sizeof paths / sizeof *paths; p++) {
        for (size_t m = 0; m < sizeof order_modes / sizeof *order_modes; m++) {
            int error = make(1, paths[p], order_modes[m]);
            struct stat left;
            int found = lstat(paths[p], &left);
            const char *answer = en(error);
            const char *shown = strcmp(paths[p], "far/\xff") == 0 ? "far/<ff>" : paths[p];
            printf("ORDER\t%s\t%05o\t%s\t%s\n", shown, (unsigned)order_modes[m], answer,
                   found == 0 ? "there" : "nothing");
            if (error == 0) unlink(paths[p]);
        }
    }
    umask(022);
    for (size_t c = 0; c < sizeof calls / sizeof *calls; c++) {
#ifndef __APPLE__
        if (strcmp(calls[c].name, "clonefile") == 0) continue;
#endif
        char fifo[320], file[320];
        call_answer(1, &calls[c], fifo, sizeof fifo);
        call_answer(0, &calls[c], file, sizeof file);
        printf("CALL\t%s\t%s\t%s\n", calls[c].name, fifo, file);
    }
    printf("DONE\n");
    return 0;
}
