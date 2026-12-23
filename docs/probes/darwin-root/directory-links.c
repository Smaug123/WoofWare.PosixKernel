// What Darwin's link(2), linkat(2) and unlink(2) answer when the name they are
// given is a directory's, and whether link answers before it reads the new
// pathname. The other probes of link asked as uid 501 (link-rules.c in
// ../../plans/2026-08-23-posix-kernel-extraction, and ../devfs-darwin); this
// one is for asking as root.
//
// Darwin only. run.sh, beside this file, runs it with root's other probes. On
// its own, as an ordinary user and then as root:
//   cc -Wall -Werror -o /tmp/directory-links directory-links.c
//   /tmp/directory-links
//   sudo /tmp/directory-links
//
// What it changes: it makes a scratch directory under /private/tmp, works in
// it, and removes it. A source outside the scratch directory (/, and two
// directories on devfs) is only ever given to link, and only with NULL as the
// new pathname, so no call can make or remove a name outside it, whatever the
// kernel allows. A source inside is also given the free name "new", in the
// scratch directory.
//
// Rows (tab-separated):
//   SOURCE <name> <type owner:group mode> on <filesystem> dir_hard_links=<yes|no|unreported>
//       What lstat reports of each source, and whether its volume says that it
//       supports hard links to directories (VOL_CAP_FMT_DIR_HARDLINKS), or
//       says neither.
//   LINK <call> <source> <new pathname> -> <ok|errno>
//       A NULL new pathname is EFAULT once the call reads it, so a source that
//       answers anything else ended the call first.
//   UNLINK <call> <directory> -> <ok|errno>
//
// Sources: "file" and "missing" are the controls. "own-dir" is a directory the
// caller made, mode 0755; "other-dir" one of 502:20, mode 0000 (as root only);
// "dir-link" a symbolic link to own-dir; "." the scratch directory.
//
// Measured 2026-12-22 on Darwin 27.3 arm64 (macOS 27.3, APFS) as uid 501 and as
// root; the outputs are beside this file, and
// WoofWare.PosixKernel.Test/TestLink.fs replays them.
//
// What they say: root is answered as uid 501 is. link and linkat refuse a
// directory EPERM before they read the new pathname, the caller's own or
// another user's (one of mode 0000 included), on APFS and on devfs; and unlink
// refuses one EPERM, on APFS.
#ifndef __APPLE__
#error "Darwin only"
#endif
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <unistd.h>

static void die(const char *what) {
    perror(what);
    exit(2);
}

static const char *name_of(int e) {
    static char other[32];
    switch (e) {
    case 0: return "ok";
    case EPERM: return "EPERM";
    case ENOENT: return "ENOENT";
    case EACCES: return "EACCES";
    case EFAULT: return "EFAULT";
    case EEXIST: return "EEXIST";
    case EXDEV: return "EXDEV";
    case ENOTDIR: return "ENOTDIR";
    case EINVAL: return "EINVAL";
    default: snprintf(other, sizeof other, "errno%d", e); return other;
    }
}

// Whether the volume mounted at `mount` reports VOL_CAP_FMT_DIR_HARDLINKS.
static const char *dir_hard_links(const char *mount) {
    // The reply is its own length, then the four words of what the volume can
    // do, then the four of which of those it reports at all.
    uint32_t reply[9];
    struct attrlist wanted;
    memset(&wanted, 0, sizeof wanted);
    wanted.bitmapcount = ATTR_BIT_MAP_COUNT;
    wanted.volattr = ATTR_VOL_INFO | ATTR_VOL_CAPABILITIES;
    if (getattrlist(mount, &wanted, reply, sizeof reply, 0) != 0) return "unreported";
    if (reply[0] != sizeof reply) return "unreported";
    uint32_t can = reply[1 + VOL_CAPABILITIES_FORMAT];
    uint32_t valid = reply[5 + VOL_CAPABILITIES_FORMAT];
    if ((valid & VOL_CAP_FMT_DIR_HARDLINKS) == 0) return "unreported";
    return (can & VOL_CAP_FMT_DIR_HARDLINKS) != 0 ? "yes" : "no";
}

static void source_row(const char *source) {
    struct stat st;
    if (lstat(source, &st) != 0) {
        int e = errno;
        printf("SOURCE\t%s\t%s\n", source, name_of(e));
        return;
    }
    const char *type = S_ISDIR(st.st_mode) ? "dir" : S_ISREG(st.st_mode) ? "file" : S_ISLNK(st.st_mode) ? "link" : "other";
    struct statfs fs;
    // A link's own volume is the scratch directory's.
    if (statfs(S_ISLNK(st.st_mode) ? "." : source, &fs) != 0) die("statfs");
    const char *supported = dir_hard_links(fs.f_mntonname);
    printf("SOURCE\t%s\t%s %u:%u %04o\ton %s\tdir_hard_links=%s\n", source, type, (unsigned)st.st_uid, (unsigned)st.st_gid,
           (unsigned)(st.st_mode & 07777), fs.f_fstypename, supported);
}

enum call { LINK, LINKAT, LINKAT_FOLLOW };
static const char *const call_names[] = {"link", "linkat(0)", "linkat(AT_SYMLINK_FOLLOW)"};

static int make_call(enum call call, const char *source, const char *new) {
    int r;
    if (call == LINK) r = link(source, new);
    else r = linkat(AT_FDCWD, source, AT_FDCWD, new, call == LINKAT ? 0 : AT_SYMLINK_FOLLOW);
    return r == 0 ? 0 : errno;
}

static void link_row(enum call call, const char *source, const char *new) {
    int e = make_call(call, source, new);
    const char *answer = name_of(e);
    printf("LINK\t%s\t%s\t%s\t-> %s\n", call_names[call], source, new == NULL ? "NULL" : new, answer);
    if (e != 0) return;
    struct stat st;
    if (lstat("new", &st) != 0) die("lstat of the new name");
    if (S_ISDIR(st.st_mode)) {
        printf("UNEXPECTED\ta directory was linked; the scratch directory is left as it is\n");
        exit(1);
    }
    if (unlink("new") != 0) die("unlink the new name");
}

static void unlink_rows(const char *directory) {
    int r = unlink(directory);
    const char *answer = name_of(r == 0 ? 0 : errno);
    printf("UNLINK\tunlink\t%s\t-> %s\n", directory, answer);
    r = unlinkat(AT_FDCWD, directory, 0);
    answer = name_of(r == 0 ? 0 : errno);
    printf("UNLINK\tunlinkat(0)\t%s\t-> %s\n", directory, answer);
}

// Remove a scratch directory, which a call above may have removed already.
static void remove_directory(const char *directory) {
    if (rmdir(directory) == 0) return;
    if (errno != ENOENT) die(directory);
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    struct utsname u;
    if (uname(&u) != 0) die("uname");
    printf("# directory-links: %s %s %s\tuid=%u euid=%u gid=%u egid=%u\n", u.sysname, u.release, u.machine, (unsigned)getuid(),
           (unsigned)geteuid(), (unsigned)getgid(), (unsigned)getegid());

    char scratch[] = "/private/tmp/directory-links.XXXXXX";
    if (mkdtemp(scratch) == NULL) die("mkdtemp");
    if (chdir(scratch) != 0) die("chdir");
    umask(022);
    int as_root = geteuid() == 0;

    int fd = open("file", O_CREAT | O_EXCL | O_WRONLY, 0644);
    if (fd < 0) die("make file");
    close(fd);
    if (mkdir("own-dir", 0755) != 0) die("make own-dir");
    if (symlink("own-dir", "dir-link") != 0) die("make dir-link");
    if (as_root) {
        if (mkdir("other-dir", 0755) != 0) die("make other-dir");
        if (chown("other-dir", 502, 20) != 0) die("chown other-dir");
        if (chmod("other-dir", 0) != 0) die("chmod other-dir");
    }

    const char *const inside[] = {"file", "missing", "own-dir", "other-dir", "dir-link", "."};
    const char *const outside[] = {"/", "/dev", "/dev/monotonic"};
    const size_t insides = sizeof inside / sizeof inside[0];
    const size_t outsides = sizeof outside / sizeof outside[0];

    for (size_t i = 0; i < insides; i++)
        if (as_root || strcmp(inside[i], "other-dir") != 0) source_row(inside[i]);
    for (size_t i = 0; i < outsides; i++) source_row(outside[i]);

    for (int call = LINK; call <= LINKAT_FOLLOW; call++) {
        for (size_t i = 0; i < insides; i++) {
            if (!as_root && strcmp(inside[i], "other-dir") == 0) continue;
            link_row((enum call)call, inside[i], NULL);
            link_row((enum call)call, inside[i], "new");
        }
        for (size_t i = 0; i < outsides; i++) link_row((enum call)call, outside[i], NULL);
    }

    unlink_rows("own-dir");
    if (as_root) unlink_rows("other-dir");

    remove_directory("own-dir");
    if (as_root) remove_directory("other-dir");
    if (unlink("dir-link") != 0) die("remove dir-link");
    if (unlink("file") != 0) die("remove file");
    if (chdir("/") != 0) die("leave the scratch directory");
    if (rmdir(scratch) != 0) die("remove the scratch directory");
    printf("DONE\n");
    return 0;
}
