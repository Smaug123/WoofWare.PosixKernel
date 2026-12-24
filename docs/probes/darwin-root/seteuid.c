// Measures seteuid(2) on Darwin, from every (real, effective, saved) user triple
// a process can be put in.
//
//   cc -Wall -Werror -O1 -o seteuid seteuid.c
//   ./seteuid          (as an ordinary user: its own triple alone)
//   sudo ./seteuid     (as root: every triple over {0, 501, 502})
//
// or as root with the rest of these probes, through run.sh.
//
// Each row forks a child, which as root takes the row's triple with setreuid(2)
// and seteuid, reads it back from the kernel, and makes one call. Nothing
// outside the children changes: no file is made or written, and no account is
// touched (502 need not be one). Rows:
//
//   SETEUID <triple before> <asked> <answer> <triple after> <tainted> <root file> <groups>
//
// where a triple is real/effective/saved, asked is the argument (-1 for
// (uid_t)-1), tainted is issetugid(2) before and after, root file is whether the
// process may then open /etc/master.passwd, which only root may read, for
// reading (it reads nothing), and groups is getgroups(2) before and after, "="
// if they are the same. A triple no sequence of those calls reached is one
// "UNREACHED <triple> got <triple>" row.
#include <errno.h>
#include <fcntl.h>
#include <libproc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/proc_info.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

struct triple {
    uid_t real, effective, saved;
};

static struct triple now(void) {
    struct proc_bsdinfo info;
    int pid = getpid();
    int n = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, sizeof info);
    if (n != (int)sizeof info) {
        perror("proc_pidinfo");
        _exit(2);
    }
    struct triple t = {info.pbi_ruid, info.pbi_uid, info.pbi_svuid};
    return t;
}

static void groups_text(char *out, size_t size) {
    gid_t list[64];
    int n = getgroups(64, list);
    size_t at = 0;
    out[0] = 0;
    for (int i = 0; i < n && at < size; i++) {
        int wrote = snprintf(out + at, size - at, "%s%u", i ? "," : "", (unsigned)list[i]);
        at += (size_t)wrote;
    }
}

static const char *name_of(int error) {
    static char other[32];
    if (error == EPERM) return "EPERM";
    if (error == EINVAL) return "EINVAL";
    snprintf(other, sizeof other, "errno%d", error);
    return other;
}

static void row(struct triple want, uid_t asked, int as_root) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        exit(2);
    }
    if (pid > 0) {
        int status = 0;
        pid_t waited = waitpid(pid, &status, 0);
        if (waited != pid || status != 0) {
            fprintf(stderr, "a row ended with status %d\n", status);
            exit(2);
        }
        return;
    }
    alarm(5);
    if (as_root) {
        // Sets the saved ID to the effective one it asks for.
        int first = setreuid(want.real, want.saved);
        int second = seteuid(want.effective);
        (void)first;
        (void)second;
    }
    struct triple before = now();
    int reached = before.real == want.real && before.effective == want.effective && before.saved == want.saved;
    if (!reached) {
        if (asked == 0)
            printf("UNREACHED %u/%u/%u got %u/%u/%u\n", want.real, want.effective, want.saved, before.real,
                   before.effective, before.saved);
        fflush(stdout);
        _exit(0);
    }
    char groups_before[1024];
    char groups_after[1024];
    groups_text(groups_before, sizeof groups_before);
    int tainted_before = issetugid();
    int r = seteuid(asked);
    int error = errno;
    struct triple after = now();
    int tainted_after = issetugid();
    groups_text(groups_after, sizeof groups_after);
    int fd = open("/etc/master.passwd", O_RDONLY | O_CLOEXEC);
    const char *answer = r == 0 ? "0" : name_of(error);
    int same = strcmp(groups_before, groups_after) == 0;
    printf("SETEUID %u/%u/%u %d %s %u/%u/%u %d->%d %s %s%s%s\n", before.real, before.effective, before.saved,
           (int)asked, answer, after.real, after.effective, after.saved, tainted_before, tainted_after,
           fd >= 0 ? "opens" : "refused", groups_before, same ? "" : "->", same ? "" : groups_after);
    fflush(stdout);
    _exit(0);
}

int main(void) {
    struct utsname u;
    int r = uname(&u);
    if (r != 0) return 2;
    uid_t self = getuid();
    printf("# seteuid.c: %s %s %s, uid %u\n", u.sysname, u.release, u.machine, self);
    static const uid_t ids[] = {0, 501, 502};
    static const uid_t asked[] = {0, 501, 502, 503, (uid_t)-1};
    if (self != 0) {
        struct triple own = now();
        for (int a = 0; a < 5; a++) row(own, asked[a], 0);
        return 0;
    }
    for (int i = 0; i < 27; i++) {
        struct triple want = {ids[i / 9], ids[i / 3 % 3], ids[i % 3]};
        for (int a = 0; a < 5; a++) row(want, asked[a], 1);
    }
    return 0;
}
