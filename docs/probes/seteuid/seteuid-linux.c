// Measures the C library's seteuid(3) on Linux, from every (real, effective,
// saved) user triple over {0, 501, 502}. Darwin's is
// ../darwin-root/seteuid.c, whose rows these resemble.
//
//   gcc -Wall -Werror -O1 -pthread -o seteuid-linux seteuid-linux.c && ./seteuid-linux
//
// as root, with every capability. Each row forks a child, which takes the row's
// triple with setresuid(2), reads it back, and makes one call. Rows:
//
//   SETEUID <triple before> <asked> <answer> <triple after> <dumpable>
//
// where a triple is real/effective/saved, asked is the argument (-1 for
// (uid_t)-1), and dumpable is prctl(PR_GET_DUMPABLE) before and after.
//
//   BLOCKED <asked> <answer>
//
// is the call made at 0/0/0 while another thread of the process blocks signal
// 33, by which glibc has every other thread repeat a credential call: "hung" if
// it has not returned after a second.
#include <errno.h>
#include <gnu/libc-version.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef __GLIBC__
#error "this measures glibc's wrapper"
#endif

int getresuid(uid_t *, uid_t *, uid_t *);
int setresuid(uid_t, uid_t, uid_t);

struct triple {
    uid_t real, effective, saved;
};

static struct triple now(void) {
    struct triple t;
    int r = getresuid(&t.real, &t.effective, &t.saved);
    if (r != 0) _exit(2);
    return t;
}

static const char *name_of(int error) {
    static char other[32];
    if (error == EPERM) return "EPERM";
    if (error == EINVAL) return "EINVAL";
    snprintf(other, sizeof other, "errno%d", error);
    return other;
}

static void row(struct triple want, uid_t asked) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid < 0) exit(2);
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
    int set = setresuid(want.real, want.effective, want.saved);
    if (set != 0) _exit(3);
    int made = prctl(PR_SET_DUMPABLE, 1);
    if (made != 0) _exit(4);
    struct triple before = now();
    int dumpable_before = prctl(PR_GET_DUMPABLE);
    int r = seteuid(asked);
    int error = errno;
    struct triple after = now();
    int dumpable_after = prctl(PR_GET_DUMPABLE);
    printf("SETEUID %u/%u/%u %d %s %u/%u/%u %d->%d\n", before.real, before.effective, before.saved, (int)asked,
           r == 0 ? "0" : name_of(error), after.real, after.effective, after.saved, dumpable_before, dumpable_after);
    fflush(stdout);
    _exit(0);
}

static int ready[2];

static void *blocker(void *unused) {
    (void)unused;
    // The C library's own sigprocmask refuses to block signal 33.
    unsigned long mask = 1UL << (33 - 1);
    long r = syscall(SYS_rt_sigprocmask, SIG_BLOCK, &mask, NULL, sizeof mask);
    char answer = r == 0 ? 'y' : 'n';
    ssize_t wrote = write(ready[1], &answer, 1);
    (void)wrote;
    for (;;) pause();
    return NULL;
}

static void blocked(uid_t asked) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid < 0) exit(2);
    if (pid > 0) {
        int status = 0;
        pid_t waited = waitpid(pid, &status, 0);
        if (waited != pid) exit(2);
        if (WIFSIGNALED(status) && WTERMSIG(status) == SIGALRM)
            printf("BLOCKED %d hung\n", (int)asked);
        else if (status != 0)
            exit(2);
        return;
    }
    pthread_t thread;
    char answer = 0;
    int piped = pipe(ready);
    if (piped != 0) _exit(2);
    int started = pthread_create(&thread, NULL, blocker, NULL);
    if (started != 0) _exit(2);
    ssize_t got = read(ready[0], &answer, 1);
    if (got != 1 || answer != 'y') _exit(2);
    // Its default action ends this child, which the parent reports.
    alarm(1);
    int r = seteuid(asked);
    int error = errno;
    printf("BLOCKED %d %s\n", (int)asked, r == 0 ? "0" : name_of(error));
    fflush(stdout);
    _exit(0);
}

int main(void) {
    struct utsname u;
    int r = uname(&u);
    if (r != 0) return 2;
    uid_t self = getuid();
    if (self != 0) {
        fprintf(stderr, "run this as root\n");
        return 2;
    }
    printf("# seteuid-linux.c: %s %s %s, glibc %s, uid 0\n", u.sysname, u.release, u.machine, gnu_get_libc_version());
    static const uid_t ids[] = {0, 501, 502};
    static const uid_t asked[] = {0, 501, 502, 503, (uid_t)-1};
    for (int i = 0; i < 27; i++) {
        struct triple want = {ids[i / 9], ids[i / 3 % 3], ids[i % 3]};
        for (int a = 0; a < 5; a++) row(want, asked[a]);
    }
    blocked(0);
    blocked((uid_t)-1);
    return 0;
}
