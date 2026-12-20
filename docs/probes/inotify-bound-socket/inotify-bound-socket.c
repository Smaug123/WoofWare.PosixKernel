// Does a bound AF_UNIX socket hold the name it was bound to, for inotify?
//
// Linux's unix_bind keeps the path's dentry for as long as the socket lives
// (unix_sock's `path`), so unlinking that name while the socket is open
// unhashes the dentry without killing it. If so, a watch on the socket file
// hears IN_DELETE_SELF and IN_IGNORED at the socket's close, not at the
// unlink. Each row prints what a watch on the socket file (wd=2) and one on
// its directory (wd=1) queued after each step.
//
//   held-unlink   bind, then unlink the name while the socket is open
//   held-close    then close the socket
//   listen-unlink as held-unlink, the socket listening
//   listen-close  then close it
//   closed-close  bind, then close the socket while the name is linked
//   closed-unlink then unlink the name
//   linked-unlink bind, link a second name, unlink the first while open
//   linked-close  then close the socket (the second name still linked)
//   bound-first-unlink-s, -unlink-t, -close
//                 bind s, link t, unlink s (the bound name), then t (no
//                 link left), then close: if the socket holds only the name
//                 it was bound to, t's going ends the watch on a kernel where
//                 a file goes with any name (LinuxFileGoesForInotify); if it
//                 held the inode, the close would
//   other-first-unlink-t, -unlink-s, -close
//                 the same, t unlinked before s
//
// Linux only: Darwin has no inotify. The output beside this file is Linux
// 6.18.5 aarch64's. The model has no pathname sockets yet; the comment on
// InotifyDelivery's `goesWithName` cites this probe.
//
// Build and run, from this directory, as root, in Apple's container:
//   container run --rm -v "$PWD":/probe gcc:14 sh -c 'gcc -Wall -O0 -o /tmp/p /probe/inotify-bound-socket.c && mkdir /tmp/run && cd /tmp/run && /tmp/p'
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/utsname.h>
#include <unistd.h>

static void check(const char *what, int ok)
{
    if (!ok) { FILE *stderr1 = stderr; char *strerror1 = strerror(errno); fprintf(stderr1, "%s: %s\n", what, strerror1); exit(1); }
}

static const char *maskName(uint32_t m)
{
    static char b[256];
    b[0] = 0;
    const struct { uint32_t bit; const char *name; } names[] = {
        { IN_ACCESS, "ACCESS" }, { IN_MODIFY, "MODIFY" }, { IN_ATTRIB, "ATTRIB" },
        { IN_CLOSE_WRITE, "CLOSE_WRITE" }, { IN_CLOSE_NOWRITE, "CLOSE_NOWRITE" },
        { IN_OPEN, "OPEN" }, { IN_MOVED_FROM, "MOVED_FROM" }, { IN_MOVED_TO, "MOVED_TO" },
        { IN_CREATE, "CREATE" }, { IN_DELETE, "DELETE" }, { IN_DELETE_SELF, "DELETE_SELF" },
        { IN_MOVE_SELF, "MOVE_SELF" }, { IN_IGNORED, "IGNORED" }, { IN_ISDIR, "ISDIR" },
    };
    for (unsigned i = 0; i < sizeof names / sizeof names[0]; i++)
        if (m & names[i].bit) {
            if (b[0]) strcat(b, "|");
            strcat(b, names[i].name);
        }
    return b;
}

// Every record queued on `fd`, as "wd=N MASK name" joined by " | ".
static const char *drain(int fd)
{
    static char out[4096];
    char buf[4096] __attribute__((aligned(__alignof__(struct inotify_event))));
    out[0] = 0;
    for (;;) {
        ssize_t n = read(fd, buf, sizeof buf);
        if (n < 0 && errno == EAGAIN) break;
        check("read", n >= 0);
        for (char *p = buf; p < buf + n;) {
            struct inotify_event *e = (struct inotify_event *)p;
            char one[256];
            char *out1 = out[0] ? " | " : "";
            int wd1 = e->wd;
            const char *maskName1 = maskName(e->mask);
            snprintf(one, sizeof one, "%swd=%d %s%s%s", out1, wd1, maskName1,
                     e->len ? " " : "", e->len ? e->name : "");
            strcat(out, one);
            p += sizeof *e + e->len;
        }
    }
    return out[0] ? out : "(none)";
}

static int bound(const char *path, int listening)
{
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    check("socket", s >= 0);
    struct sockaddr_un a;
    memset(&a, 0, sizeof a);
    a.sun_family = AF_UNIX;
    strcpy(a.sun_path, path);
    check("bind", bind(s, (struct sockaddr *)&a, sizeof a) == 0);
    if (listening) check("listen", listen(s, 1) == 0);
    return s;
}

// A fresh directory d holding socket d/s; an instance watching d (wd=1) and
// d/s (wd=2).
static int setup(const char *d, int listening, int *sock)
{
    check("mkdir", mkdir(d, 0755) == 0);
    char path[64];
    snprintf(path, sizeof path, "%s/s", d);
    *sock = bound(path, listening);
    int fd = inotify_init1(IN_NONBLOCK);
    check("inotify_init1", fd >= 0);
    int mask = IN_ATTRIB | IN_DELETE | IN_DELETE_SELF | IN_CLOSE | IN_MOVE_SELF;
    check("watch dir", inotify_add_watch(fd, d, mask) == 1);
    check("watch socket", inotify_add_watch(fd, path, mask) == 2);
    return fd;
}

static void heldThenClosed(const char *d, int listening, const char *unlinkRow, const char *closeRow)
{
    int s;
    int fd = setup(d, listening, &s);
    char path[64];
    snprintf(path, sizeof path, "%s/s", d);
    check("unlink", unlink(path) == 0);
    printf("%s\t%s\n", unlinkRow, drain(fd));
    check("close", close(s) == 0);
    printf("%s\t%s\n", closeRow, drain(fd));
    close(fd);
}

// Socket d/s, also named d/t; unlink `first`, then `second`, then close the
// socket, printing each step's records as rows `<d>-unlink-<name>` and
// `<d>-close`.
static void twoNames(const char *d, const char *first, const char *second)
{
    int s;
    int fd = setup(d, 0, &s);
    char path[64], other[64];
    snprintf(path, sizeof path, "%s/s", d);
    snprintf(other, sizeof other, "%s/t", d);
    check("link", link(path, other) == 0);
    drain(fd);
    check("unlink", unlink(first) == 0);
    const char *firstName = strrchr(first, '/') + 1;
    const char *firstEvents = drain(fd);
    printf("%s-unlink-%s\t%s\n", d, firstName, firstEvents);
    check("unlink", unlink(second) == 0);
    const char *secondName = strrchr(second, '/') + 1;
    const char *secondEvents = drain(fd);
    printf("%s-unlink-%s\t%s\n", d, secondName, secondEvents);
    check("close", close(s) == 0);
    printf("%s-close\t%s\n", d, drain(fd));
    close(fd);
}

int main(void)
{
    struct utsname u;
    uname(&u);
    printf("%s %s\n", u.release, u.machine);

    heldThenClosed("held", 0, "held-unlink", "held-close");
    heldThenClosed("listen", 1, "listen-unlink", "listen-close");

    {
        int s;
        int fd = setup("closed", 0, &s);
        check("close", close(s) == 0);
        printf("closed-close\t%s\n", drain(fd));
        check("unlink", unlink("closed/s") == 0);
        printf("closed-unlink\t%s\n", drain(fd));
        close(fd);
    }

    {
        int s;
        int fd = setup("linked", 0, &s);
        check("link", link("linked/s", "linked/t") == 0);
        drain(fd);
        check("unlink", unlink("linked/s") == 0);
        printf("linked-unlink\t%s\n", drain(fd));
        check("close", close(s) == 0);
        printf("linked-close\t%s\n", drain(fd));
        close(fd);
    }

    twoNames("bound-first", "bound-first/s", "bound-first/t");
    twoNames("other-first", "other-first/t", "other-first/s");
    return 0;
}
