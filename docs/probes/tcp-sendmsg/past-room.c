// What sendmsg(2) and writev(2) on a connected TCP socket do with an iovec
// that is not mapped, past the bytes the connection has room for.
//
// Each row is a fresh connection over 127.0.0.1 and a call of two iovecs: 6 MiB
// of real storage, more than an idle connection takes, and one byte at NULL.
// The peer reads nothing until the call has returned or slept for 200 ms, and
// then everything.
//
//   call, blocking   which call, and whether the sender's socket is blocking.
//   slept            whether the call was still asleep after those 200 ms.
//   before           what the peer then had: "none", "part" of the 6 MiB, or
//                    "mapped", all of them.
//   answer           "part" for a count below 6 MiB, "mapped" for 6 MiB, or an
//                    errno's name.
//   received         as `before`, of everything the peer read in the end.
//   prefix           "ok" if what it read is the start of the 6 MiB.
//   agrees           for an answer that is a count, whether the peer read
//                    exactly that many.
//
//   cc -Wall -Wextra -O0 -pthread -o past-room past-room.c && ./past-room
// and on Linux
//   container run --rm -v "$PWD":/probe gcc:14 sh -c
//     'gcc -Wall -Wextra -O0 -pthread -o /tmp/p /probe/past-room.c && /tmp/p'
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/utsname.h>
#include <unistd.h>

#define MAPPED (6 << 20)
static unsigned char sent[MAPPED], got[MAPPED + 16];

static void die(const char *what) {
    perror(what);
    exit(2);
}

static struct {
    int fd, vectored;
    ssize_t rc;
    int error;
    atomic_int done;
} call;

static void *caller(void *unused) {
    (void)unused;
    struct iovec vectors[2] = {{sent, MAPPED}, {NULL, 1}};
    struct msghdr message;
    memset(&message, 0, sizeof message);
    message.msg_iov = vectors;
    message.msg_iovlen = 2;
    errno = 0;
    if (call.vectored)
        call.rc = writev(call.fd, vectors, 2);
    else
        call.rc = sendmsg(call.fd, &message, 0);
    call.error = errno;
    atomic_store(&call.done, 1);
    return NULL;
}

static const char *amount(size_t n) { return n == 0 ? "none" : n < MAPPED ? "part" : n == MAPPED ? "mapped" : "more"; }

static void row(int vectored, int blocking) {
    struct sockaddr_in at;
    memset(&at, 0, sizeof at);
    at.sin_family = AF_INET;
    at.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t length = sizeof at;
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    if (listener < 0 || bind(listener, (struct sockaddr *)&at, length) != 0 || listen(listener, 1) != 0 ||
        getsockname(listener, (struct sockaddr *)&at, &length) != 0)
        die("listen");
    int sender = socket(AF_INET, SOCK_STREAM, 0);
    if (sender < 0 || connect(sender, (struct sockaddr *)&at, length) != 0) die("connect");
    int peer = accept(listener, NULL, NULL);
    if (peer < 0) die("accept");
    if (!blocking && fcntl(sender, F_SETFL, O_NONBLOCK) != 0) die("O_NONBLOCK");

    call.fd = sender;
    call.vectored = vectored;
    atomic_store(&call.done, 0);
    pthread_t thread;
    if (pthread_create(&thread, NULL, caller, NULL) != 0) die("pthread_create");
    usleep(200000);
    int slept = !atomic_load(&call.done);
    int held = 0;
    if (ioctl(peer, FIONREAD, &held) != 0) die("FIONREAD");

    size_t total = 0;
    for (;;) {
        struct pollfd one = {peer, POLLIN, 0};
        int ready = poll(&one, 1, 500);
        if (ready < 0) die("poll");
        if (ready == 0) break;
        ssize_t n = recv(peer, got + total, sizeof got - total, 0);
        if (n <= 0) break;
        total += (size_t)n;
    }
    if (!atomic_load(&call.done)) die("the call never returned");
    pthread_join(thread, NULL);

    const char *prefix = "bad";
    if (total <= MAPPED && memcmp(got, sent, total) == 0) prefix = "ok";
    const char *agrees = "no";
    if (call.rc < 0)
        agrees = "-";
    else if ((size_t)call.rc == total)
        agrees = "yes";
    const char *before = amount((size_t)held);
    const char *answer = "EFAULT";
    if (call.rc >= 0)
        answer = amount((size_t)call.rc);
    else if (call.error != EFAULT)
        answer = strerror(call.error);
    const char *read = amount(total);

    printf("call=%s blocking=%s: ", vectored ? "writev" : "sendmsg", blocking ? "yes" : "no");
    printf("slept=%s before=%s answer=%s ", slept ? "yes" : "no", before, answer);
    printf("received=%s prefix=%s agrees=%s\n", read, prefix, agrees);
    close(sender);
    close(peer);
    close(listener);
}

int main(void) {
    struct utsname un;
    if (uname(&un) != 0) die("uname");
    printf("# %s %s %s\n", un.sysname, un.release, un.machine);
    for (size_t i = 0; i < MAPPED; i++) sent[i] = (unsigned char)(i % 251);
    for (int vectored = 0; vectored < 2; vectored++)
        for (int blocking = 0; blocking < 2; blocking++) row(vectored, blocking);
    return 0;
}
