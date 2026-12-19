// Linux device rows the first probe did not cover, for /dev/null and
// /dev/urandom: lseek's whence outside 0..4; tcgetattr's errno; getdents64 on a
// device; copy_file_range and FICLONE between a device and a regular file, and
// between two devices; posix_fadvise's whole advice range; a read of 0 through
// a NULL buffer; and FIONREAD through each access mode.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <termios.h>
#include <stdlib.h>
#include <sys/file.h>
#include <unistd.h>
#include <linux/fs.h>
static const char *e(long r) { static char b[8][48]; static int k; char *s = b[k++ & 7]; if (r < 0) snprintf(s, 48, "-1 %s", strerrorname_np(errno)); else snprintf(s, 48, "%ld", r); return s; }
int main(void) {
    alarm(20);
    const char *devs[] = {"/dev/null", "/dev/urandom"};
    char tmpl[] = "/tmp/l2XXXXXX";
    int file = mkstemp(tmpl);
    write(file, "hello", 5);
    for (int d = 0; d < 2; d++) {
        const char *p = devs[d];
        int fd = open(p, O_RDWR);
        printf("== %s\n", p);
        for (int w = -2; w <= 8; w++) {
            errno = 0;
            const char *atZero = e(lseek(fd, 0, w));
            const char *atMinus5 = e(lseek(fd, -5, w));
            printf("LSEEK whence=%d off=0 %s off=-5 %s\n", w, atZero, atMinus5);
        }
        struct termios t;
        const char *getattr = e(tcgetattr(fd, &t));
        int tty = isatty(fd);
        const char *getattrErrno = strerrorname_np(errno);
        printf("TCGETATTR %s isatty=%d errno=%s\n", getattr, tty, getattrErrno);
        char buf[4096];
        printf("GETDENTS64 %s\n", e(syscall(SYS_getdents64, fd, buf, sizeof buf)));
        int rd = open(p, O_RDONLY), wr = open(p, O_WRONLY);
        int n;
        const char *fionreadRd = e(ioctl(rd, FIONREAD, &n));
        const char *fionreadWr = e(ioctl(wr, FIONREAD, &n));
        printf("FIONREAD rdonly %s wronly %s\n", fionreadRd, fionreadWr);
        printf("READ NULL,0 %s\n", e(read(fd, NULL, 0)));
        off64_t o1 = 0, o2 = 0;
        const char *fileToDev = e(copy_file_range(file, &o1, fd, NULL, 3, 0));
        const char *devToFile = e(copy_file_range(fd, NULL, file, &o2, 3, 0));
        const char *devToDev = e(copy_file_range(fd, NULL, wr, NULL, 3, 0));
        printf("COPY_FILE_RANGE file->dev %s dev->file %s dev->dev %s\n", fileToDev, devToFile, devToDev);
        const char *cloneDevFromFile = e(ioctl(fd, FICLONE, file));
        const char *cloneFileFromDev = e(ioctl(file, FICLONE, fd));
        const char *cloneDevFromDev = e(ioctl(wr, FICLONE, rd));
        printf("FICLONE dev<-file %s file<-dev %s dev<-dev %s\n", cloneDevFromFile, cloneFileFromDev, cloneDevFromDev);
        printf("FADVISE");
        for (int a = -1; a <= 7; a++) printf(" %d:%d", a, posix_fadvise(fd, 0, 0, a));
        int adviseOffMinus1 = posix_fadvise(fd, -1, 0, 0);
        int adviseLenMinus1 = posix_fadvise(fd, 0, -1, 0);
        printf(" off-1:%d len-1:%d\n", adviseOffMinus1, adviseLenMinus1);
        const char *lockShared = e(flock(rd, LOCK_SH | LOCK_NB));
        const char *unlocked = e(flock(rd, LOCK_UN));
        printf("FLOCK SH %s UN %s\n", lockShared, unlocked);
        printf("FTRUNCATE wronly 0 %s\n", e(ftruncate(wr, 0)));
        close(rd); close(wr); close(fd);
    }
    unlink(tmpl);
    return 0;
}
