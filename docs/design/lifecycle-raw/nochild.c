// waitpid and waitid in a process that has no children.
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
int main(void) {
    alarm(10);
    int st;
    pid_t r = waitpid(-1, &st, 0);
    int anyErrno = r < 0 ? errno : 0;
    const char *anyErrName = r < 0 ? strerror(errno) : "";
    printf("waitpid(-1,0)\tret=%d\terrno=%d (%s)\n", (int)r, anyErrno, anyErrName);
    r = waitpid(-1, &st, WNOHANG);
    int noHangErrno = r < 0 ? errno : 0;
    const char *noHangErrName = r < 0 ? strerror(errno) : "";
    printf("waitpid(-1,WNOHANG)\tret=%d\terrno=%d (%s)\n", (int)r, noHangErrno, noHangErrName);
    r = waitpid(getpid(), &st, WNOHANG);
    int selfErrno = r < 0 ? errno : 0;
    const char *selfErrName = r < 0 ? strerror(errno) : "";
    printf("waitpid(self,WNOHANG)\tret=%d\terrno=%d (%s)\n", (int)r, selfErrno, selfErrName);
    siginfo_t si;
    int w = waitid(P_ALL, 0, &si, WEXITED | WNOHANG);
    int waitidErrno = w < 0 ? errno : 0;
    const char *waitidErrName = w < 0 ? strerror(errno) : "";
    printf("waitid(P_ALL,WNOHANG)\tret=%d\terrno=%d (%s)\n", w, waitidErrno, waitidErrName);
    return 0;
}
