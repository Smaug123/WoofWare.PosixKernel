// The macOS product version, as a process can learn it, beside the kernel
// release `uname(2)` reports.
//
// Darwin: `kern.osproductversion` (sysctlbyname(3)), `kern.osrelease`, and
// what Foundation's `-[NSProcessInfo operatingSystemVersion]` answers, asked
// through the Objective-C runtime with the calls .NET's CoreLib makes for
// `Environment.OSVersion` (`objc_getClass`, `sel_getUid`, `objc_msgSend`):
// first before Foundation is loaded, then after `dlopen`ing it. A row is
//   <name>: <value>
// and `errno=<e>` where a call failed.
//
// Linux has no product version: the probe reads every `/proc/sys/kernel`
// entry, says whether it listed any beyond `.` and `..`, and prints each whose
// name contains "product" or "osversion", of which there are none.
//
// Linux:  container run --rm -v "$PWD":/probe gcc:14 /bin/sh /probe/run-linux.sh
// Darwin: nix develop -c clang -Wall -o macos-product-version macos-product-version.c -lobjc && ./macos-product-version
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/utsname.h>

#ifndef __APPLE__
#include <dirent.h>
#endif

#ifdef __APPLE__
#include <dlfcn.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <sys/sysctl.h>

typedef struct {
    long major;
    long minor;
    long patch;
} OsVersion;

static void sysctl_string(const char *name) {
    char value[256];
    size_t length = sizeof value;
    if (sysctlbyname(name, value, &length, NULL, 0) != 0) {
        printf("%s: errno=%s\n", name, strerror(errno));
        return;
    }
    printf("%s: %s\n", name, value);
}

// The calls `Interop.libobjc.GetOperatingSystemVersion` makes, in its order.
static void process_info(const char *when) {
    Class cls = objc_getClass("NSProcessInfo");
    printf("%s objc_getClass(\"NSProcessInfo\") is null: %s\n", when, cls == NULL ? "yes" : "no");
    id info = ((id (*)(Class, SEL))objc_msgSend)(cls, sel_getUid("processInfo"));
    printf("%s [NSProcessInfo processInfo] is null: %s\n", when, info == NULL ? "yes" : "no");
    if (info == NULL) {
        return;
    }
    OsVersion version = ((OsVersion (*)(id, SEL))objc_msgSend)(info, sel_getUid("operatingSystemVersion"));
    printf("%s operatingSystemVersion: %ld.%ld.%ld\n", when, version.major, version.minor, version.patch);
}
#endif

int main(void) {
    struct utsname names;
    if (uname(&names) != 0) {
        printf("uname: errno=%s\n", strerror(errno));
        return 1;
    }
    printf("uname release: %s\n", names.release);
#ifdef __APPLE__
    sysctl_string("kern.osrelease");
    sysctl_string("kern.osproductversion");
    process_info("before Foundation:");
    if (dlopen("/System/Library/Frameworks/Foundation.framework/Foundation", RTLD_NOW) == NULL) {
        printf("dlopen Foundation: %s\n", dlerror());
        return 1;
    }
    process_info("after Foundation:");
#else
    // Every entry, checked for a read error, so that a directory the probe
    // could not list is a failure rather than an empty listing.
    DIR *directory = opendir("/proc/sys/kernel");
    if (directory == NULL) {
        printf("opendir /proc/sys/kernel: errno=%s\n", strerror(errno));
        return 1;
    }
    int entries = 0;
    int found = 0;
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(directory);
        if (entry == NULL) {
            if (errno != 0) {
                printf("readdir /proc/sys/kernel: errno=%s\n", strerror(errno));
                return 1;
            }
            break;
        }
        entries++;
        if (strcasestr(entry->d_name, "product") != NULL || strcasestr(entry->d_name, "osversion") != NULL) {
            printf("/proc/sys/kernel entry: %s\n", entry->d_name);
            found++;
        }
    }
    closedir(directory);
    printf("/proc/sys/kernel entries listed: %s\n", entries > 2 ? "some" : "none");
    printf("/proc/sys/kernel entries naming a product version: %d\n", found);
#endif
    return 0;
}
