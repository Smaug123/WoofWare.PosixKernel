#!/usr/bin/env bash
# Executable contract for check-probe-sequencing.py.
#
# Writes a throwaway directory of C probes, each line the check must report
# ending in the comment `// REPORTED`, and asserts the report names exactly
# those lines: no line left unmarked is reported, and every marked line is.
# The silent shapes are as much the point: one call beside constants and
# private variables, reads beside reads, calls that only read or compute from
# their arguments' values, the sequenced operators, what is not evaluated, and a
# system header's code. What is outside the C the check models is reported
# too. The exit status is asserted too, since that is what the flake check
# branches on.
#
# Every probe here includes only headers Linux and Darwin both have, so that
# the contract runs with a Clang that compiles for either.
set -euo pipefail

# The checker is normally its sibling; the flake check passes it in from the
# store, where the two have no directory in common, along with the clang to use.
checker="${1:-$(cd "$(dirname "$0")" && pwd)/check-probe-sequencing.py}"
clang="${2:-clang}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

probes="$tmp/probes"
mkdir -p "$probes"

cat > "$probes/calls.c" <<'EOF'
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>
static int counter;
static int bump(void) { return ++counter; }
static int plusOne(int x) { return x + 1; }
static const char *table[2] = { "a", "b" };

int main(int argc, char **argv)
{
    (void)argv;
    int n = argc;
    int shared = 0;
    int *p = &shared;
    char buf[4] = { 0 };
    // Two operands that call.
    printf("%d %d\n", close(3), close(4)); // REPORTED
    printf("%d %s\n", close(3), strerror(n)); // REPORTED
    // A file's own function is a call like any other, whatever its body does.
    printf("%d %d\n", plusOne(1), plusOne(2)); // REPORTED
    // A call beside a read of what a call may change: a global, memory through a
    // pointer, a variable whose address is taken, an array, a table.
    printf("%d %d\n", bump(), counter); // REPORTED
    printf("%d %d\n", ioctl(0, FIONREAD, p), *p); // REPORTED
    printf("%d %d\n", ioctl(0, FIONREAD, p), shared); // REPORTED
    printf("%zd %c\n", read(0, buf, 1), buf[0]); // REPORTED
    printf("%s %d\n", table[n & 1], close(3)); // REPORTED
    // errno, and the process's identity.
    printf("%d %d\n", close(3), errno); // REPORTED
    printf("%d %d\n", seteuid(1000), geteuid()); // REPORTED
    // What a call that only reads reads.
    printf("%zu %zd\n", strlen(buf), read(0, buf, 1)); // REPORTED
    // A write of a private variable another operand uses.
    printf("%d %d\n", n = 5, n); // REPORTED
    printf("%d %d\n", n++, n); // REPORTED
    // A write of anything else beside a read of it.
    printf("%d %d\n", counter = 5, counter); // REPORTED

    // Silent: one call, beside constants and private variables.
    printf("%d %d %s\n", n, close(3), "x");
    // Silent: calls that only read, beside reads.
    printf("%zu %d %d %s %d\n", strlen(buf), counter, *p, table[0], errno);
    printf("%d %d\n", getpid(), geteuid());
    // Silent: a call that computes from its arguments' values alone, beside a call.
    printf("%d %d\n", abs(n), close(3));
    // Silent: a call's arguments are evaluated before it.
    printf("%s\n", strerror(errno));
    // Silent: Darwin's `sigismember` macro, which reads the set beside a call of `__sigbits`,
    // which computes from its argument alone.
    sigset_t set;
    sigemptyset(&set);
    int member = sigismember(&set, SIGUSR1);
    // Silent: a write of a private variable no other operand uses, beside what a call may
    // change, and beside a call.
    printf("%d %d\n", n = 5, 7);
    printf("%d %d\n", n++, counter);
    int list[4];
    int count = 0;
    list[count++] = counter;
    list[count++] = close(3);
    // But a `longjmp` back past a `volatile` variable, which is never private, keeps its value.
    volatile int kept = 0;
    printf("%d %d\n", ++kept, close(3)); // REPORTED
    // Nor is a variable with a `volatile` member.
    struct { int plain; volatile int changed; } state = {0, 0};
    printf("%d %d\n", state.changed++, close(3)); // REPORTED
    return n + member + list[0] + kept + state.plain + state.changed;
}
EOF

cat > "$probes/private.c" <<'EOF'
#include <stdio.h>
#include <sys/ioctl.h>
#include <unistd.h>
// Silent: a parameter is private.
static int twice(int a) { return printf("%d %d\n", close(a), a); }
int main(void)
{
    struct { int a, b; } pair = { 1, 2 };
    struct { int a, b; } exposed = { 1, 2 };
    ioctl(0, FIONREAD, &exposed.b);
    // Silent: a field of a private struct.
    printf("%d %d\n", close(3), pair.a);
    // A struct whose field's address is taken is not private, nor is any field of it.
    printf("%d %d\n", close(3), exposed.a); // REPORTED
    // A static is not private.
    static int kept;
    printf("%d %d\n", close(3), kept); // REPORTED
    // An array handed to a call has had its address taken.
    int fds[2] = { 0, 1 };
    pipe(fds);
    printf("%d %d\n", close(3), fds[0]); // REPORTED
    // So has a struct one of whose arrays is.
    struct { int x; char name[8]; } record = { 0, { 0 } };
    read(0, record.name, 1);
    printf("%d %d\n", close(3), record.x); // REPORTED
    return twice(4) + pair.b;
}
EOF

cat > "$probes/operators.c" <<'EOF'
#include <unistd.h>
static int counter;
int main(void)
{
    if (dup(0) == dup(1)) // REPORTED
        return 1;
    int sum = dup(0) + dup(1); // REPORTED
    int both[2] = { dup(0), dup(1) }; // REPORTED
    int placed[4] = { [2] = dup(0), [0] = dup(1) }; // REPORTED
    int rows[2][2] = { { 0 } };
    int cell = rows[dup(0) & 1][dup(1) & 1]; // REPORTED
    // An assignment's two sides: where it stores, and the value.
    both[dup(0) & 1] = dup(1); // REPORTED
    // A compound assignment reads its target.
    counter += dup(0); // REPORTED
    // Silent: the sequenced operators.
    int seq = dup(0) && dup(1);
    seq = dup(0) || dup(1);
    seq = dup(0) ? dup(1) : dup(2);
    seq = (dup(0), dup(1));
    // Silent: a store to a private variable or an array element, of one call's result.
    int g = 0;
    g = dup(0);
    both[0] = dup(0);
    g += dup(0);
    return sum + seq + g + placed[0] + both[1] + cell;
}
EOF

cat > "$probes/shared.c" <<'EOF'
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <unistd.h>
static volatile sig_atomic_t got;
static atomic_int pipes;
int main(void)
{
    printf("%zd %d\n", write(1, "x", 1), got); // REPORTED
    printf("%d %d\n", atomic_fetch_add(&pipes, 1), atomic_load(&pipes)); // REPORTED
    printf("%d %d\n", raise(SIGUSR1), atomic_load(&pipes)); // REPORTED
    // An atomic operation's own operands.
    static atomic_int counts[2];
    atomic_fetch_add(&counts[dup(0) & 1], dup(1)); // REPORTED
    // A statement expression may do anything.
    printf("%d %d\n", ({ int t = 1; t; }), got); // REPORTED
    // Silent: an atomic load only reads.
    printf("%d %d\n", got, atomic_load(&pipes));
    return 0;
}
EOF

cat > "$probes/unevaluated.c" <<'EOF'
#include <stdio.h>
#include <unistd.h>
int main(void)
{
    // Silent: what is not evaluated: `sizeof`'s operand, a `_Generic`'s controlling
    // expression and the associations it does not select, `__builtin_constant_p`'s argument.
    printf("%zu %d\n", sizeof(close(3)), close(4));
    printf("%d %d\n", _Generic(close(3), int: 1), close(4));
    printf("%d %d\n", __builtin_constant_p(close(3)), close(4));
    // What is evaluated.
    int k = _Generic(1, int: close(3), default: 0) + close(4); // REPORTED
    printf("%zu %d\n", sizeof(int[3]), close(4));
    // `__builtin_dynamic_object_size` may evaluate its pointer when the program runs.
    char buf[10];
    size_t d = __builtin_dynamic_object_size(buf + close(3), 0) + close(4); // REPORTED
    // `__builtin_object_size` does not, as Darwin's fortified string functions rely on.
    printf("%zu %d\n", __builtin_object_size(buf + close(3), 0), close(4));
    return k + (int)d;
}
EOF

# `offsetof`'s subscripts are a site too.
cat > "$probes/kinds.c" <<'EOF'
#include <stddef.h>
#include <unistd.h>
struct matrix { int fds[3][3]; };
int main(void)
{
    size_t o = offsetof(struct matrix, fds[close(3)][close(4)]); // REPORTED
    size_t p = offsetof(struct matrix, fds[1][close(4)]);
    // An increment or decrement whose target an operand writes.
    int a[2] = {0};
    a[a[0]++]++; // REPORTED
    --a[a[1]--]; // REPORTED
    int i = 0, *q = &a[1];
    i++;
    (*q)++;
    // An array's elements numbered from its first, initialized or not.
    int positions[3] = { [1] = dup(1), [2] = dup(2) }; // REPORTED
    return (int)(o + p) + a[0] + i + positions[0];
}
EOF

# A variable-length array is refused wherever its type is named: the check cannot see into its size.
cat > "$probes/vla.c" <<'EOF'
#include <unistd.h>
static int first(int a[dup(0) + dup(1)]) { return a[0]; } // REPORTED
int main(int argc, char **argv)
{
    char buf[3 + dup(0) - dup(1)]; // REPORTED
    char simple[argc + 1]; // REPORTED
    typedef int row[argc]; // REPORTED
    size_t v = sizeof(int[close(3)]) + close(4); // REPORTED
    char (*p)[argc] = (char (*)[argc])argv[0]; // REPORTED
    char fixed[sizeof(int) * 2];
    return first(argv[0] ? &argc : 0) + (int)(sizeof buf + sizeof simple + sizeof(row) + v + sizeof *p + sizeof fixed);
}
EOF

# A statement is a site too, unless it sequences its parts: an `asm` statement's operands are not.
cat > "$probes/statements.c" <<'EOF'
#include <stdio.h>
#include <unistd.h>
static int counter, other;
static int bump(void) { return ++counter; }
static int poke(int *p) { return ++*p; }
int main(void)
{
    __asm__ volatile("" : : "r"(dup(0)), "r"(dup(1))); // REPORTED
    int fd = dup(0);
    __asm__ volatile("" : : "r"(fd), "r"(dup(1)));
    // An `asm` operand that is an lvalue may be read; it is written only as the `asm` runs.
    __asm__ volatile("" : "+r"(counter) : "r"(bump())); // REPORTED
    // A variable an `asm` is given as an lvalue is shared: an "m" operand gives it its address.
    // So two outputs beside a call are reported too, coarsely.
    int out, both = 0;
    __asm__ volatile("" : "=r"(out), "+r"(both) : "r"(dup(0))); // REPORTED
    int m = 0, *at;
    __asm__ volatile("" : "=r"(at) : "m"(m));
    printf("%d %d\n", poke(at), m); // REPORTED
    __asm__ volatile("" : "+r"(both) : "r"(both++)); // REPORTED
    __asm__ volatile("" : "+r"(counter), "+r"(other));
    // Sequenced: a declaration's declarators, a `for`'s clauses, an `if`'s condition and branches.
    int a = dup(0), b = dup(1);
    for (int i = dup(0); i < dup(1); i = dup(2)) break;
    if (dup(0)) a = dup(1); else b = dup(2);
    return a + b + out + both + m;
}
EOF

cat > "$probes/literals.c" <<'EOF'
#include <stdio.h>
static int global;
int main(void)
{
    // A compound literal writes its storage, which a pointer kept from an earlier pass through
    // it may read.
    int *kept = &global;
    for (int pass = 0; pass < 2; pass++) {
        printf("%p %d\n", (void *)&(int){pass}, *kept); // REPORTED
        printf("%p %d\n", (void *)&_Generic(0, int: (int){pass}), *kept); // REPORTED
        printf("%p %d\n", (void *)&__extension__(int){pass}, *kept); // REPORTED
        kept = &(int){pass};
    }
    return 0;
}
EOF

cat > "$probes/effects.c" <<'EOF'
#include <stdarg.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <unistd.h>
static int counter;
static int *where;
static int slots[4];
static struct { int a, b; } pair;
static int sum(int n, ...)
{
    va_list ap;
    va_start(ap, n);
    // `va_arg` moves the argument list on.
    int values[] = { va_arg(ap, int), va_arg(ap, int) }; // REPORTED
    va_end(ap);
    return values[0] + values[1] + n;
}
int main(void)
{
    int i = 0, j = 0, src = 1, dst = 0;
    // An assignment's store is unsequenced with its operands' own writes of what it stores to.
    i = i++; // REPORTED
    int t = 0;
    t = t++; // REPORTED
    counter = counter++; // REPORTED
    *where = counter++; // REPORTED
    int *q = where;
    *q = counter++; // REPORTED
    // An array's elements and a struct's members are the array or struct, whichever part.
    pair.a = pair.b = 1; // REPORTED
    slots[0] = slots[1]++; // REPORTED
    // Silent: its operands' values are computed before it stores, and a call's writes are done
    // before it returns.
    i = i + 1;
    i = (j = 2);
    counter = close(3);
    *q = close(3);
    // Silent: what an array element or a member stores to is not another variable.
    slots[counter++] = 1;
    pair.a = counter++;
    // An lvalue that `_Generic` selects has its address taken.
    int n = 0;
    printf("%d %d\n", ioctl(0, FIONREAD, &_Generic(n, int: n)), n); // REPORTED
    // `__atomic_load` writes its second argument; `__atomic_load_n` only reads.
    int loaded[] = { (__atomic_load(&src, &dst, __ATOMIC_RELAXED), 0), dst }; // REPORTED
    printf("%d %d\n", __atomic_load_n(&src, __ATOMIC_RELAXED), dst);
    int total = sum(2, 1, 2);
    return i + j + t + n + loaded[0] + total;
}
EOF

# A variable is private only if every mention of it is a plain read or what an assignment,
# increment or decrement writes: any other use of it may let something else reach it.
cat > "$probes/mentions.c" <<'EOF'
#include <stdarg.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <unistd.h>
// Passing a va_list copies it where it is a pointer or a struct, as the arguments are evaluated;
// where it is an array, as on x86-64, the callee reads it through a pointer once it is called.
#ifdef __x86_64__
#define FORMAT(ap) (va_arg(ap, int) + va_arg(ap, int))
#else
#define FORMAT(ap) vprintf(va_arg(ap, const char *), ap)
#endif
static int show(int n, ...)
{
    va_list ap;
    va_start(ap, n);
    int r = FORMAT(ap); // REPORTED
    va_end(ap);
    return r;
}
int main(void)
{
    int i = 0, k = 0;
    printf("%d %d\n", i++, __extension__ i); // REPORTED
    printf("%d %d\n", ioctl(0, FIONREAD, __builtin_addressof(k)), k); // REPORTED
    // An initializer that another overrides: Clang drops it from what it parses.
    int over[2] = { [0] = dup(0), [0] = dup(1) }; // REPORTED
    int shown = show(1, "%s\n", "x");
    return shown + over[0] + i + k;
}
EOF

# The plain build defines no feature-test macro of its own.
cat > "$probes/plain.c" <<'EOF'
#include <unistd.h>
int main(void)
{
#ifndef _GNU_SOURCE
    return dup(1) + dup(2); // REPORTED
#else
    return 0;
#endif
}
EOF

# A probe's own function is a call like any other, even named as one that only reads.
cat > "$probes/own.c" <<'EOF'
#include <stdio.h>
static int counter;
static int getuid(void) { return ++counter; }
int main(void)
{
    printf("%d %d\n", getuid(), getuid()); // REPORTED
    return 0;
}
EOF

# So is one a header of the probe's own defines.
mkdir -p "$probes/nested"
cat > "$probes/nested/own.h" <<'EOF'
static int own_counter;
static int geteuid(void) { return ++own_counter; }
EOF
cat > "$probes/ownheader.c" <<'EOF'
#include <stdio.h>
#include "nested/own.h"
int main(void)
{
    printf("%d %d\n", geteuid(), geteuid()); // REPORTED
    return 0;
}
EOF

# A declaration that names another symbol is outside the C the check models: through it, a call
# of one function, or a write of one variable, may reach another.
cat > "$probes/alias.c" <<'EOF'
#include <stdio.h>
#include <unistd.h>
static int alias_counter;
int bump(void) { return ++alias_counter; }
int getpid(void) __asm__("bump"); // REPORTED
pid_t tick(void) __asm__("getpid_symbol"); // REPORTED
int value;
extern int mirror __asm__("value_symbol"); // REPORTED
static void done(int *p) { (void)p; }
int main(void)
{
    printf("%d %d\n", getpid(), getpid()); // REPORTED
    // So is any attribute the probes do not use.
    int scoped __attribute__((cleanup(done))) = 0; // REPORTED
    // Silent: a register variable's `__asm__` names a register.
#ifdef __aarch64__
    register long r __asm__("x0") = 1;
#else
    register long r __asm__("rax") = 1;
#endif
    return (int)r + scoped + value;
}
EOF

# What a type is is read from its spelling, not from a file name inside it.
cat > "$probes/vectored-volatile-io.c" <<'EOF'
#include <stdio.h>
#include <unistd.h>
struct vector { int x; };
struct volatile_flags { int y; };
int main(void)
{
    // Silent: one call beside private variables of an anonymous struct, whose type Clang
    // spells with this file's name, and of structs named `vector` and `volatile_flags`.
    struct { int fd; } i = { 0 };
    struct vector v = { 0 };
    struct volatile_flags f = { 0 };
    printf("%d %d %d %d\n", close(3), i.fd, v.x, f.y);
    return 0;
}
EOF

# A mention of a variable reads it, but for its address or a plain `=`'s target, whatever wraps
# it.
cat > "$probes/reads.c" <<'EOF'
#include <errno.h>
#include <stdio.h>
#include <unistd.h>
static int global;
static struct { int field; } record;
typedef union { int *one; long *other; } __attribute__((transparent_union)) either;
static int take(either e, int v) { return *e.one + v; }
int main(void)
{
    char v = 0;
    // Any use of memory but for its address reads it: through a pointer, with no cast to say so.
    int *at = &global;
    __asm__ volatile("" : "+r"(*at) : "r"((int)read(0, &v, 1))); // REPORTED
    // Silent: a compound literal's value, beside a read: none but it reaches its storage.
    printf("%d %d\n", (int){5}, global);
    // But what it is initialised with is evaluated.
    printf("%d %d\n", (int){close(-1)}, global); // REPORTED
    // Silent: the literal Clang makes for a transparent union's argument, which has no storage.
    int taken = take(&global, global);
    // Silent: a function's name, a builtin's too, is not a read.
    printf("%zd %u\n", read(0, &v, 1), __builtin_bswap32(1));
    // Silent: an address, an array's decay, and what a plain `=` stores to.
    char buf[4];
    printf("%zd %p\n", read(0, &v, 1), (void *)&v);
    printf("%zd %p\n", read(0, buf, 1), (void *)buf);
    global = (int)read(0, &v, 1);
    (record.field) = (int)read(0, &v, 1);
    return global + record.field + taken + v;
}
EOF

# An extra build the list names is checked as well as the plain one.
cat > "$probes/builds.c" <<'EOF'
#include <stdio.h>
#include <unistd.h>
int main(void)
{
#ifdef EXTRA
    printf("%d %d\n", close(3), close(4)); // REPORTED
#endif
#if VALUE == 2
    printf("%d %d\n", close(3), close(4)); // REPORTED
#endif
    printf("%d %d\n", close(5), close(6)); // REPORTED
    return 0;
}
EOF

# A header of the probes' own is checked as the probe is; one outside their directory, as a
# system header is, is not.
mkdir -p "$tmp/outside"
cat > "$tmp/outside/system.h" <<'EOF'
#include <stdio.h>
#include <unistd.h>
static inline void outside_row(void) { printf("%d %d\n", close(3), close(4)); }
EOF
cat > "$probes/nested/helpers.h" <<'EOF'
#include <stdio.h>
#include <unistd.h>
static inline void header_row(void) { printf("%d %d\n", close(3), close(4)); } // REPORTED
EOF
cat > "$probes/includes.c" <<'EOF'
#include "nested/helpers.h"
#include "../outside/system.h"
#define ROW() printf("%d %d\n", close(3), close(4))

int main(void)
{
    header_row();
    outside_row();
    // A macro's expansion is reported where it is used.
    ROW(); // REPORTED
    return 0;
}
EOF

# What is outside the C the check models is reported, whatever it does, in a function or out.
cat > "$probes/refused.c" <<'EOF'
#include <unistd.h>
// At file scope: a block, or where blocks are not enabled, `__builtin_choose_expr`.
#ifdef __BLOCKS__
typedef int (^row_type)(void);
#define ROW ^{ return dup(0) - dup(1); }
#else
typedef int row_type;
#define ROW __builtin_choose_expr(1, 0, 1)
#endif
static row_type row = ROW; // REPORTED
typedef int pair __attribute__((ext_vector_type(2))); // REPORTED
// A block, or where blocks are not enabled, a label's address.
#ifdef __BLOCKS__
#define LATER() ((void *)^{ })
#else
#define LATER() ((void *)&&done)
#endif
int main(void)
{
    int n = 0;
    // A vector, whose `?:` evaluates both arms.
    pair v = {0, 0}; // REPORTED
    int chosen = __builtin_choose_expr(1, close(3), 0); // REPORTED
    int either = close(3) ?: 1; // REPORTED
    _Complex double z = 0;
    double r = __real__ z; // REPORTED
    void *later = LATER(); // REPORTED
    // A statement expression that may leave the expression part-way, or write what it is given.
    int m = 0;
    while (1)
        m += ({ break; 0; }); // REPORTED
    n = ({ __asm__ volatile("" : "=r"(n) : "0"(2)); 0; }); // REPORTED
    // Silent: one that runs to its end, as the system's macros' do.
    n = ({ int t = close(3); t; });
done:
    return n + m + chosen + either + (int)r + (later != 0);
}
EOF

# A variable its own initializer evaluates: C leaves unspecified the order in which an
# initializer list's elements are stored, and so what a read of another sees.
cat > "$probes/self.c" <<'EOF'
#include <stdlib.h>
#include <unistd.h>
int main(void)
{
    struct { int ok, fd; } r = { .fd = dup(0), .ok = (r.fd == 37) }; // REPORTED
    void *self = &self; // REPORTED
    // Silent: `sizeof` does not evaluate it.
    int *many = calloc(4, sizeof *many);
    return r.ok + (self != 0) + (many != 0);
}
EOF

# A pragma may silence what Clang warns of, and a line directive move the lines after it into a
# system header, whose warnings Clang keeps to itself: so only the directives and pragmas the
# check names are admitted, however they are spelled.
cat > "$probes/pragmas.c" <<'EOF'
#include <unistd.h>
#pragma clang diagnostic ignored "-Wvla" // REPORTED
_Pragma("clang diagnostic ignored \"-Winitializer-overrides\"") // REPORTED
# /* // REPORTED */ \
pragma GCC diagnostic ignored "-Wvla"
/* // REPORTED */ _Pra\
gma("clang diagnostic ignored \"-Wvla\"")
#line 14 // REPORTED
%:line 15 // REPORTED
# 16 "generated.h" 3 // REPORTED
// Silent: one the check names.
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
int main(void)
{
    char tmp[10 + dup(0) + dup(1)];
    int over[2] = { [0] = dup(0), [0] = dup(1) };
    return tmp[0] + over[0];
}
EOF

# The check is for the platform Clang compiles for, "here"; "elsewhere" is the other one.
# The names are quoted because GNU C predefines `linux` as a macro.
cat > "$tmp/here.c" <<'EOF'
#if defined(__linux__)
here="linux" elsewhere="darwin"
#elif defined(__APPLE__)
here="darwin" elsewhere="linux"
#endif
EOF
eval "$("$clang" -E -P "$tmp/here.c")"
if [ -z "${here:-}" ]; then echo "FAIL: the contract needs a Clang that compiles for Linux or Darwin" >&2; exit 1; fi
# list <file> <linux paths, space-separated> <darwin paths, space-separated> [<extra builds, as JSON>]
list() {
  python3 -c 'import json, sys; print(json.dumps({"linux": sys.argv[1].split(), "darwin": sys.argv[2].split(), "defines": json.loads(sys.argv[3])}))' \
    "$2" "$3" "${4:-{\}}" > "$1"
}
# listing <here paths> <elsewhere paths> [<extra builds>]: the same, by role rather than name.
listing() {
  if [ "$here" = linux ]; then list "$tmp/list.json" "$1" "$2" "${3:-{\}}"; else list "$tmp/list.json" "$2" "$1" "${3:-{\}}"; fi
}
# run <dir>: the checker over <dir> with $tmp/list.json, its output in $run_out, its status in $run_status.
run() {
  set +e
  run_out="$(python3 "$checker" --clang "$clang" --builds "$tmp/list.json" "$1" 2>&1)"
  run_status=$?
  set -e
}

listing "" "" '{"builds.c": ["EXTRA", "VALUE=2"]}'
run "$probes"
out="$run_out"
status="$run_status"

fail=0
if [ "$status" -ne 1 ]; then
  echo "FAIL: expected exit 1 on probes with unsequenced calls, got $status" >&2
  fail=1
fi
# A fixture Clang cannot parse would drop its silent lines from what is compared below.
if grep -q 'Clang cannot parse' <<<"$out"; then
  echo "FAIL: a fixture does not parse: $(grep 'Clang cannot parse' <<<"$out")" >&2
  fail=1
fi

expected="$(cd "$tmp" && grep -rn '// REPORTED' probes --include='*.c' --include='*.h' | cut -d: -f1,2 | sort -u)"
# Every report with a line, under the probes' directory or not.
reported="$(sed -nE 's/^  ('"${tmp//\//\\/}"'\/[^:]+:[0-9]+): .*/\1/p' <<<"$out" | sed "s|^$tmp/||" | sort -u)"
missing="$(comm -23 <(echo "$expected") <(echo "$reported"))"
extra="$(comm -13 <(echo "$expected") <(echo "$reported"))"
if ! grep -q "kinds.c:16: the elements of an initializer list are evaluated in an unspecified order: numbers 2 and 3 " <<<"$out"; then
  echo "FAIL: expected an initializer list's elements numbered from its first: $(grep kinds.c:16 <<<"$out")" >&2
  fail=1
fi
if [ -n "$missing" ]; then
  echo "FAIL: not reported:" >&2
  echo "$missing" >&2
  fail=1
fi
if [ -n "$extra" ]; then
  echo "FAIL: reported, but sequenced:" >&2
  echo "$extra" >&2
  fail=1
fi
count="$(echo "$expected" | grep -c .)"

# Single-platform probes. `#error` stands for a header only the other platform has.
platforms="$tmp/platforms"
mkdir -p "$platforms/sub"
printf '#error built elsewhere\n' > "$platforms/sub/elsewhere.c"
printf '#include <unistd.h>\nint main(void) { return close(3); }\n' > "$platforms/fine.c"

# A probe listed for the other platform, which does not parse here, is passed over.
listing "" "sub/elsewhere.c"
run "$platforms"
if [ "$run_status" -ne 0 ] || ! grep -q "sequenced in the 1 C files that build for $here" <<<"$run_out"; then
  echo "FAIL: expected a probe listed for $elsewhere to be passed over on $here, got exit $run_status: $run_out" >&2
  fail=1
fi
# Unlisted, or listed for this platform, it is reported.
for here_list in "" "sub/elsewhere.c"; do
  listing "$here_list" ""
  run "$platforms"
  if [ "$run_status" -ne 1 ] || ! grep -q "sub/elsewhere.c: Clang cannot parse it for $here, and it is not listed as built only for $elsewhere: .*built elsewhere" <<<"$run_out"; then
    echo "FAIL: expected a probe that does not parse, listed as [$here_list] for $here, to be reported, got exit $run_status: $run_out" >&2
    fail=1
  fi
done
# What Clang refuses by default, such as a call to an undeclared function, does not parse.
printf 'int main(void) { return undeclared_function(); }\n' > "$platforms/undeclared.c"
listing "" ""
run "$platforms"
if [ "$run_status" -ne 1 ] || ! grep -q "undeclared.c: Clang cannot parse it for $here" <<<"$run_out"; then
  echo "FAIL: expected a call to an undeclared function not to parse, got exit $run_status: $run_out" >&2
  fail=1
fi
rm "$platforms/undeclared.c"
# A probe listed for the other platform that parses here is reported, so that the list shrinks.
listing "" "sub/elsewhere.c fine.c"
run "$platforms"
if [ "$run_status" -ne 1 ] || ! grep -q "fine.c: listed as built only for $elsewhere, but Clang parses it for $here" <<<"$run_out"; then
  echo "FAIL: expected a probe listed for $elsewhere that parses on $here to be reported, got exit $run_status: $run_out" >&2
  fail=1
fi
# An extra build that does not parse is reported; one of a probe built elsewhere is passed over.
printf '#ifdef BROKEN\n#error broken build\n#endif\nint main(void) { return 0; }\n' > "$platforms/variant.c"
listing "" "sub/elsewhere.c" '{"variant.c": ["BROKEN"], "sub/elsewhere.c": ["OTHER"]}'
run "$platforms"
if [ "$run_status" -ne 1 ] || ! grep -q "variant.c: Clang cannot parse it for $here with -DBROKEN: .*broken build" <<<"$run_out" \
  || grep -q "elsewhere.c" <<<"$run_out"; then
  echo "FAIL: expected only the extra build that does not parse to be reported, got exit $run_status: $run_out" >&2
  fail=1
fi
rm "$platforms/variant.c"
# The platform is the one Clang compiles for, not the one the check runs on: with a Clang whose
# predefined macros are the other platform's, the other platform's list is the one that excuses.
retarget() {
  printf '#!%s\nexec "%s" -U__linux__ -U__APPLE__ %s "$@"\n' "$BASH" "$clang" "$1" > "$tmp/retargeted"
  chmod +x "$tmp/retargeted"
}
run_retargeted() {
  set +e
  run_out="$(python3 "$checker" --clang "$tmp/retargeted" --builds "$tmp/list.json" "$platforms" 2>&1)"
  run_status=$?
  set -e
}
if [ "$elsewhere" = linux ]; then retarget -D__linux__=1; else retarget -D__APPLE__=1; fi
printf 'int main(void) { return 0; }\n' > "$platforms/fine.c"
listing "sub/elsewhere.c" ""
run_retargeted
if [ "$run_status" -ne 0 ] || ! grep -q "sequenced in the 1 C files that build for $elsewhere" <<<"$run_out"; then
  echo "FAIL: expected a Clang for $elsewhere to be checked for $elsewhere, got exit $run_status: $run_out" >&2
  fail=1
fi
# A Clang for neither platform, for both, or that does not run, is a usage error.
for flags in "" "-D__linux__=1 -D__APPLE__=1" "--no-such-flag"; do
  retarget "$flags"
  run_retargeted
  if [ "$run_status" -ne 2 ] || ! grep -q "compiles for neither Linux nor Darwin" <<<"$run_out"; then
    echo "FAIL: expected exit 2 from a Clang given [$flags], got $run_status: $run_out" >&2
    fail=1
  fi
done
rm "$tmp/retargeted"
run_retargeted
if [ "$run_status" -ne 2 ]; then
  echo "FAIL: expected exit 2 with no Clang to run, got $run_status: $run_out" >&2
  fail=1
fi
# A list that does not say exactly which probes is a usage error.
# Each is wrong in one way only: the rest is a valid list.
for bad in '[]' '{"linux": [], "darwin": []}' '{"linux": [], "darwin": [], "defines": {}, "windows": []}' \
  '{"linux": "fine.c", "darwin": [], "defines": {}}' '{"linux": ["fine.c"], "darwin": ["fine.c"], "defines": {}}' \
  '{"linux": ["absent.c"], "darwin": [], "defines": {}}' '{"linux": ["sub"], "darwin": [], "defines": {}}' \
  '{"linux": ["./fine.c"], "darwin": [], "defines": {}}' '{"linux": ["sub/../fine.c"], "darwin": [], "defines": {}}' \
  '{"linux": ["../platforms/fine.c"], "darwin": [], "defines": {}}' \
  '{"linux": [], "darwin": [], "defines": []}' '{"linux": [], "darwin": [], "defines": {"absent.c": ["X"]}}' \
  '{"linux": [], "darwin": [], "defines": {"./fine.c": ["X"]}}' '{"linux": [], "darwin": [], "defines": {"fine.c": []}}' \
  '{"linux": [], "darwin": [], "defines": {"fine.c": "X"}}' '{"linux": [], "darwin": [], "defines": {"fine.c": ["-DX"]}}' \
  '{"linux": [], "darwin": [], "defines": {"fine.c": ["X", "X"]}}' \
  '{"linux": [], "darwin": [], "defines": {"fine.c": ["X"], "fine.c": ["Y"]}}' '{"linux": [], "darwin": [], "defines": {"fine.c": ["X Y"]}}' \
  'not json'; do
  printf '%s\n' "$bad" > "$tmp/list.json"
  run "$platforms"
  if [ "$run_status" -ne 2 ]; then
    echo "FAIL: expected exit 2 on the list $bad, got $run_status: $run_out" >&2
    fail=1
  fi
done

# A sparse designated initializer, which Clang expands element by element, is checked in seconds:
# pairing its 65536 elements every two with every other would take hours.
sparse="$tmp/sparse"
mkdir -p "$sparse"
printf 'int main(void) { static char big[65536] = { [65535] = 1 }; return big[0]; }\n' > "$sparse/sparse.c"
listing "" ""
set +e
sparse_out="$(timeout 300 python3 "$checker" --clang "$clang" --builds "$tmp/list.json" "$sparse" 2>&1)"
sparse_status=$?
set -e
if [ "$sparse_status" -ne 0 ]; then
  echo "FAIL: expected a sparse initializer to be checked within five minutes and pass, got exit $sparse_status: $sparse_out" >&2
  fail=1
fi

# A directory with no C files is a usage error, not a pass.
mkdir -p "$tmp/empty"
printf 'Not a probe.\n' > "$tmp/empty/README.md"
listing "" ""
run "$tmp/empty"
if [ "$run_status" -ne 2 ]; then
  echo "FAIL: expected exit 2 on a directory with no C files, got $run_status" >&2
  fail=1
fi

if [ "$fail" -ne 0 ]; then
  echo "--- checker output ---" >&2
  echo "$out" >&2
  exit 1
fi
echo "probe-sequencing contract: $count unsequenced lines reported, sequenced shapes silent, the list of builds held to the probes"
