---
name: probe-methodology
description: How to measure ground truth with a probe without measuring the wrong thing. Use before writing any claim that a probe or measurement establishes — what a kernel answers, the order it checks in, that a branch "runs once", or that a branch is unreachable.
---

# Probing before implementing

A "probe" is a measurement used to establish ground truth before writing a fix,
a row or a comment about behaviour: a C program run on each platform (committed
under `docs/probes/` or beside a plan, with its output), or a temporary
`failwith` or counter in the library. Four ways a probe can look successful
while measuring the wrong thing. For the platform-specific traps — set-ID bits,
`uname`, Rosetta — see the `emulated-posix-kernel` skill's
`reference/probing.md`.

## Re-entrant calls look like straight-line code

A syscall that sleeps or pauses is not one pass through one function. A call
a signal interrupts answers `Interrupted`, and if the thread's return to user
mode restarts it (`InterruptedCall.Restarts`), it is issued again by the client
from the top; a call that stops to copy bytes in
(`CallProgress.NeedsCopyIn`) finishes in its resume function; a parked call is
completed by its family's finishing function once `UnixWait` says it is woken.
So a branch that reads like a once-per-call early return can run twice for what
the process sees as one call, and code after a park runs against a state that
other threads have changed in between. None of this is visible at the point you
read the code.

**How to apply:** before writing any claim about ordering, "runs once", or that a
branch is unreachable, temporarily instrument the suspicious arm and run the test
you think exercises it. An unconditional `failwith "PROBE: <arm> really happens
here"` only proves the arm is reached on *some* visit — it aborts before any
later restart or resumption can occur, so it can't distinguish "runs once" from
"reruns on resumption". To settle ordering or repeat-visit questions, increment a
counter (or `printfn`) on each entry and `failwith` only once the counter shows a
second visit, or trace and inspect the log after a normal run. Thirty seconds
either way, and it settles both whether the path is live and whether the claim is
true.

## A newer measurement doesn't supersede an older one about the same mechanism

When a new measurement changes your conclusion, the natural move is to rewrite
the model around the new result. But an earlier row that disagrees with the new
model is not thereby wrong; more often both are true, and the rule picks between
them by some state neither probe varied. A probe that finds a signal sent to the
process handled on the main thread, and a later one that finds it on a worker,
are not one right and one wrong: the rule is "the main thread whenever it does
not block the signal".

**How to apply:** when a new measurement changes your conclusion, re-read every
earlier row and check the new model predicts each one — write the rows into a
table so the check is forced. When a conclusion has two candidate poles, suspect
the real answer is a rule that picks between them by state, and design the probe
to hit each side deliberately.

## A probe can address the wrong entity, or never read it

A probe has two failure modes that look identical to success. It can address the
wrong entity: the descriptor, index or slot it computes is not the one it names
(`fds[0]` of a pipe is the read end, so a probe that "closes the writer" by
closing `fds[0]` measures the opposite case). Or it can address the right entity
but never cause it to be read: a probe that sets a socket option and then never
makes the call the option governs records every value as accepted, whether or
not the kernel honours it. Both yield clean, plausible numbers, and neither is
caught by a control that only checks "the untouched case still works" — that
control passes in both wrong versions.

**How to apply:**
1. Print the fixture itself, not just the result — which descriptor is which, the
   bytes of the buffer passed, the mode actually set — so a mismatch shows
   immediately.
2. Confirm the perturbation actually reaches the code under test: at least one
   perturbation must *change the answer*. If every variation gives the same
   result, the target is dead.
3. Name the index/entity explicitly rather than by position (`Count - 1` is a
   guess about layout).

A probe is a test, and an unfalsifiable one is worth nothing.

## A C probe's calls run in the order its compiler chose

C leaves unspecified the order in which a call's arguments are evaluated, and
the operands of `+`, `==` and the rest, and an initializer list's elements.
`printf("%s %s", rc(flock(a, ...)), rc(flock(b, ...)))` makes the two `flock`s
in either order, and may even run both before either `rc` reads `errno`. GCC on
aarch64 and Clang on arm64 happened to go left to right, but GCC on x86-64
goes right to left, so the same probe records different calls on GitHub's
x86-64 and arm64 runners. `inotify-probe.c`'s `flock` and `inotify_rm_watch`
rows looked like a kernel difference between Linux 6.18.5 and 7.0 for this
reason, and the x86-64 runners' `udp-sendto.c` Z3 rows drained the socket,
taking its pending error, before reading `SO_ERROR`.

**How to apply:** a call with an effect (a syscall, anything that sets or
reads `errno`, a helper that does) gets its own statement, its result in a
local, before the line that prints it, in the order the line reads. That
includes `strerror` and `strsignal`, which on Darwin set `errno` to `EINVAL`
for a number they do not know: read `errno` into a local before naming it. So does
a call that writes a variable another operand reads, as
`printf("%d %d", ioctl(fd, FIONREAD, &n), n)` does, and a helper that writes
its own `static` storage, as a formatter does. When the same probe gives
different rows on two architectures, look for this before suspecting the
kernel.

A formatter that returns one `static` buffer gives every caller the same
storage, so two of its results printed together both show whichever call ran
last, in whatever order; giving each call its own statement does not change
that. Hold two results at once only from a formatter that rotates through
several buffers.

`scripts/check-probe-sequencing.py` reports each place a C probe under `docs/`
leaves the order of its effects to the compiler (not the shared buffer). It is
coarse on purpose: it also rejects places where the order cannot change an
answer, and the fix is the same, one statement per effect. It models only the C
the probes are written in, its `DIALECT`, and reports anything else, such as a
block or a vector: write the probe without it, or teach the check the construct
and what it evaluates, with a case in its contract. It guards against mistakes,
not a probe written to get past it. Clang parses a probe
only with its own platform's headers, so the check runs once for each platform,
on the probes it builds. `scripts/probe-builds.json` lists the probes only one
platform builds, and each build of a probe that defines a macro, such as
`-DINTERPOSE`: list a new one there, or the check does not see the code it
guards. On Linux, as in CI, `nix flake check` runs it for both, for Darwin with
Apple's SDK; on a Mac, only for Darwin.
