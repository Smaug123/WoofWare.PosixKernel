# WoofWare.PosixKernel

WoofWare.PosixKernel is a deterministic, purely functional simulation of a POSIX process, written in F#.
The simulated kernel is a state machine: each syscall is a pure function from one state to an answer and the next state.
It performs no I/O and makes no host reads, so two runs from the same starting state see the same world on any machine.

Its first client is [WoofWare.PawPrint](https://github.com/Smaug123/WoofWare.PawPrint), a deterministic .NET runtime.

`WoofWare.PosixKernel/README.md` is the client-facing account of the library (and the package's README on nuget.org).
Read it before changing the public API, and change it with the API: `TestReadme` holds it to the code.

## Layout

- `WoofWare.PosixKernel/`: the library, one folder per subsystem (`FileSystem/`, `Descriptors/`, `Networking/`, `Readiness/`, `Signals/`, `Processes/`, `Scheduling/`); the whole-system files are at its top. Each syscall family is one `Unix<Family>.fs` module, though not every `Unix*.fs` file is a family. Compile order is the `.fsproj`'s.
- `WoofWare.PosixKernel.Test/`: NUnit, FsUnit and FsCheck tests.
- `docs/probes/`, `docs/plans/`, `docs/design/`: the probes that measured each Linux/Darwin fact, their recorded outputs (which many tests replay), and the design records. `docs/README.md` says what a path in them that does not exist here refers to.
- `scripts/`: the repository's checks, each with an executable contract beside it.

Three things the file names do not tell you:

- **A syscall's path.** `UnixSystem.step` makes the call a `Syscall` label names; `Entry` (in `UnixSystemState.fs`) checks the `Caller` may make it; the family's function answers. A call that would block parks its thread and answers a `WakeCondition`; `UnixWait` wakes the threads a state lets go on, and `UnixWait.finish` completes each through its family's internal `tryFinish…In`.
- **After boot, the filesystem changes only through `CommittedFileSystem.commit`** (reached as `UnixMachineState.commitFileSystem`), which also queues the inotify records a change raises; `UnixBootImage.boot` makes the first one with `CommittedFileSystem.initial`. Every `VirtualFileSystem` mutator reports the `FsChange`s it made.
- **A Linux/Darwin divergence is looked up through `SimulatedUnixPlatform`'s accessors**, which hand out the per-syscall `*Rules.fs` beside it.

## Commands

Use the Nix devshell: run `dotnet` as `nix develop -c dotnet ...`, never bare.

- Build: `nix develop -c dotnet build`
- Test: `nix develop -c dotnet test WoofWare.PosixKernel.Test/WoofWare.PosixKernel.Test.fsproj`; one fixture with `--filter "FullyQualifiedName~TestPipe"` (a filter value containing spaces fails to parse).
- The `LargeMemory` fixtures, which a bare run skips: the same command with `--filter "TestCategory=LargeMemory"`, on its own afterwards (see below).
- Format: `nix develop -c dotnet fantomas .` and `nix develop -c alejandra .`
- The flake checks (the prose checks, the C probes' call order, and the contracts of the CI-only checks): `nix flake check`
- Docstring attachment, against the merge base with `origin/main`: `scripts/check-docstring-attachment-branch.sh`

Run all of these before asking for review. Each check's failure message says what to do; follow it rather than working around the check.

## What the checks cannot see

- **`LargeMemory` fixtures** peak at about 6.5 GB. Run them only with `--filter "TestCategory=LargeMemory"` and never beside another test host: together they exhaust a 16 GB runner, which dies with only "The operation was canceled".
- **The test host's GC heap is capped at 8 GiB**, shared by two server-GC heaps, so no single object can exceed 4 GiB. An `OutOfMemoryException` means that test outgrew the cap; don't raise it. "Test host process crashed" with no stderr usually means the OS reaped the process for memory, not that the diff is wrong.
- **CI runs on Linux only**, so a host-equality test (`*AgainstHost`) checks only Linux's column there. A randomised comparison is therefore a `HostComparison` (`HostCorpus.fs`), whose Mac answers are recorded into `WoofWare.PosixKernel.Test/hostCorpus/`; re-record (the command is in `HostCorpus`'s docstring) after changing what a comparison writes or measures, and commit the corpus with the change.
- **A conflict in `SurfaceBaseline.txt` after a rebase** is resolved by regenerating the file once the code has merged, never by hand. Regenerating it to make `TestSurface` pass is a deliberate API change (a reordered or removed union case, a reused record label); say so in the PR.
- **A fixture whose longest test takes more than about 25 s on CI** carries `[<Order(TestOrder.LongRunning)>]`, so that it starts first.
- **`dotnet test --no-build` runs whatever is in `bin/`**: reverting a temporary edit takes effect only at the next build.
- **Never pipe `dotnet test` into `head`**: the exit code becomes `head`'s and the summary is lost. Capture to a file and grep it for `Total tests:|Test Run (Successful|Failed)`.

## Speaking POSIX, not a client's language

- **The library states POSIX values and no client's encoding of them**: a raw `<errno.h>` number in each flavour's own numbering, a signo, an `open(2)` flag word. Conversion is the client's business, in the client's repository. A POSIX-named declaration documented in a client's terms is how such an encoding comes back, and no check can see that: read the prose when you add or move something.
- **A fact the process could learn about its platform is data in the simulated kernel**, never a host read (`TestLibraryIsHostFree` catches the calls that reach the host; it cannot catch a host fact copied in as a constant, or a culture-sensitive overload of a member it allows, such as `Int32.ToString ()`). The `emulated-posix-kernel` skill says whether a fact belongs to the platform or to configuration.
- **What the kernel leaves to the client** is a section of the README. Change that section when you move the line.

## Docstrings and comments

`WoofWare.PosixKernel/AGENTS.md` says how the library's docstrings are written; read it before writing one.

An F# `///` block binds to the declaration that follows it, so moving a definition without its docstring re-binds the prose silently. The attachment check catches this; when it reports something that is not a detachment, read it, then add a `Docstring-attachment: reviewed` trailer to a commit in the change. `scripts/check-move-is-rename-only.sh` verifies that the moves it is shown (the renames Git detects, and the pairs and `--split`s it is given) changed nothing but their namespace and `open` lines, short of what its header says it ignores (blank lines, in a split); a split Git does not see as a rename passes unchecked unless you name it.

- Put only what a *caller* needs on a docstring; anything else is an inline comment.
- No backward-looking or review-focused narrative comments: not what the code used to look like, not counterfactual alternatives.
- Prefer specific descriptions to the words "load-bearing" and "seam".

## Code style

- Functions are fully type-annotated, for the most helpful errors on a type mismatch.
- Generally, fully qualify union cases in a `match`, including in the tests (the library's own unions of several cases require it).
- A call the model does not cover refuses with a typed value rather than inventing an answer (the `emulated-posix-kernel` skill, section 5, has the shape).
- A TODO `failwith` names the condition that triggers it.

## Architecture guidelines

- When a lookup fails because a value is not in that index, do not broaden the lookup to return a related value: return exactly what the index holds, or `None`/an error.
- If callers use a classifier, guard, predicate or union case to justify a later operation, keep its contract truthful for them.
- Establish a kernel fact by measuring it on both flavours with a probe, not by reading kernel source; commit the probe and its output under `docs/`, and have a test hold the library to the output. Use source only to learn a rule's shape.

For an architectural decision, write down at least two genuinely different options and choose explicitly, weighing blast radius, reversibility and how much information each preserves for downstream consumers. For non-trivial choices, confirm with Patrick before touching code; if unsure, ask.

Keep changes small and reviewable: one feature per pull request.

## Skills

The repository's guidance lives in `.claude/skills/<name>/SKILL.md`. Claude Code loads one when the task matches its `description`; **any other agent should read the file directly**.

| skill | read it when |
| --- | --- |
| `emulated-posix-kernel` | deciding how the kernel should answer a syscall, and before re-measuring a Linux/Darwin fact (the measured divergences are indexed there) |
| `mutation-testing` | before claiming a test covers the failure mode it names |
| `probe-methodology` | before writing any claim that a probe or measurement establishes |

## Releases

A manual run of the `.NET` workflow on `main` publishes to nuget.org; before 1.0, a push to `main` builds and attests but does not publish. `.github/workflows/ci.yaml` and `WoofWare.PosixKernel/version.json` hold the rest.

## Development workflow

Once you think a change is finished, commit it on a branch (not `main`), then get a review from another agent and address the findings you think are right; repeat while you make changes.

- From Claude Code, invoke Codex: `~/.local/bin/codex -C <worktree> -p nix-review review --base origin/main`, output redirected to a file (it takes many minutes). `-C` must be the absolute path of your worktree; check the log's `workdir:` line names it before trusting a verdict. Never run two reviews concurrently in one worktree, and do not edit or switch branches while one runs.
- From Codex, invoke Claude: `claude --effort max --print "Please review this branch against main. The branch intends to..."`, with network permissions; it can take more than ten minutes. Don't adjust the prompt in ways that make a passing review more likely.

Err on the side of addressing review feedback: latent bugs, poor architecture and incorrect comments are all worth fixing. When reviewing, only say "none of these are blockers" if the findings really are trivial.

Before pushing review fixes to an open pull request, check it has not been merged (`gh pr view <n> --json state`); if it has, branch fresh from `origin/main`.

## Common gotchas

- BSD-style `sed -i ''` fails in some agent shells. For multi-file rewrites use `rg -l <pat> . | xargs perl -pi -e 's/.../.../g'` or a Python script with `str.replace`, and verify with `rg -c <old-token> .`. Perl interpolates `$` in the replacement, which corrupts F# interpolated strings.
