#!/usr/bin/env bash
# Executable contract for check-doc-references.py.
#
# Builds a throwaway repository whose prose, in an AGENTS.md and in a skill,
# names files, scripts, links, fixtures and tests that exist and some that do
# not, beside a nested checkout whose files must not count, and asserts the
# report names exactly the ones that do not, with a failing exit status; then
# that the same repository with those lines removed passes, and that a root
# holding no prose is refused.
set -euo pipefail

checker="${1:-$(cd "$(dirname "$0")" && pwd)/check-doc-references.py}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

mkdir -p "$tmp/Lib" "$tmp/Lib.Test" "$tmp/scripts/group" "$tmp/.claude/skills/s/reference"
echo 'module Foo' > "$tmp/Lib/Foo.fs"
cat > "$tmp/Lib.Test/TestFoo.fs" <<'EOF'
module TestFoo
let ``the model agrees with this kernel exactly`` () = ()
let ``Linux open(O_CREAT) strips S_ISGID, and Darwin keeps it`` () = ()
let ``RootMissing`` () = ()
let quoted = "a string holding // let ``a test inside a string literal``"
// let ``a test a line comment declares`` () = ()
(* let ``a test a block comment declares`` () = () *)
let x = 0 // removed "old" let ``a test after a quoted comment``
EOF
echo 'module TestBar_V2' > "$tmp/Lib.Test/TestBar_V2.fs"
ln -s nowhere.sh "$tmp/scripts/dangling.sh"
ln -s nowhere.fs "$tmp/Lib/Dangling.fs"
touch "$tmp/scripts/check-foo.py" "$tmp/.claude/skills/s/reference/here.md" "$tmp/.claude/skills/s/reference/with space.md"

# A nested checkout, as under .claude/worktrees/: its files are another branch's.
mkdir -p "$tmp/.claude/worktrees/other/Lib.Test"
touch "$tmp/.claude/worktrees/other/.git"
cat > "$tmp/.claude/worktrees/other/Lib.Test/TestOther.fs" <<'EOF'
module TestOther
let ``a test only another branch declares`` () = ()
EOF
echo 'Missing.fs, `TestMissing`.' > "$tmp/.claude/worktrees/other/AGENTS.md"

silent='Foo.fs and scripts/check-foo.py exist, as do the *Rules.fs files.
`TestFoo`: `the model agrees with this kernel exactly`, `…agrees with this kernel exactly`, `the model agrees…` and `…agrees with this…`.
`TestFoo`: `Linux open(O_CREAT) strips S_ISGID, and Darwin keeps it`; a later `mode & M & ~stored` is not cited, nor is `a b`.
`TestFoo`: `RootMissing`, `probe.c` and `TestFoo`; `read` is no citation.
A link: [`Elsewhere.fs`](https://example.com/blob/abc/Elsewhere.fs), [an anchor](#the-index) and [from the root](/scripts/check-foo.py).
`TestBar_V2` and `TestFoo` hold `the model agrees with this
kernel exactly`.'
reporting='Gone.fs moved.
Run scripts/check-gone.py first.
`TestGone` owns it.
`TestFoo`: `the model agrees with this kernel`, and `Linux open(O_CREAT) strips S_ISUID, and Darwin keeps it`.
`TestFoo`: `a test a line comment declares` and `a test a block comment declares`.
See [the script](scripts/check-gone.py).
`TestFoo`: `RootMissng`.
`TestFoo`: `a test only another branch declares`, `a test inside a string literal` and `a test after a quoted comment`.
`[<Explicit>]` uses `Gone2.fs`; see [upstream](https://example.com).
A misspelt virtualFoo.fs, a missing scripts/group/missing.sh, and [an absolute link](/nowhere.md).
`TestFoo`:
`RootMissng2`.
`TestBar` was renamed; see [gone][gone], [another branch](.claude/worktrees/other/AGENTS.md) and [outside](../outside.md).

[gone]: docs/removed.md
`TestFoo` holds `the model agrees with that kernel`.
A [wrapped](
removed.md) link, a [parenthesised](guide(v2).md) one, and [a dangling script](scripts/dangling.sh).
**Bold.fs**, and a dangling Dangling.fs.'
skill_silent='`callbacks[i](arg)` is code. [Titled](reference/here.md "Here (Linux)"), [Here](reference/here.md), [the index](reference/here.md#top), [titled](reference/here.md "Here"), [queried](reference/here.md?plain=1) and [escaped](reference/with%20space.md).'
skill_reporting='`TestFoo`: `the model disagrees with this kernel`; see [there](reference/there.md).'

printf '%s\n%s\n' "$silent" "$reporting" > "$tmp/AGENTS.md"
printf '%s\n%s\n' "$skill_silent" "$skill_reporting" > "$tmp/.claude/skills/s/SKILL.md"

set +e
python3 "$checker" "$tmp" 2> "$tmp/err" > /dev/null
status=$?
set -e
[ "$status" -eq 1 ] || { echo "expected exit 1, got $status"; cat "$tmp/err"; exit 1; }

expected='  AGENTS.md:8: no source file is called Gone.fs
  AGENTS.md:9: scripts/check-gone.py is not a file
  AGENTS.md:10: no test module or type is called TestGone
  AGENTS.md:13: the link to scripts/check-gone.py leads nowhere
  AGENTS.md:16: no source file is called Gone2.fs
  AGENTS.md:17: the link to /nowhere.md leads nowhere
  AGENTS.md:17: no source file is called virtualFoo.fs
  AGENTS.md:17: scripts/group/missing.sh is not a file
  AGENTS.md:20: the link to .claude/worktrees/other/AGENTS.md leads nowhere
  AGENTS.md:20: the link to ../outside.md leads nowhere
  AGENTS.md:20: no test module or type is called TestBar
  AGENTS.md:22: a reference-style link definition; write the link inline
  AGENTS.md:24: the destination of a link does not close on its line; keep it on one line
  AGENTS.md:25: the link to guide(v2 holds a parenthesis; write it as %28 and %29
  AGENTS.md:25: the link to scripts/dangling.sh leads nowhere
  AGENTS.md:26: no source file is called Bold.fs
  AGENTS.md:26: no source file is called Dangling.fs
  AGENTS.md:11: no test is called `Linux open(O_CREAT) strips S_ISUID, and Darwin keeps it`
  AGENTS.md:11: no test is called `the model agrees with this kernel`
  AGENTS.md:12: no test is called `a test a block comment declares`
  AGENTS.md:12: no test is called `a test a line comment declares`
  AGENTS.md:14: no test is called `RootMissng`
  AGENTS.md:15: no test is called `a test after a quoted comment`
  AGENTS.md:15: no test is called `a test inside a string literal`
  AGENTS.md:15: no test is called `a test only another branch declares`
  AGENTS.md:19: no test is called `RootMissng2`
  AGENTS.md:23: no test is called `the model agrees with that kernel`
  .claude/skills/s/SKILL.md:2: the link to reference/there.md leads nowhere
  .claude/skills/s/SKILL.md:2: no test is called `the model disagrees with this kernel`'
actual="$(grep '^  ' "$tmp/err")"
if [ "$actual" != "$expected" ]; then
  echo "report differs from the contract:"
  diff <(echo "$expected") <(echo "$actual") || true
  exit 1
fi

printf '%s\n' "$silent" > "$tmp/AGENTS.md"
printf '%s\n' "$skill_silent" > "$tmp/.claude/skills/s/SKILL.md"
python3 "$checker" "$tmp" > /dev/null || { echo "expected the silent shapes to pass"; python3 "$checker" "$tmp"; exit 1; }

mkdir -p "$tmp/noprose/Lib.Test"
echo 'module TestFoo' > "$tmp/noprose/Lib.Test/TestFoo.fs"
set +e
python3 "$checker" "$tmp/noprose" > /dev/null 2>&1
status=$?
set -e
[ "$status" -eq 2 ] || { echo "expected exit 2 for a root holding no prose, got $status"; exit 1; }
echo "check-doc-references.py: contract holds"
