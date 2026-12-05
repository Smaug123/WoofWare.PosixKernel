#!/usr/bin/env bash
# Executable contract for check-skill-frontmatter.py.
#
# Builds a throwaway skills directory holding every shape the check has an
# opinion about, and asserts the report names exactly the SKILL.md files whose
# frontmatter is broken, each with the reason. The silent shapes include a
# quoted description containing ": " and a folded multi-line one, which are
# valid YAML. The exit status is asserted too, since that is what the flake
# check branches on.
#
# Needs a python3 that can import yaml (PyYAML).
set -euo pipefail

# The checker is normally its sibling; the flake check passes it in from the
# store, where the two have no directory in common.
checker="${1:-$(cd "$(dirname "$0")" && pwd)/check-skill-frontmatter.py}"
tmp="$(mktemp -d)"
# Restore the unreadable directory's permissions so that it can be removed.
trap 'chmod -R u+rwx "$tmp" 2>/dev/null || true; rm -rf "$tmp"' EXIT

skills="$tmp/skills"

# skill <dir> <content>: write <content> as <dir>/SKILL.md under $skills.
skill() {
  mkdir -p "$skills/$1"
  printf '%s' "$2" > "$skills/$1/SKILL.md"
}

# Silent: valid frontmatter in the shapes a skill is written in.
skill plain $'---\nname: plain\ndescription: How to do a thing. Use when doing it.\n---\n\n# Plain\n'
skill quoted-colon $'---\nname: quoted-colon\ndescription: "Use when: the thing happens."\n---\n'
skill folded $'---\nname: folded\ndescription: >-\n  A description folded\n  over two lines.\n---\n'
# A `---` later in the body is a horizontal rule, not a second frontmatter.
skill body-rule $'---\nname: body-rule\ndescription: Has a rule in its body.\n---\n\nText\n\n---\n\nnot: [valid\n'
# A directory beside SKILL.md, such as reference/, need not hold a skill.
mkdir -p "$skills/plain/reference"
printf 'Reference text.\n' > "$skills/plain/reference/notes.md"

# Reported.
skill colon $'---\nname: colon\ndescription: Deciding how to answer: whether a fact belongs here.\n---\n'
skill missing-name $'---\ndescription: Has no name.\n---\n'
skill mismatch $'---\nname: something-else\ndescription: Named for another directory.\n---\n'
skill empty-description $'---\nname: empty-description\ndescription: "  "\n---\n'
skill null-description $'---\nname: null-description\ndescription:\n---\n'
skill number-description $'---\nname: number-description\ndescription: 42\n---\n'
skill missing-description $'---\nname: missing-description\n---\n'
skill number-name $'---\nname: 7\ndescription: A name that is not a string.\n---\n'
skill no-frontmatter $'# No frontmatter\n\nname: no-frontmatter\n'
skill unclosed $'---\nname: unclosed\ndescription: Never closed.\n'
skill duplicate $'---\nname: duplicate\ndescription: First.\ndescription: Second.\n---\n'
skill list $'---\n- name\n- description\n---\n'
skill leading-blank $'\n---\nname: leading-blank\ndescription: Opens with a blank line.\n---\n'
# A SKILL.md below a skill is held to its own directory's name too.
skill plain/nested $'---\nname: plain\ndescription: Named for its parent.\n---\n'
# A skill directory whose SKILL.md is missing (here, misnamed) is never discovered.
mkdir -p "$skills/no-skill-file"
printf -- '---\nname: no-skill-file\ndescription: Misnamed.\n---\n' > "$skills/no-skill-file/README.md"
# A vertical tab is not a line break, so this has no closing `---` line.
skill vertical-tab $'---\nname: vertical-tab\ndescription: Ends in a vertical tab.\v---\n'
# 1 and 01 are the same integer key; 1 and "1" are different keys (silent, in `plain-keys`).
skill same-integer $'---\nname: same-integer\ndescription: Repeats a key under two spellings.\nmetadata: {1: first, 01: second}\n---\n'
skill plain-keys $'---\nname: plain-keys\ndescription: Has keys 1 and "1".\nmetadata: {1: first, "1": second}\n---\n'
# PyYAML's timestamp constructor raises ValueError, not YAMLError, for this.
skill bad-date $'---\nname: bad-date\ndescription: 2025-02-30\n---\n'
# PyYAML raises KeyError, not YAMLError, for a malformed tagged scalar.
skill malformed-tag $'---\nname: malformed-tag\ndescription: !!bool maybe\n---\n'
# A bare `=` key is a string to the loader, so this is fine (silent).
skill equals-key $'---\nname: equals-key\ndescription: Has an equals key.\nmetadata: {=: equals}\n---\n'
# Merge keys are refused: flattening a merge hides or invents repeated keys.
skill merge $'---\ndefaults: &d {owner: someone}\nname: merge\ndescription: Uses a merge key.\nmetadata:\n  <<: *d\n  extra: 1\n---\n'
skill inline-merge $'---\nname: inline-merge\n<<: {description: first, description: second}\n---\n'
# An anchor and alias without a merge are fine (silent).
skill alias $'---\nname: alias\ndescription: &d Says the same thing twice.\nsummary: *d\n---\n'
# A final block scalar keeps its newline, so this name is "final-block\n".
skill final-block $'---\ndescription: Ends in a block scalar.\nname: |\n  final-block\n---\n'
# A directory named SKILL.md is not a skill file.
mkdir -p "$skills/directory-skill-file/SKILL.md"
# The check does not follow symbolic links; it reports them, wherever they are.
mkdir -p "$tmp/elsewhere/linked"
printf -- '---\nname: linked\ndescription: Fine.\n---\n' > "$tmp/elsewhere/linked/SKILL.md"
ln -s "$tmp/elsewhere/linked" "$skills/linked"
ln -s "$tmp/nowhere" "$skills/dangling"
# A link is reported once, as a link, even to a directory holding no SKILL.md.
mkdir -p "$tmp/elsewhere/empty"
ln -s "$tmp/elsewhere/empty" "$skills/linked-empty"
ln -s .. "$skills/plain/loop"
# The cases about unreadable entries need permissions to be enforced, which they
# are not for root; elsewhere they run.
mkdir "$tmp/permission-probe"
chmod 000 "$tmp/permission-probe"
if ls "$tmp/permission-probe" >/dev/null 2>&1; then
  permissions=0
else
  permissions=1
fi
if [ "$permissions" -eq 1 ]; then
  # A directory the walk cannot read is reported, not skipped.
  mkdir -p "$skills/folded/reference"
  printf -- '---\nname: reference\ndescription: Unseen: and broken.\n---\n' > "$skills/folded/reference/SKILL.md"
  chmod 000 "$skills/folded/reference"
  # A directory that can be listed but not searched hides whether its entries
  # are files; that is reported too.
  mkdir -p "$skills/body-rule/search-less"
  printf -- '---\nname: search-less\ndescription: Unseen: and broken.\n---\n' > "$skills/body-rule/search-less/SKILL.md"
  chmod 444 "$skills/body-rule/search-less"
  # A SKILL.md that cannot be read is reported against its file.
  skill unreadable-file $'---\nname: unreadable-file\ndescription: Fine, if anyone could read it.\n---\n'
  chmod 000 "$skills/unreadable-file/SKILL.md"
  # A skill directory that cannot be listed is reported once, as unreadable,
  # and not also as missing its SKILL.md.
  skill unlistable $'---\nname: unlistable\ndescription: Fine.\n---\n'
  chmod 000 "$skills/unlistable"
fi
# A SKILL.md directly in the skills directory belongs to no skill.
printf -- '---\nname: skills\ndescription: In the wrong place.\n---\n' > "$skills/SKILL.md"

set +e
out="$(python3 "$checker" "$skills" 2>&1)"
status=$?
set -e

expected_hits=(
  "colon/SKILL.md: frontmatter does not load as YAML"
  "missing-name/SKILL.md: no \`name\`"
  "mismatch/SKILL.md: \`name\` is 'something-else', but the directory is 'mismatch'"
  "empty-description/SKILL.md: \`description\` is empty"
  "null-description/SKILL.md: \`description\` is not a string"
  "number-description/SKILL.md: \`description\` is not a string"
  "missing-description/SKILL.md: no \`description\`"
  "number-name/SKILL.md: \`name\` is not a string"
  "no-frontmatter/SKILL.md: does not open with a \`---\` line"
  "unclosed/SKILL.md: frontmatter has no closing \`---\` line"
  "duplicate/SKILL.md: frontmatter does not load as YAML"
  "list/SKILL.md: frontmatter is not a mapping"
  "leading-blank/SKILL.md: does not open with a \`---\` line"
  "plain/nested/SKILL.md: \`name\` is 'plain', but the directory is 'nested'"
  "no-skill-file: no SKILL.md"
  "vertical-tab/SKILL.md: frontmatter has no closing \`---\` line"
  "same-integer/SKILL.md: frontmatter does not load as YAML"
  "bad-date/SKILL.md: frontmatter does not load as YAML"
  "final-block/SKILL.md: \`name\` is 'final-block\\n', but the directory is 'final-block'"
  "directory-skill-file: no SKILL.md"
  "linked: is a symbolic link"
  "dangling: is a symbolic link"
  "linked-empty: is a symbolic link"
  "merge/SKILL.md: frontmatter does not load as YAML"
  "inline-merge/SKILL.md: frontmatter does not load as YAML"
  "SKILL.md: lies directly in the skills directory, so belongs to no skill"
  "plain/loop: is a symbolic link"
  "malformed-tag/SKILL.md: frontmatter does not load as YAML"
)
if [ "$permissions" -eq 1 ]; then
  expected_hits+=(
    "folded/reference: cannot be read"
    "body-rule/search-less/SKILL.md: cannot be read"
    "unreadable-file/SKILL.md: cannot be read"
    "unlistable: cannot be read"
  )
fi

fail=0
if [ "$status" -ne 1 ]; then
  echo "FAIL: expected exit 1 on skills with broken frontmatter, got $status" >&2
  fail=1
fi
for hit in "${expected_hits[@]}"; do
  if ! grep -qF "  $hit" <<<"$out"; then
    echo "FAIL: not reported: $hit" >&2
    fail=1
  fi
done
reported="$(grep -c '^  ' <<<"$out" || true)"
if [ "$reported" -ne "${#expected_hits[@]}" ]; then
  echo "FAIL: expected ${#expected_hits[@]} hits, got $reported" >&2
  fail=1
fi
if grep -qE '^  (plain|quoted-colon|folded|body-rule|plain-keys|alias|equals-key)/SKILL\.md' <<<"$out"; then
  echo "FAIL: a valid SKILL.md was reported" >&2
  fail=1
fi
if grep -q 'plain/reference' <<<"$out"; then
  echo "FAIL: a directory below a skill was required to hold a SKILL.md" >&2
  fail=1
fi

# A clean skills directory passes, and says how much it read.
mkdir -p "$tmp/clean/only"
printf -- '---\nname: only\ndescription: "The only skill: it is fine."\n---\n' > "$tmp/clean/only/SKILL.md"
if ! python3 "$checker" "$tmp/clean" | grep -q 'valid in 1 SKILL.md files'; then
  echo "FAIL: a clean skills directory was not reported clean" >&2
  fail=1
fi

# A directory with no skills is a usage error, not a pass, even when it holds
# other files.
mkdir -p "$tmp/empty" "$tmp/readme-only"
printf 'Not a skill.\n' > "$tmp/readme-only/README.md"
for dir in empty readme-only; do
  set +e
  python3 "$checker" "$tmp/$dir" >/dev/null 2>&1
  empty_status=$?
  set -e
  if [ "$empty_status" -ne 2 ]; then
    echo "FAIL: expected exit 2 on $dir, which has no skills, got $empty_status" >&2
    fail=1
  fi
done

# One skill's directory, passed by mistake for the skills directory, fails.
set +e
python3 "$checker" "$tmp/clean/only" >/dev/null 2>&1
one_skill_status=$?
set -e
if [ "$one_skill_status" -ne 1 ]; then
  echo "FAIL: expected exit 1 when given one skill's directory, got $one_skill_status" >&2
  fail=1
fi

# A skills directory that cannot be read is reported, not a crash.
if [ "$permissions" -eq 1 ]; then
  mkdir -p "$tmp/unreadable-root/only"
  cp "$tmp/clean/only/SKILL.md" "$tmp/unreadable-root/only/"
  chmod 000 "$tmp/unreadable-root"
  set +e
  unreadable_out="$(python3 "$checker" "$tmp/unreadable-root" 2>&1)"
  unreadable_status=$?
  set -e
  if [ "$unreadable_status" -ne 1 ] || ! grep -q '^  \.: cannot be read' <<<"$unreadable_out"; then
    echo "FAIL: expected an unreadable skills directory to be reported, got exit $unreadable_status: $unreadable_out" >&2
    fail=1
  fi

  # So is one that cannot be looked up, because its parent cannot be searched.
  mkdir -p "$tmp/hidden-parent/skills/only"
  cp "$tmp/clean/only/SKILL.md" "$tmp/hidden-parent/skills/only/"
  chmod 444 "$tmp/hidden-parent"
  set +e
  hidden_out="$(python3 "$checker" "$tmp/hidden-parent/skills" 2>&1)"
  hidden_status=$?
  set -e
  if [ "$hidden_status" -ne 1 ] || ! grep -q 'cannot be read' <<<"$hidden_out"; then
    echo "FAIL: expected a skills directory that cannot be looked up to be reported, got exit $hidden_status: $hidden_out" >&2
    fail=1
  fi
fi

# A skills directory that is itself a link is refused like any other link.
ln -s "$tmp/clean" "$tmp/linked-root"
set +e
root_out="$(python3 "$checker" "$tmp/linked-root" 2>&1)"
root_status=$?
set -e
if [ "$root_status" -ne 1 ] || ! grep -q 'is a symbolic link' <<<"$root_out"; then
  echo "FAIL: expected a linked skills directory to be reported, got exit $root_status: $root_out" >&2
  fail=1
fi

if [ "$fail" -ne 0 ]; then
  echo "--- checker output ---" >&2
  echo "$out" >&2
  exit 1
fi
if [ "$permissions" -eq 1 ]; then
  echo "skill-frontmatter contract: ${#expected_hits[@]} broken skills reported, valid shapes silent"
else
  echo "skill-frontmatter contract: ${#expected_hits[@]} broken skills reported, valid shapes silent; the unreadable-entry cases did not run, since permissions are not enforced for this user"
fi
