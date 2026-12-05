#!/usr/bin/env python3
"""Fail if a skill's SKILL.md does not open with frontmatter that parses.

A skill is discovered by its frontmatter alone: a `---` line, a YAML mapping,
and a closing `---` line. If the YAML does not parse, the skill silently
vanishes from discovery. An unquoted `: ` inside a plain-scalar description is
the easy way to get there, and it reads as ordinary prose.

For every SKILL.md anywhere under the skills directory, the check requires:

  * the first line is exactly `---`, and a later line is exactly `---`;
  * what lies between loads as YAML (PyYAML's safe loader), with no key
    repeated and no merge key (`<<`), and is a mapping;
  * `name` is a string equal to the name of the directory holding the file;
  * `description` is a string that is not empty or all whitespace.

Each directory directly under the skills directory must hold a SKILL.md, since
a skill whose file is missing or misnamed is never discovered either, and no
SKILL.md may lie in the skills directory itself, which is what passing one
skill's directory by mistake looks like.

A symbolic link anywhere under the skills directory, or as the skills
directory itself, is reported rather than followed. Following one raises
questions this check has no need to answer (a link that dangles, or leaves
the tree a flake check copies, or reaches one skill under two names), and the
repository has none. So is anything the check cannot read or look up, since a
skill inside it would go unchecked.

A merge key is refused for a similar reason: the loader flattens a merge in
place before it builds the mapping, which can hide a repeated key or make an
override look like one, and a skill's frontmatter has no use for merges.

The YAML is parsed by a real YAML parser rather than by splitting `key: value`
lines, because the failure it exists for is a disagreement between how the
text reads and how YAML reads it; only a YAML parser can say how YAML reads it.

What it does not see, accepted deliberately:

  * Differences between PyYAML (YAML 1.1) and the parser a skill loader uses.
    For a mapping of short strings the two agree except on scalars such as
    `yes` or `on`, which PyYAML reads as booleans and so reports as "not a
    string": the check errs strict.
  * Keys other than `name` and `description`, and limits on their length.

Usage:  check-skill-frontmatter.py <skills-dir>
"""

import os
import stat
import sys
from pathlib import Path

import yaml
from yaml.constructor import ConstructorError


class StrictLoader(yaml.SafeLoader):
    """PyYAML's safe loader, refusing a merge key or a mapping that repeats a key.

    Keys are compared as the loader resolves them, so `1` and `01` repeat a
    key and `1` and `"1"` do not.
    """

    def construct_mapping(self, node, deep=False):
        for key_node, _ in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                raise ConstructorError(
                    "while constructing a mapping",
                    node.start_mark,
                    "found a merge key, which this check refuses",
                    key_node.start_mark,
                )
        # With no merge key, flattening only normalises the keys as the loader
        # would (a bare `=` becomes a string), so the keys compared below are
        # the keys it builds.
        self.flatten_mapping(node)
        seen = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=True)
            try:
                repeated = key in seen
            except TypeError:
                # Unhashable; the safe loader refuses it itself.
                continue
            if repeated:
                raise ConstructorError(
                    "while constructing a mapping",
                    node.start_mark,
                    f"found duplicate key {key!r}",
                    key_node.start_mark,
                )
            seen.add(key)
        return super().construct_mapping(node, deep)


def problems(skill_md: Path) -> list[str]:
    try:
        # Only a newline ends a line. `splitlines` would also split at a
        # vertical tab or form feed, which YAML does not; reading in text mode
        # has already turned `\r\n` into `\n`.
        lines = skill_md.read_text(encoding="utf-8").split("\n")
    except UnicodeDecodeError as e:
        return [f"is not UTF-8: {e}"]
    except OSError as e:
        return [f"cannot be read: {e.strerror}"]

    if lines[0] != "---":
        return ["does not open with a `---` line"]
    try:
        close = lines.index("---", 1)
    except ValueError:
        return ["frontmatter has no closing `---` line"]

    try:
        # Each line keeps its newline, so a final block scalar ends in one.
        front = yaml.load("".join(line + "\n" for line in lines[1:close]), Loader=StrictLoader)
    # A scalar the loader cannot construct raises whatever its constructor
    # happens to: ValueError for the date 2025-02-30, KeyError for
    # `!!bool maybe`. Any of them means this file's frontmatter does not load.
    except Exception as e:
        detail = " ".join(str(e).split())
        return [f"frontmatter does not load as YAML: {detail}"]
    if not isinstance(front, dict):
        return ["frontmatter is not a mapping"]

    found = []
    directory = skill_md.parent.name
    if "name" not in front:
        found.append("no `name`")
    elif not isinstance(front["name"], str):
        found.append("`name` is not a string")
    elif front["name"] != directory:
        found.append(f"`name` is {front['name']!r}, but the directory is {directory!r}")

    if "description" not in front:
        found.append("no `description`")
    elif not isinstance(front["description"], str):
        found.append("`description` is not a string")
    elif not front["description"].strip():
        found.append("`description` is empty")

    return found


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2

    root = Path(sys.argv[1])
    try:
        root_mode = os.lstat(root).st_mode
    except FileNotFoundError:
        print(f"Skill frontmatter: {root} does not exist", file=sys.stderr)
        return 2
    except OSError as e:
        print(f"Skill frontmatter: {root} cannot be read: {e.strerror}", file=sys.stderr)
        return 1
    if stat.S_ISLNK(root_mode):
        print(f"Skill frontmatter: {root} is a symbolic link, which this check does not follow", file=sys.stderr)
        return 1
    if not stat.S_ISDIR(root_mode):
        print(f"Skill frontmatter: {root} is not a directory", file=sys.stderr)
        return 2

    hits = []
    links = []
    skill_dirs = []
    skill_files = []
    # Directories whose entries the walk could not all see, so that a SKILL.md
    # missing from one of them is not known to be missing.
    uninspected = set()

    def relative(path: Path) -> Path:
        return path.relative_to(root)

    def unreadable(error: OSError) -> None:
        uninspected.add(Path(error.filename))
        hits.append(f"{relative(Path(error.filename))}: cannot be read: {error.strerror}")

    # os.walk lists a link to a directory among the directories but does not
    # descend into it. Each entry is classified by its own lstat, so that one
    # whose lookup fails is reported rather than taken for a non-file.
    for directory, subdirectories, files in os.walk(root, onerror=unreadable):
        subdirectories.sort()
        here = Path(directory)
        for name in sorted(subdirectories + files):
            path = here / name
            try:
                mode = os.lstat(path).st_mode
            except OSError as e:
                hits.append(f"{relative(path)}: cannot be read: {e.strerror}")
                uninspected.add(here)
                continue
            if stat.S_ISLNK(mode):
                links.append(path)
            elif here == root and stat.S_ISDIR(mode):
                skill_dirs.append(path)
            # Compare the name exactly: on a case-insensitive filesystem,
            # asking whether `SKILL.md` exists would also find `skill.md`.
            elif name == "SKILL.md" and stat.S_ISREG(mode):
                if here == root:
                    hits.append(f"{relative(path)}: lies directly in the skills directory, so belongs to no skill")
                else:
                    skill_files.append(path)
    skill_files.sort()

    hits.extend(f"{relative(link)}: is a symbolic link, which this check does not follow" for link in sorted(links))
    for directory in sorted(skill_dirs):
        if directory not in uninspected and directory / "SKILL.md" not in skill_files:
            hits.append(f"{relative(directory)}: no SKILL.md")
    for skill_md in skill_files:
        for problem in problems(skill_md):
            hits.append(f"{relative(skill_md)}: {problem}")

    if hits:
        print(f"Skill frontmatter: {len(hits)} problems.", file=sys.stderr)
        for hit in hits:
            print(f"  {hit}", file=sys.stderr)
        return 1

    # A mistyped directory would otherwise pass vacuously.
    if not skill_files:
        print(f"Skill frontmatter: no skills under {root}", file=sys.stderr)
        return 2

    print(f"Skill frontmatter: valid in {len(skill_files)} SKILL.md files.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
