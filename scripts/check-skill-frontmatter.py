#!/usr/bin/env python3
"""Fail if a skill's SKILL.md does not open with frontmatter that parses.

A skill is discovered by its frontmatter alone: a `---` line, a YAML mapping,
and a closing `---` line. If the YAML does not parse, the skill silently
vanishes from discovery. An unquoted `: ` inside a plain-scalar description is
the easy way to get there, and it reads as ordinary prose.

For every SKILL.md anywhere under the skills directory, following links to
directories, the check requires:

  * the first line is exactly `---`, and a later line is exactly `---`;
  * what lies between parses as YAML (PyYAML's safe loader), with no key
    repeated, and is a mapping;
  * `name` is a string equal to the name of the directory holding the file;
  * `description` is a string that is not empty or all whitespace.

Each directory directly under the skills directory must hold a SKILL.md, since
a skill whose file is missing or misnamed is never discovered either.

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
import sys
from collections import deque
from pathlib import Path

import yaml
from yaml.constructor import ConstructorError


class StrictLoader(yaml.SafeLoader):
    """PyYAML's safe loader, refusing a mapping that repeats a key.

    Keys are compared as the loader resolves them, so `1` and `01` repeat a
    key and `1` and `"1"` do not.
    """

    def construct_mapping(self, node, deep=False):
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

    if lines[0] != "---":
        return ["does not open with a `---` line"]
    try:
        close = lines.index("---", 1)
    except ValueError:
        return ["frontmatter has no closing `---` line"]

    try:
        front = yaml.load("\n".join(lines[1:close]), Loader=StrictLoader)
    # A scalar the loader cannot construct, such as the date 2025-02-30,
    # raises ValueError rather than YAMLError.
    except (yaml.YAMLError, ValueError) as e:
        detail = " ".join(str(e).split())
        return [f"frontmatter is not valid YAML: {detail}"]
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


def has_skill_file(directory: Path) -> bool:
    # Compare names exactly: on a case-insensitive filesystem, asking whether
    # `SKILL.md` exists would also find `skill.md`.
    return "SKILL.md" in os.listdir(directory)


def skill_files_under(root: Path) -> list[Path]:
    """Every file named exactly SKILL.md under root, following directory links.

    Each directory is entered once, by the shallowest path that reaches it, so
    a skill is named for its own directory rather than for a link to it from
    inside another skill, and a link back up the tree ends the walk.
    """
    found = []
    entered = set()
    queue = deque([root])
    while queue:
        directory = queue.popleft()
        real = os.path.realpath(directory)
        if real in entered:
            continue
        entered.add(real)
        if has_skill_file(directory):
            found.append(directory / "SKILL.md")
        queue.extend(sorted(child for child in directory.iterdir() if child.is_dir()))
    return sorted(found)


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2

    root = Path(sys.argv[1])
    if not root.is_dir():
        print(f"Skill frontmatter: {root} is not a directory", file=sys.stderr)
        return 2

    skill_files = skill_files_under(root)
    skill_dirs = sorted(path for path in root.iterdir() if path.is_dir())

    # A mistyped directory would otherwise pass vacuously.
    if not skill_files and not skill_dirs:
        print(f"Skill frontmatter: no skills under {root}", file=sys.stderr)
        return 2

    hits = []
    for directory in skill_dirs:
        if not has_skill_file(directory):
            hits.append(f"{directory.relative_to(root)}: no SKILL.md")
    for skill_md in skill_files:
        for problem in problems(skill_md):
            hits.append(f"{skill_md.relative_to(root)}: {problem}")

    if hits:
        print(f"Skill frontmatter: {len(hits)} problems.", file=sys.stderr)
        for hit in hits:
            print(f"  {hit}", file=sys.stderr)
        return 1

    print(f"Skill frontmatter: valid in {len(skill_files)} SKILL.md files.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
