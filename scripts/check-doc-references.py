#!/usr/bin/env python3
"""Fail when agent-facing prose names a file, script, link, fixture or test that does not exist.

Usage: check-doc-references.py <repo-root>

Reads every AGENTS.md and every Markdown file under .claude/skills/, and reports:

- `Name.fs` that no .fs file in the repository is called (a glob such as
  `*Rules.fs` is not a name, though `**Name.fs**` is);
- `scripts/path` that is not a file in the checked tree;
- an inline Markdown link whose destination is a path that is not a file or
  directory of the checked tree: resolved from the linking file, or from the
  root when it starts with `/`, after dropping its title, query and anchor and
  decoding its percent-escapes. A link with a URL scheme is skipped, label and
  all, and one that climbs out of the root leads nowhere;
- a link this check cannot read, so that none passes unread: a reference-style
  definition, a destination that does not close on the line it opens, and a
  destination holding a parenthesis (write each inline, on one line, with
  `%28` and `%29` for parentheses);
- `TestName` in backticks that no test module or type is called;
- a cited test name that no test declares. A citation is a backticked span in
  the run of spans that directly follows a fixture and a colon
  (`TestName`: `a`, `b` and `c`), which may continue onto the next line of its
  paragraph, unless the span names a fixture or holds a `.` or a `/`; or any
  backticked span of four or more words without operators that starts on a line
  citing a fixture, read whole even when it wraps onto the next line. A citation must equal a declared name, except that a leading
  ellipsis lets it be the end of one, and a trailing ellipsis the start of one.

A declared name is a double-backticked identifier after `let` or `member` in a
test source, outside its comments and string literals. Nested checkouts (any
directory below the root holding a `.git`, such as `.claude/worktrees/`) and
build output are not read.

What it cannot see: a span of four words that is prose rather than a test name
and sits on a line citing a fixture (it is reported, so reword it or put it
outside backticks); a test name of fewer than four words outside a run; a name
in single-asterisk emphasis, which reads as a glob; a link whose label holds
square brackets or wraps onto the next line; a link inside a code span, which is
not a link; whether the declaration it matches is in the
fixture the prose names; and whether a fixture still states the fact the prose
says it does.
"""

import os
import pathlib
import posixpath
import re
import sys
import urllib.parse

OPERATORS = re.compile(r"[&*+=(){}|<>;/]")
FIXTURE = re.compile(r"`(Test[A-Za-z0-9_]+)`")
FIXTURE_RUN = re.compile(r"`Test[A-Za-z0-9_]+`:")
RUN_SEPARATOR = re.compile(r"(?:\s*(?:,|\band\b|\bor\b))*\s*")
FS_FILE = re.compile(r"(?<![\w.-])(?<![^*]\*)(?<!^\*)([A-Za-z][A-Za-z0-9_]*\.fs)\b")
SCRIPT = re.compile(r"\bscripts/[A-Za-z0-9_./-]*[A-Za-z0-9_]")
EXTERNAL_LINK = re.compile(r"\[[^\[\]]*\]\(\s*<?[a-z][a-z0-9+.-]*:[^)]*\)")
LINK = re.compile(r"\]\(([^)]*)\)")
DEFINITION = re.compile(r"^\s{0,3}\[[^\]]+\]:")
UNCLOSED_LINK = re.compile(r"\]\([^)]*$")
URL_SCHEME = re.compile(r"[a-z][a-z0-9+.-]*:")
DECLARED = re.compile(r"\b(?:let|member)\s+(?:private\s+|internal\s+|inline\s+)*(?:\w+\.)?``(.+?)``")
PARAGRAPH_START = re.compile(r"\s*(?:$|\||#|[-*+>]\s|\d+\.\s|```)")
CHARACTER = re.compile(r"'(?:\\.|[^\\'])'")


def repository_files(root: pathlib.Path) -> list[pathlib.Path]:
    """Every file under `root`, without build output or nested checkouts."""
    found = []
    for directory, subdirectories, files in os.walk(root):
        subdirectories[:] = [
            d
            for d in subdirectories
            if d not in {".git", "bin", "obj", "node_modules"} and not (pathlib.Path(directory) / d / ".git").exists()
        ]
        found.extend(pathlib.Path(directory) / f for f in files)
    return found


def without_comments(source: str) -> str:
    """F# source with its comments removed, and its string and character literals emptied."""
    out = []
    i = 0
    depth = 0
    while i < len(source):
        if depth:
            if source.startswith("(*", i):
                depth += 1
                i += 2
            elif source.startswith("*)", i):
                depth -= 1
                i += 2
            else:
                i += 1
        elif source.startswith("``", i):
            end = source.find("``", i + 2)
            end = len(source) if end < 0 else end + 2
            out.append(source[i:end])
            i = end
        elif source.startswith("(*", i) and not source.startswith("(*)", i):
            depth = 1
            i += 2
        elif source.startswith("//", i):
            end = source.find("\n", i)
            i = len(source) if end < 0 else end
        elif source.startswith('"""', i):
            end = source.find('"""', i + 3)
            i = len(source) if end < 0 else end + 3
            out.append('""')
        elif source.startswith('@"', i) or source.startswith('"', i):
            verbatim = source[i] == "@"
            i += 2 if verbatim else 1
            while i < len(source):
                if verbatim and source.startswith('""', i):
                    i += 2
                elif not verbatim and source[i] == "\\":
                    i += 2
                elif source[i] == '"':
                    i += 1
                    break
                else:
                    i += 1
            out.append('""')
        elif CHARACTER.match(source, i):
            i = CHARACTER.match(source, i).end()
            out.append("' '")
        else:
            out.append(source[i])
            i += 1
    return "".join(out)


def link_destination(inside: str) -> str:
    """The destination of a Markdown link, given what its parentheses hold."""
    inside = inside.strip()
    if inside.startswith("<"):
        return inside[1 : inside.find(">")] if ">" in inside else inside[1:]
    return inside.split(None, 1)[0] if inside else ""


def normalise(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def is_declared(span: str, declared: set[str]) -> bool:
    text = normalise(span)
    leading = text.startswith("…")
    trailing = text.endswith("…")
    core = normalise(text.strip("…"))
    if leading and trailing:
        return any(core in name for name in declared)
    if leading:
        return any(name.endswith(core) for name in declared)
    if trailing:
        return any(name.startswith(core) for name in declared)
    return core in declared


def paragraphs(lines: list[str]) -> list[tuple[str, list[int]]]:
    """The doc's paragraphs, each with the line number of every character in it.

    A line that starts a block of its own (a table row, a heading, a list item, a
    quote, a fence, or any line inside a fence) starts a paragraph; any other line
    continues the paragraph above it, unless a blank line separates them.
    """
    result = []
    text, owners = "", []
    fenced = False
    for number, line in enumerate(lines, start=1):
        starts = fenced or PARAGRAPH_START.match(line) is not None
        if line.lstrip().startswith("```"):
            fenced = not fenced
        if starts or not text:
            if text:
                result.append((text, owners))
            text, owners = line, [number] * len(line)
        else:
            text += " " + line
            owners += [number] * (len(line) + 1)
    if text:
        result.append((text, owners))
    return result


def citation_runs(text: str) -> list[tuple[int, str]]:
    """Each span, with its offset, in a run of backticked spans that directly follows `TestName`:."""
    spans = []
    for match in FIXTURE_RUN.finditer(text):
        position = match.end()
        while True:
            position = RUN_SEPARATOR.match(text, position).end()
            if position >= len(text) or text[position] != "`" or text.startswith("``", position):
                break
            end = text.find("`", position + 1)
            if end < 0:
                break
            spans.append((position, text[position + 1 : end]))
            position = end + 1
    return spans


def local_view(raw: str) -> str:
    """A line of prose without its links to other repositories or its double-backticked spans."""
    return re.sub(r"``.*?``", "", EXTERNAL_LINK.sub("", raw))


def main() -> int:
    if len(sys.argv) != 2 or not pathlib.Path(sys.argv[1]).is_dir():
        print(__doc__, file=sys.stderr)
        return 2
    root = pathlib.Path(sys.argv[1]).resolve()
    files = repository_files(root)
    skills = root / ".claude" / "skills"
    docs = sorted(p for p in files if p.name == "AGENTS.md") + sorted(
        p for p in files if p.suffix == ".md" and skills in p.parents
    )
    sources = [p for p in files if p.suffix == ".fs" and p.is_file()]
    test_sources = [
        without_comments(p.read_text(errors="replace"))
        for p in sources
        if p.relative_to(root).parts[0].endswith(".Test")
    ]
    if not docs or not test_sources:
        print(
            f"Doc references: found {len(docs)} prose files and {len(test_sources)} test sources under {root}",
            file=sys.stderr,
        )
        return 2
    fs_names = {p.name for p in sources}
    # Every file and directory a link or a script path may name: the checked tree, not the host's.
    inventory = {p.relative_to(root).as_posix() for p in files if p.exists()}
    while True:
        parents = {posixpath.dirname(path) for path in inventory} - inventory
        if not parents:
            break
        inventory |= parents
    fixtures = {
        f
        for text in test_sources
        for f in re.findall(r"\b(?:module|type)\s+(?:private\s+|internal\s+)?(Test[A-Za-z0-9_]+)\b", text)
    }
    declared = {normalise(name) for text in test_sources for name in DECLARED.findall(text)}

    def leads_nowhere(doc_dir: str, destination: str) -> bool:
        parts = urllib.parse.urlsplit(destination)
        path = urllib.parse.unquote(parts.path)
        if parts.scheme or parts.netloc or not path:
            return False
        joined = posixpath.normpath(posixpath.join("" if path.startswith("/") else doc_dir, path.lstrip("/")))
        return joined.startswith("..") or (joined != "." and joined not in inventory)

    reports = []
    for doc in docs:
        rel = doc.relative_to(root)
        doc_dir = posixpath.dirname(rel.as_posix())
        lines = doc.read_text().splitlines()
        citing = set()
        citations = []
        for number, raw in enumerate(lines, start=1):
            where = f"{rel}:{number}"
            if DEFINITION.match(raw):
                reports.append(f"{where}: a reference-style link definition; write the link inline")
            line = EXTERNAL_LINK.sub("", raw)
            code_free = re.sub(r"`[^`]*`", "", line)
            if UNCLOSED_LINK.search(code_free):
                reports.append(f"{where}: the destination of a link does not close on its line; keep it on one line")
            for inside in LINK.findall(code_free):
                destination = link_destination(inside)
                if "(" in destination:
                    reports.append(f"{where}: the link to {destination} holds a parenthesis; write it as %28 and %29")
                elif leads_nowhere(doc_dir, destination):
                    reports.append(f"{where}: the link to {destination} leads nowhere")
            line = LINK.sub("]()", line)
            for name in FS_FILE.findall(line):
                if name not in fs_names:
                    reports.append(f"{where}: no source file is called {name}")
            for script in SCRIPT.findall(line):
                if posixpath.normpath(script) != script or script not in inventory or (root / script).is_dir():
                    reports.append(f"{where}: {script} is not a file")
            cited = FIXTURE.findall(line)
            for fixture in cited:
                if fixture not in fixtures:
                    reports.append(f"{where}: no test module or type is called {fixture}")
            if cited:
                citing.add(number)
        for text, owners in paragraphs([local_view(raw) for raw in lines]):
            for offset, span in citation_runs(text):
                if not FIXTURE.fullmatch(f"`{span}`") and "." not in span and "/" not in span:
                    citations.append((owners[offset], span))
            for match in re.finditer(r"`([^`]*)`", text):
                span = match.group(1)
                if owners[match.start()] in citing and len(span.split()) >= 4 and not OPERATORS.search(span):
                    citations.append((owners[match.start()], span))
        for number, span in sorted(set(citations)):
            if not is_declared(span, declared):
                reports.append(f"{rel}:{number}: no test is called `{span}`")

    if reports:
        print(f"Doc references: {len(reports)} names that do not exist:", file=sys.stderr)
        for report in reports:
            print(f"  {report}", file=sys.stderr)
        print("Rename the reference to what the code now calls it, or delete the sentence.", file=sys.stderr)
        return 1
    print(f"Doc references: every name in {len(docs)} files exists.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
