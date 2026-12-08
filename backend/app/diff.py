"""Parse unified diffs (the output of `git diff`) into the lines each change adds."""

import re
from dataclasses import dataclass, field

HUNK_HEADER = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


@dataclass
class Hunk:
    """The new side of one hunk: context and added lines, keyed by new-file line number."""

    lines: dict[int, str] = field(default_factory=dict)
    added: set[int] = field(default_factory=set)

    def text_and_offset(self) -> tuple[str, int]:
        """The hunk's new-side text and the file line number of its first line."""
        if not self.lines:
            return "", 1
        first, last = min(self.lines), max(self.lines)
        return "\n".join(self.lines.get(n, "") for n in range(first, last + 1)), first


@dataclass
class FileChange:
    path: str
    hunks: list[Hunk] = field(default_factory=list)

    @property
    def added_lines(self) -> set[int]:
        return set().union(*(h.added for h in self.hunks)) if self.hunks else set()

    @property
    def new_lines(self) -> dict[int, str]:
        merged: dict[int, str] = {}
        for h in self.hunks:
            merged.update(h.lines)
        return merged


def parse_unified_diff(diff: str) -> list[FileChange]:
    files: list[FileChange] = []
    current: FileChange | None = None
    hunk: Hunk | None = None
    new_line = 0
    skipping = False  # inside a deleted file

    for raw in diff.splitlines():
        if raw.startswith("diff --git "):
            current, hunk, skipping = None, None, False
            continue
        if raw.startswith("+++ "):
            path = raw[4:].strip().split("\t")[0]
            if path == "/dev/null":  # file deleted: nothing to review
                current, hunk, skipping = None, None, True
                continue
            skipping = False
            path = path[2:] if path.startswith(("a/", "b/")) else path
            current = FileChange(path=path)
            files.append(current)
            hunk = None
            continue
        if raw.startswith("--- "):
            continue
        match = HUNK_HEADER.match(raw)
        if match and skipping:
            hunk = None
            continue
        if match:
            if current is None:  # a bare hunk with no file header
                current = FileChange(path="untitled")
                files.append(current)
            hunk = Hunk()
            current.hunks.append(hunk)
            new_line = int(match.group(1))
            continue
        if hunk is None:
            continue
        if raw.startswith("+"):
            hunk.lines[new_line] = raw[1:]
            hunk.added.add(new_line)
            new_line += 1
        elif raw.startswith(" ") or raw == "":
            hunk.lines[new_line] = raw[1:]
            new_line += 1
        elif raw.startswith("-") or raw.startswith("\\"):
            continue  # removed line or "\ No newline at end of file"

    return [f for f in files if f.hunks]
