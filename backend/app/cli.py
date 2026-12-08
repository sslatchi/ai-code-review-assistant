"""Review a diff or file from the command line, for local use or as a CI gate.

    git diff main... | python -m app.cli -
    python -m app.cli --file app/views.py --no-llm
    python -m app.cli changes.diff --fail-on medium

Exits with status 1 when any finding is at or above --fail-on (default: high).
"""

import argparse
import sys

from .config import get_reviewer
from .models import ReviewRequest, Severity
from .review import run_review

COLORS = {"high": "\033[31m", "medium": "\033[33m", "low": "\033[36m"}
RESET = "\033[0m"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("diff", nargs="?", help="Path to a unified diff, or - for stdin")
    parser.add_argument("--file", help="Review a whole file instead of a diff")
    parser.add_argument("--no-llm", action="store_true", help="Skip the AI pass")
    parser.add_argument("--fail-on", choices=["high", "medium", "low", "none"], default="high")
    args = parser.parse_args(argv)

    if args.file:
        with open(args.file, encoding="utf-8") as fh:
            req = ReviewRequest(code=fh.read(), filename=args.file, llm=not args.no_llm)
    elif args.diff:
        text = sys.stdin.read() if args.diff == "-" else open(args.diff, encoding="utf-8").read()
        if not text.strip():
            print("Empty diff: nothing to review.")
            return 0
        req = ReviewRequest(diff=text, llm=not args.no_llm)
    else:
        parser.error("give a diff path, - for stdin, or --file")

    report = run_review(req, get_reviewer())
    color = sys.stdout.isatty()
    for f in report.findings:
        sev = f"{COLORS[f.severity]}{f.severity:<6}{RESET}" if color else f"{f.severity:<6}"
        print(f"{sev} {f.file}:{f.line}  {f.rule_id}  {f.title}")
        print(f"       {f.message}")
    s = report.summary
    print(f"\n{s.total} findings ({s.high} high, {s.medium} medium, {s.low} low). AI pass: {report.llm.status}.")

    if args.fail_on == "none":
        return 0
    threshold = Severity(args.fail_on).rank
    return 1 if any(f.severity.rank <= threshold for f in report.findings) else 0


if __name__ == "__main__":
    sys.exit(main())
