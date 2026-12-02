"""CLI for the Z02 detection evaluation framework.

Usage::

    python3 -m lightshield.evaluation

Prints the full JSON evaluation report to stdout.  Also writes a copy to
``build/evaluation-corpus.json`` relative to the current directory when
possible; ``build/`` is gitignored, and build outputs are never committed.
"""
from __future__ import annotations

import json
from pathlib import Path

from lightshield.evaluation.runner import run_evaluation

BUILD_REPORT = "build/evaluation-corpus.json"


def main() -> int:
    report = run_evaluation()
    print(json.dumps(report, indent=2))
    try:
        target = Path(BUILD_REPORT)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    except OSError:
        # The build artifact is a convenience only; never fail the CLI on it.
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
