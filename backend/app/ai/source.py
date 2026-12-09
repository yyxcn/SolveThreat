"""Collect program source for the `discover` node.

The five rules are the coverage ceiling of the static analyser, and until now they were also
the ceiling of the AI layer: `build_context` only carries source inside a finding's
`code_evidence`, so a repository with no findings reached the model with zero lines of code.
squads-protocol/v4 came back clean because the model had nothing to read, not because it read
and approved.

This module reads the checkout while it still exists (`main._run` cleans it up in `finally`)
and hands the discover node actual source.

Two limits matter and both are deliberate:

* `MAX_CHARS` keeps the prompt under Haiku 5.5's 100K-token price break. Above it the rate is
  5x ($0.50/$2.50 per MTok against $0.10/$0.50), which turns a one-cent call into a nickel for
  no gain — a model that has already seen 95K tokens of a monorepo is not short of context.
* Only files the analyser actually parsed are read. The sensitive-file filter in `repo.py`
  deletes `.env`, keypairs and `*.pem` from the checkout before analysis, so they cannot be
  here; reading from the analyser's own file list rather than globbing the disk keeps it that
  way even if that filter changes.
"""

from __future__ import annotations

import logging
from pathlib import Path

from ..schemas import StaticAnalysis

log = logging.getLogger(__name__)

# ~95K tokens at the 2.6 chars/token measured on this corpus — just under the price break.
MAX_CHARS = 247_000


def _program_files(sa: StaticAnalysis) -> list[str]:
    """Repo-relative paths that hold instructions or account contexts, most interesting first.

    A file whose instructions already produced findings is still included: the rules that fired
    say nothing about the arithmetic or lifecycle bugs in the rest of it.
    """
    with_ix: list[str] = []
    rest: list[str] = []
    ix_files = {f.file for f in sa.functions if f.is_instruction}
    seen: set[str] = set()
    for f in sa.functions:
        if f.file in seen:
            continue
        seen.add(f.file)
        (with_ix if f.file in ix_files else rest).append(f.file)
    for st in sa.accounts_structs:
        if st.file not in seen:
            seen.add(st.file)
            rest.append(st.file)
    return with_ix + rest


def collect(sa: StaticAnalysis, root: Path, max_chars: int = MAX_CHARS) -> str:
    """Concatenated source, each file labelled with its repo-relative path.

    Returns "" when nothing could be read, which the caller treats as "skip the discover node"
    rather than calling the model with an empty prompt.
    """
    out: list[str] = []
    used = 0
    skipped = 0
    for rel in _program_files(sa):
        p = (root / rel).resolve()
        # A path from the analyser should already be inside the checkout; refuse it if it is
        # not, rather than following a symlink or a `..` out of the clone.
        if not p.is_file() or root.resolve() not in p.parents:
            continue
        try:
            body = p.read_text(errors="replace")
        except OSError:
            continue
        chunk = f"// ===== {rel} =====\n{body}\n"
        if used + len(chunk) > max_chars:
            skipped += 1
            continue
        out.append(chunk)
        used += len(chunk)
    if skipped:
        log.info("discover source: %d files, %d chars (%d skipped, budget)", len(out), used, skipped)
    return "\n".join(out)
