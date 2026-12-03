"""Unified data-transition runbook (executed on the isolated VM before Round 2 cutover).

Implements the already-confirmed transition policy as checkable, auditable steps:
  1. Classic note.db (notes/customers/batch ownership) is COPIED into the unified pilot root
     and fingerprinted; the classic file stays authoritative until Round 3.
  2. Scanner's classic scanfilter.db is located and fingerprinted for controlled read-only
     archival on the single-machine side (the Web unified stack never imports it).
  3. Model provider secrets are reconfigured target-side; the script only verifies presence,
     never prints or copies key material.
  4. Every step appends one JSONL line to evidence/data-transition.jsonl.

Usage: python3 data_transition.py --classic <classic tl20 root> --unified <unified trial root>
"""

from pathlib import Path
import argparse
import hashlib
import json
import sqlite3
import time


def digest(path):
    sha = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            sha.update(block)
    return sha.hexdigest()


def record(evidence, step, status, **facts):
    evidence.write_text(evidence.read_text() + json.dumps(
        {"step": step, "status": status, "time": time.strftime("%Y-%m-%dT%H:%M:%S"), **facts},
        ensure_ascii=False) + "\n")


def sqlite_tables(path):
    """Table names only; per-file integrity is carried by the SHA-256 fingerprints, so the
    checklist never needs to assemble per-table SQL."""
    connection = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        return sorted(row[0] for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"))
    finally:
        connection.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--classic", required=True, help="classic tl20 root (e.g. ~/tl-20261120-upload)")
    parser.add_argument("--unified", required=True, help="unified trial root")
    args = parser.parse_args()
    classic, unified = Path(args.classic), Path(args.unified)
    evidence = unified / "evidence" / "data-transition.jsonl"
    evidence.parent.mkdir(parents=True, exist_ok=True)
    evidence.touch()

    note = classic / "db" / "note.db"
    if note.is_file():
        target = unified / "pilot" / "db" / "note.db"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(note.read_bytes())
        record(evidence, "note-db", "copied", sha256=digest(target),
               tables=sqlite_tables(target), classicSha256=digest(note))
    else:
        record(evidence, "note-db", "missing", classic=str(note))

    scanner = next(iter(sorted(classic.rglob("scanfilter.db"))), None)
    record(evidence, "scanner-archive", "located" if scanner else "missing",
           path=str(scanner) if scanner else None,
           sha256=digest(scanner) if scanner else None,
           tables=sqlite_tables(scanner) if scanner else None)

    provider_key = unified / "conf" / "provider-key"
    record(evidence, "model-secret", "present" if provider_key.is_file() else "missing",
           note="value never logged; unified deployments configure the operator endpoint")

    print(evidence.read_text())


if __name__ == "__main__":
    main()
