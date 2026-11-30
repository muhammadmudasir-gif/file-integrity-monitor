#!/usr/bin/env python3
"""File Integrity Monitor (FIM).

Records a cryptographic fingerprint (SHA-256) of every file in a folder, then
later tells you exactly what changed: MODIFIED, ADDED, DELETED or MOVED/RENAMED.

    python fim.py init  ./project            # create baseline  -> fim-baseline.json
    python fim.py check ./project            # compare against the baseline
    python fim.py check ./project --json
    python fim.py init  ./project --exclude "*.log" --exclude ".git"

Safety / correctness choices:
  * Files are hashed in 1 MiB chunks, so huge files never fill memory.
  * Symlinks are recorded as links (their target text is hashed), never followed,
    so a link cannot trick the scan into hashing files outside the folder or loop forever.
  * Unreadable files are reported, not silently skipped.
  * Paths are stored with '/' on every OS so a baseline works across machines.
  * The baseline file is written atomically and carries its own checksum, so
    tampering with the baseline itself is detected.
  * The baseline is excluded from its own scan.
"""
import argparse
import fnmatch
import hashlib
import json
import os
import sys
import tempfile
from datetime import datetime, timezone

CHUNK = 1024 * 1024
DEFAULT_BASELINE = "fim-baseline.json"
FORMAT_VERSION = 1


class FimError(Exception):
    pass


def hash_file(path, chunk=CHUNK):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def _excluded(rel, patterns):
    parts = rel.split("/")
    for pat in patterns:
        if fnmatch.fnmatch(rel, pat) or any(fnmatch.fnmatch(p, pat) for p in parts):
            return True
    return False


def scan(root, excludes=(), skip_names=()):
    """Return (files, errors). files: {relpath: {"sha256", "size", "type"}}."""
    root = os.path.abspath(root)
    if not os.path.isdir(root):
        raise FimError(f"Not a directory: {root}")
    files, errors = {}, []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = os.path.relpath(dirpath, root).replace(os.sep, "/")
        rel_dir = "" if rel_dir == "." else rel_dir
        keep = []
        for d in sorted(dirnames):
            rel = f"{rel_dir}/{d}" if rel_dir else d
            full = os.path.join(dirpath, d)
            if os.path.islink(full):
                # a symlink to a directory is recorded as a link, never descended into
                if not _excluded(rel, excludes):
                    try:
                        files[rel] = {"sha256": hashlib.sha256(os.readlink(full).encode()).hexdigest(), "size": 0, "type": "symlink"}
                    except OSError as e:
                        errors.append({"path": rel, "error": e.strerror or str(e)})
                continue
            if not _excluded(rel, excludes):
                keep.append(d)
        dirnames[:] = keep
        for fn in sorted(filenames):
            rel = f"{rel_dir}/{fn}" if rel_dir else fn
            if rel in skip_names or _excluded(rel, excludes):
                continue
            full = os.path.join(dirpath, fn)
            try:
                if os.path.islink(full):
                    files[rel] = {"sha256": hashlib.sha256(os.readlink(full).encode()).hexdigest(), "size": 0, "type": "symlink"}
                elif os.path.isfile(full):
                    files[rel] = {"sha256": hash_file(full), "size": os.path.getsize(full), "type": "file"}
                # sockets, fifos, devices are ignored on purpose
            except (OSError, PermissionError) as e:
                errors.append({"path": rel, "error": e.strerror or str(e)})
    return files, errors


def _body_checksum(files):
    blob = json.dumps(files, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(blob).hexdigest()


def save_baseline(path, root, files, excludes):
    data = {"version": FORMAT_VERSION, "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "root": os.path.abspath(root), "excludes": list(excludes), "files": files,
            "checksum": _body_checksum(files)}
    d = os.path.dirname(os.path.abspath(path)) or "."
    fd, tmp = tempfile.mkstemp(prefix=".fim-", suffix=".tmp", dir=d)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, sort_keys=True)
        os.replace(tmp, path)  # atomic: never leaves a half-written baseline
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    return data


def load_baseline(path):
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        raise FimError(f"Baseline not found: {path}. Run 'init' first.")
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise FimError(f"Baseline is not valid JSON (corrupted or edited): {path}")
    if not isinstance(data, dict) or not isinstance(data.get("files"), dict):
        raise FimError("Baseline has an unexpected structure")
    if data.get("version") != FORMAT_VERSION:
        raise FimError(f"Unsupported baseline version: {data.get('version')}")
    for rel, meta in data["files"].items():
        if not isinstance(meta, dict) or not isinstance(meta.get("sha256"), str):
            raise FimError(f"Baseline entry is malformed: {rel}")
    if data.get("checksum") != _body_checksum(data["files"]):
        raise FimError("Baseline checksum mismatch: the baseline file itself was modified. Do not trust it.")
    return data


def compare(old, new):
    """old/new: {rel: {sha256,...}}. Returns dict of sorted lists."""
    old_p, new_p = set(old), set(new)
    modified = sorted(p for p in old_p & new_p if old[p]["sha256"] != new[p]["sha256"] or old[p].get("type") != new[p].get("type"))
    added = sorted(new_p - old_p)
    deleted = sorted(old_p - new_p)
    # A delete+add with identical content is a move/rename, not two unrelated events.
    moved = []
    by_hash = {}
    for p in added:
        by_hash.setdefault(new[p]["sha256"], []).append(p)
    still_deleted = []
    for p in deleted:
        cands = by_hash.get(old[p]["sha256"])
        if cands and old[p].get("type") == "file" and old[p]["size"] > 0:
            moved.append({"from": p, "to": cands.pop(0)})
        else:
            still_deleted.append(p)
    moved_to = {m["to"] for m in moved}
    added = [p for p in added if p not in moved_to]
    return {"modified": modified, "added": added, "deleted": still_deleted, "moved": sorted(moved, key=lambda m: m["from"])}


def summarize(diff):
    return sum(len(v) for v in diff.values())


def main(argv=None):
    ap = argparse.ArgumentParser(description="File Integrity Monitor")
    ap.add_argument("command", choices=["init", "check"])
    ap.add_argument("folder")
    ap.add_argument("-b", "--baseline", default=None, help=f"Baseline file (default: <cwd>/{DEFAULT_BASELINE})")
    ap.add_argument("-x", "--exclude", action="append", default=[], help="Glob to ignore (repeatable)")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    baseline_path = os.path.abspath(args.baseline or DEFAULT_BASELINE)
    skip = set()
    try:
        rel_base = os.path.relpath(baseline_path, os.path.abspath(args.folder)).replace(os.sep, "/")
        if not rel_base.startswith(".."):
            skip.add(rel_base)  # never hash the baseline as part of its own scan
    except ValueError:
        pass
    try:
        if args.command == "init":
            files, errors = scan(args.folder, args.exclude, skip)
            save_baseline(baseline_path, args.folder, files, args.exclude)
            out = {"command": "init", "files": len(files), "errors": errors, "baseline": baseline_path}
            if args.json:
                print(json.dumps(out, indent=2))
            else:
                print(f"Baseline created: {len(files)} files -> {baseline_path}")
                for e in errors:
                    print(f"  warning: could not read {e['path']}: {e['error']}")
            return 0 if not errors else 1
        base = load_baseline(baseline_path)
        excludes = args.exclude or base.get("excludes", [])
        files, errors = scan(args.folder, excludes, skip)
        diff = compare(base["files"], files)
        n = summarize(diff)
        if args.json:
            print(json.dumps({"command": "check", "changes": n, "errors": errors, **diff}, indent=2))
        else:
            if n == 0 and not errors:
                print(f"OK: all {len(files)} files match the baseline ({base['created']}).")
            else:
                print(f"{n} change(s) since baseline ({base['created']}):")
                for p in diff["modified"]: print(f"  MODIFIED  {p}")
                for p in diff["added"]: print(f"  ADDED     {p}")
                for p in diff["deleted"]: print(f"  DELETED   {p}")
                for m in diff["moved"]: print(f"  MOVED     {m['from']} -> {m['to']}")
                for e in errors: print(f"  UNREADABLE {e['path']}: {e['error']}")
        return 1 if (n or errors) else 0
    except FimError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
