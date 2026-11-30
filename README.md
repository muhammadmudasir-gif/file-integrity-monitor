# File Integrity Monitor

Detect whether a file or folder has been tampered with. Record a SHA-256 fingerprint of every file, then compare later and see exactly what changed.

**Live demo:** https://muhammadmudasir-gif.github.io/file-integrity-monitor/
**CLI:** `python fim.py`

## Why

Ransomware, a compromised server, or someone quietly editing a config all have the same signature: files changed when they shouldn't have. A file integrity monitor (FIM) is the tripwire. Tools like Tripwire and AIDE do this on production servers; this is a readable, dependency-free version you can actually understand.

## Quick start

```bash
python fim.py init  ./project                # write fim-baseline.json
python fim.py check ./project                # 0 = clean, 1 = changes, 2 = error
python fim.py check ./project --json         # machine-readable
python fim.py init  ./project -x "*.log" -x ".git"
```

```
$ python fim.py check ./project
3 change(s) since baseline (2026-11-30T16:02:28+00:00):
  MODIFIED  a.txt
  ADDED     new.txt
  MOVED     sub/b.txt -> sub/renamed.txt
```

Exit codes are what cron and CI care about: **0** clean, **1** changes found, **2** error (bad path, missing or tampered baseline).

## What it detects

| Change | How |
|---|---|
| **MODIFIED** | same path, different SHA-256 (or file became a symlink) |
| **ADDED** | path in the new scan, not in the baseline |
| **DELETED** | path in the baseline, missing now |
| **MOVED** | deleted + added with the *same* content, paired one-to-one |

Renames are reported as moves instead of noise, because a rename is usually an admin action, not an attack. Duplicate content pairs one-to-one, and empty files are never paired (all empty files hash the same, so pairing them would be meaningless).

## Design choices that matter

- **Chunked hashing** (1 MiB): a 40 GB file never lands in memory.
- **Symlinks are recorded, not followed.** A link pointing outside the folder can't trick the scan into hashing `/etc/shadow`, and a link loop can't hang it. Editing a file *behind* a link is not reported as a change to your tree; retargeting the link is.
- **Unreadable files are reported, not skipped.** Silence is how real monitoring misses the one file that mattered.
- **Paths are stored with `/`** on every OS, so a baseline created on Windows still verifies on Linux.
- **The baseline verifies itself.** It carries a SHA-256 of its own contents, so if an attacker edits the baseline to hide a change, `check` fails loudly instead of reporting "clean".
- **Atomic writes.** A crash mid-write can't leave a half-written baseline that looks valid.
- **The baseline never scans itself**, and `init` remembers your `--exclude` patterns so `check` stays consistent.

## Tests

```bash
python -m unittest discover -s tests     # 51 tests
node tests/ui.test.js                    # via the shared jsdom harness
```

The suite covers the cases that break naive implementations: a single byte flipped in a 5 KB file, same-size different-content edits, `mtime`-only changes (correctly *not* a modification), symlink loops and dangling links, FIFOs (must not hang), files vanishing mid-scan, permission errors, corrupt and tampered baselines, atomic-write failure, unicode and spaced filenames, and a 2,000-file folder for performance.

## Browser demo

The demo does the real thing, not a mock-up: pick a folder, it hashes every file locally with Web Crypto, keeps the snapshot in the tab, and diffs it against a later scan. Nothing is uploaded. There's also a one-click sample report if you just want to see the output.

Same diff engine as the CLI; a golden-file test proves the JavaScript and Python implementations return identical results.

## Limitations (honest ones)

- Hashing tells you *that* a file changed, not *why* or *who*. Pair it with audit logs for attribution.
- A clever attacker who can write to the baseline file can also rewrite its checksum. Keep the baseline on read-only media or a different machine for real protection.
- The browser demo caps files at 64 MB and stores snapshots in the tab only.
