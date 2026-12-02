"""Add real benign home pages to the training data without leaking them into evaluation.

Why: the served model was trained on PhreshPhish pages (landing and login pages). Real site home
pages look different (many links, scripts and forms), so the model over-flags them. This script
merges a folder of collected home pages into the base dataset and holds a share of those home pages
back, so the false-positive rate on home pages can be measured on pages the model never trained on.

Inputs (each a folder with pages + labels.csv, as written by scripts/fetch_phreshphish.py and
scripts/fetch_homepages.py):
    --base    the existing training dataset
    --homes   the collected benign home pages (label must be "benign")

Outputs:
    --train-out    base pages + (1 - holdout) of the home pages   -> scripts/evaluate.py
    --holdout-out  the held-out home pages only                   -> scripts/evaluate_frozen.py

Exact duplicates (by SHA-256 of the content) are dropped, including duplicates of base pages, so a
page cannot appear on both sides of the split. Pages above --max-kb are skipped, as in the base set.
Usage:
    python scripts/build_home_dataset.py --base phreshphish_sample --homes homepages_sample \
        --train-out data/train_home --holdout-out data/holdout_home
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import random
import shutil
import sys
from pathlib import Path

FIELDS = ["filename", "label", "source_url", "date", "target"]
VALID_LABELS = {"benign", "phishing"}


def read_rows(folder: Path) -> list[dict]:
    path = folder / "labels.csv"
    if not path.exists():
        sys.exit(f"{path} not found")
    with path.open(encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build(base: Path, homes: Path, train_out: Path, holdout_out: Path, holdout_frac: float,
          seed: int, max_kb: int) -> dict:
    if not 0 < holdout_frac < 1:
        sys.exit("--holdout-frac must be between 0 and 1")

    seen: set[str] = set()
    base_rows = []
    for row in read_rows(base):
        page = base / Path(row["filename"]).name
        if not page.exists() or row["label"] not in VALID_LABELS:
            continue
        d = digest(page)
        if d in seen:
            continue
        seen.add(d)
        base_rows.append((page, row))

    home_rows = []
    skipped = {"not_benign": 0, "missing": 0, "too_large": 0, "duplicate": 0}
    for row in read_rows(homes):
        page = homes / Path(row["filename"]).name
        if row["label"] != "benign":
            skipped["not_benign"] += 1
            continue
        if not page.exists():
            skipped["missing"] += 1
            continue
        if page.stat().st_size > max_kb * 1024:
            skipped["too_large"] += 1
            continue
        d = digest(page)
        if d in seen:
            skipped["duplicate"] += 1
            continue
        seen.add(d)
        home_rows.append((page, row))

    rng = random.Random(seed)
    rng.shuffle(home_rows)
    n_hold = round(len(home_rows) * holdout_frac)
    hold, train_homes = home_rows[:n_hold], home_rows[n_hold:]

    for out, items in ((train_out, base_rows + train_homes), (holdout_out, hold)):
        if out.exists():
            shutil.rmtree(out)
        out.mkdir(parents=True)
        with (out / "labels.csv").open("w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=FIELDS, extrasaction="ignore")
            w.writeheader()
            for page, row in items:
                name = f"{'home' if page.parent == homes else 'base'}_{page.name}"
                shutil.copyfile(page, out / name)
                w.writerow({**row, "filename": name})

    return {
        "base_pages": len(base_rows),
        "home_pages_used": len(home_rows),
        "home_train": len(train_homes),
        "home_holdout": len(hold),
        "skipped": skipped,
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base", required=True, type=Path)
    ap.add_argument("--homes", required=True, type=Path)
    ap.add_argument("--train-out", required=True, type=Path)
    ap.add_argument("--holdout-out", required=True, type=Path)
    ap.add_argument("--holdout-frac", type=float, default=0.2)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--max-kb", type=int, default=1024)
    a = ap.parse_args()
    stats = build(a.base, a.homes, a.train_out, a.holdout_out, a.holdout_frac, a.seed, a.max_kb)
    print(stats)


if __name__ == "__main__":
    main()
