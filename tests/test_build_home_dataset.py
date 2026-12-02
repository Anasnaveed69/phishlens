"""The home-page dataset builder must keep held-out pages out of training and never duplicate a page."""
from __future__ import annotations

import csv
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts.build_home_dataset import build  # noqa: E402


def _folder(path: Path, rows: list[tuple[str, str, str]]) -> Path:
    path.mkdir(parents=True)
    with (path / "labels.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["filename", "label", "source_url", "date", "target"])
        w.writeheader()
        for name, label, content in rows:
            (path / name).write_text(content, encoding="utf-8")
            w.writerow({"filename": name, "label": label, "source_url": "", "date": "", "target": ""})
    return path


def _names(folder: Path) -> set[str]:
    with (folder / "labels.csv").open(encoding="utf-8") as f:
        return {r["filename"] for r in csv.DictReader(f)}


@pytest.fixture
def sources(tmp_path):
    base = _folder(tmp_path / "base", [
        ("p1.html", "phishing", "<html>phish one</html>"),
        ("b1.html", "benign", "<html>benign one</html>"),
        ("dup.html", "benign", "<html>benign one</html>"),  # exact duplicate of b1
    ])
    homes = _folder(tmp_path / "homes", [
        (f"h{i}.html", "benign", f"<html>home {i}</html>") for i in range(20)
    ] + [
        ("h_dup_of_base.html", "benign", "<html>benign one</html>"),  # already in base
        ("h_phish.html", "phishing", "<html>not a home page</html>"),  # wrong label for homes
    ])
    return base, homes, tmp_path


def test_holdout_is_disjoint_from_training(sources):
    base, homes, tmp = sources
    stats = build(base, homes, tmp / "train", tmp / "hold", 0.25, 42, 1024)
    train, hold = _names(tmp / "train"), _names(tmp / "hold")
    assert train.isdisjoint(hold)
    assert len(hold) == stats["home_holdout"] == 5          # 25% of 20 home pages
    assert stats["home_train"] == 15
    assert stats["skipped"]["duplicate"] == 1 and stats["skipped"]["not_benign"] == 1


def test_base_pages_are_kept_and_deduplicated(sources):
    base, homes, tmp = sources
    build(base, homes, tmp / "train", tmp / "hold", 0.25, 42, 1024)
    train = _names(tmp / "train")
    assert {"base_p1.html", "base_b1.html"} <= train
    assert "base_dup.html" not in train                      # same bytes as b1
    assert not any(n.startswith("home_h_dup") for n in train | _names(tmp / "hold"))


def test_labels_and_files_agree(sources):
    base, homes, tmp = sources
    build(base, homes, tmp / "train", tmp / "hold", 0.25, 42, 1024)
    for out in ("train", "hold"):
        with (tmp / out / "labels.csv").open(encoding="utf-8") as f:
            for row in csv.DictReader(f):
                assert (tmp / out / row["filename"]).exists()
                assert row["label"] in {"benign", "phishing"}


def test_seed_makes_split_repeatable(sources):
    base, homes, tmp = sources
    build(base, homes, tmp / "a", tmp / "ha", 0.25, 7, 1024)
    build(base, homes, tmp / "b", tmp / "hb", 0.25, 7, 1024)
    assert _names(tmp / "ha") == _names(tmp / "hb")


def test_bad_holdout_fraction_rejected(sources):
    base, homes, tmp = sources
    with pytest.raises(SystemExit):
        build(base, homes, tmp / "t", tmp / "h", 1.0, 42, 1024)
