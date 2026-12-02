"""Fix home-page false alarms (issue #13) from feature rows when the raw home pages are not available.

scripts/build_home_dataset.py does this for folders of saved pages. The home-page set used for #13
(1,000 Tranco top-site home pages, plus a separate 300-page holdout) was collected and published by the
Vulens project (github.com/MuhammadSaboorIslam/vulens-dataset, reports/features_homepages_*.csv) only
as feature rows. Those rows use the same 58 features (features-2.2) as PhishLens, so this script
applies the same steps to feature rows:

  build    merge base rows with benign home rows; drop home rows that exactly duplicate (identical feature
           vector, the closest available stand-in for build_home_dataset.py's content hash) a base row or an
           earlier home row, so no row can sit on both sides of the split; hold back
           --holdout-frac of the home rows with a seeded shuffle. rule_score is recomputed with
           PhishLens's own ruleset, since rules only read feature values.
  score    score chosen splits with a FROZEN model and its recommended_config (no tuning):
           score = ml_weight * P(phishing) + (1 - ml_weight) * rule_score, decided as engine/pipeline.py does.
  retrain  retrain the served algorithm with the same seed on split == "train". Thresholds and weights
           are copied unchanged from the current model's metadata.

Usage:
    python scripts/home_features.py build --base reports/features.csv \
        --homes vulens/reports/features_homepages_sample.csv \
        --extra vulens/reports/features_homepages_holdout.csv --out reports/home/features_home.csv
    python scripts/home_features.py score --data reports/home/features_home.csv --model models/model.joblib \
        --out reports/home/before.json
    python scripts/home_features.py retrain --data reports/home/features_home.csv --model models/model.joblib
"""
from __future__ import annotations

import argparse
import csv
import json
import random
import sys
from datetime import datetime, UTC
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import joblib  # noqa: E402
import numpy as np  # noqa: E402

from engine import model as model_mod  # noqa: E402
from engine.features import FEATURE_VERSION, NUMERIC_FEATURES, FeatureResult  # noqa: E402
from engine.pipeline import decide  # noqa: E402
from engine.rules import RULESET_VERSION, evaluate  # noqa: E402

META = ["file", "split", "y", "rule_score"]
HOME_HOLDOUT, HOME_EXTRA = "home_holdout", "home_extra"


def _read(path: Path) -> list[dict]:
    with path.open(encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    if not rows or list(rows[0].keys())[4:] != NUMERIC_FEATURES:
        sys.exit(f"{path}: header does not match feature version {FEATURE_VERSION}")
    return rows


def _key(row: dict) -> tuple[str, ...]:
    return tuple(row[n] for n in NUMERIC_FEATURES)


def _rescore(row: dict) -> dict:
    fr = FeatureResult(values={n: float(row[n]) for n in NUMERIC_FEATURES})
    return {**row, "rule_score": str(evaluate(fr)["score"])}


def build(base: Path, homes: Path, out: Path, holdout_frac: float = 0.2, seed: int = 42,
          extra: Path | None = None) -> dict:
    if not 0 < holdout_frac < 1:
        sys.exit("--holdout-frac must be between 0 and 1")
    # Base rows are kept exactly as published (same 600-page validation split as reports/evaluation.json);
    # two different base pages can legitimately share a feature vector, so only incoming rows are deduplicated.
    base_rows = _read(base)
    seen: set[tuple[str, ...]] = {_key(r) for r in base_rows}

    skipped = {"not_benign": 0, "duplicate": 0}

    def take(rows: list[dict]) -> list[dict]:
        kept = []
        for r in rows:
            if r["y"] != "0":
                skipped["not_benign"] += 1
            elif _key(r) in seen:
                skipped["duplicate"] += 1
            else:
                seen.add(_key(r))
                kept.append(_rescore(r))
        return kept

    home_rows = take(_read(homes))
    rng = random.Random(seed)
    rng.shuffle(home_rows)
    n_hold = round(len(home_rows) * holdout_frac)
    hold, train_homes = home_rows[:n_hold], home_rows[n_hold:]
    extra_rows = take(_read(extra)) if extra else []

    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=META + NUMERIC_FEATURES, extrasaction="ignore")
        w.writeheader()
        w.writerows(base_rows)
        for split, rows in (("train", train_homes), (HOME_HOLDOUT, hold), (HOME_EXTRA, extra_rows)):
            for r in rows:
                w.writerow({**r, "file": f"home_{r['file']}", "split": split})
    return {
        "base_rows": len(base_rows),
        "base_train": sum(r["split"] == "train" for r in base_rows),
        "base_test": sum(r["split"] == "test" for r in base_rows),
        "home_rows_used": len(home_rows),
        "home_train": len(train_homes),
        "home_holdout": len(hold),
        "home_extra": len(extra_rows),
        "skipped": skipped,
        "holdout_frac": holdout_frac,
        "seed": seed,
        "ruleset": RULESET_VERSION,
    }


def score(data: Path, model_path: Path, splits: list[str]) -> dict:
    meta = json.loads(model_mod.meta_path(model_path).read_text(encoding="utf-8"))
    pipe = joblib.load(model_path)
    cfg = meta["recommended_config"]
    w = float(cfg["ml_weight"])
    rows = _read(data)
    out = {"model_version": meta["version"], "model_sha256": meta["sha256"], "config": cfg, "results": {}}
    for split in splits:
        part = [r for r in rows if r["split"] == split]
        if not part:
            continue
        X = np.array([[float(r[n]) for n in meta["feature_order"]] for r in part])
        y = np.array([int(r["y"]) for r in part])
        p = pipe.predict_proba(X)[:, 1]
        s = np.round(w * p + (1 - w) * np.array([float(r["rule_score"]) for r in part]), 4)
        decisions = [decide(float(v), cfg) for v in s]
        res = {"pages": len(part), "phishing": int(y.sum()), "benign": int(len(y) - y.sum()),
               "flagged@suspicious": model_mod.metrics(y, (s >= cfg["suspicious_threshold"]).astype(int)),
               "flagged@phishing": model_mod.metrics(y, (s >= cfg["phishing_threshold"]).astype(int)),
               "decisions": {d: decisions.count(d) for d in ("benign", "suspicious", "phishing")}}
        if 0 < y.sum() < len(y):
            from sklearn.metrics import roc_auc_score
            res["roc_auc"] = round(float(roc_auc_score(y, s)), 4)
        out["results"][split] = res
    return out


def retrain(data: Path, model_path: Path, out_path: Path, source_note: str) -> dict:
    old = json.loads(model_mod.meta_path(model_path).read_text(encoding="utf-8"))
    algo, seed, used = old["algorithm_id"], old["seed"], old["feature_order"]
    rows = [r for r in _read(data) if r["split"] == "train"]
    X = np.array([[float(r[n]) for n in used] for r in rows])
    y = np.array([int(r["y"]) for r in rows])
    pipe = model_mod.make_pipeline(algo, seed).fit(X, y)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(pipe, out_path)
    n_home = sum(r["file"].startswith("home_") for r in rows)
    meta = {
        **old,
        "version": f"{'rf' if algo == 'random_forest' else 'lr'}-home-{datetime.now(UTC):%Y%m%d%H%M%S}",
        "trained_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "n_train": len(rows),
        "dataset": f"{old['dataset']} train split + {n_home} benign home pages ({source_note})",
        "recommended_config": old["recommended_config"],  # unchanged on purpose: no threshold tuning
        "rebuilt_from": f"{data.as_posix()} (split == train) via scripts/home_features.py retrain",
        "previous_version": old["version"],
        "sha256": model_mod._sha256(out_path),
    }
    meta.pop("cross_validation", None)  # belonged to the previous model
    meta.pop("test_metrics", None)
    model_mod.meta_path(out_path).write_text(json.dumps(meta, indent=2), encoding="utf-8")
    val = score(data, out_path, ["test"])["results"].get("test")
    if val:  # validation split, scored at the unchanged thresholds (shown on the admin model page)
        meta["test_metrics"] = {**val["flagged@suspicious"], "roc_auc": val.get("roc_auc")}
        model_mod.meta_path(out_path).write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return meta


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--base", required=True, type=Path)
    b.add_argument("--homes", required=True, type=Path)
    b.add_argument("--extra", type=Path)
    b.add_argument("--out", required=True, type=Path)
    b.add_argument("--holdout-frac", type=float, default=0.2)
    b.add_argument("--seed", type=int, default=42)
    s = sub.add_parser("score")
    s.add_argument("--data", required=True, type=Path)
    s.add_argument("--model", required=True, type=Path)
    s.add_argument("--splits", default=f"test,{HOME_HOLDOUT},{HOME_EXTRA}")
    s.add_argument("--out", type=Path)
    t = sub.add_parser("retrain")
    t.add_argument("--data", required=True, type=Path)
    t.add_argument("--model", required=True, type=Path, help="current model; its algorithm, seed and config are kept")
    t.add_argument("--out", type=Path, help="defaults to overwriting --model")
    t.add_argument("--source-note", default="Vulens homepages_sample, Tranco top sites")
    a = ap.parse_args()
    if a.cmd == "build":
        result = build(a.base, a.homes, a.out, a.holdout_frac, a.seed, a.extra)
    elif a.cmd == "score":
        result = score(a.data, a.model, a.splits.split(","))
    else:
        result = retrain(a.data, a.model, a.out or a.model, a.source_note)
    text = json.dumps(result, indent=2)
    if getattr(a, "out", None) and a.cmd == "score":
        a.out.parent.mkdir(parents=True, exist_ok=True)
        a.out.write_text(text + "\n", encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
