"""Feature-row home-page builder/scorer/retrainer (issue #13): disjoint, deduplicated, repeatable, no threshold tuning."""
from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from engine.features import NUMERIC_FEATURES  # noqa: E402
from scripts import home_features as hf  # noqa: E402


def _write(path: Path, rows: list[dict]) -> Path:
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=hf.META + NUMERIC_FEATURES)
        w.writeheader()
        w.writerows(rows)
    return path


def _row(name: str, split: str, y: int, seed: int) -> dict:
    vals = {n: str(float((seed * 7 + i * 3) % 11)) for i, n in enumerate(NUMERIC_FEATURES)}
    vals["url_length"] = str(float(seed))  # unique per seed, so only the planted duplicates collide
    if y:  # make phishing rows look like phishing so the rule score is non-trivial
        vals.update(num_password_inputs="1.0", external_form_action="1.0", has_ip_host="1.0")
    return {"file": name, "split": split, "y": str(y), "rule_score": "0.0", **vals}


@pytest.fixture
def sources(tmp_path):
    base = [_row(f"b{i}", "train" if i < 30 else "test", i % 2, i) for i in range(40)]
    homes = [_row(f"h{i}", "train", 0, 1000 + i) for i in range(20)]
    homes.append({**_row("h_dup_base", "train", 0, 0), **{n: base[0][n] for n in NUMERIC_FEATURES}})
    homes.append({**_row("h_dup_home", "train", 0, 0), **{n: homes[3][n] for n in NUMERIC_FEATURES}})
    homes.append(_row("h_phish", "train", 1, 5000))
    extra = [_row(f"e{i}", "holdout", 0, 9000 + i) for i in range(5)]
    return (_write(tmp_path / "base.csv", base), _write(tmp_path / "homes.csv", homes),
            _write(tmp_path / "extra.csv", extra), tmp_path)


def _rows(path: Path) -> list[dict]:
    with path.open(encoding="utf-8") as f:
        return list(csv.DictReader(f))


def test_build_splits_dedups_and_keeps_base(sources):
    base, homes, extra, tmp = sources
    stats = hf.build(base, homes, tmp / "out.csv", 0.25, 42, extra)
    assert stats["skipped"] == {"not_benign": 1, "duplicate": 2}
    assert (stats["home_train"], stats["home_holdout"], stats["home_extra"]) == (15, 5, 5)
    assert (stats["base_train"], stats["base_test"]) == (30, 10)
    rows = _rows(tmp / "out.csv")
    hold = {hf._key(r) for r in rows if r["split"] == hf.HOME_HOLDOUT}
    train = {hf._key(r) for r in rows if r["split"] == "train"}
    assert hold and not hold & train
    assert all(r["y"] == "0" for r in rows if r["file"].startswith("home_"))


def test_build_is_repeatable_and_seed_dependent(sources):
    base, homes, _, tmp = sources
    hf.build(base, homes, tmp / "a.csv", 0.25, 42)
    hf.build(base, homes, tmp / "b.csv", 0.25, 42)
    hf.build(base, homes, tmp / "c.csv", 0.25, 7)
    a, b, c = ((tmp / n).read_bytes() for n in ("a.csv", "b.csv", "c.csv"))
    assert a == b and a != c


def test_build_rejects_bad_fraction_and_header(sources, tmp_path):
    base, homes, _, tmp = sources
    with pytest.raises(SystemExit):
        hf.build(base, homes, tmp / "x.csv", 1.0)
    bad = tmp_path / "bad.csv"
    bad.write_text("file,split,y,rule_score,foo\nx,train,0,0,1\n", encoding="utf-8")
    with pytest.raises(SystemExit):
        hf.build(bad, homes, tmp / "x.csv")


def test_rule_score_is_recomputed_with_phishlens_rules(sources):
    base, homes, _, tmp = sources
    hf.build(base, homes, tmp / "out.csv", 0.25, 42)
    for r in _rows(tmp / "out.csv"):
        if r["file"].startswith("home_"):
            assert r["rule_score"] == hf._rescore(r)["rule_score"]


def test_retrain_keeps_config_and_score_uses_it(sources):
    base, homes, extra, tmp = sources
    data = tmp / "out.csv"
    hf.build(base, homes, data, 0.25, 42, extra)
    old = json.loads((ROOT / "models" / "model.meta.json").read_text(encoding="utf-8"))
    meta = hf.retrain(data, ROOT / "models" / "model.joblib", tmp / "m" / "model.joblib", "test")
    assert meta["recommended_config"] == old["recommended_config"]
    assert meta["n_train"] == 45 and meta["previous_version"] == old["version"]
    assert "cross_validation" not in meta and "f1" in meta["test_metrics"]
    again = hf.retrain(data, ROOT / "models" / "model.joblib", tmp / "m2" / "model.joblib", "test")
    assert again["sha256"] == meta["sha256"]  # deterministic
    res = hf.score(data, tmp / "m" / "model.joblib", ["test", hf.HOME_HOLDOUT, "missing"])
    assert res["config"] == old["recommended_config"]
    assert set(res["results"]) == {"test", hf.HOME_HOLDOUT}
    t = res["results"]["test"]
    assert t["pages"] == 10 and "roc_auc" in t and sum(t["decisions"].values()) == 10
