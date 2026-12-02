# Home-page false alarms (issue #13) — before vs after retraining

The served model (`rf-20261115123403`) was trained only on PhreshPhish landing and login pages, so real
site home pages were often flagged. It was retrained with 778 benign home pages added; the rest of the home
pages were held out and scored by both models. **Decision thresholds and the ML weight were not changed**
(`phishing 0.54`, `suspicious 0.42`, `ml_weight 0.8`, copied from the old model's metadata).

## Held-out home pages (all benign, so every flag is a false positive)

| Set | Band | FPR before | FPR after | Flagged before | Flagged after |
|---|---|---|---|---|---|
| Held-out home pages (195, never trained on) | flag for review | 39.5% | **2.6%** | 77/195 | 5/195 |
| Held-out home pages (195, never trained on) | high-confidence phishing | 17.4% | **0.5%** | 34/195 | 1/195 |
| Second home-page holdout (294, Vulens holdout set) | flag for review | 36.0% | **4.1%** | 106/294 | 12/294 |
| Second home-page holdout (294, Vulens holdout set) | high-confidence phishing | 19.4% | **3.1%** | 57/294 | 9/294 |

## PhreshPhish validation split (same 600 pages as `reports/evaluation.json`)

| Band | Model | Precision | Recall | F1 | FPR | ROC-AUC | TP | FP | FN | TN |
|---|---|---|---|---|---|---|---|---|---|---|
| flag for review | before | 0.936 | 0.883 | 0.909 | 6.0% | 0.974 | 265 | 18 | 35 | 282 |
| flag for review | after | 0.972 | 0.823 | 0.892 | 2.3% | 0.971 | 247 | 7 | 53 | 293 |
| high-confidence | before | 0.976 | 0.807 | 0.883 | 2.0% | 0.974 | 242 | 6 | 58 | 294 |
| high-confidence | after | 0.991 | 0.730 | 0.841 | 0.7% | 0.971 | 219 | 2 | 81 | 298 |

The old model's row reproduces `reports/evaluation.json` exactly, which checks the feature-row scorer.
**Trade-off:** fewer false alarms everywhere, but at the unchanged thresholds recall on PhreshPhish
phishing drops (0.883 → 0.823 flag-for-review; 0.807 → 0.730 high-confidence). ROC-AUC is almost
unchanged (0.974 → 0.971), so the ranking is about as good and the scores shifted lower; re-calibrating the
thresholds would trade some of the false-positive gain back for recall, but that was deliberately out of scope.

## Data and method

* Home pages: `reports/features_homepages_sample.csv` (1,000 Tranco top-site home pages) and
  `reports/features_homepages_holdout.csv` (300 more) from the Vulens project,
  <https://github.com/MuhammadSaboorIslam/vulens-dataset> (Muhammad Saboor Islam, Hasnat Akbar), commit `9411b4e`.
  Only feature rows are published there, not the HTML, so `scripts/build_home_dataset.py` (which needs
  the pages) could not be used; `scripts/home_features.py` applies the same steps to feature rows.
* Same 58 features (`features-2.2`, identical header). Vulens's extractor is PhishLens's plus a
  brand-alias table (e.g. youtube.com counts as Google), which can change the brand-ownership features
  for a few big-brand home pages; they could not be re-extracted without the HTML. `rule_score` was
  recomputed with PhishLens's own ruleset (`rules-2.1`).
* Build (`build.json`): 33 home rows that duplicated a base row or another home row were dropped; the
  remaining 973 were shuffled with seed 42 → 778 train / 195 holdout (20%). The 300-page Vulens holdout
  (294 after dedup) was never trained on. Base rows are kept exactly as published. Rebuilding gives a
  byte-identical `features_home.csv`, and retraining gives a byte-identical model (same SHA-256).
* Not re-measured: the 1,000-page PhreshPhish fresh holdout in `reports/holdout.md` needs the raw pages;
  its numbers describe the previous model.

Reproduce:

```bash
python scripts/home_features.py build --base reports/features.csv \
    --homes <vulens>/reports/features_homepages_sample.csv \
    --extra <vulens>/reports/features_homepages_holdout.csv --out reports/home/features_home.csv
python scripts/home_features.py score --data reports/home/features_home.csv --model <old model.joblib> --out reports/home/before.json
python scripts/home_features.py retrain --data reports/home/features_home.csv --model models/model.joblib
python scripts/home_features.py score --data reports/home/features_home.csv --model models/model.joblib --out reports/home/after.json
```
