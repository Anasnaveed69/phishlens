# PhishLens — Explainable Phishing Page Classifier

Information Security course project · Class 1, Group 01 · [Final report (PDF)](docs/report/PhishLens_Final_Report.pdf)

PhishLens scores **saved web pages** for phishing using URL, DOM, text and visual-risk features,
combines 26 named rules with a random-forest classifier, and **explains every decision**:
which rules fired (with the evidence from the page) and exactly how much each feature pushed the model.
Pages are only parsed — never rendered, executed or fetched.

| Member | Roll no. |
|---|---|
| Abdul Hadi | 23L-0923 |
| Anas Naveed | 23L-0764 |
| Mohib Ali | 23L-0763 |
| Abbas Haider | 23L-0525 |

## Results on real phishing data

The served model is `rf-home-20261202182102`: a random forest (300 trees) over 53 features, trained on
1,400 PhreshPhish pages plus 778 benign site home pages (issue #13). Decision thresholds are
0.42 (*suspicious*) and 0.54 (*phishing*), with the ML probability weighted 0.8 against the rule score.

**Validation split** — 600 PhreshPhish pages (300 phishing / 300 benign), never used for training
([reports/home/README.md](reports/home/README.md)):

| Band | Precision | Recall | F1 | False-positive rate | ROC-AUC |
|---|---|---|---|---|---|
| Flag for review (suspicious + phishing) | 0.972 | 0.823 | 0.892 | 2.3% | 0.971 |
| High-confidence phishing only | 0.991 | 0.730 | 0.841 | 0.7% | 0.971 |

**Real site home pages** — benign pages held out of training, so every flag is a false positive:

| Held-out set | Previous model | Served model |
|---|---|---|
| 195 home pages, flag for review | 39.5% | **2.6%** |
| 195 home pages, high-confidence phishing | 17.4% | **0.5%** |
| 294 further home pages, flag for review | 36.0% | **4.1%** |

Adding home pages removed most false alarms on ordinary websites. At unchanged thresholds it also
lowered recall on the validation split (0.883 → 0.823 for flag-for-review), while ranking quality is
essentially unchanged (ROC-AUC 0.974 → 0.971). Re-calibrating the thresholds is the lever for
trading some of that precision back for recall.

**Fresh holdout (previous model):** 1,000 PhreshPhish 2025 pages that were never looked at during
development were scored by the previous model, `rf-20261115123403`, with frozen settings
([reports/holdout.md](reports/holdout.md)). They have not been re-scored with the served model,
because that requires the raw pages.

| | Precision | Recall | F1 | False-positive rate |
|---|---|---|---|---|
| Flag for review (suspicious + phishing) | 0.964 | 0.904 | **0.933** | 3.4% |
| High-confidence phishing only | **0.998** | 0.814 | 0.896 | **0.2%** |

The rules alone reach F1 0.477 on the validation split, and mean decision latency is 93.84 ms.
Model comparison, charts and the false-positive analysis are in [reports/evaluation.md](reports/evaluation.md)
and [docs/test-plan.md](docs/test-plan.md).

## Quick start

Requires Python 3.11, 3.12 or 3.13.

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate     macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt

python scripts/create_user.py --demo          # creates admin / analyst / viewer with one-time passwords (shown ONCE)
python -m uvicorn app.main:app --reload
```

Open <http://127.0.0.1:8000> (API docs at `/api/docs`). At first sign-in, each demo user must choose
their own password before anything else works. On startup the log should read
`startup complete, model status=loaded`. The trained model is in `models/`, and its thresholds are
applied automatically on first start.

Notes:

* `scikit-learn` is pinned to 1.6.1, the version the model was saved with. Do not upgrade it.
* A `.env` file is optional; `.env.example` lists every setting. If `PHISHLENS_MODEL_SHA256` is set,
  it must match the shipped model (`6fe55cc1…46ae`); a mismatch makes the app refuse the model and
  run on rules alone.
* To reset the demo accounts, stop the server, delete the `data/` folder and run `create_user.py --demo` again.
  This also deletes stored results and the audit log.

## Demo (10–15 min)

Timed run sheet with fallbacks: [docs/demo-checklist.md](docs/demo-checklist.md). A captioned recording of the whole scenario is produced by `python scripts/record_demo.py ...`
(83-second captioned walkthrough: [docs/demo/phishlens_demo.mp4](docs/demo/phishlens_demo.mp4)). For the 10–15 minute live demo:

1. **analyst** → Analyze `fixtures/tests/benign_bank_portal.html`, URL `https://www.hbl.com/ib/login` → *benign*, no rule fired.
2. Analyze `fixtures/tests/phish_brand_clone.html`, URL `http://paypal-secure-verify.tk/webscr/signin` → *phishing*
   with specific indicators (password form posting elsewhere, brand impersonation, hot-linked PayPal logo, …).
3. Upload a `.exe` → rejected and logged. Upload the phishing page again → duplicate detected.
4. **History** → tick both results → **Compare selected**. Export a sanitized JSON/CSV report.
5. **viewer** → restricted view only; admin pages and raw samples → generic denial, logged.
6. **admin** → Config → untick **R06** (the rule coverage report shows it fires more on benign pages) with a reason →
   re-analyze the phishing page → the result records config v2 and R06 as disabled.
7. Admin → Audit log → **Verify hash chain**. Restart the server → data and chain survive.

## Quality

The current suite has **258 tests** (229 unit, API, security and fuzz tests, plus 29 browser end-to-end
and accessibility tests), with 93.5% line and branch coverage of `app/` and `engine/`. CI runs lint,
a security scan, a dependency audit, the tests on Python 3.11–3.13 (coverage ≥ 90%) and the browser suite
on every push. The full QA audit is in [docs/qa-report.md](docs/qa-report.md): 15 findings fixed,
WCAG 2 AA checks on every screen and a 20-user load test.

```bash
pip install -r requirements-dev.txt && python -m playwright install chromium
ruff check . && pytest -q          # everything, incl. browser end-to-end tests
```

Independent QA pass (functional, security, UI/UX) with screenshots:
[summary](reports/qa/QA_SUMMARY.md) · [functional](reports/qa/FUNCTIONAL_TEST_REPORT.md) ·
[security audit](reports/qa/SECURITY_AUDIT.md) · [UI/UX audit](reports/qa/UI_UX_AUDIT.md) ·
[bugs found](reports/qa/BUG_REPORT.md) · [final verification](reports/qa/FINAL_VERIFICATION.md).
Regenerate the screenshots with `python scripts/qa_screenshots.py`.

## Reproduce the evaluation

```bash
pip install datasets
python scripts/fetch_phreshphish.py --per-class 1000                       # 2,000 real pages (~74 MB)
python scripts/evaluate.py --data phreshphish_sample --drop-size-features  # metrics, charts, model

# fresh holdout, excluding every development page, scored by the frozen model:
python scripts/fetch_phreshphish.py --per-class 500 --seed 7 --out phreshphish_holdout --exclude-dir phreshphish_sample
python scripts/evaluate_frozen.py --data phreshphish_holdout
```
The served model can be rebuilt from feature rows alone, without downloading any pages. Retraining is
deterministic: the result has the same SHA-256 as `models/model.joblib`.

```bash
python scripts/home_features.py retrain --data reports/home/features_home.csv --model models/model.joblib --out build/model.joblib
python scripts/home_features.py score   --data reports/home/features_home.csv --model build/model.joblib
```

`reports/home/README.md` documents how `features_home.csv` was built: home-page source, deduplication and
the seeded 20% holdout. `python scripts/train_from_features.py` rebuilds the previous PhreshPhish-only
model from `reports/features.csv`.

## Architecture

```
frontend/   browser UI: dashboard, analyze, explainable result, history/compare, dataset import, admin
app/        API: auth (Argon2id), sessions, CSRF, RBAC, rate limits, safe errors, audit log (FastAPI + SQLite)
engine/     security engine: validation, features, rules, ML model with exact explanations, decision pipeline
scripts/    dataset fetch, evaluation, model rebuild, demo recording, packaging
reports/    evaluation output on real data (metrics, charts, errors, feature matrices, home-page retraining)
docs/       report, architecture + DFD, threat model, test plan, user guide, dataset, limitations & ethics
```

More: [architecture](docs/architecture.md) · [threat model](docs/threat-model.md) · [user & admin guide](docs/user-guide.md) ·
[dataset](docs/dataset.md) · [limitations & ethics](docs/limitations-ethics.md)

## Team contributions

Taken from the git history (`git shortlog -sn --no-merges`) and the
[pull requests](https://github.com/Anasnaveed69/phishlens/pulls?q=is%3Apr). Work is tracked in
[issues](https://github.com/Anasnaveed69/phishlens/issues?q=is%3Aissue) and merged through PRs once CI passes.

| Member | What the history shows |
|---|---|
| Anas Naveed (23L-0764) | Repository setup; repository layer and audit chain; Argon2id, sessions, CSRF, RBAC, rate limits; security engine (features, 26 rules, random forest with exact explanations); API and frontend; PhreshPhish evaluation and fresh holdout; CI; final report; fixes from the QA audit; forced password change (#2), pagination (#3), sliding sessions (#4), QA screenshots (#5), home-page false positives (#13) |
| Mohib Ali (23L-0763) | Independent QA audit: functional, security and UI/UX reports, bug report, QA end-to-end test suite, final verification (`reports/qa/`) |
| Abbas Haider (23L-0525) | Code documentation pass: docstrings and comments across the engine, services, sessions, passwords, rate limiter and RBAC; module headers and formatting |
| Abdul Hadi (23L-0923) | No commits under his account yet |

Demo and viva run sheet: [docs/demo-checklist.md](docs/demo-checklist.md).

## Data sources

* **PhreshPhish** (2025): real phishing and benign pages used for training, validation and the fresh holdout
  ([docs/dataset.md](docs/dataset.md)).
* **Home pages:** 1,300 benign home pages of Tranco top-ranked sites, collected and published as feature
  rows by the Vulens project ([MuhammadSaboorIslam/vulens-dataset](https://github.com/MuhammadSaboorIslam/vulens-dataset),
  Muhammad Saboor Islam and Hasnat Akbar), used for the home-page retraining in #13.

Raw HTML is never committed; only numeric feature matrices and defanged error reports are.

## Roles

| Permission | viewer | analyst | admin |
|---|:-:|:-:|:-:|
| Dashboard, results (restricted for viewer) | ✓ | ✓ | ✓ |
| Upload / import / label / analyze, feedback, export | | ✓ | ✓ |
| Config, users, audit log, model reload | | | ✓ |

All checks are enforced on the server (`app/security/deps.py`).
