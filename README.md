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

**Final, unseen holdout:** 1000 real pages from the PhreshPhish 2025 research dataset that were never
looked at during development, scored by the frozen model and settings ([reports/holdout.md](reports/holdout.md)):

| | Precision | Recall | F1 | False-positive rate |
|---|---|---|---|---|
| PhishLens — flag for review (suspicious + phishing) | 0.964 | 0.904 | **0.933** | 3.4% |
| PhishLens — high-confidence phishing only | **0.998** | 0.814 | 0.896 | **0.2%** |

**Home pages (#13):** the served model `rf-home-20261202182102` adds 778 benign home pages to training. On 195 held-out home pages the flag-for-review false-positive rate falls from 39.5% to **2.6%**, with thresholds unchanged; recall on the validation split drops from 0.883 to 0.823 ([reports/home/README.md](reports/home/README.md)). The holdout table above was measured with the previous model `rf-20261115123403`.

Development split (600 pages, used during rule design, so an optimistic estimate): F1 0.909;
rules alone F1 0.477. Mean decision latency 93.84 ms · 222/222 automated tests passing (incl. browser end-to-end).
Model comparison, charts and the false-positive analysis: [reports/evaluation.md](reports/evaluation.md) · [docs/test-plan.md](docs/test-plan.md).

## Quick start (VS Code, any laptop)

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate     macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt

python scripts/create_user.py --demo          # creates admin / analyst / viewer with one-time passwords (shown ONCE)
uvicorn app.main:app --reload
```

Open <http://127.0.0.1:8000> (API docs at `/api/docs`). At first sign-in each demo user is asked to choose
their own password before anything else works. The trained model is in `models/` and its calibrated
thresholds are applied automatically on first start. Run the tests with `pytest -q`.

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

Full QA audit: [docs/qa-report.md](docs/qa-report.md) — 15 findings fixed, 248 tests, 93.3% coverage,
WCAG 2 AA checks on every screen, 20-user load test. CI runs lint, security scan, dependency audit,
tests on Python 3.11–3.13 (coverage ≥ 90%) and the browser suite on every push.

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
Without downloading the pages, `python scripts/train_from_features.py` rebuilds the shipped model from
`reports/features.csv` and checks it against the recorded test predictions.

## Architecture

```
frontend/   browser UI: dashboard, analyze, explainable result, history/compare, dataset import, admin
app/        API: auth (Argon2id), sessions, CSRF, RBAC, rate limits, safe errors, audit log (FastAPI + SQLite)
engine/     security engine: validation, features, rules, ML model with exact explanations, decision pipeline
scripts/    dataset fetch, evaluation, model rebuild, demo recording, packaging
reports/    evaluation output on real data (metrics, charts, errors, feature matrix)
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
| Anas Naveed (23L-0764) | Repository setup; repository layer and audit chain; Argon2id, sessions, CSRF, RBAC, rate limits; security engine (features, 26 rules, random forest with exact explanations); API and frontend; PhreshPhish evaluation and fresh holdout; CI; final report; fixes from the QA audit; forced password change (#2), pagination (#3), sliding sessions (#4), QA screenshots (#5) |
| Mohib Ali (23L-0763) | Independent QA audit: functional, security and UI/UX reports, bug report, QA end-to-end test suite, final verification (`reports/qa/`) |
| Abbas Haider (23L-0525) | Code documentation pass: docstrings and comments across the engine, services, sessions, passwords, rate limiter and RBAC; module headers and formatting |
| Abdul Hadi (23L-0923) | No commits under his account yet |

Demo and viva run sheet: [docs/demo-checklist.md](docs/demo-checklist.md).

## Roles

| Permission | viewer | analyst | admin |
|---|:-:|:-:|:-:|
| Dashboard, results (restricted for viewer) | ✓ | ✓ | ✓ |
| Upload / import / label / analyze, feedback, export | | ✓ | ✓ |
| Config, users, audit log, model reload | | | ✓ |

All checks are enforced on the server (`app/security/deps.py`).
