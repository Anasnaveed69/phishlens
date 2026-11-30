# Work split

> Status: the items ticked below are implemented on `main`. Remaining items are open for the owners.

The starter (week 1–2 slice) is in place and runs end to end. Each member now **owns one
area**, works on a branch, and opens pull requests. Commits are checked per member, so:

* set `git config user.email` to the email on **your own** GitHub account before committing;
* commit small and often (one feature/fix per commit), with clear messages;
* don't push other people's work from your machine.

Write your name next to a role.

## A — Backend, data, authentication · owner: ______
- [x] Password change endpoint
- [x] Forced password change on first login (#2)
- [x] Session refresh / "remember me" decision: 30-min sliding idle timeout, 8-h absolute cap, no remember-me (#4)
- [x] Pagination totals for `/api/analyses` and `/api/samples` (#3)
- [x] Data retention: admin purge of stored pages (audited, confirmed) + auto-purge setting
- [x] Backup / restore instructions (data/, secrets/, models/) in the user guide

## B — Security engine & evaluation · owner: ______
- [x] Real dataset (PhreshPhish) in `pages + labels.csv` format (see docs/dataset.md)
- [ ] Confirm with the instructor that PhreshPhish is acceptable (or evaluate their approved set with the same scripts)
- [x] `scripts/evaluate.py`: precision, recall, F1, FPR, confusion matrix, latency (T1–T4) on a held-out set
- [x] Compare LogisticRegression vs RandomForest; keep the served model explainable
- [x] False-positive analysis: list FPs, which rules caused them, tune weights (T4)
- [x] Add 3–5 more rules (e.g. look-alike characters, data: URIs, form to IP address)

## C — Frontend, reporting, integration · owner: ______
- [x] Dashboard page: counts by decision, recent high-severity results, latency stats
- [x] Side-by-side compare of two analyses (normal vs adverse sample)
- [x] Printable HTML/PDF report export
- [x] Accessibility pass (labels, contrast, headings — axe in CI) + responsive check on phone
- [ ] Screenshots for the final report

## D — Automation, security testing, packaging, QA · owner: ______
- [x] GitHub Actions workflow running `pytest` on every push
- [x] Adversarial/misuse tests: XSS payloads in uploaded pages, CSV injection, oversized zip, brute force
- [x] Fill in docs/test-plan.md results table (input, expected, actual, evidence, pass/fail)
- [x] `scripts/package.py` that builds the submission zip (no `.env`, `data/`, `.venv`)
- [x] Demo rehearsal checklist + final QA ([docs/demo-checklist.md](docs/demo-checklist.md), #6)

## Everyone
- [ ] Read the whole codebase once — everyone must be able to explain the full system in the viva
- [ ] Review at least two PRs from other members
