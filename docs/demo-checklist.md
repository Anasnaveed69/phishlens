# Demo run sheet (10–15 min)

Use this for the live demo and the viva. Times are targets; the total leaves a few minutes for questions.

## The day before

- [ ] `git pull` on the demo laptop, then `pip install -r requirements.txt`, then `pytest -q` (all green).
- [ ] Fresh data: delete `data/` (keep `secrets/`), then run `python scripts/create_user.py --demo` and note the
      three one-time passwords.
- [ ] Start the server and sign in once as **admin**, **analyst** and **viewer**. Each account asks for a new
      password at first sign-in (issue #2). Do this now so the demo doesn't stop for it, and write the new
      passwords down.
- [ ] Analyze 3–4 fixtures as analyst so Dashboard and History aren't empty.
- [ ] Copy `docs/demo/phishlens_demo.mp4` and `docs/report/PhishLens_Final_Report.pdf` to the desktop.
      They are the fallback if the laptop or projector misbehaves.
- [ ] Put a `.exe`-named file on the desktop for the rejection step (any small file renamed `test.exe`).

## 10 minutes before

- [ ] `uvicorn app.main:app` (no `--reload`), then open <http://127.0.0.1:8000> in a clean browser window.
- [ ] Zoom the browser to 125% so the back row can read it.
- [ ] Turn off notifications. Close everything except the browser, a terminal and the fixtures folder.

## Run sheet

| Time | Who drives | Step | What to point out |
|---|---|---|---|
| 0:00 | Anas | Problem and architecture (README diagram / report §2) | Pages are parsed only, never rendered or fetched. Layered design. |
| 1:30 | Anas | **analyst** → Analyze `benign_bank_portal.html`, URL `https://www.hbl.com/ib/login` | *Benign*, no rules fired, model bars. |
| 3:00 | Anas | Analyze `phish_brand_clone.html`, URL `http://paypal-secure-verify.tk/webscr/signin` | *Phishing*: each rule shows the evidence from the page; the model bars say exactly how much each feature pushed. |
| 5:00 | Mohib | Upload `test.exe`, then the phishing page again | File rejected and logged; duplicate detected. |
| 6:00 | Mohib | History → tick both → **Compare selected**, Export CSV | Side-by-side; the export leaves out page content. |
| 7:30 | Abbas | Sign out → **viewer** → History; then open `#/admin/users` | Restricted view; admin page denied, and the denial is in the audit log. |
| 9:00 | Abdul Hadi | **admin** → Config → untick **R06** with a reason → re-analyze the phishing page | Result records config v2 and R06 disabled. |
| 11:00 | Abdul Hadi | Admin → Audit log → **Verify hash chain**; restart the server; verify again | Chain intact; data survives a restart. |
| 12:30 | Anas | Results slide (report §6): holdout P 0.964 / R 0.904 / FPR 3.4% | Fresh unseen pages, frozen model. Mention limitations (no URL leans phishing; static analysis only). |
| 13:30 | all | Questions | |

## If something goes wrong

| Problem | Do this |
|---|---|
| Server won't start / port busy | `uvicorn app.main:app --port 8001` |
| Login says "too many attempts" | Wait 60 s (rate limit), or restart the server, which clears it. |
| Forgot a demo password | Admin → Users → add a new user with the same role, then sign in and set a password. |
| Model failed to load (Dashboard says "Rules only") | Rules-only mode still works: carry on and explain the fallback. Then check `models/` and `PHISHLENS_MODEL_SHA256`. |
| Laptop or projector fails | Play `phishlens_demo.mp4` and narrate over it, with the PDF report open for results. |
| A benign page scores phishing | Check the source URL was entered. Without it the model leans phishing (a documented limitation, so say so). |

## Viva prep: everyone should be able to answer

- Why are pages never rendered or fetched? (Threat model T1/T5: running attacker code, SSRF, beaconing.)
- How does the audit chain detect tampering, and why is the key outside `data/`?
- Why Argon2id, and why store only sha256 of the session token?
- What do the model's explanation bars mean (path decomposition), and why are they exact for a random forest?
- Why drop the page-size features? (Dataset shortcut: benign pages are big, phishing pages small.)
- Where is RBAC enforced, and why doesn't hiding a button count?
