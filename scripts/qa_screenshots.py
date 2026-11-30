"""Regenerate the QA walkthrough screenshots in reports/qa/SCREENSHOTS/ from the current UI.

Starts its own server on a throwaway database (nothing in data/ is touched), signs in as each role
and captures one PNG per step. Step numbers match the QA reports (FINAL_VERIFICATION.md etc.).

Usage:  python scripts/qa_screenshots.py          (needs: playwright + `playwright install chromium`)
"""
from __future__ import annotations

import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import csv
from pathlib import Path

from playwright.sync_api import Page, sync_playwright

ROOT = Path(__file__).resolve().parent.parent
FIX = ROOT / "fixtures" / "tests"
OUT = ROOT / "reports" / "qa" / "SCREENSHOTS"
URLS = {r["filename"]: r["source_url"] for r in csv.DictReader((FIX / "labels.csv").open(encoding="utf-8"))}


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _start_server(passwords: dict[str, str]) -> tuple[subprocess.Popen, str]:
    tmp = tempfile.mkdtemp(prefix="phishlens-qa-")
    env = {**os.environ, "PHISHLENS_DB": f"{tmp}/qa.db", "PHISHLENS_SAMPLE_DIR": f"{tmp}/samples",
           "PHISHLENS_SECRET_DIR": f"{tmp}/secrets"}
    seed = ("import sys; sys.path.insert(0, '.');"
            "from scripts.create_user import create; from app.db import init_db; init_db();"
            + "".join(f"create({u!r}, {p!r}, {u!r});" for u, p in passwords.items()))
    subprocess.run([sys.executable, "-c", seed], cwd=ROOT, env=env, check=True, capture_output=True)
    port = _free_port()
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app", "--port", str(port)], cwd=ROOT, env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(80):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                break
        except OSError:
            time.sleep(0.25)
    return proc, f"http://127.0.0.1:{port}"


def shot(page: Page, name: str) -> None:
    page.wait_for_timeout(400)
    page.screenshot(path=str(OUT / f"{name}.png"), full_page=False)
    print("saved", name)


def login(page: Page, base: str, user: str, pw: str) -> None:
    page.goto(base + "/")
    page.wait_for_selector("#username")
    page.fill("#username", user)
    page.fill("#password", pw)
    page.click("button[type=submit]")
    page.wait_for_selector("#who-name")


def main() -> None:
    passwords = {r: secrets.token_urlsafe(12) + "-Aa1" for r in ("admin", "analyst", "viewer")}
    proc, base = _start_server(passwords)
    OUT.mkdir(parents=True, exist_ok=True)
    for old in OUT.glob("*.png"):
        old.unlink()
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch()
            page = browser.new_page(viewport={"width": 1280, "height": 800})

            page.goto(base + "/")
            page.wait_for_selector("#username")
            shot(page, "step_2")                                         # sign-in view

            login(page, base, "analyst", passwords["analyst"])
            page.wait_for_selector(".stats")
            shot(page, "step_8")                                         # dashboard

            page.goto(base + "/#/analyze")
            page.wait_for_selector("#file")
            page.set_input_files("#file", str(FIX / "phish_brand_clone.html"))
            page.fill("#source_url", URLS["phish_brand_clone.html"])
            shot(page, "step_11")                                        # upload form filled in
            page.click("button[type=submit]")
            page.wait_for_selector(".verdict")
            shot(page, "step_13")                                        # explanation panel

            for name in ("benign_article.html", "phish_ip_host.html", "benign_bank_portal.html"):
                page.goto(base + "/#/analyze")
                page.set_input_files("#file", str(FIX / name))
                page.fill("#source_url", URLS[name])
                page.click("button[type=submit]")
                page.wait_for_selector(".verdict")
            page.goto(base + "/#/history")
            page.wait_for_selector("tbody tr")
            shot(page, "step_15")                                        # history with filters

            page.goto(base + "/#/dataset")
            page.wait_for_selector("form")
            shot(page, "step_17")                                        # dataset import

            page.click("#logout")                                        # step 19: sign-out lands on the
            page.wait_for_selector("#username")                          # sign-in view, same as step_2.png

            login(page, base, "admin", passwords["admin"])
            page.goto(base + "/#/admin/config")
            page.wait_for_selector("input, select")
            shot(page, "step_23")                                        # admin config
            page.goto(base + "/#/admin/users")
            page.wait_for_selector("td")
            shot(page, "step_25")                                        # admin users
            page.goto(base + "/#/admin/model")
            page.wait_for_selector("td, dl, table")
            shot(page, "step_25_model")                                  # admin model
            page.goto(base + "/#/admin/audit")
            page.wait_for_selector("button:has-text('Verify hash chain')")
            page.click("button:has-text('Verify hash chain')")
            page.wait_for_selector("text=Chain intact")
            shot(page, "step_27")                                        # audit log + chain check

            page.click("#logout")
            page.wait_for_selector("#username")
            login(page, base, "viewer", passwords["viewer"])
            page.wait_for_selector(".stats")
            shot(page, "step_30")                                        # viewer signed in
            page.goto(base + "/#/history")
            page.wait_for_selector("tbody tr")
            shot(page, "step_32")                                        # viewer's restricted history
            page.goto(base + "/#/admin/users")
            page.wait_for_timeout(800)
            shot(page, "step_32_forbidden")                              # viewer blocked from admin
            browser.close()
    finally:
        proc.terminate()
        proc.wait(timeout=10)


if __name__ == "__main__":
    main()
