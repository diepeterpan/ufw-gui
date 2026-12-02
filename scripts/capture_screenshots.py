#!/usr/bin/env python3
"""Capture updated UI screenshots into docs/screenshots/ using Playwright."""

import os
from playwright.sync_api import sync_playwright

URL = os.getenv("UFW_GUI_URL", "https://localhost:8080")
USERNAME = os.getenv("UFW_USER", "admin")
PASSWORD = os.getenv("UFW_PASS", "admin")
OUT_DIR = os.getenv("OUT_DIR", "docs/screenshots")


def main() -> None:
    os.makedirs(OUT_DIR, exist_ok=True)
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        context = browser.new_context(
            ignore_https_errors=True,
            viewport={"width": 1440, "height": 900},
        )
        page = context.new_page()
        page.goto(URL, wait_until="networkidle")

        # Handle login form if present
        if page.locator("input[type='password']").count() > 0:
            user_input = page.locator("input[type='text'], input:not([type='password'])").first
            pass_input = page.locator("input[type='password']").first
            user_input.fill(USERNAME)
            pass_input.fill(PASSWORD)
            page.locator(".auth-card button, button[type='submit']").first.click()
            page.wait_for_load_state("networkidle")

        # Screenshot 1: Dashboard landing screen
        page.wait_for_timeout(1000)
        page.screenshot(path=os.path.join(OUT_DIR, "ufw-web-1.png"), full_page=True)

        # Navigate to Rules screen via hamburger menu
        menu_btn = page.locator("button.hamburger-btn")
        if menu_btn.count() > 0:
            menu_btn.first.click()
            page.wait_for_timeout(200)
        rules_btn = page.locator(".menu-dropdown button, nav.view-nav button", has_text="Rules")
        if rules_btn.count() > 0:
            rules_btn.first.click()
            page.wait_for_timeout(1000)
        page.screenshot(path=os.path.join(OUT_DIR, "ufw-web-2.png"), full_page=True)

        browser.close()
        print(f"Saved screenshots to {OUT_DIR}/ufw-web-1.png and {OUT_DIR}/ufw-web-2.png")


if __name__ == "__main__":
    main()
