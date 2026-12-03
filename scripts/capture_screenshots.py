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

        # Wait for the authenticated Dashboard shell to render
        menu_btn = page.locator("button.hamburger-btn[aria-label='Menu']")
        menu_btn.wait_for(state="visible", timeout=10000)
        page.wait_for_load_state("networkidle")
        page.wait_for_timeout(500)

        # Screenshot 1: Dashboard landing screen
        page.screenshot(path=os.path.join(OUT_DIR, "ufw-web-1.png"), full_page=True)

        # Navigate to Rules screen via hamburger menu
        menu_btn.click()
        rules_btn = page.locator(".menu-dropdown button", has_text="Rules")
        rules_btn.wait_for(state="visible", timeout=5000)
        rules_btn.click()

        # Wait until Rules view is actually active and loaded
        page.locator(".current-view-pill", has_text="Rules").wait_for(state="visible", timeout=5000)
        page.wait_for_load_state("networkidle")
        page.wait_for_timeout(500)
        page.screenshot(path=os.path.join(OUT_DIR, "ufw-web-2.png"), full_page=True)

        browser.close()
        print(f"Saved screenshots to {OUT_DIR}/ufw-web-1.png and {OUT_DIR}/ufw-web-2.png")


if __name__ == "__main__":
    main()
