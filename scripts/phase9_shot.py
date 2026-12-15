"""Optional live captures for phase9_recovery_e2e.ts. Requires Python Playwright and Chrome."""
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

url, phase, target = sys.argv[1:]
with sync_playwright() as playwright:
    browser = playwright.chromium.launch(channel="chrome", headless=True, timeout=90000)
    try:
        page = browser.new_page(viewport={"width": 1360, "height": 960}, locale="zh-CN")
        page.set_default_timeout(60000)
        page.goto(url)
        page.locator("body.is-live #acctMode:is(.legacy,.registered,.hybrid,.pq)").wait_for()
        page.locator('[data-tab="recovery"]').click()
        panel = page.locator(f'[data-recovery-phase="{phase}"]')
        panel.wait_for()
        panel.locator("time" if phase == "queued" else ".active-key").wait_for()
        temp = Path(target).with_suffix(".tmp.png")
        page.screenshot(path=temp, full_page=True)
        temp.replace(target)
    finally:
        browser.close()
