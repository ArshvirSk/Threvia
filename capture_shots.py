# Capture THREVIA dashboard screenshots (React frontend + Flask API).
# Element-based captures, robust against scroll containers.
from playwright.sync_api import sync_playwright
import os

BASE = "http://localhost:5173"
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "images")
os.makedirs(OUT, exist_ok=True)

CHROME = r"C:\Program Files\Google\Chrome\Application\chrome.exe"

def shot(page, path, full=False, clip=None):
    page.wait_for_timeout(2500)
    page.screenshot(path=os.path.join(OUT, path), full_page=full, clip=clip)
    print("captured", path)

with sync_playwright() as p:
    browser = p.chromium.launch(executable_path=CHROME, headless=True)
    ctx = browser.new_context(viewport={"width": 1440, "height": 900},
                              device_scale_factor=2)
    page = ctx.new_page()
    page.goto(BASE, wait_until="networkidle", timeout=30000)
    page.wait_for_selector(".page, .loading-screen", timeout=20000)
    page.wait_for_timeout(4000)  # charts render

    # 1) Overview (metrics + charts)
    shot(page, "ui_overview.png")

    # 2) Alerts feed page
    page.click('a[href*="/alerts"]')
    page.wait_for_timeout(3000)
    shot(page, "ui_alerts.png")

    # 3) Investigate page (IP lookup with bloom details)
    page.click('a[href*="/investigate"]')
    page.wait_for_timeout(2000)
    ip_input = page.locator("input").first
    ip_input.fill("172.16.0.1")
    btn = page.locator("button", has_text="Investigate")
    if btn.count():
        btn.first.click()
    page.wait_for_timeout(3000)
    shot(page, "ui_investigate.png", full=True)

    # 4) Network page (graph)
    page.click('a[href*="/network"]')
    page.wait_for_timeout(6000)  # force-graph settle
    shot(page, "ui_network.png")

    # 5) Model page
    page.click('a[href*="/model"]')
    page.wait_for_timeout(3000)
    shot(page, "ui_model.png")

    browser.close()
print("all screenshots done")
