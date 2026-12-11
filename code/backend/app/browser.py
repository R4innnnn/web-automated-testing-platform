import os


def launch_browser(playwright):
    channel = os.environ.get("WEBTEST_BROWSER_CHANNEL")
    return playwright.chromium.launch(headless=True, channel=channel or None)
