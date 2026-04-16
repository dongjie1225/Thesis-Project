"""
Juice Shop Automated Security Scanning Script (Baseline)
=======================================================
Automates Juice Shop user flow with Selenium, then runs ZAP Spider + Active Scan.
Outputs baseline HTML report and JSON metrics in the same style as DVWA script.
"""

import argparse
import json
import os
import shutil
import tempfile
import time
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

from selenium import webdriver
from selenium.common.exceptions import TimeoutException
from selenium.webdriver.common.by import By
from selenium.webdriver.support import expected_conditions as EC
from selenium.webdriver.support.ui import WebDriverWait
from zapv2 import ZAPv2


# ==================== Configuration ====================
# Keep style consistent with legacy DVWA script: hard-coded config at top.
# Modify these values directly before running.
YOUR_COMPUTER_IP = "127.0.0.1"
YOUR_API_KEY = "c1qiddh2u7jv8omqepdoqo8m47"
ZAP_PROXY_ADDRESS = "127.0.0.1"
ZAP_PROXY_PORT = 8080

# Juice Shop target site (default Docker mapping: localhost:3000)
JUICE_SHOP_URL = f"http://{YOUR_COMPUTER_IP}:3000"
TARGET_CONTEXT_NAME = "JUICE_SHOP_CONTEXT"

# IMPORTANT:
# - If ZAP runs in Docker, it cannot reach host app via 127.0.0.1 from inside container.
# - Use host.docker.internal for ZAP scan target.
# - For proxied Selenium traffic, browser should also use the same reachable host alias.
USE_DOCKERIZED_ZAP = False
JUICE_SHOP_ZAP_URL = "http://host.docker.internal:3000" if USE_DOCKERIZED_ZAP else JUICE_SHOP_URL
# When browser traffic is proxied through a Dockerized ZAP, host loopback URLs
# (127.0.0.1/localhost) are not reachable from inside ZAP container.
# Use host.docker.internal for browser navigation too.
JUICE_SHOP_BROWSER_URL = JUICE_SHOP_ZAP_URL if USE_DOCKERIZED_ZAP else JUICE_SHOP_URL
TARGET_SITE_ALIASES = [
    "127.0.0.1:3000",
    "localhost:3000",
    "host.docker.internal:3000",
]
# DOM XSS rule (40026) can trigger browser-heavy checks and may destabilize
# low-memory Dockerized ZAP instances. Keep it disabled by default here.
DISABLE_DOM_XSS_ACTIVE_RULE = True

# Test account (create one in Juice Shop if needed).
JUICE_USER_EMAIL = "demo+scanner@juice.local"
JUICE_USER_PASSWORD = "Scanner123!"

WORKSPACE_ROOT = Path(__file__).resolve().parents[2]
REPORT_DIR = str((WORKSPACE_ROOT / "ZAP_Files").resolve())
REPORT_TEMPLATE = "traditional-html"
SCAN_PHASE = "after_fix"  # before_fix / after_fix
COMPARISON_KEY = "default"
REPORT_TITLE = f"Juice Shop Security Scan Report ({SCAN_PHASE})"
METRICS_FILENAME = os.path.join(REPORT_DIR, f"juice_shop_metrics_{SCAN_PHASE}.json")

WAIT_TIMEOUT = 20
SHORT_WAIT = 1.5

# Scan tuning:
# - baseline: stable defaults
# - aggressive: deeper checks and lower thresholds to surface more findings
SCAN_PROFILE = "aggressive"
AJAX_SPIDER_TIMEOUT_SEC = 420 if SCAN_PROFILE == "aggressive" else 240
ACTIVE_SCAN_TIMEOUT_SEC = 4800 if SCAN_PROFILE == "aggressive" else 3600
PASSIVE_SCAN_WAIT_TIMEOUT_SEC = 240


def log(message, level="INFO"):
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{stamp}] [{level}] {message}")


def create_zap_client():
    return ZAPv2(
        apikey=YOUR_API_KEY,
        proxies={
            "http": f"http://{ZAP_PROXY_ADDRESS}:{ZAP_PROXY_PORT}",
            "https": f"http://{ZAP_PROXY_ADDRESS}:{ZAP_PROXY_PORT}",
        },
    )


def check_zap_connection(zap):
    try:
        _ = zap.core.version
        return True
    except Exception as e:
        log(f"ZAP connection check failed: {e}", "WARNING")
        return False


def wait_for_zap_reconnect(timeout_sec=120, interval_sec=5):
    """
    Wait for ZAP API to become reachable again (e.g., container auto-restart).
    """
    start = time.time()
    while time.time() - start < timeout_sec:
        try:
            z = create_zap_client()
            _ = z.core.version
            log("ZAP reconnected successfully.", "SUCCESS")
            return z
        except Exception:
            log("Waiting for ZAP to reconnect...", "WARNING")
            time.sleep(interval_sec)
    return None


def click_if_present(driver, by, selector, timeout=4):
    try:
        elem = WebDriverWait(driver, timeout).until(
            EC.element_to_be_clickable((by, selector))
        )
        elem.click()
        return True
    except Exception:
        return False


def click_any(driver, candidates, timeout=5):
    """
    Try a list of locator candidates and click the first match.
    candidates item format: (By.<TYPE>, "selector")
    """
    for by, selector in candidates:
        if click_if_present(driver, by, selector, timeout=timeout):
            return True
    return False


def fill_if_present(driver, by, selector, value, timeout=8):
    try:
        elem = WebDriverWait(driver, timeout).until(
            EC.visibility_of_element_located((by, selector))
        )
        elem.clear()
        elem.send_keys(value)
        return True
    except Exception:
        return False


def setup_driver():
    proxy = f"{ZAP_PROXY_ADDRESS}:{ZAP_PROXY_PORT}"
    options = webdriver.ChromeOptions()
    options.add_argument(f"--proxy-server=http://{proxy}")
    # Critical for localhost targets: force Chrome to proxy loopback traffic too.
    # Otherwise requests to 127.0.0.1/localhost bypass ZAP and coverage becomes 0.
    options.add_argument("--proxy-bypass-list=<-loopback>")
    options.add_argument("--ignore-certificate-errors")
    options.add_argument("--disable-background-networking")
    options.add_argument("--disable-sync")
    options.add_argument("--disable-default-apps")
    options.add_argument("--no-first-run")
    options.add_argument("--disable-extensions")
    driver = webdriver.Chrome(options=options)
    driver.implicitly_wait(4)
    driver.set_page_load_timeout(15)
    return driver


def dismiss_popups(driver):
    # Cookie banner
    click_if_present(driver, By.CSS_SELECTOR, "button[aria-label='Close Welcome Banner']")
    click_if_present(driver, By.CSS_SELECTOR, "a[aria-label='dismiss cookie message']")
    click_if_present(driver, By.CSS_SELECTOR, "button[aria-label='Close cookie message']")
    # Intro/tutorial overlays (best effort)
    for selector in [
        "button[aria-label='Close Welcome Banner']",
        "button[aria-label='Close dialog']",
        "button.mat-focus-indicator.close-dialog",
    ]:
        click_if_present(driver, By.CSS_SELECTOR, selector, timeout=2)


def safe_get(driver, url):
    """
    Navigate with timeout handling to avoid getting stuck on SPA routes.
    """
    try:
        driver.get(url)
        return True
    except TimeoutException:
        log(f"Page load timeout, continuing: {url}", "WARNING")
        try:
            driver.execute_script("window.stop();")
        except Exception:
            pass
        return False
    except Exception as e:
        log(f"Navigation failed: {url} ({e})", "WARNING")
        return False


def register_or_login(driver):
    log("Starting Juice Shop authentication flow...")
    driver.get(f"{JUICE_SHOP_BROWSER_URL}/#/login")
    dismiss_popups(driver)

    # Some versions route with /#/login, some with /#/register links.
    if not fill_if_present(driver, By.ID, "email", JUICE_USER_EMAIL):
        fill_if_present(driver, By.CSS_SELECTOR, "input[type='email']", JUICE_USER_EMAIL)
    if not fill_if_present(driver, By.ID, "password", JUICE_USER_PASSWORD):
        fill_if_present(driver, By.CSS_SELECTOR, "input[type='password']", JUICE_USER_PASSWORD)

    logged_in = click_if_present(driver, By.ID, "loginButton", timeout=6)
    if not logged_in:
        logged_in = click_if_present(
            driver, By.CSS_SELECTOR, "button[type='submit']", timeout=6
        )
    time.sleep(SHORT_WAIT)

    # If login fails because account does not exist, register then login again.
    if "/#/login" in driver.current_url:
        log("Login did not redirect, attempting account registration...", "WARNING")
        driver.get(f"{JUICE_SHOP_BROWSER_URL}/#/register")
        dismiss_popups(driver)
        fill_if_present(driver, By.ID, "emailControl", JUICE_USER_EMAIL)
        fill_if_present(driver, By.ID, "passwordControl", JUICE_USER_PASSWORD)
        fill_if_present(driver, By.ID, "repeatPasswordControl", JUICE_USER_PASSWORD)

        # Security question selection can vary; default to first option.
        click_if_present(driver, By.CSS_SELECTOR, "mat-select[name='securityQuestion']")
        click_if_present(driver, By.CSS_SELECTOR, "mat-option")
        fill_if_present(driver, By.ID, "securityAnswerControl", "scanner")
        click_if_present(driver, By.ID, "registerButton", timeout=6)
        time.sleep(SHORT_WAIT)

        driver.get(f"{JUICE_SHOP_BROWSER_URL}/#/login")
        dismiss_popups(driver)
        fill_if_present(driver, By.ID, "email", JUICE_USER_EMAIL)
        fill_if_present(driver, By.ID, "password", JUICE_USER_PASSWORD)
        click_if_present(driver, By.ID, "loginButton", timeout=6)
        time.sleep(SHORT_WAIT)

    if "/#/login" in driver.current_url:
        raise RuntimeError("Unable to login/register on Juice Shop with configured creds.")

    log("Authentication completed.", "SUCCESS")


def explore_additional_routes(driver):
    """
    Visit key Juice Shop routes explicitly to increase crawl coverage.
    """
    log("Exploring additional Juice Shop routes for better URL coverage...")
    routes = [
        "#/",
        "#/search",
        "#/search?q=apple",
        "#/search?q=juice",
        "#/search?q=discount",
        "#/search?q=../../etc/passwd",
        "#/search?q=' OR 1=1--",
        "#/search?q=<script>alert(1)</script>",
        "#/contact",
        "#/photo-wall",
        "#/complain",
        "#/about",
        "#/score-board",
        "#/accounting",
        "#/recycle",
        "#/chatbot",
        "#/wallet",
        "#/address",
        "#/payment",
        "#/delivery-method",
        "#/order-summary",
        "#/privacy-security",
        "#/data-export",
        "#/administration",
        "#/saved-address",
        "#/saved-payment-methods",
        "#/deluxe-membership",
        "#/two-factor-authentication",
    ]

    total_routes = len(routes)
    for index, route in enumerate(routes, start=1):
        try:
            log(f"[Route {index}/{total_routes}] Visiting {route}")
            safe_get(driver, f"{JUICE_SHOP_BROWSER_URL}/{route}")
            dismiss_popups(driver)
            time.sleep(0.8)
        except Exception:
            continue

    # Interact with search box to generate additional requests.
    terms = [
        "banana",
        "coffee",
        "gift card",
        "deluxe",
        "xss",
        "sql",
        "../../etc/passwd",
        "' OR 1=1--",
        "<img src=x onerror=alert(1)>",
    ]
    for index, term in enumerate(terms, start=1):
        try:
            log(f"[Search {index}/{len(terms)}] Query: {term}")
            safe_get(driver, f"{JUICE_SHOP_BROWSER_URL}/#/search")
            dismiss_popups(driver)
            search_box = WebDriverWait(driver, 5).until(
                EC.visibility_of_element_located((By.CSS_SELECTOR, "input#searchQuery"))
            )
            search_box.clear()
            search_box.send_keys(term)
            time.sleep(0.8)
        except Exception:
            continue

    # Hit selected REST/API endpoints directly to improve API node discovery.
    api_paths = [
        "/api/Challenges",
        "/api/Products",
        "/api/Users",
        "/api/Feedbacks",
        "/api/BasketItems",
        "/rest/products/search?q=apple",
        "/rest/products/search?q=../../etc/passwd",
        "/rest/products/search?q=' OR 1=1--",
        "/rest/user/whoami",
        "/rest/basket/1",
        "/rest/track-order/1",
    ]
    for path in api_paths:
        safe_get(driver, f"{JUICE_SHOP_BROWSER_URL}{path}")
        time.sleep(0.4)


def browse_add_to_cart_checkout(driver):
    log("Running user flow: browse -> add to cart -> checkout...")
    driver.get(f"{JUICE_SHOP_BROWSER_URL}/#/search")
    dismiss_popups(driver)
    time.sleep(1)

    # Open products page
    driver.get(f"{JUICE_SHOP_BROWSER_URL}/#/search?q=")
    WebDriverWait(driver, WAIT_TIMEOUT).until(
        EC.presence_of_element_located((By.CSS_SELECTOR, "mat-card"))
    )

    add_buttons = driver.find_elements(By.CSS_SELECTOR, "button[aria-label='Add to Basket']")
    if not add_buttons:
        add_buttons = driver.find_elements(
            By.XPATH, "//button[contains(., 'Add to Basket')]"
        )
    if not add_buttons:
        raise RuntimeError("No 'Add to Basket' buttons found on products page.")

    # Add first two items for better URL/session coverage.
    add_buttons[0].click()
    time.sleep(0.5)
    if len(add_buttons) > 1:
        add_buttons[1].click()
    if len(add_buttons) > 2:
        add_buttons[2].click()
    time.sleep(1)

    # Open a few product details pages for richer in-scope URLs.
    for _ in range(2):
        if click_any(
            driver,
            [
                (By.CSS_SELECTOR, "mat-card a[aria-label='Show product details']"),
                (By.CSS_SELECTOR, "button[aria-label='Show product details']"),
                (By.XPATH, "//button[contains(., 'Details')]"),
            ],
            timeout=3,
        ):
            time.sleep(1)
            click_any(
                driver,
                [
                    (By.CSS_SELECTOR, "button[aria-label='Close Dialog']"),
                    (By.CSS_SELECTOR, "button[mat-dialog-close]"),
                ],
                timeout=2,
            )
        else:
            break

    # Open basket
    if not click_if_present(driver, By.CSS_SELECTOR, "button[aria-label='Show the shopping cart']"):
        driver.get(f"{JUICE_SHOP_BROWSER_URL}/#/basket")
    WebDriverWait(driver, WAIT_TIMEOUT).until(
        EC.presence_of_element_located((By.CSS_SELECTOR, "app-basket"))
    )

    # Start checkout
    click_any(
        driver,
        [
            (By.ID, "checkoutButton"),
            (By.CSS_SELECTOR, "button[aria-label='Proceed to checkout']"),
            (By.XPATH, "//button[contains(., 'Checkout') or contains(., 'Check Out')]"),
        ],
        timeout=6,
    )
    time.sleep(SHORT_WAIT)

    # Address step: create address if none exists.
    if "/#/address" in driver.current_url or "/#/address/create" in driver.current_url:
        if "/#/address/create" not in driver.current_url:
            click_any(
                driver,
                [
                    (By.CSS_SELECTOR, "button[aria-label='Add a new address']"),
                    (By.CSS_SELECTOR, "button[aria-label='Add New Address']"),
                    (By.XPATH, "//button[contains(., 'Add new address') or contains(., 'Add New Address')]"),
                ],
                timeout=4,
            )
            time.sleep(0.8)

        if "/#/address/create" in driver.current_url:
            fill_if_present(driver, By.CSS_SELECTOR, "input[placeholder='Please provide a country.']", "UK")
            fill_if_present(driver, By.CSS_SELECTOR, "input[placeholder='Please provide a name.']", "Scanner User")
            fill_if_present(driver, By.CSS_SELECTOR, "input[placeholder='Please provide a mobile number.']", "07123456789")
            fill_if_present(driver, By.CSS_SELECTOR, "input[placeholder='Please provide a ZIP code.']", "SW1A1AA")
            fill_if_present(driver, By.CSS_SELECTOR, "textarea[placeholder='Please provide an address.']", "10 Downing Street")
            fill_if_present(driver, By.CSS_SELECTOR, "input[placeholder='Please provide a city.']", "London")
            fill_if_present(driver, By.CSS_SELECTOR, "input[placeholder='Please provide a state.']", "London")
            click_any(
                driver,
                [
                    (By.ID, "submitButton"),
                    (By.XPATH, "//button[contains(., 'Submit')]"),
                ],
                timeout=5,
            )
            time.sleep(1)

        if "/#/address/create" in driver.current_url:
            # Go back to address list if still on create page.
            driver.get(f"{JUICE_SHOP_BROWSER_URL}/#/address")
            time.sleep(1)

        # Select first available address card and continue
        click_any(
            driver,
            [
                (By.CSS_SELECTOR, "mat-row"),
                (By.CSS_SELECTOR, ".mat-row"),
                (By.CSS_SELECTOR, "mat-card"),
            ],
            timeout=4,
        )
        click_any(
            driver,
            [
                (By.CSS_SELECTOR, "button[aria-label='Proceed to delivery method selection']"),
                (By.CSS_SELECTOR, "button[aria-label='Proceed to payment selection']"),
                (By.XPATH, "//button[contains(., 'Proceed')]"),
                (By.XPATH, "//button[contains(., 'Continue')]"),
            ],
            timeout=6,
        )
        time.sleep(1)

    # Delivery step
    if "/#/delivery-method" in driver.current_url:
        click_any(
            driver,
            [
                (By.CSS_SELECTOR, "mat-row"),
                (By.CSS_SELECTOR, ".mat-row"),
                (By.CSS_SELECTOR, "mat-card"),
            ],
            timeout=4,
        )
        click_any(
            driver,
            [
                (By.CSS_SELECTOR, "button[aria-label='Proceed to payment selection']"),
                (By.XPATH, "//button[contains(., 'Proceed')]"),
            ],
            timeout=6,
        )
        time.sleep(1)

    # Payment step: create card if needed.
    if "/#/payment" in driver.current_url:
        if click_any(
            driver,
            [
                (By.CSS_SELECTOR, "button[aria-label='Add a credit or debit card']"),
                (By.XPATH, "//button[contains(., 'Add a credit or debit card')]"),
            ],
            timeout=4,
        ):
            fill_if_present(driver, By.CSS_SELECTOR, "input[placeholder='Please provide a name on the card.']", "SCANNER USER")
            fill_if_present(driver, By.CSS_SELECTOR, "input[placeholder='Please provide a card number.']", "4111111111111111")
            fill_if_present(driver, By.CSS_SELECTOR, "input[placeholder='Please provide an expiry month.']", "12")
            fill_if_present(driver, By.CSS_SELECTOR, "input[placeholder='Please provide an expiry year.']", "2099")
            click_any(
                driver,
                [
                    (By.ID, "submitButton"),
                    (By.XPATH, "//button[contains(., 'Submit')]"),
                ],
                timeout=5,
            )
            time.sleep(1)

        click_any(
            driver,
            [
                (By.CSS_SELECTOR, "mat-row"),
                (By.CSS_SELECTOR, ".mat-row"),
                (By.CSS_SELECTOR, "mat-card"),
            ],
            timeout=4,
        )
        click_any(
            driver,
            [
                (By.CSS_SELECTOR, "button[aria-label='Proceed to review']"),
                (By.XPATH, "//button[contains(., 'Proceed to review') or contains(., 'Review')]"),
            ],
            timeout=6,
        )
        time.sleep(1)

    # Place order at review page.
    if "/#/order-summary" in driver.current_url:
        click_if_present(driver, By.ID, "checkoutButton", timeout=8)
        time.sleep(2)

    log(f"Checkout flow finished at: {driver.current_url}", "SUCCESS")


def setup_zap_context(zap, context_name, target_urls):
    try:
        existing_contexts = zap.context.context_list
    except TypeError:
        existing_contexts = zap.context.context_list()

    if context_name in list(existing_contexts):
        try:
            zap.context.remove_context(context_name)
            time.sleep(1)
        except Exception:
            pass

    context_id = zap.context.new_context(context_name)
    for target_url in target_urls:
        include_pattern = f"{target_url}.*"
        try:
            zap.context.include_in_context(context_name, include_pattern)
        except Exception:
            pass
    # Keep report/scan scope clean, same idea as DVWA script.
    exclude_patterns = [
        ".*googleapis\\.com.*",
        ".*google\\.com.*",
        ".*gstatic\\.com.*",
        ".*googleusercontent\\.com.*",
        ".*doubleclick\\.net.*",
        ".*googlesyndication\\.com.*",
        ".*google-analytics\\.com.*",
    ]
    for pattern in exclude_patterns:
        try:
            zap.context.exclude_from_context(context_name, pattern)
        except Exception:
            pass
    return context_id


def run_spider(zap, context_id, target_url):
    start = time.time()
    try:
        scan_id = zap.spider.scan(contextid=context_id, maxchildren=0, recurse=True, subtreeonly=False)
    except Exception:
        scan_id = zap.spider.scan(url=target_url, maxchildren=0, recurse=True, subtreeonly=False)

    while int(zap.spider.status(scan_id)) < 100:
        log(f"Spider progress: {zap.spider.status(scan_id)}%")
        time.sleep(2)

    return round(time.time() - start, 2), len(zap.spider.results(scan_id))


def run_ajax_spider(zap, target_url, timeout_sec=240):
    start = time.time()
    try:
        zap.ajaxSpider.scan(target_url)
    except Exception as e:
        log(f"Ajax Spider start failed: {e}", "WARNING")
        return 0.0

    while True:
        elapsed = time.time() - start
        if elapsed > timeout_sec:
            log("Ajax Spider timeout reached; continuing.", "WARNING")
            break
        try:
            status = zap.ajaxSpider.status
        except Exception:
            break
        if str(status).lower() == "stopped":
            break
        log(f"Ajax Spider status: {status}")
        time.sleep(2)
    return round(time.time() - start, 2)


def wait_for_passive_scan(zap, timeout_sec=120):
    start = time.time()
    while time.time() - start < timeout_sec:
        try:
            records = int(zap.pscan.records_to_scan)
        except Exception:
            records = 0
        log(f"Passive scan remaining records: {records}")
        if records <= 0:
            return round(time.time() - start, 2)
        time.sleep(2)
    log("Passive scan wait timeout reached; continuing.", "WARNING")
    return round(time.time() - start, 2)


def tune_active_scan_policy(zap):
    if SCAN_PROFILE != "aggressive":
        log("Using baseline active scan policy.")
        return

    log("Applying aggressive active scan tuning...")
    try:
        zap.ascan.set_option_attack_strength("HIGH")
    except Exception:
        pass
    try:
        zap.ascan.set_option_alert_threshold("LOW")
    except Exception:
        pass
    # Use all scan policies to maximize findings.
    for policy in ["Default Policy", "API-Min", "DOM XSS", "Port Scan"]:
        try:
            zap.ascan.enable_all_scanners(scanpolicyname=policy)
        except Exception:
            continue


def run_active_scan(zap, context_id, target_url, timeout_sec=3600):
    start = time.time()
    try:
        if DISABLE_DOM_XSS_ACTIVE_RULE:
            try:
                zap.ascan.disable_scanners(ids="40026")
                log("Disabled active scanner 40026 (DOM XSS) for stability.", "INFO")
            except Exception as e:
                log(f"Failed to disable DOM XSS scanner: {e}", "WARNING")

        tune_active_scan_policy(zap)
        scan_id = zap.ascan.scan(contextid=context_id)
    except Exception:
        scan_id = zap.ascan.scan(url=target_url)

    while True:
        elapsed = time.time() - start
        if elapsed > timeout_sec:
            log("Active scan timed out, continuing...", "WARNING")
            break
        try:
            progress = int(zap.ascan.status(scan_id))
        except Exception:
            progress = 100

        log(f"Active scan progress: {progress}%")
        if progress >= 100:
            break
        time.sleep(10)

    return round(time.time() - start, 2)


def collect_kpis(zap, target_site_aliases):
    all_urls = zap.core.urls()
    target_urls = [
        u for u in all_urls
        if any(alias in u for alias in target_site_aliases) and "google" not in u.lower()
    ]

    all_alerts = zap.core.alerts()
    google_domains = [
        "googleapis.com",
        "google.com",
        "gstatic.com",
        "googleusercontent.com",
        "doubleclick.net",
        "googlesyndication.com",
        "google-analytics.com",
    ]
    target_alerts = []
    for alert in all_alerts:
        alert_url = alert.get("url", "")
        if any(alias in alert_url for alias in target_site_aliases) and not any(domain in alert_url for domain in google_domains):
            target_alerts.append(alert)

    alerts_by_risk = {"High": 0, "Medium": 0, "Low": 0, "Informational": 0}
    for alert in target_alerts:
        risk = alert.get("risk", "Informational")
        if risk in alerts_by_risk:
            alerts_by_risk[risk] += 1

    return {
        "url_coverage": len(target_urls),
        "total_urls_all": len(all_urls),
        "total_alerts": len(target_alerts),
        "total_alerts_all": len(all_alerts),
        "alerts_by_risk": alerts_by_risk,
    }


def collect_kpis_with_retry(zap, target_site_aliases, retries=3):
    last_error = None
    current_zap = zap
    for attempt in range(1, retries + 1):
        try:
            metrics = collect_kpis(current_zap, target_site_aliases)
            return metrics, current_zap
        except Exception as e:
            last_error = e
            log(f"KPI collection attempt {attempt}/{retries} failed: {e}", "WARNING")
            time.sleep(2)
            try:
                current_zap = create_zap_client()
            except Exception:
                pass
    raise RuntimeError(f"KPI collection failed after {retries} attempts: {last_error}")


def save_json(filepath, data):
    os.makedirs(os.path.dirname(filepath), exist_ok=True)
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=4)


def generate_report(zap, context_id):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"juice_shop_report_{SCAN_PHASE}_{timestamp}.html"
    os.makedirs(REPORT_DIR, exist_ok=True)
    final_path = os.path.join(REPORT_DIR, filename)
    max_retries = 3

    for attempt in range(1, max_retries + 1):
        isolated_dir = None
        try:
            if os.path.exists(final_path):
                try:
                    os.remove(final_path)
                except Exception:
                    pass

            # IMPORTANT:
            # Always export to an isolated temporary directory first, then copy
            # to final_path. This prevents "new filename but old cached content".
            isolated_dir = tempfile.mkdtemp(prefix="juice_report_", dir=REPORT_DIR)
            isolated_report_path = os.path.join(isolated_dir, filename)
            generate_started_at = time.time()

            generated_ref = None
            try:
                generated_ref = zap.reports.generate(
                    title=REPORT_TITLE,
                    template=REPORT_TEMPLATE,
                    reportdir=isolated_dir,
                    reportfilename=filename,
                    contextid=context_id,
                )
            except Exception:
                generated_ref = zap.reports.generate(
                    title=REPORT_TITLE,
                    template=REPORT_TEMPLATE,
                    reportdir=isolated_dir,
                    reportfilename=filename,
                )
            else:
                # Newer ZAP wrappers might return the actual path as well.
                generated_ref = generated_ref or ""
            if generated_ref:
                log(f"ZAP reports.generate returned: {generated_ref}", "INFO")

            log(f"Waiting report file generation (attempt {attempt}/{max_retries})...", "INFO")
            # Align with robust DVWA behavior: allow up to 10 minutes.
            max_wait = 600
            waited = 0
            check_interval = 10
            produced_path = None
            while waited < max_wait:
                if os.path.exists(isolated_report_path) and os.path.getsize(isolated_report_path) > 1000:
                    produced_path = isolated_report_path
                    break

                # Some ZAP versions may ignore reportfilename.
                html_files = [
                    os.path.join(isolated_dir, f)
                    for f in os.listdir(isolated_dir)
                    if f.endswith(".html")
                ]
                # Only accept files created during this generation attempt.
                recent_candidates = [
                    p for p in html_files
                    if os.path.getmtime(p) >= generate_started_at and os.path.getsize(p) > 1000
                ]
                if recent_candidates:
                    produced_path = max(recent_candidates, key=os.path.getmtime)
                    break

                # Some ZAP versions ignore reportDir but still return generated path.
                if generated_ref:
                    ref = str(generated_ref).strip()
                    candidate_paths = []
                    if ref:
                        if os.path.isabs(ref):
                            candidate_paths.append(ref)
                        else:
                            candidate_paths.append(os.path.abspath(ref))
                            candidate_paths.append(os.path.abspath(os.path.join(REPORT_DIR, ref)))
                            candidate_paths.append(os.path.abspath(os.path.join(isolated_dir, ref)))
                    for cand in candidate_paths:
                        if os.path.exists(cand) and os.path.getmtime(cand) >= generate_started_at and os.path.getsize(cand) > 1000:
                            produced_path = cand
                            break
                    if produced_path:
                        break

                time.sleep(check_interval)
                waited += check_interval
                if waited % 60 == 0:
                    log(f"Still waiting report... {waited}s elapsed", "INFO")
                    # Check API health while waiting.
                    try:
                        _ = zap.core.version
                    except Exception:
                        log("ZAP API unreachable during report wait, trying reconnect...", "WARNING")
                        try:
                            zap = create_zap_client()
                            _ = zap.core.version
                            log("Reconnected to ZAP API.", "INFO")
                        except Exception:
                            pass

            if not produced_path:
                raise RuntimeError(
                    f"Report generation timeout in isolated directory: {isolated_dir}"
                )

            shutil.copy2(produced_path, final_path)
            if not os.path.exists(final_path):
                raise RuntimeError("Fresh report copy to final path failed.")
            if os.path.getsize(final_path) <= 1000:
                raise RuntimeError(
                    f"Fresh report file too small: {os.path.getsize(final_path)} bytes"
                )
            return final_path
        except Exception as e:
            log(f"Report generation attempt {attempt}/{max_retries} failed: {e}", "WARNING")
            time.sleep(3)
        finally:
            if isolated_dir and os.path.isdir(isolated_dir):
                try:
                    shutil.rmtree(isolated_dir)
                except Exception:
                    pass

    return None


def main():
    log("=" * 60)
    log("Juice Shop automated baseline scan started")
    log("=" * 60)

    os.makedirs(REPORT_DIR, exist_ok=True)
    driver = None

    metrics = {
        "scan_start_time": datetime.now().isoformat(),
        "target_site": JUICE_SHOP_BROWSER_URL,
        "zap_scan_target": JUICE_SHOP_ZAP_URL,
        "security_level": "baseline",
        "scan_phase": SCAN_PHASE,
        "scan_durations_sec": {},
        "scan_kpis": {},
    }

    try:
        zap = create_zap_client()
        log(f"Connected ZAP version: {zap.core.version}", "SUCCESS")

        zap.core.new_session(name="juice_shop_baseline_scan", overwrite=True)
        time.sleep(2)

        context_id = setup_zap_context(
            zap,
            TARGET_CONTEXT_NAME,
            [JUICE_SHOP_BROWSER_URL, JUICE_SHOP_ZAP_URL],
        )
        log(f"ZAP context ready: {TARGET_CONTEXT_NAME} (id={context_id})", "SUCCESS")

        driver = setup_driver()
        register_or_login(driver)
        explore_additional_routes(driver)
        browse_add_to_cart_checkout(driver)
        driver.quit()
        driver = None
        time.sleep(2)

        spider_sec, spider_urls = run_spider(zap, context_id, JUICE_SHOP_ZAP_URL)
        metrics["scan_durations_sec"]["spider"] = spider_sec
        log(f"Spider discovered URLs: {spider_urls}")

        ajax_spider_sec = run_ajax_spider(
            zap, JUICE_SHOP_ZAP_URL, timeout_sec=AJAX_SPIDER_TIMEOUT_SEC
        )
        metrics["scan_durations_sec"]["ajax_spider"] = ajax_spider_sec

        passive_sec = wait_for_passive_scan(zap, timeout_sec=PASSIVE_SCAN_WAIT_TIMEOUT_SEC)
        metrics["scan_durations_sec"]["passive_scan_wait"] = passive_sec

        active_sec = run_active_scan(
            zap,
            context_id,
            JUICE_SHOP_ZAP_URL,
            timeout_sec=ACTIVE_SCAN_TIMEOUT_SEC,
        )
        metrics["scan_durations_sec"]["active_scan"] = active_sec
        metrics["scan_durations_sec"]["total_scan"] = round(spider_sec + ajax_spider_sec + active_sec, 2)

        if not check_zap_connection(zap):
            log("ZAP disconnected before KPI collection, attempting reconnect...", "WARNING")
            reconnected = wait_for_zap_reconnect(timeout_sec=120, interval_sec=5)
            if reconnected:
                zap = reconnected
            else:
                log("ZAP did not reconnect in time. Saving partial metrics only.", "WARNING")
                metrics["scan_kpis"] = {
                    "url_coverage": 0,
                    "total_urls_all": 0,
                    "total_alerts": 0,
                    "total_alerts_all": 0,
                    "alerts_by_risk": {
                        "High": 0,
                        "Medium": 0,
                        "Low": 0,
                        "Informational": 0,
                    },
                    "note": "KPI unavailable because ZAP disconnected after scan.",
                }
                save_json(METRICS_FILENAME, metrics)
                log(f"Saved partial metrics JSON: {METRICS_FILENAME}", "WARNING")
                log("Juice Shop baseline scan completed with partial output.", "WARNING")
                return

        metrics["scan_kpis"], zap = collect_kpis_with_retry(zap, TARGET_SITE_ALIASES, retries=3)
        save_json(METRICS_FILENAME, metrics)
        log(f"Saved metrics JSON: {METRICS_FILENAME}", "SUCCESS")
        log(
            "KPI summary - URL coverage: "
            f"{metrics['scan_kpis'].get('url_coverage', 0)} "
            f"(all: {metrics['scan_kpis'].get('total_urls_all', 0)}), "
            f"Alerts: {metrics['scan_kpis'].get('total_alerts', 0)} "
            f"(all: {metrics['scan_kpis'].get('total_alerts_all', 0)})",
            "INFO",
        )

        report_path = None
        if check_zap_connection(zap):
            report_path = generate_report(zap, context_id)
            if report_path:
                log(f"Generated report: {report_path}", "SUCCESS")
            else:
                log("Report generation did not produce a file in time.", "WARNING")
        else:
            log("Skipping report generation because ZAP is not reachable.", "WARNING")

        log("Juice Shop baseline scan completed.", "SUCCESS")
    except TimeoutException as e:
        log(f"Selenium timed out: {e}", "ERROR")
        raise
    except Exception as e:
        log(f"Run failed: {e}", "ERROR")
        raise
    finally:
        if driver:
            try:
                driver.quit()
            except Exception:
                pass


if __name__ == "__main__":
    main()
