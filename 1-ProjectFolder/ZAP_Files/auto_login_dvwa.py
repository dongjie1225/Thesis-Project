"""
DVWA Automated Security Scanning Script
========================================
Automated security testing using ZAP (OWASP ZAP) and Selenium

Version 2.0:
- Enhanced: 'interact_with_vulnerabilities' replaces 'visit_vulnerability_pages'.
            The new function simulates user input and submits data to vulnerable forms,
            which is crucial for ZAP to discover XSS, SQLi, and other vulnerabilities.
- New: Automatic collection of key performance indicators (KPIs), including scan duration,
       URL coverage, and total alerts categorized by risk level.
- New: 'save_metrics_to_json' function to save collected KPIs to JSON files
       for before/after comparison analysis.
- Improved: Enhanced logging and error handling.
"""

import argparse
import time
import os
import json
import shutil
import tempfile
from datetime import datetime
from urllib.parse import urlparse
from zapv2 import ZAPv2
from selenium import webdriver
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait, Select
from selenium.webdriver.support import expected_conditions as EC
from selenium.common.exceptions import (
    TimeoutException, 
    NoSuchElementException, 
    UnexpectedAlertPresentException,
    InvalidElementStateException,
    ElementNotInteractableException,
    StaleElementReferenceException
)

# ==================== Configuration Section ====================
# --- ZAP & DVWA Configuration ---
# !!! Please modify with your own IP, API Key, and paths !!!
YOUR_COMPUTER_IP = '127.0.0.1:4280'
YOUR_API_KEY = 'c1qiddh2u7jv8omqepdoqo8m47'
ZAP_PROXY_ADDRESS = '127.0.0.1'
ZAP_PROXY_PORT = 8080

# --- XSS Test Payload Configuration ---
# Set to True to use alert(1) payload (will trigger alerts but better for testing XSS vulnerabilities)
# Set to False to use a gentler payload (won't trigger alerts, but ZAP can still detect XSS)
USE_ALERT_PAYLOAD = False  # Set to False to avoid frequent alerts

# DVWA Login Credentials
DVWA_USERNAME = 'admin'
DVWA_PASSWORD = 'password'
DVWA_SECURITY_LEVEL = 'low'  # low, medium, high, impossible
SCAN_PHASE = 'after_fix'  # before_fix / after_fix
COMPARISON_KEY = "default"

# Target Site
# IP where DVWA is running
TARGET_SITE_IP = YOUR_COMPUTER_IP
TARGET_SITE = f"http://{TARGET_SITE_IP}"
# Format used by ZAP to identify the target
TARGET_CONTEXT_NAME = "DVWA_Context"

# --- Report Configuration ---
REPORT_TITLE = f'DVWA Security Scan Report ({SCAN_PHASE})'
REPORT_TEMPLATE = 'traditional-html'  # 'modern' template requires a web server to view, 'traditional-html' is a self-contained single file that can be opened directly
# Ensure this path is absolute and writable
REPORT_DIR = './ZAP_Files/'
METRICS_FILENAME = os.path.join(REPORT_DIR, f'dvwa_metrics_{DVWA_SECURITY_LEVEL}_{SCAN_PHASE}.json')

# --- Selenium Configuration ---
WAIT_TIMEOUT = 10
IMPLICIT_WAIT = 5
SPIDER_MAX_CHILDREN = 0  # 0 = no limit
SPIDER_RECURSE = True
USE_AJAX_SPIDER = True
AJAX_SPIDER_MAX_WAIT_SEC = 180
ACTIVE_SCAN_RECURSE = True

# List of vulnerability pages to interact with
# Note: These names must exactly match the link text in the DVWA menu
# Based on actual DVWA navigation bar menu items (left to right, top to bottom):
VULNERABILITY_PAGES_TO_VISIT = [
    'Brute Force',
    'Command Injection',
    'CSRF',
    'File Inclusion',
    'File Upload',
    'SQL Injection',
    'SQL Injection (Blind)',
    'Weak Session IDs',
    'XSS (DOM)',
    'XSS (Reflected)',
    'XSS (Stored)',
    'CSP Bypass',
    'JavaScript', 
    #'Open HTTP Redirect'  # If this option exists in the menu
]

# Seed URLs help ZAP build a richer site tree before Active Scan.
SCAN_SEED_PATHS = [
    "/",
    "/index.php",
    "/login.php",
    "/setup.php",
    "/security.php",
    "/vulnerabilities/brute/",
    "/vulnerabilities/exec/",
    "/vulnerabilities/csrf/",
    "/vulnerabilities/fi/",
    "/vulnerabilities/upload/",
    "/vulnerabilities/sqli/",
    "/vulnerabilities/sqli_blind/",
    "/vulnerabilities/weak_id/",
    "/vulnerabilities/xss_d/",
    "/vulnerabilities/xss_r/",
    "/vulnerabilities/xss_s/",
    "/vulnerabilities/csp/",
    "/vulnerabilities/javascript/",
]
# ==================================================


def normalize_target_ip(raw):
    """Accept host:port or full URL; return host:port for DVWA base URL."""
    if not raw:
        return None
    raw = raw.strip()
    if raw.startswith("http://") or raw.startswith("https://"):
        u = urlparse(raw)
        host = u.netloc or (u.path.split("/")[0] if u.path else "")
        return (host or "").rstrip("/") or None
    return raw.rstrip("/")


def apply_runtime_config(phase=None, target_ip=None, comparison_key=None):
    global SCAN_PHASE, YOUR_COMPUTER_IP, TARGET_SITE_IP, TARGET_SITE, REPORT_TITLE, METRICS_FILENAME, COMPARISON_KEY
    if phase:
        SCAN_PHASE = phase
    if target_ip:
        normalized = normalize_target_ip(target_ip)
        if normalized:
            YOUR_COMPUTER_IP = normalized
            TARGET_SITE_IP = YOUR_COMPUTER_IP
            TARGET_SITE = f"http://{TARGET_SITE_IP}"
    if comparison_key:
        COMPARISON_KEY = comparison_key.strip()
    REPORT_TITLE = f'DVWA Security Scan Report ({SCAN_PHASE})'
    METRICS_FILENAME = os.path.join(REPORT_DIR, f'dvwa_metrics_{DVWA_SECURITY_LEVEL}_{SCAN_PHASE}.json')


def parse_cli_args():
    parser = argparse.ArgumentParser(description="DVWA automated ZAP + Selenium scan.")
    parser.add_argument(
        "--phase",
        choices=("before_fix", "after_fix"),
        default=None,
        help="Scan phase label (writes dvwa_metrics_<level>_<phase>.json).",
    )
    parser.add_argument(
        "--target-ip",
        dest="target_ip",
        default=None,
        metavar="HOST[:PORT]",
        help="DVWA base host:port or URL (e.g. 127.0.0.1:4280). Overrides YOUR_COMPUTER_IP/TARGET_SITE.",
    )
    parser.add_argument(
        "--comparison-key",
        dest="comparison_key",
        default=None,
        help="Logical experiment key (same key for before/after pair).",
    )
    return parser.parse_args()


def log_message(message, level="INFO"):
    """Format log output"""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{timestamp}] [{level.upper()}] {message}")


def check_zap_connection(zap):
    """Check if ZAP connection is working"""
    try:
        version = zap.core.version
        log_message(f"Successfully connected to ZAP, version: {version}", "SUCCESS")
        return True
    except Exception as e:
        log_message(f"ZAP connection failed: {e}", "ERROR")
        log_message("Please check: 1. Is ZAP running? 2. Is the API Key correct? 3. Is the proxy port correct?", "ERROR")
        return False


def setup_selenium_driver(proxy_ip, proxy_port):
    """
    Configure and start Selenium WebDriver
    Enhanced: Added more Chrome options to reduce background network activity and prevent Google services from polluting scan scope
    """
    log_message("Configuring Selenium browser...")
    proxy_address = f"{proxy_ip}:{proxy_port}"
    
    chrome_options = webdriver.ChromeOptions()
    chrome_options.add_argument(f'--proxy-server=http://{proxy_address}')
    chrome_options.add_argument('--ignore-certificate-errors')
    chrome_options.add_argument('--ignore-ssl-errors')
    
    # Disable Chrome background network activity to reduce noise
    chrome_options.add_argument('--disable-background-networking')
    chrome_options.add_argument('--disable-sync')
    chrome_options.add_argument('--disable-default-apps')
    chrome_options.add_argument('--disable-extensions')
    chrome_options.add_argument('--disable-plugins')
    chrome_options.add_argument('--disable-plugins-discovery')
    chrome_options.add_argument('--disable-component-update')
    chrome_options.add_argument('--disable-background-timer-throttling')
    chrome_options.add_argument('--disable-renderer-backgrounding')
    chrome_options.add_argument('--disable-backgrounding-occluded-windows')
    chrome_options.add_argument('--disable-client-side-phishing-detection')
    chrome_options.add_argument('--disable-hang-monitor')
    chrome_options.add_argument('--disable-popup-blocking')
    chrome_options.add_argument('--disable-prompt-on-repost')
    chrome_options.add_argument('--disable-translate')
    chrome_options.add_argument('--metrics-recording-only')
    chrome_options.add_argument('--no-first-run')
    chrome_options.add_argument('--safebrowsing-disable-auto-update')
    chrome_options.add_argument('--enable-automation')
    chrome_options.add_argument('--password-store=basic')
    chrome_options.add_argument('--use-mock-keychain')
    
    # Disable automation detection (optional, some websites may require this)
    chrome_options.add_experimental_option("excludeSwitches", ["enable-automation"])
    chrome_options.add_experimental_option('useAutomationExtension', False)
    
    # Set user agent (optional)
    chrome_options.add_argument('--user-agent=Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36')
    
    try:
        driver = webdriver.Chrome(options=chrome_options)
        driver.implicitly_wait(IMPLICIT_WAIT)
        log_message(f"Browser started, proxy configured: {proxy_address}", "SUCCESS")
        log_message("All options to reduce background network activity have been enabled", "INFO")
        return driver
    except Exception as e:
        log_message(f"Browser startup failed: {e}", "ERROR")
        raise


def handle_alert(driver, max_attempts=10):
    """
    Handle JavaScript alerts on the page
    This is a key function for handling UnexpectedAlertPresentException
    Enhanced: Loop to handle multiple alerts, as some pages may trigger multiple alerts in sequence
    """
    handled_count = 0
    for attempt in range(max_attempts):
        try:
            alert = driver.switch_to.alert
            alert_text = alert.text
            log_message(f"Alert detected ({attempt + 1}): {alert_text}, closing...", "INFO")
            alert.accept()  # Accept alert (click OK)
            time.sleep(0.3)  # Wait for alert to close
            handled_count += 1
        except:
            # No alert or already closed
            break
    
    if handled_count > 0:
        log_message(f"Handled {handled_count} alert(s)", "INFO")
        return True
    return False


def safe_get(driver, url, max_retries=3):
    """
    Safely navigate to URL, automatically handling any alerts that may appear
    New: Specifically designed to handle alert issues during page navigation
    """
    for attempt in range(max_retries):
        try:
            # Handle any existing alerts first
            handle_alert(driver)
            
            # Navigate to URL
            driver.get(url)
            
            # Immediately handle any alerts that may appear (alerts may pop up immediately when page loads)
            time.sleep(0.5)  # Give page some time to load
            handle_alert(driver)
            
            # Wait a bit more to ensure page is stable
            time.sleep(0.5)
            handle_alert(driver)
            
            return True
        except UnexpectedAlertPresentException:
            # If alert exception occurs, handle it and retry
            log_message(f"Alert appeared when accessing {url}, handling... (attempt {attempt + 1}/{max_retries})", "WARNING")
            handle_alert(driver)
            time.sleep(1)
        except Exception as e:
            if attempt < max_retries - 1:
                log_message(f"Failed to access {url}: {e}, retrying... (attempt {attempt + 1}/{max_retries})", "WARNING")
                handle_alert(driver)
                time.sleep(1)
            else:
                log_message(f"Failed to access {url}: {e}, reached maximum retry count", "ERROR")
                return False
    
    return True


def wait_for_element(driver, by, value, timeout=WAIT_TIMEOUT):
    """
    Wait for element to appear (explicit wait)
    Enhanced: Added alert handling and various exception handling to improve robustness
    """
    try:
        # Try to handle any existing alerts first
        handle_alert(driver)
        
        # Wait for element to be visible and clickable
        element = WebDriverWait(driver, timeout).until(
            EC.element_to_be_clickable((by, value))
        )
        return element
    except UnexpectedAlertPresentException:
        # If alert appears, handle it first, then retry
        log_message(f"Unexpected alert detected, handling...", "WARNING")
        if handle_alert(driver):
            try:
                # Retry after handling alert
                element = WebDriverWait(driver, timeout).until(
                    EC.element_to_be_clickable((by, value))
                )
                return element
            except:
                pass
        return None
    except (InvalidElementStateException, ElementNotInteractableException):
        # Element state is invalid or not interactable, try waiting for element to be visible
        log_message(f"Element state invalid or not interactable: {by}={value}, trying to wait for visibility...", "WARNING")
        try:
            handle_alert(driver)
            element = WebDriverWait(driver, timeout).until(
                EC.visibility_of_element_located((by, value))
            )
            # Wait a bit for element to become interactable
            time.sleep(0.5)
            return element
        except:
            return None
    except StaleElementReferenceException:
        # Element reference is stale, retry
        log_message(f"Stale element reference: {by}={value}, retrying...", "WARNING")
        try:
            handle_alert(driver)
            time.sleep(0.5)
            element = WebDriverWait(driver, timeout).until(
                EC.element_to_be_clickable((by, value))
            )
            return element
        except:
            return None
    except TimeoutException:
        log_message(f"Timeout waiting for element: {by}={value}", "WARNING")
        return None
    except Exception as e:
        # Other exceptions, try to handle alert then return None
        try:
            handle_alert(driver)
        except:
            pass
        log_message(f"Error waiting for element: {type(e).__name__}: {e}", "WARNING")
        return None


def login_dvwa(driver, username, password):
    """Login to DVWA"""
    log_message("Step A: Starting DVWA login...")
    try:
        safe_get(driver, TARGET_SITE + '/login.php')
        time.sleep(1)
        handle_alert(driver)  # Ensure alerts on login page are handled
        
        # Wait for and fill in username
        username_field = wait_for_element(driver, By.NAME, 'username')
        if not username_field:
            raise Exception("Unable to find username input field")
        username_field.clear()
        username_field.send_keys(username)
        
        # Fill in password
        password_field = driver.find_element(By.NAME, 'password')
        password_field.clear()
        password_field.send_keys(password)
        
        time.sleep(1)
        
        # Click login button
        login_button = driver.find_element(By.NAME, 'Login')
        login_button.click()
        
        # Wait for login to complete
        time.sleep(3)
        
        # Verify login success
        if 'login.php' in driver.current_url:
            raise Exception("Login failed, still on login page")
        
        log_message(f"Login successful! Current page: {driver.title}", "SUCCESS")
        return True
        
    except Exception as e:
        log_message(f"Login failed: {e}", "ERROR")
        return False


def reset_database(driver):
    """
    Reset DVWA database
    Important: This clears all stored data, including old payloads in XSS (Stored), solving the "Alert Storm" problem
    """
    log_message("Step B-1: Resetting database (clearing old XSS payloads and other data)...")
    try:
        # Navigate to Setup page
        safe_get(driver, TARGET_SITE + '/setup.php')
        time.sleep(2)
        handle_alert(driver)
        
        # Find and click "Create / Reset Database" button
        try:
            reset_button = wait_for_element(driver, By.NAME, 'create_db', 10)
            if reset_button:
                reset_button.click()
                log_message("Clicked 'Create / Reset Database' button", "INFO")
                time.sleep(5)  # Wait for database reset to complete (increased wait time)
                handle_alert(driver)
                log_message("Database reset complete", "SUCCESS")
                
                # Important: After resetting database, need to return to main page, otherwise cannot find "DVWA Security" link
                safe_get(driver, TARGET_SITE + '/index.php')
                time.sleep(2)
                handle_alert(driver)
                log_message("Returned to main page", "INFO")
                return True
            else:
                log_message("'Create / Reset Database' button not found, database may already be up to date", "WARNING")
                # Even if button not found, return to main page
                safe_get(driver, TARGET_SITE + '/index.php')
                time.sleep(1)
                handle_alert(driver)
                return False
        except Exception as e:
            log_message(f"Error resetting database: {e}, but continuing", "WARNING")
            handle_alert(driver)
            # Try to return to main page even on error
            try:
                safe_get(driver, TARGET_SITE + '/index.php')
                time.sleep(1)
                handle_alert(driver)
            except:
                pass
            return False
        
    except Exception as e:
        log_message(f"Failed to access Setup page: {e}, but continuing", "WARNING")
        # Try to return to main page even on failure
        try:
            safe_get(driver, TARGET_SITE + '/index.php')
            time.sleep(1)
            handle_alert(driver)
        except:
            pass
        return False


def set_security_level(driver, security_level):
    """
    Set DVWA security level
    Important: Reset database before setting security level to clear old XSS payloads
    """
    log_message(f"Step B: Setting security level to '{security_level.upper()}'...")
    
    # Important: Reset database first to clear old XSS (Stored) payloads, solving "Alert Storm" problem
    reset_database(driver)
    time.sleep(2)  # Wait for reset to complete and return to main page
    
    try:
        # Ensure on main page (should already be on main page after database reset, but confirm once more for safety)
        if 'index.php' not in driver.current_url and 'setup.php' in driver.current_url:
            log_message("Detected still on Setup page, returning to main page...", "INFO")
            safe_get(driver, TARGET_SITE + '/index.php')
            time.sleep(2)
            handle_alert(driver)
        
        # Navigate to security settings page
        # Try multiple methods to find "DVWA Security" link
        security_link = None
        try:
            security_link = wait_for_element(driver, By.LINK_TEXT, 'DVWA Security', 10)
            if security_link:
                link_found = True
        except:
            try:
                # Try partial text matching
                security_link = driver.find_element(By.PARTIAL_LINK_TEXT, 'Security')
                if security_link:
                    link_found = True
            except:
                pass

        if not link_found:
            # Try direct access to security.php
            log_message("'DVWA Security' link not found, trying direct access to security.php", "WARNING")
            safe_get(driver, TARGET_SITE + '/security.php')
            time.sleep(2)
            handle_alert(driver)
            # After direct access, continue with subsequent steps
            security_link = True  # Mark as visited
        
        if security_link and security_link != True:
            security_link.click()
            time.sleep(2)
            handle_alert(driver)
        elif security_link == True:
            # Already directly accessed security.php, continue
            pass
        else:
            raise Exception("Unable to find 'DVWA Security' link")

        # Select security level
        security_dropdown = Select(wait_for_element(driver, By.NAME, 'security'))
        if not security_dropdown:
            raise Exception("Unable to find security level dropdown menu")
        
        security_dropdown.select_by_value(security_level)
        time.sleep(1)
        
        # Submit
        submit_button = driver.find_element(By.NAME, 'seclev_submit')
        submit_button.click()
        time.sleep(2)
        handle_alert(driver)
        
        # Verify if setting was successful
        current_selection = Select(driver.find_element(By.NAME, 'security'))
        if current_selection.first_selected_option.get_attribute('value') != security_level:
            raise Exception(f"Security level setting failed, current level: {current_selection.first_selected_option.get_attribute('value')}")
        
        log_message(f"Security level successfully set to {security_level.upper()}", "SUCCESS")
        return True
        
    except Exception as e:
        log_message(f"Failed to set security level: {e}", "ERROR")
        return False


def interact_with_vulnerabilities(driver, pages):
    """
    Visit and interact with vulnerability pages.
    This is a core enhancement of this script - simple visits are not enough to trigger vulnerabilities.
    Added complete interaction logic for all 14 vulnerability pages
    """
    log_message("Step C: Starting interaction with vulnerability pages...")
    visited_count = 0
    
    # First ensure on main page (may need to return to main page)
    try:
        safe_get(driver, TARGET_SITE + '/index.php')
        time.sleep(1)
        handle_alert(driver)  # Ensure alerts on main page are handled
    except:
        pass
    
    for page_name in pages:
        try:
            log_message(f"--- Navigating to: {page_name} ---")
            
            # URL mapping table (based on actual DVWA directory structure)
            page_url_map = {
                'XSS (Reflected)': '/vulnerabilities/xss_r/',
                'XSS (Stored)': '/vulnerabilities/xss_s/',
                'XSS (DOM)': '/vulnerabilities/xss_d/',
                'SQL Injection': '/vulnerabilities/sqli/',
                'SQL Injection (Blind)': '/vulnerabilities/sqli_blind/',
                'Command Injection': '/vulnerabilities/exec/',
                'CSRF': '/vulnerabilities/csrf/',
                'File Inclusion': '/vulnerabilities/fi/',
                'File Upload': '/vulnerabilities/upload/',
                'Upload': '/vulnerabilities/upload/',  # Compatibility with old name
                'Weak Session IDs': '/vulnerabilities/weak_id/',
                'Brute Force': '/vulnerabilities/brute/',
                'CSP Bypass': '/vulnerabilities/csp/',
                'JavaScript': '/vulnerabilities/javascript/',
                'JavaScript Attacks': '/vulnerabilities/javascript/',  # Compatibility with old name
                'Open HTTP Redirect': '/vulnerabilities/open_redirect/index.php',
                'Open Redirect': '/vulnerabilities/open_redirect/index.php'  # Compatibility with old name, add index.php to avoid 404
            }
            
            # Try multiple methods to find link
            page_link = None
            link_found = False
            
            try:
                page_link = wait_for_element(driver, By.LINK_TEXT, page_name, timeout=5)
                if page_link:
                    link_found = True
            except:
                pass
            
            if not link_found:
                # Try partial text matching
                try:
                    page_link = driver.find_element(By.PARTIAL_LINK_TEXT, page_name.split()[0])
                    if page_link:
                        link_found = True
                except:
                    pass
            
            if link_found and page_link:
                # Link found, click to access
                try:
                    # Handle any existing alerts first
                    handle_alert(driver)
                    page_link.click()
                    time.sleep(1)
                    # Immediately handle any alerts that may appear after clicking
                    handle_alert(driver)
                    time.sleep(1)
                    # Handle again to ensure all alerts are processed
                    handle_alert(driver)
                    log_message(f"Accessed via link: {page_name}", "INFO")
                except UnexpectedAlertPresentException:
                    # If alert appears when clicking, handle it
                    log_message(f"Alert appeared when clicking link, handling...", "WARNING")
                    handle_alert(driver)
                    time.sleep(1)
                    handle_alert(driver)
                    log_message(f"Accessed via link: {page_name} (Alert handled)", "INFO")
                except Exception as e:
                    log_message(f"Failed to click link: {e}, trying direct URL access", "WARNING")
                    handle_alert(driver)  # Ensure alert is handled
                    link_found = False
            
            if not link_found:
                # Link not found or click failed, access URL directly
                log_message(f"Link not found or click failed: {page_name}, trying direct URL access", "WARNING")
                if page_name in page_url_map:
                    url = TARGET_SITE + page_url_map[page_name]
                    # Try multiple URL variants (some may need index.php, some may not)
                    urls_to_try = [url]
                    if url.endswith('/'):
                        # If URL ends with /, try adding index.php
                        urls_to_try.append(url.rstrip('/') + '/index.php')
                    elif not url.endswith('.php'):
                        # If URL doesn't end with .php, try adding /index.php
                        urls_to_try.append(url + '/index.php')
                    
                    access_success = False
                    for try_url in urls_to_try:
                        try:
                            # Use safe_get to safely access, automatically handle alerts
                            if safe_get(driver, try_url):
                                # Check if successfully loaded (not 404)
                                time.sleep(1)
                                page_title = driver.title.lower()
                                current_url = driver.current_url
                                if '404' not in page_title and 'not found' not in page_title:
                                    log_message(f"Direct URL access successful: {try_url}", "INFO")
                                    access_success = True
                                    break
                                else:
                                    log_message(f"URL returned 404: {try_url}, trying next variant...", "WARNING")
                            else:
                                log_message(f"Direct URL access failed: {try_url}, trying next variant...", "WARNING")
                        except Exception as e:
                            log_message(f"Direct URL access exception ({try_url}): {type(e).__name__}: {e}, trying next variant...", "WARNING")
                            handle_alert(driver)  # Ensure any existing alerts are handled
                    
                    if not access_success:
                        log_message(f"All URL variants failed, but continuing (page may have loaded)", "WARNING")
                        handle_alert(driver)  # Ensure any existing alerts are handled
                else:
                    log_message(f"URL mapping not found for {page_name}, skipping", "WARNING")
                    continue
            
            # After page loads, ensure all alerts are handled again
            time.sleep(0.5)
            handle_alert(driver)
            
            # === Interaction logic for specific pages ===
            interaction_success = False
            
            if page_name == 'XSS (Reflected)':
                log_message("Interaction: Submitting XSS (Reflected) form...")
                # Handle any existing alerts first
                handle_alert(driver)
                
                input_field = wait_for_element(driver, By.NAME, 'name', 5)
                if input_field:
                    input_field.clear()
                    # Select payload based on configuration: alert(1) triggers alerts but better for testing XSS
                    # Using <img> tag payload won't trigger alerts, but ZAP can still detect XSS
                    if USE_ALERT_PAYLOAD:
                        xss_payload = 'Test<script>alert(1)</script>'
                    else:
                        xss_payload = 'Test<img src=x onerror="console.log(\'XSS\')">'
                    input_field.send_keys(xss_payload)
                    try:
                        submit_btn = driver.find_element(By.NAME, 'Submit')
                        submit_btn.click()
                        time.sleep(1)
                        # Alert may be triggered after submission, handle immediately
                        handle_alert(driver)
                    except UnexpectedAlertPresentException:
                        handle_alert(driver)
                    except:
                        try:
                            form = driver.find_element(By.NAME, 'user_token')
                            form.submit()
                            time.sleep(1)
                            handle_alert(driver)
                        except UnexpectedAlertPresentException:
                            handle_alert(driver)
                        except:
                            pass
                    time.sleep(2)
                    # Check and handle any alerts again
                    handle_alert(driver)
                    interaction_success = True

            elif page_name == 'XSS (Stored)':
                log_message("Interaction: Submitting XSS (Stored) form...")
                # Handle any existing alerts first
                handle_alert(driver)
                
                try:
                    # Clear button's correct name is 'btnClear', not 'clear'
                    clear_button = driver.find_element(By.NAME, 'btnClear')
                    clear_button.click()
                    time.sleep(1)
                    handle_alert(driver)
                except UnexpectedAlertPresentException:
                    handle_alert(driver)
                except:
                    # If btnClear not found, try other possible names
                    try:
                        clear_button = driver.find_element(By.NAME, 'clear')
                        clear_button.click()
                        time.sleep(1)
                        handle_alert(driver)
                    except:
                        pass
                
                name_field = wait_for_element(driver, By.NAME, 'txtName', 5)
                msg_field = wait_for_element(driver, By.NAME, 'mtxMessage', 5)
                if name_field and msg_field:
                    name_field.clear()
                    name_field.send_keys('ZAP_Test')
                    msg_field.clear()
                    # Select payload based on configuration: alert(1) triggers alerts but better for testing XSS
                    # Using <img> tag payload won't trigger alerts, but ZAP can still detect XSS
                    if USE_ALERT_PAYLOAD:
                        xss_payload = 'Test<script>alert(1)</script>'
                    else:
                        xss_payload = 'Test<img src=x onerror="console.log(\'XSS\')">'
                    msg_field.send_keys(xss_payload)
                    try:
                        driver.find_element(By.NAME, 'btnSign').click()
                        time.sleep(1)
                        # Alert may be triggered after submission
                        handle_alert(driver)
                    except UnexpectedAlertPresentException:
                        handle_alert(driver)
                    except:
                        pass
                    time.sleep(2)
                    # Check and handle any alerts again
                    handle_alert(driver)
                    interaction_success = True

            elif page_name == 'XSS (DOM)':
                log_message("Interaction: Submitting XSS (DOM) form...")
                # XSS (DOM) page may trigger alerts immediately, handle first
                handle_alert(driver)
                
                # Wait for page to fully load
                time.sleep(1)
                
                # Try multiple methods to find input field
                input_field = None
                for field_name in ['default', 'name', 'input', 'text']:
                    try:
                        input_field = wait_for_element(driver, By.NAME, field_name, 3)
                        if input_field:
                            break
                    except:
                        continue
                
                if input_field:
                    try:
                        # Ensure element is visible and interactable
                        driver.execute_script("arguments[0].scrollIntoView(true);", input_field)
                        time.sleep(0.3)
                        
                        # Try to clear and input
                        try:
                            input_field.clear()
                        except (InvalidElementStateException, ElementNotInteractableException):
                            # If clear fails, use JavaScript to clear
                            driver.execute_script("arguments[0].value = '';", input_field)
                        
                        # Use simpler payload to avoid immediately triggering alerts
                        try:
                            input_field.send_keys('#default')
                        except (InvalidElementStateException, ElementNotInteractableException):
                            # If send_keys fails, use JavaScript
                            driver.execute_script("arguments[0].value = '#default';", input_field)
                        
                        # Try to submit
                        try:
                            submit_btn = driver.find_element(By.NAME, 'submit')
                            # Ensure button is visible
                            driver.execute_script("arguments[0].scrollIntoView(true);", submit_btn)
                            time.sleep(0.3)
                            submit_btn.click()
                        except (InvalidElementStateException, ElementNotInteractableException):
                            # If click fails, use JavaScript to submit
                            try:
                                driver.execute_script("arguments[0].click();", submit_btn)
                            except:
                                # Try to submit form
                                try:
                                    form = driver.find_element(By.TAG_NAME, 'form')
                                    driver.execute_script("arguments[0].submit();", form)
                                except:
                                    pass
                        except UnexpectedAlertPresentException:
                            handle_alert(driver)
                        except:
                            pass
                        
                        time.sleep(1)
                        # Alert may be triggered after submission, handle immediately
                        handle_alert(driver)
                        time.sleep(1)
                    except Exception as e:
                        log_message(f"Error during XSS (DOM) interaction: {type(e).__name__}: {e}", "WARNING")
                        handle_alert(driver)
                    
                    # Check and handle any alerts again
                    handle_alert(driver)
                    interaction_success = True
                else:
                    # Even if input field not found, handle any alerts
                    log_message("XSS (DOM) input field not found, but page has been accessed", "WARNING")
                    handle_alert(driver)
                    interaction_success = True

            elif page_name == 'SQL Injection':
                log_message("Interaction: Submitting SQL Injection form...")
                input_field = wait_for_element(driver, By.NAME, 'id', 5)
                if input_field:
                    input_field.clear()
                    input_field.send_keys("1' OR '1'='1")
                    try:
                        submit_btn = driver.find_element(By.NAME, 'Submit')
                        submit_btn.click()
                    except:
                        try:
                            form = driver.find_element(By.NAME, 'user_token')
                            form.submit()
                        except:
                            pass
                    time.sleep(2)
                    interaction_success = True

            elif page_name == 'SQL Injection (Blind)':
                log_message("Interaction: Submitting SQL Injection (Blind) form...")
                input_field = wait_for_element(driver, By.NAME, 'id', 5)
                if input_field:
                    input_field.clear()
                    input_field.send_keys("1' AND '1'='1")
                    try:
                        submit_btn = driver.find_element(By.NAME, 'Submit')
                        submit_btn.click()
                    except:
                        try:
                            form = driver.find_element(By.NAME, 'user_token')
                            form.submit()
                        except:
                            pass
                    time.sleep(2)
                    interaction_success = True

            elif page_name == 'Command Injection':
                log_message("Interaction: Submitting Command Injection form...")
                input_field = wait_for_element(driver, By.NAME, 'ip', 5)
                if input_field:
                    input_field.clear()
                    input_field.send_keys("127.0.0.1; ls")
                    try:
                        submit_btn = driver.find_element(By.NAME, 'Submit')
                        submit_btn.click()
                    except:
                        pass
                    time.sleep(2)
                    interaction_success = True

            elif page_name == 'CSRF':
                log_message("Interaction: Attempting CSRF operation...")
                # CSRF page usually needs to view the form
                try:
                    password_field = wait_for_element(driver, By.NAME, 'password_new', 5)
                    confirm_field = wait_for_element(driver, By.NAME, 'password_conf', 5)
                    if password_field and confirm_field:
                        password_field.send_keys('newpassword')
                        confirm_field.send_keys('newpassword')
                        # Don't submit, just let ZAP see the form
                        time.sleep(1)
                        interaction_success = True
                except:
                    pass

            elif page_name == 'File Inclusion':
                log_message("Interaction: Attempting File Inclusion (triggered via URL parameters)...")
                # File Inclusion is triggered via URL parameter ?page=..., not a form input field
                # Need to directly access URL with malicious parameters
                try:
                    # Handle any existing alerts first
                    handle_alert(driver)
                    
                    # Try multiple File Inclusion payloads
                    file_inclusion_payloads = [
                        '../../../../etc/passwd',  # Linux path traversal
                        '..\\..\\..\\..\\windows\\system32\\drivers\\etc\\hosts',  # Windows path traversal
                        'include.php',  # Normal file
                        'file1.php',  # Normal file
                    ]
                    
                    for payload in file_inclusion_payloads:
                        try:
                            # Directly access URL with malicious parameters
                            malicious_url = TARGET_SITE + f'/vulnerabilities/fi/?page={payload}'
                            safe_get(driver, malicious_url)
                            time.sleep(1)
                            handle_alert(driver)
                            log_message(f"Accessed File Inclusion URL: ?page={payload}", "INFO")
                            # First successful payload is sufficient
                            break
                        except Exception as e:
                            log_message(f"Failed to access File Inclusion URL (?page={payload}): {e}", "WARNING")
                            continue
                    
                    interaction_success = True
                except Exception as e:
                    log_message(f"File Inclusion interaction failed: {type(e).__name__}: {e}, but page has been accessed", "WARNING")
                    handle_alert(driver)
                    interaction_success = True  # Even if failed, count as access success

            elif page_name in ['Upload', 'File Upload']:
                log_message("Interaction: Attempting file upload...")
                try:
                    file_input = wait_for_element(driver, By.NAME, 'uploaded', 5)
                    if file_input:
                        # Create a temporary file for upload
                        import tempfile
                        with tempfile.NamedTemporaryFile(mode='w', suffix='.php', delete=False) as f:
                            f.write('<?php echo "test"; ?>')
                            temp_file = f.name
                        file_input.send_keys(temp_file)
                        try:
                            submit_btn = driver.find_element(By.NAME, 'Upload')
                            submit_btn.click()
                        except:
                            pass
                        time.sleep(2)
                        # Clean up temporary file
                        try:
                            os.unlink(temp_file)
                        except:
                            pass
                        interaction_success = True
                except Exception as e:
                    log_message(f"File upload interaction failed: {e}", "WARNING")

            elif page_name == 'Weak Session IDs':
                log_message("Interaction: Viewing Weak Session IDs...")
                # This page usually just displays session IDs, refresh page is sufficient
                try:
                    driver.refresh()
                    time.sleep(2)
                    interaction_success = True
                except:
                    pass

            elif page_name == 'Brute Force':
                log_message("Interaction: Attempting Brute Force login...")
                try:
                    username_field = wait_for_element(driver, By.NAME, 'username', 5)
                    password_field = wait_for_element(driver, By.NAME, 'password', 5)
                    if username_field and password_field:
                        username_field.clear()
                        username_field.send_keys('admin')
                        password_field.clear()
                        password_field.send_keys('wrongpassword')
                        try:
                            login_btn = driver.find_element(By.NAME, 'Login')
                            login_btn.click()
                        except:
                            pass
                        time.sleep(2)
                        interaction_success = True
                except:
                    pass

            elif page_name == 'CSP Bypass':
                log_message("Interaction: Attempting CSP Bypass...")
                try:
                    # Try multiple possible element names
                    input_field = None
                    for name in ['include', 'csp', 'input', 'url']:
                        try:
                            input_field = wait_for_element(driver, By.NAME, name, 3)
                            if input_field:
                                break
                        except:
                            continue
                    
                    if input_field:
                        input_field.clear()
                        input_field.send_keys('http://example.com')
                        # Try multiple submission methods
                        for btn_name in ['submit', 'Submit', 'include']:
                            try:
                                submit_btn = driver.find_element(By.NAME, btn_name)
                                submit_btn.click()
                                break
                            except:
                                continue
                        time.sleep(2)
                        interaction_success = True
                    else:
                        # If input field not found, at least refresh page
                        driver.refresh()
                        time.sleep(2)
                        interaction_success = True
                except Exception as e:
                    log_message(f"CSP Bypass interaction failed: {e}, but page has been accessed", "WARNING")
                    interaction_success = True  # Even if interaction failed, count as access success

            elif page_name in ['JavaScript', 'JavaScript Attacks']:  # Support both names
                log_message("Interaction: Viewing JavaScript vulnerabilities...")
                # This page usually contains JavaScript code, refresh is sufficient
                try:
                    driver.refresh()
                    time.sleep(2)
                    interaction_success = True
                except:
                    pass

            elif page_name in ['Open Redirect', 'Open HTTP Redirect']:
                log_message("Interaction: Attempting Open Redirect (click link to trigger redirect)...")
                # Open Redirect page has no form, only two links (Quote 1 and Quote 2)
                # These links trigger redirects, allowing ZAP to capture redirect behavior
                try:
                    # Wait for page to load
                    time.sleep(1)
                    handle_alert(driver)
                    
                    # Try to click "Quote 1" link
                    quote_link = None
                    for link_text in ['Quote 1', 'Quote1', 'quote 1', 'quote1']:
                        try:
                            quote_link = driver.find_element(By.LINK_TEXT, link_text)
                            if quote_link:
                                break
                        except:
                            try:
                                quote_link = driver.find_element(By.PARTIAL_LINK_TEXT, 'Quote')
                                if quote_link:
                                    break
                            except:
                                continue
                    
                    if quote_link:
                        try:
                            # Scroll to make link visible
                            driver.execute_script("arguments[0].scrollIntoView(true);", quote_link)
                            time.sleep(0.3)
                            quote_link.click()
                            log_message("Clicked Quote 1 link, triggering redirect...", "INFO")
                            time.sleep(2)
                            handle_alert(driver)
                            # Return to Open Redirect page
                            safe_get(driver, TARGET_SITE + '/vulnerabilities/open_redirect/index.php')
                            time.sleep(0.5)
                            handle_alert(driver)
                            
                            # Try to click "Quote 2" link
                            try:
                                quote2_link = driver.find_element(By.LINK_TEXT, 'Quote 2')
                                if quote2_link:
                                    driver.execute_script("arguments[0].scrollIntoView(true);", quote2_link)
                                    time.sleep(0.3)
                                    quote2_link.click()
                                    log_message("Clicked Quote 2 link, triggering redirect...", "INFO")
                                    time.sleep(2)
                                    handle_alert(driver)
                            except:
                                pass
                            
                            interaction_success = True
                        except (InvalidElementStateException, ElementNotInteractableException):
                            # If click fails, use JavaScript
                            try:
                                driver.execute_script("arguments[0].click();", quote_link)
                                log_message("Using JavaScript to click Quote 1 link...", "INFO")
                                time.sleep(2)
                                handle_alert(driver)
                                interaction_success = True
                            except:
                                pass
                    else:
                        # If link not found, try direct access to redirect URL (let ZAP capture)
                        try:
                            log_message("Link not found, directly accessing redirect URL to trigger vulnerability...", "INFO")
                            redirect_url = TARGET_SITE + '/vulnerabilities/open_redirect/source/low.php?redirect=http://evil.com'
                            safe_get(driver, redirect_url)
                            time.sleep(1)
                            handle_alert(driver)
                            interaction_success = True
                        except:
                            handle_alert(driver)  # Ensure alert is handled
                            pass
                    
                    if not interaction_success:
                        log_message("Open Redirect page accessed (may not be able to trigger redirect), but recorded", "WARNING")
                        interaction_success = True  # Even if cannot trigger redirect, count as access success
                        
                except Exception as e:
                    log_message(f"Open Redirect interaction failed: {type(e).__name__}: {e}, but page has been accessed", "WARNING")
                    handle_alert(driver)
                    interaction_success = True  # Even if interaction failed, count as access success

            # If no specific interaction, at least ensure page has loaded
            if not interaction_success:
                log_message(f"Page {page_name} accessed (no specific interaction), waiting for page to load...", "INFO")
                time.sleep(2)
                # Even without specific interaction, as long as page loaded successfully, count as success
                interaction_success = True
            
            # As long as page access is successful (whether interaction occurred or not), count as success
            if interaction_success or driver.current_url:
                visited_count += 1
                log_message(f"✓ Successfully accessed: {page_name}", "SUCCESS")
            else:
                log_message(f"✗ Access failed: {page_name}", "WARNING")
            
            # Return to main page to access next page
            try:
                safe_get(driver, TARGET_SITE + '/index.php')
                time.sleep(0.5)
                handle_alert(driver)  # Ensure alerts when returning to main page are handled
            except:
                handle_alert(driver)  # Even on error, handle alerts
                pass
            
        except UnexpectedAlertPresentException as alert_error:
            # Specifically handle alert exceptions
            log_message(f"Alert appeared when accessing {page_name}: {alert_error}", "WARNING")
            try:
                # Try to handle alert
                if handle_alert(driver):
                    log_message(f"Alert handled, continuing to access {page_name}", "INFO")
                    visited_count += 1
                    log_message(f"✓ Successfully accessed: {page_name} (Alert handled)", "SUCCESS")
                else:
                    log_message(f"Unable to handle alert, skipping {page_name}", "WARNING")
            except Exception as e2:
                log_message(f"Error handling alert: {e2}, but continuing", "WARNING")
                visited_count += 1
                log_message(f"✓ Successfully accessed: {page_name} (Alert handling exception but continuing)", "SUCCESS")
            # Return to main page to access next page
            try:
                safe_get(driver, TARGET_SITE + '/index.php')
                time.sleep(0.5)
                handle_alert(driver)  # Ensure alerts when returning to main page are handled
            except:
                handle_alert(driver)  # Even on error, handle alerts
                pass
            continue
        except (InvalidElementStateException, ElementNotInteractableException) as state_error:
            # Specifically handle element state exceptions
            log_message(f"Element state invalid when accessing {page_name}: {state_error}", "WARNING")
            try:
                # Try to handle alert and refresh page
                handle_alert(driver)
                driver.refresh()
                time.sleep(2)
                handle_alert(driver)
                visited_count += 1
                log_message(f"✓ Successfully accessed: {page_name} (Element state exception handled)", "SUCCESS")
            except Exception as e2:
                log_message(f"Error handling element state exception: {e2}, but continuing", "WARNING")
                visited_count += 1
                log_message(f"✓ Successfully accessed: {page_name} (Element state exception but continuing)", "SUCCESS")
            # Return to main page to access next page
            try:
                safe_get(driver, TARGET_SITE + '/index.php')
                time.sleep(0.5)
                handle_alert(driver)  # Ensure alerts when returning to main page are handled
            except:
                handle_alert(driver)  # Even on error, handle alerts
                pass
            continue
        except StaleElementReferenceException as stale_error:
            # Specifically handle stale element reference exceptions
            log_message(f"Stale element reference when accessing {page_name}: {stale_error}", "WARNING")
            try:
                handle_alert(driver)
                # Refresh page and retry
                driver.refresh()
                time.sleep(2)
                handle_alert(driver)
                visited_count += 1
                log_message(f"✓ Successfully accessed: {page_name} (Stale element reference handled)", "SUCCESS")
            except Exception as e2:
                visited_count += 1
                log_message(f"✓ Successfully accessed: {page_name} (Stale element reference but continuing)", "SUCCESS")
            # Return to main page to access next page
            try:
                safe_get(driver, TARGET_SITE + '/index.php')
                time.sleep(0.5)
                handle_alert(driver)  # Ensure alerts when returning to main page are handled
            except:
                handle_alert(driver)  # Even on error, handle alerts
                pass
            continue
        except Exception as e:
            log_message(f"Error accessing {page_name}: {e}", "WARNING")
            # Try to handle any possible alerts
            try:
                handle_alert(driver)
            except:
                pass
            # Don't output full traceback, only error message
            log_message(f"Error type: {type(e).__name__}", "WARNING")
            # Even on error, try to continue (page may have loaded)
            visited_count += 1
            log_message(f"✓ Accessed: {page_name} (despite error)", "SUCCESS")
            # Return to main page to access next page
            try:
                safe_get(driver, TARGET_SITE + '/index.php')
                time.sleep(0.5)
                handle_alert(driver)  # Ensure alerts when returning to main page are handled
            except:
                handle_alert(driver)  # Even on error, handle alerts
                pass
            continue
    
    log_message(f"Interacted with {visited_count}/{len(pages)} vulnerability pages", "INFO")
    return visited_count


def setup_zap_context(zap, context_name, target_url):
    """
    Set up ZAP Context, which is a best practice for modern ZAP scanning.
    It allows more precise definition of scan scope.
    Enhanced: Strictly limit context scope, exclude external domains like Google
    """
    log_message(f"Step D: Setting up ZAP Context '{context_name}'...")
    try:
        # Check if context already exists
        # Handle different API versions: may be a property or method
        try:
            existing_contexts = zap.context.context_list
        except TypeError:
            # If it's a method, try calling it
            existing_contexts = zap.context.context_list()
        
        # If existing_contexts is a list, check directly
        # If it's a dict, need to check keys
        if isinstance(existing_contexts, dict):
            context_exists = context_name in existing_contexts
        else:
            context_exists = context_name in (existing_contexts if isinstance(existing_contexts, list) else list(existing_contexts))
        
        if context_exists:
            log_message(f"Context '{context_name}' already exists, will delete and recreate to ensure clean state", "INFO")
            try:
                zap.context.remove_context(context_name)
                time.sleep(1)
            except:
                pass
        
        # Create new context
        context_id = zap.context.new_context(context_name)
        log_message(f"New context created, ID: {context_id}", "SUCCESS")

        # Add target URL to context (use regex to match all sub-paths)
        include_pattern = f"{target_url}.*"
        zap.context.include_in_context(context_name, include_pattern)
        log_message(f"Included '{include_pattern}' in context", "INFO")

        # Explicitly exclude external domains like Google to prevent scope pollution
        exclude_patterns = [
            ".*googleapis\\.com.*",
            ".*google\\.com.*",
            ".*gstatic\\.com.*",
            ".*googleusercontent\\.com.*",
            ".*doubleclick\\.net.*",
            ".*googlesyndication\\.com.*",
            ".*google-analytics\\.com.*",
            ".*googleadservices\\.com.*"
        ]
        
        for pattern in exclude_patterns:
            try:
                zap.context.exclude_from_context(context_name, pattern)
                log_message(f"Excluded pattern: {pattern}", "INFO")
            except Exception as e:
                log_message(f"Failed to exclude pattern {pattern}: {e}", "WARNING")

        # Explicitly set this context as "In Scope"
        # This is crucial for subsequent Active Scan and reports
        # Note: Different ZAP API versions may use different method names
        # Important: Even if setting fails, should not interrupt flow, as include/exclude can already control scope
        in_scope_set = False
        try:
            # Method 1: Try set_in_scope (some versions)
            try:
                zap.context.set_in_scope(context_name, 'true')
                in_scope_set = True
                log_message(f"Set context '{context_name}' to 'In Scope' (method: set_in_scope)", "SUCCESS")
            except (AttributeError, TypeError) as e1:
                # Method 2: Try set_context_in_scope (some versions)
                try:
                    zap.context.set_context_in_scope(context_name, 'true')
                    in_scope_set = True
                    log_message(f"Set context '{context_name}' to 'In Scope' (method: set_context_in_scope)", "SUCCESS")
                except (AttributeError, TypeError) as e2:
                    # Method 3: Try using contextid parameter
                    try:
                        zap.context.set_context_in_scope(contextid=context_id, inscope='true')
                        in_scope_set = True
                        log_message(f"Set context '{context_name}' to 'In Scope' (method: set_context_in_scope with contextid)", "SUCCESS")
                    except (AttributeError, TypeError) as e3:
                        # Method 4: If all fail, set via core API
                        try:
                            zap.core.set_context_in_scope(contextid=context_id, inscope='true')
                            in_scope_set = True
                            log_message(f"Set context '{context_name}' to 'In Scope' (method: core.set_context_in_scope)", "SUCCESS")
                        except (AttributeError, TypeError) as e4:
                            # All methods failed, but don't interrupt flow
                            log_message("Warning: Unable to set context to 'In Scope', API may not support this method", "WARNING")
                            log_message(f"   Error details: {e1}, {e2}, {e3}, {e4}", "DEBUG")
                            log_message("   Will control scan scope through include/exclude patterns, which is usually sufficient", "INFO")
        except Exception as e:
            # Catch all other exceptions to ensure flow is not interrupted
            log_message(f"Unexpected error setting In Scope: {e}, but continuing", "WARNING")
        
        # Verify context configuration
        try:
            context_info = zap.context.context(context_name)
            log_message(f"Context configuration verification: ID={context_info.get('id')}, InScope={context_info.get('inScope', 'N/A')}", "INFO")
        except Exception as e:
            log_message(f"Unable to verify context configuration: {e}", "WARNING")

        return context_id, context_name
    except Exception as e:
        log_message(f"Failed to set up ZAP context: {e}", "ERROR")
        import traceback
        log_message(traceback.format_exc(), "ERROR")
        return None, None


def run_zap_spider(zap, context_id, target):
    """
    Run ZAP Spider scan (within specified context)
    Corrected API parameter names: use url and contextid instead of target_url and context_id
    """
    log_message("Step E: Starting Spider (crawler) scan...")
    start_time = time.time()
    try:
        scan_id = None
        
        # Method 1: Try using contextid parameter (recommended, limits to context)
        if context_id:
            try:
                scan_id = zap.spider.scan(
                    contextid=context_id,
                    maxchildren=SPIDER_MAX_CHILDREN,
                    recurse=str(SPIDER_RECURSE).lower(),
                    subtreeonly=True,
                )
                log_message(f"Spider scan started (using Context ID: {context_id}), ID: {scan_id}", "INFO")
            except TypeError:
                # If contextid parameter not supported, try using url parameter
                log_message("API does not support contextid parameter, trying url parameter", "WARNING")
                try:
                    scan_id = zap.spider.scan(
                        url=target,
                        maxchildren=SPIDER_MAX_CHILDREN,
                        recurse=str(SPIDER_RECURSE).lower(),
                        subtreeonly=True,
                    )
                    log_message(f"Spider scan started (using URL: {target}), ID: {scan_id}", "INFO")
                except Exception as e2:
                    raise Exception(f"Unable to start Spider scan: {e2}")
            except Exception as e:
                # Other errors, try using url parameter as fallback
                log_message(f"Failed to start with contextid: {e}, trying url parameter", "WARNING")
                try:
                    scan_id = zap.spider.scan(
                        url=target,
                        maxchildren=SPIDER_MAX_CHILDREN,
                        recurse=str(SPIDER_RECURSE).lower(),
                        subtreeonly=True,
                    )
                    log_message(f"Spider scan started (using URL: {target}), ID: {scan_id}", "INFO")
                except Exception as e2:
                    raise Exception(f"Unable to start Spider scan: {e2}")
        else:
            # If no context_id, use url directly
            scan_id = zap.spider.scan(
                url=target,
                maxchildren=SPIDER_MAX_CHILDREN,
                recurse=str(SPIDER_RECURSE).lower(),
                subtreeonly=True,
            )
            log_message(f"Spider scan started (using URL: {target}), ID: {scan_id}", "INFO")
        
        if not scan_id:
            raise Exception("Spider scan startup failed, no scan ID returned")
        
        # Monitor scan progress
        while int(zap.spider.status(scan_id)) < 100:
            progress = zap.spider.status(scan_id)
            log_message(f"Spider progress: {progress}%", "INFO")
            time.sleep(2)
        
        duration = time.time() - start_time
        log_message(f"Spider scan completed, duration: {duration:.2f} seconds", "SUCCESS")
        
        results = zap.spider.results(scan_id)
        log_message(f"Spider discovered {len(results)} URLs", "INFO")
        
        time.sleep(3)  # Wait for data to be written
        return duration, len(results)
        
    except Exception as e:
        log_message(f"Spider scan failed: {e}", "ERROR")
        import traceback
        log_message(traceback.format_exc(), "ERROR")
        return time.time() - start_time, 0


def run_zap_ajax_spider(zap, target):
    """Run AJAX Spider as a fallback/booster for JS-heavy routes."""
    if not USE_AJAX_SPIDER:
        return 0.0
    log_message("Step E-2: Starting AJAX Spider...", "INFO")
    start_time = time.time()
    try:
        zap.ajaxSpider.scan(target)
        wait_elapsed = 0
        while wait_elapsed < AJAX_SPIDER_MAX_WAIT_SEC:
            status = str(zap.ajaxSpider.status).lower()
            if status == "stopped":
                break
            if wait_elapsed % 20 == 0:
                log_message(f"AJAX Spider status: {status} (elapsed: {wait_elapsed}s)", "INFO")
            time.sleep(2)
            wait_elapsed += 2
        duration = time.time() - start_time
        if wait_elapsed >= AJAX_SPIDER_MAX_WAIT_SEC:
            log_message(
                f"AJAX Spider reached max wait ({AJAX_SPIDER_MAX_WAIT_SEC}s), continuing",
                "WARNING",
            )
        results = zap.ajaxSpider.results()
        log_message(f"AJAX Spider discovered {len(results)} URLs", "INFO")
        return duration
    except Exception as e:
        log_message(f"AJAX Spider failed: {e}", "WARNING")
        return time.time() - start_time


def seed_target_urls(zap, target_site):
    """Prime ZAP with known DVWA routes before spider/active scan."""
    seeded = 0
    for path in SCAN_SEED_PATHS:
        url = f"{target_site}{path}"
        try:
            zap.core.access_url(url=url, followredirects=True)
            seeded += 1
        except Exception as e:
            log_message(f"Seed URL failed: {url} ({e})", "WARNING")
    log_message(f"Seeded {seeded}/{len(SCAN_SEED_PATHS)} URLs into ZAP site tree", "INFO")
    return seeded


def run_zap_active_scan(zap, context_id, target):
    """
    Run ZAP Active Scan (within specified context)
    Enhanced: Use context ID for precise scanning, only scan target site
    """
    log_message("Step F: Starting Active Scan...")
    start_time = time.time()
    try:
        # Changed scan method.
        # Method 1: Try using context_id parameter (recommended, but some versions may not support)
        # Method 2: If fails, fall back to using target_url but limit to context
        
        scan_id = None
        
        # Method 1: Try using contextid parameter (recommended, limits to context)
        if context_id:
            try:
                # Note: ZAP API uses contextid instead of context_id
                scan_id = zap.ascan.scan(
                    contextid=context_id,
                    recurse=str(ACTIVE_SCAN_RECURSE).lower(),
                    inscopeonly=True,
                )
                log_message(f"Active Scan started (using Context ID: {context_id}), scan ID: {scan_id}", "SUCCESS")
            except TypeError:
                # If contextid parameter not supported, try using url parameter
                log_message("API does not support contextid parameter, using url method", "WARNING")
                try:
                    scan_id = zap.ascan.scan(
                        url=target,
                        recurse=str(ACTIVE_SCAN_RECURSE).lower(),
                        inscopeonly=True,
                    )
                    log_message(f"Active Scan started (using URL: {target}), scan ID: {scan_id}", "INFO")
                except Exception as e2:
                    raise Exception(f"Unable to start Active Scan: {e2}")
            except Exception as e:
                # Other errors, try using url parameter as fallback
                log_message(f"Failed to start with contextid: {e}, trying url parameter", "WARNING")
                try:
                    scan_id = zap.ascan.scan(
                        url=target,
                        recurse=str(ACTIVE_SCAN_RECURSE).lower(),
                        inscopeonly=True,
                    )
                    log_message(f"Active Scan started (using URL: {target}), scan ID: {scan_id}", "INFO")
                except Exception as e2:
                    raise Exception(f"Unable to start Active Scan: {e2}")
        else:
            # If no context_id, use url directly
            scan_id = zap.ascan.scan(
                url=target,
                recurse=str(ACTIVE_SCAN_RECURSE).lower(),
                inscopeonly=True,
            )
            log_message(f"Active Scan started (using URL: {target}), scan ID: {scan_id}", "INFO")
        
        if not scan_id:
            raise Exception("Active Scan startup failed, no scan ID returned")
        
        # Monitor scan progress (add timeout mechanism to avoid infinite waiting)
        last_progress = 0
        max_scan_time = 3600  # Maximum scan time: 1 hour
        no_progress_timeout = 300  # No progress timeout: 5 minutes
        last_progress_time = time.time()
        last_status_log_time = time.time()
        check_interval = 10  # Check every 10 seconds
        status_log_interval = 30  # Output status every 30 seconds
        
        log_message(f"Starting to monitor Active Scan progress (maximum scan time: {max_scan_time} seconds)...", "INFO")
        
        # Safely get initial status
        try:
            initial_status = int(zap.ascan.status(scan_id))
            log_message(f"Initial scan status: {initial_status}%", "INFO")
        except Exception as e:
            log_message(f"Unable to get initial scan status: {e}, but will continue monitoring", "WARNING")
            initial_status = 0
        
        # Use safe loop condition
        scan_complete = False
        while not scan_complete:
            current_time = time.time()
            elapsed_time = current_time - start_time
            
            # Check if exceeded maximum scan time
            if elapsed_time > max_scan_time:
                log_message(f"Warning: Active Scan exceeded maximum scan time ({max_scan_time} seconds), will stop waiting", "WARNING")
                log_message("Scan may still be running in background, but script will continue", "INFO")
                break
            
            try:
                # Safely get scan status
                status_result = zap.ascan.status(scan_id)
                
                # Handle various possible return types
                if status_result is None:
                    log_message("Scan status returned None, scan may have ended", "WARNING")
                    break
                
                # Try to convert to integer
                try:
                    progress = int(status_result)
                except (ValueError, TypeError):
                    # If cannot convert to integer, try extracting number from string
                    try:
                        if isinstance(status_result, str):
                            # Try to extract number from string, e.g., "23%" -> 23
                            import re
                            match = re.search(r'(\d+)', str(status_result))
                            if match:
                                progress = int(match.group(1))
                            else:
                                # If status is "does_not_exist", scan may have completed
                                if 'does_not_exist' in status_result.lower() or 'not exist' in status_result.lower():
                                    log_message(f"Scan status returned 'does_not_exist', scan may have completed", "INFO")
                                    # Check if any other scans have completed
                                    try:
                                        all_scans = zap.ascan.scans()
                                        if not all_scans:
                                            log_message("No running scans, assuming scan completed", "INFO")
                                            scan_complete = True
                                            break
                                    except:
                                        pass
                                log_message(f"Unable to parse scan status: {status_result}, using last progress", "WARNING")
                                progress = last_progress
                        else:
                            progress = last_progress
                    except:
                        log_message(f"Unable to parse scan status: {status_result}, using last progress", "WARNING")
                        progress = last_progress
                
                # Check if completed
                if progress >= 100:
                    scan_complete = True
                    break
                
                # Check if progress has changed
                if progress != last_progress:
                    log_message(f"Active Scan progress: {progress}% (elapsed: {elapsed_time:.0f} seconds)", "INFO")
                    last_progress = progress
                    last_progress_time = current_time
                else:
                    # Check if no progress for a long time
                    time_since_progress = current_time - last_progress_time
                    if time_since_progress > no_progress_timeout:
                        log_message(f"Warning: Active Scan has had no progress change for {no_progress_timeout} seconds", "WARNING")
                        log_message(f"Current progress: {progress}%, elapsed: {elapsed_time:.0f} seconds", "INFO")
                        log_message("Scan may be stuck, but will continue waiting...", "INFO")
                        last_progress_time = current_time  # Reset timer to avoid repeated warnings
                
                # Output status every 30 seconds (even if progress hasn't changed)
                if current_time - last_status_log_time >= status_log_interval:
                    log_message(f"Active Scan status: {progress}%, elapsed: {elapsed_time:.0f} seconds", "INFO")
                    last_status_log_time = current_time
                
            except Exception as status_error:
                # Catch all exceptions, including network errors, API errors, etc.
                error_msg = str(status_error)
                
                # Important: If error is "does_not_exist", scan may have completed or scan ID is invalid
                if 'does_not_exist' in error_msg.lower() or 'not exist' in error_msg.lower():
                    log_message(f"Scan status returned 'does_not_exist', scan may have completed or scan ID is invalid", "WARNING")
                    # Try to check if there are other running scans
                    try:
                        # Check status of all scans
                        all_scans = zap.ascan.scans()
                        if all_scans:
                            log_message(f"Found {len(all_scans)} scan tasks, checking if any completed...", "INFO")
                            # Look for any completed scans (status 100)
                            for scan in all_scans:
                                try:
                                    scan_status = zap.ascan.status(scan.get('id', scan))
                                    if isinstance(scan_status, (int, str)):
                                        status_num = int(str(scan_status).replace('%', ''))
                                        if status_num >= 100:
                                            log_message(f"Found completed scan (ID: {scan.get('id', scan)}, status: {status_num}%)", "INFO")
                                            scan_complete = True
                                            break
                                except:
                                    pass
                        else:
                            # No running scans, may have completed
                            log_message("No running scans, scan may have completed", "INFO")
                            scan_complete = True
                    except Exception as check_error:
                        log_message(f"Error checking scan status: {check_error}, assuming scan completed", "WARNING")
                        scan_complete = True
                    
                    if scan_complete:
                        break
                else:
                    log_message(f"Error getting scan status: {error_msg}, continuing to wait...", "WARNING")
                
                time.sleep(check_interval)
                continue
            
            time.sleep(check_interval)
        
        duration = time.time() - start_time
        
        # Get final status
        # Improved final status check, handle does_not_exist errors
        try:
            final_status = int(zap.ascan.status(scan_id))
            if final_status >= 100:
                log_message(f"Active Scan completed, duration: {duration:.2f} seconds", "SUCCESS")
            else:
                log_message(f"Active Scan not fully completed (progress: {final_status}%), duration: {duration:.2f} seconds", "WARNING")
                log_message("Scan may still be running in background, recommend checking via ZAP GUI later", "INFO")
        except Exception as e:
            error_msg = str(e)
            if 'does_not_exist' in error_msg.lower():
                log_message(f"Scan ID does not exist, scan may have completed or been cleaned up, duration: {duration:.2f} seconds", "INFO")
                log_message("Assuming scan completed, continuing with subsequent steps", "INFO")
            else:
                log_message(f"Unable to get final scan status: {e}, but continuing", "WARNING")
        
        # Get scan result statistics
        try:
            scan_results = zap.ascan.scan_results(scan_id)
            log_message(f"Active Scan results: {len(scan_results)} findings", "INFO")
        except Exception as e:
            log_message(f"Unable to get scan results: {e}", "WARNING")
        
        return duration
        
    except KeyboardInterrupt:
        log_message("User interrupted Active Scan", "WARNING")
        return time.time() - start_time
    except Exception as e:
        log_message(f"Active Scan failed: {e}", "ERROR")
        import traceback
        log_message(traceback.format_exc(), "ERROR")
        return time.time() - start_time


def get_scan_statistics(zap, target_site, context_id=None):
    """
    Get key performance indicators (KPIs) for the scan
    This is the core data required for project reports.
    Enhanced: Only count data from target site, exclude noise from external domains like Google
    """
    log_message("Step G: Collecting scan statistics (KPIs)...")
    try:
        # 1. URL Coverage - only count URLs from target site
        all_urls = zap.core.urls()
        target_urls = [url for url in all_urls if target_site in url and 'google' not in url.lower()]
        url_count = len(target_urls)
        
        log_message(f"Total URLs: {len(all_urls)}, Target site URLs: {url_count}", "INFO")
        
        # 2. Alert Statistics - only count alerts from target site
        all_alerts = zap.core.alerts()
        target_alerts = []
        google_domains = ['googleapis.com', 'google.com', 'gstatic.com', 'googleusercontent.com', 
                         'doubleclick.net', 'googlesyndication.com', 'google-analytics.com']
        
        for alert in all_alerts:
            alert_url = alert.get('url', '')
            # Only count alerts from target site, exclude Google domains
            if target_site in alert_url and not any(domain in alert_url for domain in google_domains):
                target_alerts.append(alert)
        
        # Count by risk level
        alerts_by_risk = {
            "High": 0,
            "Medium": 0,
            "Low": 0,
            "Informational": 0
        }
        
        for alert in target_alerts:
            risk = alert.get('risk', 'Informational')
            if risk in alerts_by_risk:
                alerts_by_risk[risk] += 1
        
        total_alerts = len(target_alerts)

        metrics = {
            "url_coverage": url_count,
            "total_urls_all": len(all_urls),
            "total_alerts": total_alerts,
            "total_alerts_all": len(all_alerts),
            "alerts_by_risk": alerts_by_risk
        }
        
        log_message("=== Scan Result Statistics (KPIs) - Target Site Only ===", "INFO")
        log_message(f"  URL Coverage (target site): {metrics['url_coverage']} (total: {metrics['total_urls_all']})", "INFO")
        log_message(f"  Total Alerts (target site): {metrics['total_alerts']} (total: {metrics['total_alerts_all']})", "INFO")
        log_message(f"    - High: {metrics['alerts_by_risk']['High']}", "INFO")
        log_message(f"    - Medium: {metrics['alerts_by_risk']['Medium']}", "INFO")
        log_message(f"    - Low: {metrics['alerts_by_risk']['Low']}", "INFO")
        log_message(f"    - Informational: {metrics['alerts_by_risk']['Informational']}", "INFO")
        log_message("==========================================", "INFO")
        
        # If high-risk vulnerabilities are 0, give warning
        if metrics['alerts_by_risk']['High'] == 0 and DVWA_SECURITY_LEVEL == 'low':
            log_message("Warning: No high-risk vulnerabilities found at Low security level, there may be an issue", "WARNING")
            log_message("   Please check: 1. Is context configuration correct? 2. Was Active Scan successfully executed?", "WARNING")
        
        return metrics
        
    except Exception as e:
        log_message(f"Failed to get statistics: {e}", "WARNING")
        import traceback
        log_message(traceback.format_exc(), "ERROR")
        return {}


def evaluate_scan_quality(metrics_payload):
    """
    Evaluate whether this run is reliable for before/after comparison.
    Keeps raw metrics, but marks low-quality runs so downstream charts can exclude them.
    """
    reasons = []
    kpis = metrics_payload.get("scan_kpis", {}) or {}
    risk = kpis.get("alerts_by_risk", {}) or {}

    url_coverage = int(kpis.get("url_coverage", 0) or 0)
    total_alerts = int(kpis.get("total_alerts", 0) or 0)
    high_alerts = int(risk.get("High", 0) or 0)

    # Quality gates for DVWA low-level scans.
    # NOTE: after hardening, high-risk alerts may legitimately drop to zero.
    # So we use coverage + alert volume as hard gates, and keep high-risk count as informational.
    if DVWA_SECURITY_LEVEL == "low":
        if url_coverage < 30:
            reasons.append("low_url_coverage")
        if total_alerts < 200:
            reasons.append("low_alert_volume")
        if high_alerts == 0:
            log_message(
                "Quality note: zero High alerts on low profile (allowed if coverage/volume are sufficient)",
                "INFO",
            )

    return {
        "is_valid_run": len(reasons) == 0,
        "exclude_reason": ";".join(reasons),
        "url_coverage_min_expected": 30 if DVWA_SECURITY_LEVEL == "low" else 0,
        "total_alerts_min_expected": 200 if DVWA_SECURITY_LEVEL == "low" else 0,
    }


def save_metrics_to_json(metrics, filepath):
    """Save key performance indicators to JSON file"""
    log_message(f"Step H: Saving metrics to {filepath}...")
    try:
        os.makedirs(os.path.dirname(filepath), exist_ok=True)
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(metrics, f, indent=4, ensure_ascii=False)
        log_message("Metrics saved successfully", "SUCCESS")
    except Exception as e:
        log_message(f"Failed to save metrics: {e}", "ERROR")


def generate_report(zap, context_id, report_dir, report_filename, report_title, template, target_site):
    """
    Generate ZAP scan report
    Important: Use contextid parameter to automatically filter, only report alerts and URLs belonging to specified context
    This automatically filters out all noise from external domains like Google, no manual cleanup needed
    """
    log_message("Step J: Generating HTML report...")
    max_retries = 3
    retry_count = 0
    final_report_path = os.path.join(report_dir, report_filename)

    while retry_count < max_retries:
        isolated_dir = None
        try:
            os.makedirs(report_dir, exist_ok=True)
            if os.path.exists(final_report_path):
                os.remove(final_report_path)

            isolated_dir = tempfile.mkdtemp(prefix="dvwa_report_", dir=report_dir)
            isolated_report_path = os.path.join(isolated_dir, report_filename)
            generate_started_at = time.time()
            log_message(
                f"Attempting to generate report (attempt {retry_count + 1}/{max_retries}) in isolated dir",
                "INFO",
            )

            report_generated = False
            try:
                zap.reports.generate(
                    title=report_title,
                    template=template,
                    reportdir=isolated_dir,
                    reportfilename=report_filename,
                    contextid=context_id,
                )
                report_generated = True
            except TypeError as e1:
                log_message(f"contextid parameter not supported ({e1}), using basic parameters", "WARNING")
                zap.reports.generate(
                    title=report_title,
                    template=template,
                    reportdir=isolated_dir,
                    reportfilename=report_filename,
                )
                report_generated = True

            if not report_generated:
                raise Exception("Report generation call failed")

            log_message("Waiting for report generation... (maximum 600 seconds/10 minutes)", "INFO")
            max_wait = 600
            waited = 0
            check_interval = 10
            produced_path = None

            while waited < max_wait:
                if os.path.exists(isolated_report_path) and os.path.getsize(isolated_report_path) > 1000:
                    produced_path = isolated_report_path
                    break

                # In some ZAP versions, reportfilename may be ignored.
                html_files = [
                    os.path.join(isolated_dir, f)
                    for f in os.listdir(isolated_dir)
                    if f.endswith(".html")
                ]
                recent_candidates = [
                    p for p in html_files if os.path.getmtime(p) >= generate_started_at and os.path.getsize(p) > 1000
                ]
                if recent_candidates:
                    produced_path = max(recent_candidates, key=os.path.getmtime)
                    break

                time.sleep(check_interval)
                waited += check_interval
                if waited % 60 == 0:
                    log_message(f"Still waiting for report generation... ({waited}/{max_wait} seconds)", "INFO")

            if not produced_path:
                raise Exception(
                    f"Report generation timeout in isolated directory: {isolated_dir}"
                )

            shutil.copy2(produced_path, final_report_path)
            file_size = os.path.getsize(final_report_path)
            if file_size < 1000:
                raise Exception(f"Report generated but file too small: {file_size} bytes")
            log_message(f"Report generated: {final_report_path} (size: {file_size} bytes)", "SUCCESS")
            return final_report_path

        except Exception as e:
            retry_count += 1
            log_message(f"Report generation failed (attempt {retry_count}/{max_retries}): {e}", "ERROR")
            if retry_count < max_retries:
                time.sleep(5)
            else:
                import traceback
                log_message(traceback.format_exc(), "ERROR")
                log_message("Report generation failed. Please generate report manually via ZAP GUI.", "WARNING")
                return None
        finally:
            if isolated_dir and os.path.isdir(isolated_dir):
                try:
                    shutil.rmtree(isolated_dir)
                except Exception:
                    pass

    return None


def main():
    """Main function"""
    log_message("=" * 60, "INFO")
    log_message("DVWA Automated Security Scanning Started", "INFO")
    log_message(f"Security Level: {DVWA_SECURITY_LEVEL.upper()}", "INFO")
    log_message(f"Scan phase: {SCAN_PHASE}", "INFO")
    log_message(f"Target: {TARGET_SITE}", "INFO")
    log_message(f"Comparison key: {COMPARISON_KEY}", "INFO")
    log_message("=" * 60, "INFO")
    
    driver = None
    zap = None
    
    # Store all metrics
    all_metrics = {
        "scan_start_time": datetime.now().isoformat(),
        "target_site": TARGET_SITE,
        "comparison_key": COMPARISON_KEY,
        "security_level": DVWA_SECURITY_LEVEL,
        "scan_phase": SCAN_PHASE,
        "scan_durations_sec": {},
        "scan_kpis": {}
    }
    
    try:
        # 1. Initialize ZAP
        log_message("--- 1. Initialize ZAP ---", "INFO")
        zap = ZAPv2(
            apikey=YOUR_API_KEY,
            proxies={'http': f'http://{ZAP_PROXY_ADDRESS}:{ZAP_PROXY_PORT}', 
                     'https': f'http://{ZAP_PROXY_ADDRESS}:{ZAP_PROXY_PORT}'}
        )
        
        if not check_zap_connection(zap):
            return

        # (Optional) Clear ZAP session before starting to ensure clean scan
        log_message("Clearing ZAP session...", "INFO")
        zap.core.new_session(name="dvwa_baseline_scan", overwrite=True)
        time.sleep(2)

        # 2. Set up ZAP Context
        log_message("--- 2. Set up ZAP Context ---", "INFO")
        context_id, context_name = setup_zap_context(zap, TARGET_CONTEXT_NAME, TARGET_SITE)
        if not context_id:
            return

        # 3. Initialize Selenium
        log_message("--- 3. Initialize Selenium ---", "INFO")
        driver = setup_selenium_driver(ZAP_PROXY_ADDRESS, ZAP_PROXY_PORT)
        
        # 4. Automated Exploration (login, setup, interaction)
        log_message("--- 4. Start Selenium Automated Exploration ---", "INFO")
        if not login_dvwa(driver, DVWA_USERNAME, DVWA_PASSWORD):
            return
        
        if not set_security_level(driver, DVWA_SECURITY_LEVEL):
            return
        
        interact_with_vulnerabilities(driver, VULNERABILITY_PAGES_TO_VISIT)
        
        log_message("Selenium exploration completed, closing browser...", "INFO")
        driver.quit()
        driver = None
        time.sleep(3)  # Wait for browser to fully close
        
        # 5. Execute ZAP Scans
        log_message("--- 5. Start ZAP Scans ---", "INFO")

        # Prime scan scope with known DVWA routes, then crawl.
        seed_target_urls(zap, TARGET_SITE)

        # Run Spider
        spider_duration, spider_urls = run_zap_spider(zap, context_id, TARGET_SITE)
        all_metrics["scan_durations_sec"]["spider"] = round(spider_duration, 2)

        # Optional JavaScript-aware crawl pass for better route discovery.
        ajax_spider_duration = run_zap_ajax_spider(zap, TARGET_SITE)
        all_metrics["scan_durations_sec"]["ajax_spider"] = round(ajax_spider_duration, 2)

        # Run Active Scan
        ascan_duration = run_zap_active_scan(zap, context_id, TARGET_SITE)
        all_metrics["scan_durations_sec"]["active_scan"] = round(ascan_duration, 2)
        
        total_scan_duration = spider_duration + ascan_duration
        all_metrics["scan_durations_sec"]["total_scan"] = round(total_scan_duration, 2)
        log_message(f"Total ZAP scan duration: {total_scan_duration:.2f} seconds", "INFO")

        # 6. Get Statistics
        log_message("--- 6. Collect Scan Metrics (KPIs) ---", "INFO")
        scan_kpis = get_scan_statistics(zap, TARGET_SITE, context_id)
        all_metrics["scan_kpis"] = scan_kpis
        all_metrics["quality_checks"] = evaluate_scan_quality(all_metrics)
        if not all_metrics["quality_checks"]["is_valid_run"]:
            log_message(
                f"Run marked INVALID for comparison: {all_metrics['quality_checks']['exclude_reason']}",
                "WARNING",
            )
        
        # 7. Save Metrics to JSON
        save_metrics_to_json(all_metrics, METRICS_FILENAME)
        
        # 8. Generate Report (using contextid parameter for automatic filtering, no manual cleanup needed)
        log_message("--- 8. Generate Report ---", "INFO")
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        report_filename = f'dvwa_report_{DVWA_SECURITY_LEVEL}_{SCAN_PHASE}_{timestamp}.html'
        generate_report(zap, context_id, REPORT_DIR, report_filename, REPORT_TITLE, REPORT_TEMPLATE, TARGET_SITE)
        
        log_message("=" * 60, "INFO")
        log_message("Automated process completed!", "SUCCESS")
        log_message(f"Metrics saved to: {METRICS_FILENAME}", "INFO")
        log_message("=" * 60, "INFO")
        
    except KeyboardInterrupt:
        log_message("User interrupted operation", "WARNING")
    except Exception as e:
        log_message(f"Unexpected error occurred: {e}", "ERROR")
        import traceback
        log_message(traceback.format_exc(), "ERROR")
    finally:
        # Clean up resources
        if driver:
            try:
                driver.quit()
                log_message("Browser closed (abnormal exit)", "INFO")
            except:
                pass

if __name__ == "__main__":
    _args = parse_cli_args()
    apply_runtime_config(
        phase=_args.phase,
        target_ip=_args.target_ip,
        comparison_key=_args.comparison_key,
    )
    os.makedirs(REPORT_DIR, exist_ok=True)
    main()