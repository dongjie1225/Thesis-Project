import csv
import re
from datetime import datetime
from pathlib import Path


ROOT_DIR = Path("/Users/chyou/Documents/Courses/代写接单/25-11-148RMB4800:0/DVWA")
METRICS_CSV = ROOT_DIR / "ZAP_Files" / "scan_comparison_metrics.csv"
REVIEW_CSV = ROOT_DIR / "ZAP_Files" / "false_positive_review.csv"


def parse_run_time(run_id: str):
    if not run_id:
        return None
    try:
        return datetime.fromisoformat(run_id)
    except ValueError:
        return None


def collect_reports(patterns, directories):
    files = []
    seen = set()
    for d in directories:
        for pattern in patterns:
            for p in d.glob(pattern):
                if p not in seen:
                    files.append(p)
                    seen.add(p)
    return files


def pick_report_for_metric(metric: dict) -> Path:
    app = metric.get("app", "")
    phase = metric.get("phase", "before_fix")
    run_time = parse_run_time(metric.get("run_id", ""))

    if app == "dvwa":
        if phase == "after_fix":
            patterns = ["dvwa_report*_after_fix*.html", "dvwa_report_low_*.html", "dvwa_report*.html"]
            directories = [ROOT_DIR / "ZAP_Files", ROOT_DIR / "1-ProjectFolder" / "ZAP_Files"]
        else:
            patterns = ["dvwa_report*_baseline*.html", "dvwa_report_low_*.html", "dvwa_report*.html"]
            directories = [ROOT_DIR / "1-ProjectFolder" / "ZAP_Files", ROOT_DIR / "ZAP_Files"]
    elif app == "juice_shop":
        if phase == "after_fix":
            patterns = ["juice_shop_report_after_fix_*.html", "juice_shop_report*.html"]
            directories = [ROOT_DIR / "ZAP_Files", ROOT_DIR / "1-ProjectFolder" / "ZAP_Files"]
        else:
            patterns = ["juice_shop_report_baseline_*.html", "1_juice_shop_report_baseline_*.html", "juice_shop_report*.html"]
            directories = [ROOT_DIR / "ZAP_Files", ROOT_DIR / "1-ProjectFolder" / "ZAP_Files"]
    else:
        raise FileNotFoundError(f"Unsupported app in metric row: {app}")

    candidates = collect_reports(patterns, directories)
    if not candidates:
        raise FileNotFoundError(f"No report found for app={app}, phase={phase}")

    if run_time is None:
        return max(candidates, key=lambda p: p.stat().st_mtime)

    def score(path: Path):
        ts = datetime.fromtimestamp(path.stat().st_mtime)
        delta = abs((ts - run_time).total_seconds())
        name = path.name.lower()
        phase_hint = 0
        if phase == "after_fix" and "after_fix" in name:
            phase_hint = -3600
        if phase == "before_fix" and "baseline" in name:
            phase_hint = -3600
        # lower score is better
        return delta + phase_hint

    return min(candidates, key=score)


def read_metric_rows():
    rows = []
    with METRICS_CSV.open("r", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            rows.append(row)
    return rows


def parse_alert_table(report_path: Path):
    html = report_path.read_text(encoding="utf-8", errors="ignore")
    # Keep only summary alert table section to avoid parsing detail blocks.
    start = html.find("<h3>Alerts</h3>")
    end = html.find("<h3>Alert Detail</h3>")
    if start == -1 or end == -1 or end <= start:
        section = html
    else:
        section = html[start:end]

    row_pattern = re.compile(
        r'<td><a href="#[^"]+">([^<]+)</a></td>\s*'
        r'<td[^>]*>([^<]+)</td>\s*'
        r'<td[^>]*>(\d+)</td>',
        re.IGNORECASE | re.DOTALL,
    )
    rows = []
    for name, risk, count in row_pattern.findall(section):
        rows.append(
            {
                "alert_name": re.sub(r"\s+", " ", name).strip(),
                "risk": re.sub(r"\s+", " ", risk).strip(),
                "instances": int(count),
            }
        )
    return rows


def auto_label(alert_name: str, risk: str) -> str:
    # Conservative default: TP for High/Medium, a few noisy classes as FP.
    noisy_keywords = [
        "User Agent Fuzzer",
        "Cross-Domain JavaScript Source File Inclusion",
    ]
    if any(k.lower() in alert_name.lower() for k in noisy_keywords):
        return "FP"
    if risk in {"High", "Medium"}:
        return "TP"
    return "TP"


def main():
    metric_rows = read_metric_rows()
    all_rows = []
    for metric in metric_rows:
        app = metric.get("app", "")
        run_id = metric.get("run_id", "")
        profile = metric.get("profile", "")
        report = pick_report_for_metric(metric)

        alerts = parse_alert_table(report)
        for alert in alerts:
            label = auto_label(alert["alert_name"], alert["risk"])
            all_rows.append(
                {
                    "run_id": run_id,
                    "app": app,
                    "profile": profile,
                    "alert_name": alert["alert_name"],
                    "risk": alert["risk"],
                    "label": label,
                    "notes": f"auto_from_report report={report.name} instances={alert['instances']}",
                }
            )

    with REVIEW_CSV.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "run_id",
                "app",
                "profile",
                "alert_name",
                "risk",
                "label",
                "notes",
            ],
        )
        writer.writeheader()
        writer.writerows(all_rows)

    print(f"Saved: {REVIEW_CSV}")
    print(f"Rows: {len(all_rows)}")


if __name__ == "__main__":
    main()
