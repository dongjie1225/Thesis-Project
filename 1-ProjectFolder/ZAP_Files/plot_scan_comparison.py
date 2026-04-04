import csv
from pathlib import Path

import matplotlib.pyplot as plt


ROOT_DIR = Path("/Users/chyou/Documents/Courses/代写接单/25-11-148RMB4800:0/DVWA")
INPUT_CSV = ROOT_DIR / "ZAP_Files" / "scan_comparison_metrics.csv"
OUTPUT_DIR = ROOT_DIR / "ZAP_Files" / "charts"


def load_rows():
    with INPUT_CSV.open("r", encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def to_float(v):
    try:
        return float(v)
    except Exception:
        return 0.0


def sort_key(row):
    return (row.get("app", ""), row.get("phase", ""), row.get("run_id", ""))


def is_valid_row(row):
    v = str(row.get("is_valid_run", "true")).strip().lower()
    return v in {"true", "1", "yes", "y"}


def labels(rows):
    return [f"{r['app']}\n{r['phase']}" for r in rows]


def plot_scan_time(rows):
    x = labels(rows)
    y = [to_float(r.get("scan_time_total_sec")) for r in rows]
    plt.figure(figsize=(8, 4.8))
    plt.bar(x, y)
    plt.ylabel("Seconds")
    plt.title("Scan Time Comparison")
    plt.tight_layout()
    plt.savefig(OUTPUT_DIR / "01_scan_time_comparison.png", dpi=180)
    plt.close()


def plot_url_coverage(rows):
    x = labels(rows)
    y = [to_float(r.get("url_coverage")) for r in rows]
    plt.figure(figsize=(8, 4.8))
    plt.bar(x, y)
    plt.ylabel("URLs")
    plt.title("URL Coverage Comparison")
    plt.tight_layout()
    plt.savefig(OUTPUT_DIR / "02_url_coverage_comparison.png", dpi=180)
    plt.close()


def plot_risk_distribution(rows):
    x = list(range(len(rows)))
    tick_labels = labels(rows)

    high = [to_float(r.get("high")) for r in rows]
    medium = [to_float(r.get("medium")) for r in rows]
    low = [to_float(r.get("low")) for r in rows]
    info = [to_float(r.get("informational")) for r in rows]

    plt.figure(figsize=(8.2, 5.0))
    plt.bar(x, high, label="High")
    plt.bar(x, medium, bottom=high, label="Medium")
    bottom_low = [high[i] + medium[i] for i in range(len(rows))]
    plt.bar(x, low, bottom=bottom_low, label="Low")
    bottom_info = [bottom_low[i] + low[i] for i in range(len(rows))]
    plt.bar(x, info, bottom=bottom_info, label="Informational")

    plt.xticks(x, tick_labels)
    plt.ylabel("Alert Count")
    plt.title("Risk Distribution (Stacked)")
    plt.legend()
    plt.tight_layout()
    plt.savefig(OUTPUT_DIR / "03_risk_distribution_stacked.png", dpi=180)
    plt.close()


def plot_false_positive_rate(rows):
    x = labels(rows)
    # Use a more informative metric than constant rule-level FP rate:
    # reviewed FP count normalized by total alert volume.
    y = []
    for r in rows:
        total_alerts = to_float(r.get("total_alerts"))
        fp_count = to_float(r.get("false_positive_count"))
        y.append((fp_count / total_alerts * 1000.0) if total_alerts > 0 else 0.0)
    plt.figure(figsize=(8, 4.8))
    plt.bar(x, y)
    plt.ylabel("FP / 1000 alerts")
    plt.title("Reviewed False Positives per 1000 Alerts")
    plt.tight_layout()
    plt.savefig(OUTPUT_DIR / "04_false_positive_rate_comparison.png", dpi=180)
    plt.close()


def main():
    all_rows = sorted(load_rows(), key=sort_key)
    rows = [r for r in all_rows if is_valid_row(r)]
    excluded = [r for r in all_rows if not is_valid_row(r)]
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    if not rows:
        raise RuntimeError("No valid rows to plot. Check is_valid_run/exclude_reason in scan_comparison_metrics.csv")

    plot_scan_time(rows)
    plot_url_coverage(rows)
    plot_risk_distribution(rows)
    plot_false_positive_rate(rows)

    print(f"Saved charts to: {OUTPUT_DIR}")
    print("Generated: 4")
    if excluded:
        print("Excluded rows:")
        for r in excluded:
            print(f"- {r.get('app')} {r.get('phase')} ({r.get('run_id')}): {r.get('exclude_reason', 'invalid_run')}")


if __name__ == "__main__":
    main()
