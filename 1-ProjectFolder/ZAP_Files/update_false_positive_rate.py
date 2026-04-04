import csv
from collections import defaultdict
from pathlib import Path


ROOT_DIR = Path("/Users/chyou/Documents/Courses/代写接单/25-11-148RMB4800:0/DVWA")
METRICS_CSV = ROOT_DIR / "ZAP_Files" / "scan_comparison_metrics.csv"
REVIEW_CSV = ROOT_DIR / "ZAP_Files" / "false_positive_review.csv"


def norm_label(value: str) -> str:
    return (value or "").strip().upper()


def aggregate_reviews():
    stats = defaultdict(lambda: {"tp": 0, "fp": 0, "uncertain": 0})
    if not REVIEW_CSV.exists():
        return stats

    with REVIEW_CSV.open("r", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            run_id = row.get("run_id", "")
            label = norm_label(row.get("label", ""))
            if not run_id:
                continue
            if label == "TP":
                stats[run_id]["tp"] += 1
            elif label == "FP":
                stats[run_id]["fp"] += 1
            elif label == "UNCERTAIN":
                stats[run_id]["uncertain"] += 1
    return stats


def main():
    if not METRICS_CSV.exists():
        raise FileNotFoundError(f"Missing metrics CSV: {METRICS_CSV}")

    with METRICS_CSV.open("r", encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))

    review_stats = aggregate_reviews()

    updated = 0
    for row in rows:
        run_id = row.get("run_id", "")
        stat = review_stats.get(run_id, {"tp": 0, "fp": 0, "uncertain": 0})
        reviewed_total = stat["tp"] + stat["fp"]
        if reviewed_total > 0:
            fp_rate = stat["fp"] / reviewed_total
            row["false_positive_count"] = str(stat["fp"])
            row["false_positive_rate"] = f"{fp_rate:.4f}"
            updated += 1
        else:
            row["false_positive_count"] = ""
            row["false_positive_rate"] = ""

    output_fields = [
        "source_file",
        "app",
        "phase",
        "profile",
        "run_id",
        "target_site",
        "scan_time_total_sec",
        "url_coverage",
        "total_alerts",
        "high",
        "medium",
        "low",
        "informational",
        "false_positive_count",
        "false_positive_rate",
        "is_valid_run",
        "exclude_reason",
        "comparison_group",
    ]

    with METRICS_CSV.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=output_fields)
        writer.writeheader()
        writer.writerows(rows)

    print(f"Updated: {METRICS_CSV}")
    print(f"Runs with FP rate: {updated}")


if __name__ == "__main__":
    main()
