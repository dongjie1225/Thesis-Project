import csv
from pathlib import Path


ROOT_DIR = Path("/Users/chyou/Documents/Courses/代写接单/25-11-148RMB4800:0/DVWA")
METRICS_CSV = ROOT_DIR / "ZAP_Files" / "scan_comparison_metrics.csv"
REVIEW_CSV = ROOT_DIR / "ZAP_Files" / "false_positive_review.csv"


def main():
    if not METRICS_CSV.exists():
        raise FileNotFoundError(f"Missing metrics CSV: {METRICS_CSV}")

    with METRICS_CSV.open("r", encoding="utf-8", newline="") as f:
        metrics_rows = list(csv.DictReader(f))

    rows = []
    for row in metrics_rows:
        rows.append(
            {
                "run_id": row.get("run_id", ""),
                "app": row.get("app", ""),
                "profile": row.get("profile", ""),
                "alert_name": "",
                "risk": "",
                # Allowed: TP / FP / UNCERTAIN
                "label": "",
                "notes": "",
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
        writer.writerows(rows)

    print(f"Saved: {REVIEW_CSV}")
    print("Fill one row per reviewed alert. label in: TP, FP, UNCERTAIN")


if __name__ == "__main__":
    main()
