import csv
import json
from pathlib import Path


ROOT_DIR = Path("/Users/chyou/Documents/Courses/代写接单/25-11-148RMB4800:0/DVWA")
SEARCH_DIRS = [
    ROOT_DIR / "ZAP_Files",
    ROOT_DIR / "1-ProjectFolder" / "ZAP_Files",
]
OUTPUT_CSV = ROOT_DIR / "ZAP_Files" / "scan_comparison_metrics.csv"


def merge_reason(existing: str, new_reason: str) -> str:
    parts = [p for p in (existing or "").split(";") if p]
    if new_reason and new_reason not in parts:
        parts.append(new_reason)
    return ";".join(parts)


def remove_reason(existing: str, reason_to_remove: str) -> str:
    return ";".join([p for p in (existing or "").split(";") if p and p != reason_to_remove])


def app_name(file_name: str) -> str:
    name = file_name.lower()
    if "dvwa" in name:
        return "dvwa"
    if "juice" in name:
        return "juice_shop"
    return "unknown"


def profile_name(data: dict, file_name: str) -> str:
    level = str(data.get("security_level", "")).strip()
    if level:
        return level
    if "baseline" in file_name.lower():
        return "baseline"
    return "unknown"

def phase_name(data: dict, file_name: str) -> str:
    phase = str(data.get("scan_phase", "")).strip()
    if phase:
        return phase
    lower = file_name.lower()
    if "after_fix" in lower:
        return "after_fix"
    if "before_fix" in lower or "baseline" in lower:
        return "before_fix"
    return "before_fix"


def parse_metrics(path: Path) -> dict:
    with path.open("r", encoding="utf-8") as f:
        data = json.load(f)

    kpis = data.get("scan_kpis", {})
    durations = data.get("scan_durations_sec", {})
    risk = kpis.get("alerts_by_risk", {})
    qc = data.get("quality_checks", {}) or {}
    target_site = data.get("target_site", "")

    # Fallback quality checks for legacy metrics JSON without quality_checks.
    default_valid = bool(qc.get("is_valid_run", True))
    exclude_reason = str(qc.get("exclude_reason", "")).strip()
    if app_name(path.name) == "dvwa" and profile_name(data, path.name) == "low":
        exclude_reason = remove_reason(exclude_reason, "no_high_alerts_low_profile")
        if (kpis.get("url_coverage", 0) or 0) < 30:
            default_valid = False
            exclude_reason = merge_reason(exclude_reason, "low_url_coverage")
        if (kpis.get("total_alerts", 0) or 0) < 200:
            default_valid = False
            exclude_reason = merge_reason(exclude_reason, "low_alert_volume")
        # Recompute validity using hard gates only.
        if exclude_reason == "":
            default_valid = True

    return {
        "source_file": str(path),
        "app": app_name(path.name),
        "phase": phase_name(data, path.name),
        "profile": profile_name(data, path.name),
        "run_id": data.get("scan_start_time", ""),
        "target_site": target_site,
        "scan_time_total_sec": durations.get("total_scan", ""),
        "url_coverage": kpis.get("url_coverage", ""),
        "total_alerts": kpis.get("total_alerts", ""),
        "high": risk.get("High", 0),
        "medium": risk.get("Medium", 0),
        "low": risk.get("Low", 0),
        "informational": risk.get("Informational", 0),
        # Fill after manual alert review.
        "false_positive_count": "",
        "false_positive_rate": "",
        "is_valid_run": str(default_valid).lower(),
        "exclude_reason": exclude_reason,
        "comparison_group": f"{app_name(path.name)}|{target_site}",
    }


def main():
    files = []
    for directory in SEARCH_DIRS:
        files.extend(directory.glob("*metrics*.json"))
    rows = [parse_metrics(p) for p in sorted(files)]

    # Cross-run comparability check: each app should use a consistent target site.
    # We pick the most recent after_fix target as canonical where possible.
    canonical_target = {}
    for app in sorted({r["app"] for r in rows}):
        app_rows = [r for r in rows if r["app"] == app]
        after_rows = sorted(
            [r for r in app_rows if r.get("phase") == "after_fix" and r.get("target_site")],
            key=lambda x: x.get("run_id", ""),
        )
        if after_rows:
            canonical_target[app] = after_rows[-1]["target_site"]
        else:
            with_target = [r for r in app_rows if r.get("target_site")]
            if with_target:
                canonical_target[app] = with_target[0]["target_site"]

    for row in rows:
        app = row.get("app", "")
        expected_target = canonical_target.get(app, "")
        if expected_target and row.get("target_site") != expected_target:
            row["is_valid_run"] = "false"
            row["exclude_reason"] = merge_reason(row.get("exclude_reason", ""), "target_mismatch")

    OUTPUT_CSV.parent.mkdir(parents=True, exist_ok=True)
    with OUTPUT_CSV.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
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
            ],
        )
        writer.writeheader()
        writer.writerows(rows)

    print(f"Saved: {OUTPUT_CSV}")
    print(f"Rows: {len(rows)}")


if __name__ == "__main__":
    main()
