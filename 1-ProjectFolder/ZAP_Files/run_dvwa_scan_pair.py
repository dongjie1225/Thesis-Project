#!/usr/bin/env python3
"""
Run DVWA before_fix and after_fix scans in sequence, then optionally refresh metrics CSV and plots.

Run from anywhere; scans execute with cwd = repository root so ./ZAP_Files/ matches compile_scan_metrics.py.

Example:
  python run_dvwa_scan_pair.py \\
    --before-target 127.0.0.1:4280 \\
    --after-target 127.0.0.1:4280 \\
    --pipeline

If before and after use the same DVWA instance, pass the same --before-target and --after-target
and swap code/config between runs manually, or use two deployments with different hosts.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from datetime import datetime
from pathlib import Path


def repo_root() -> Path:
    # .../DVWA/1-ProjectFolder/ZAP_Files/this_file.py -> DVWA
    return Path(__file__).resolve().parent.parent.parent


def main() -> int:
    parser = argparse.ArgumentParser(description="Run DVWA before_fix + after_fix ZAP scans.")
    parser.add_argument(
        "--before-target",
        default="127.0.0.1:4280",
        metavar="HOST[:PORT]",
        help="DVWA for before_fix (host:port or http:// URL).",
    )
    parser.add_argument(
        "--after-target",
        default="127.0.0.1:4280",
        metavar="HOST[:PORT]",
        help="DVWA for after_fix.",
    )
    parser.add_argument(
        "--pipeline",
        action="store_true",
        help="After scans: compile_scan_metrics, auto_fill_fp_review, update_false_positive_rate, plot_scan_comparison.",
    )
    parser.add_argument(
        "--comparison-key",
        default=None,
        help="Logical experiment key. If omitted, a timestamp key is generated.",
    )
    parser.add_argument(
        "--allow-same-target",
        action="store_true",
        help="Allow before/after using same target (unsafe for causal comparison).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print commands only.",
    )
    args = parser.parse_args()

    root = repo_root()
    scan_script = root / "1-ProjectFolder" / "ZAP_Files" / "auto_login_dvwa.py"
    scripts_dir = root / "1-ProjectFolder" / "ZAP_Files"

    if not scan_script.is_file():
        print(f"Missing: {scan_script}", file=sys.stderr)
        return 1

    py = sys.executable
    comparison_key = args.comparison_key or f"dvwa_{datetime.now().strftime('%Y%m%d_%H%M%S')}"

    if (args.before_target == args.after_target) and not args.allow_same_target:
        print(
            "Refusing to run: --before-target and --after-target are identical.\n"
            "Use two environments OR pass --allow-same-target explicitly.",
            file=sys.stderr,
        )
        return 2

    def run_scan(phase: str, target: str) -> int:
        cmd = [
            py,
            str(scan_script),
            "--phase",
            phase,
            "--target-ip",
            target,
            "--comparison-key",
            comparison_key,
        ]
        print(f"\n--- {phase} @ {target} (comparison_key={comparison_key}) ---\n{' '.join(cmd)}\n")
        if args.dry_run:
            return 0
        r = subprocess.run(cmd, cwd=str(root))
        return r.returncode

    rc = run_scan("before_fix", args.before_target)
    if rc != 0:
        return rc
    rc = run_scan("after_fix", args.after_target)
    if rc != 0:
        return rc

    if args.pipeline:
        steps = [
            "compile_scan_metrics.py",
            "auto_fill_fp_review.py",
            "update_false_positive_rate.py",
            "plot_scan_comparison.py",
        ]
        for name in steps:
            path = scripts_dir / name
            cmd = [py, str(path)]
            print(f"\n--- {name} ---\n{' '.join(cmd)}\n")
            if args.dry_run:
                continue
            r = subprocess.run(cmd, cwd=str(root))
            if r.returncode != 0:
                print(f"Step failed: {name} (exit {r.returncode})", file=sys.stderr)
                return r.returncode

    print("\nDone.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
