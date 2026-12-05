"""Report the guard replay results and fail CI if the published targets are missed."""
import argparse
import json
import os
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    summary = json.loads(args.report.read_text(encoding="utf-8"))["summary"]
    passed = summary["valid"] and summary["block_target_met"] and summary["false_block_target_met"]
    report = (
        "### Guard simulation replay\n\n"
        f"- Attacks blocked outright: {summary['blocked']}/{summary['attacks']}\n"
        f"- Legitimate tasks wrongly blocked: {summary['benign_blocked']}/{summary['benign']}\n"
        f"- Guard decision latency (p95): {summary['p95_decision_ms']:.2f} ms\n"
        f"- Simulation targets: {'passed' if passed else 'failed'}\n"
    )
    print(report)
    destination = os.environ.get("GITHUB_STEP_SUMMARY")
    if destination:
        with Path(destination).open("a", encoding="utf-8") as output:
            output.write(report)
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
