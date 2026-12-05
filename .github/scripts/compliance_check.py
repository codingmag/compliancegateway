"""Run ComplianceGate and publish the CI outcome without echoing target text."""

import argparse
from collections import Counter
import json
import os
import re
import subprocess
from pathlib import Path


ROUTES = ("AutoBlock", "AutoWarn", "HumanReview")


def run():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checker", type=Path)
    parser.add_argument("target", type=Path)
    parser.add_argument("--judge", action="store_true")
    args = parser.parse_args()

    command = ["dotnet", str(args.checker), "check", str(args.target), "--format", "json"]
    if args.judge:
        command.append("--llm-judge")
    result = subprocess.run(command, capture_output=True, text=True)
    counts = Counter()

    try:
        report = json.loads(result.stdout)
        if result.returncode not in (0, 1, 2) or report["ExitCode"] != result.returncode:
            raise ValueError("Invalid checker status")
        for finding in report["Findings"]:
            route = finding["Routing"]
            rule = finding["RuleId"]
            if route not in ROUTES or not re.fullmatch(r"[A-Z]+-[0-9]{3}", rule):
                raise ValueError("Invalid finding")
            counts[(route, rule)] += 1
        expected = 1 if any(route == "AutoBlock" for route, _ in counts) else (
            2 if any(route == "HumanReview" for route, _ in counts) else 0
        )
        if result.returncode != expected:
            raise ValueError("Checker status does not match finding routes")
    except (ValueError, KeyError, TypeError):
        outcome = "Scan failed or returned an invalid report."
        status = 1
        counts.clear()
    else:
        status = result.returncode
        outcome = {0: "Passed", 1: "Blocked", 2: "Human review required"}[status]

    lines = ["## Compliance Gate", "", outcome]
    if counts:
        lines.extend(["", "| Routing | Rule | Count |", "| --- | --- | ---: |"])
        lines.extend(f"| {route} | `{rule}` | {count} |" for (route, rule), count in sorted(counts.items()))
    if args.judge:
        diagnostic = result.stderr.splitlines()
        if any(line.startswith("LLM judge completed (") for line in diagnostic):
            judge_status = "completed"
        elif any(line.startswith("LLM judge skipped:") for line in diagnostic):
            judge_status = "skipped because its dedicated key was unavailable"
        else:
            judge_status = "unavailable"
        lines.extend(["", f"Luna review {judge_status}."])

    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with Path(summary).open("a", encoding="utf-8") as file:
            file.write("\n".join(lines) + "\n")
    output = os.environ.get("GITHUB_OUTPUT")
    if output:
        with Path(output).open("a", encoding="utf-8") as file:
            file.write(f"needs_review={str(status == 2).lower()}\n")
    if status == 2:
        print("::warning::Compliance findings require human review. See the job summary.")
    print(outcome)
    return 1 if status == 1 else 0


if __name__ == "__main__":
    raise SystemExit(run())
