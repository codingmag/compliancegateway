# AI App Compliance Gate

A lightweight, offline-first compliance checker for AI applications. The `.NET 10` solution pairs a small compliant reference app with a C# command-line scanner that checks repositories across languages for high-signal security, LLM safety, observability, and governance issues.

## Requirements

- .NET 10 SDK
- Docker is optional and can run the checker without a local SDK.

## Quick start

Run the reference app in deterministic mock mode. It requires no API key.

```sh
MOCK_LLM=true APP_AUTH_USER=reviewer APP_AUTH_PASS=local-only ASPNETCORE_URLS=http://127.0.0.1:5080 dotnet run --project src/ReferenceApp
```

From a second terminal, check the ReferenceApp and, if you have the local QA fixture, the flawed Python app described in the test-app requirements. Substitute any local app directory as the scan target.

```sh
dotnet run --project src/ComplianceGate -- check src/ReferenceApp
dotnet run --project src/ComplianceGate -- check src/PythonReferenceApp
dotnet run --project src/ComplianceGate -- check "$HOME/test-apps/flawed-python-app" --format json
```

The Python reference app is a small FastAPI, mock-only target with `/health` and an authenticated `/summarize` endpoint. It never calls an LLM; it illustrates cross-stack scanning rather than feature parity with the C# app (for example, it does not implement rate limiting). To run it locally with Python 3.9 or later:

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install -r src/PythonReferenceApp/requirements.txt
APP_AUTH_USER=reviewer APP_AUTH_PASS=local-only uvicorn app:app --app-dir src/PythonReferenceApp --host 127.0.0.1 --port 5081
```

Its mock response and structured log contain no provider credentials. Use the same synthetic credentials to call `/summarize`. A clean scan demonstrates the implemented heuristics and is not a security certification.

Run the test suite.

```sh
dotnet test
```

The checker runs deterministic static checks without network access or credentials. Exit `0` passes and can include warnings. Exit `1` signals a block or scan error. Exit `2` requests human review when no block applies. `--strict` treats warnings as blocks. Use `--format json` for machine-readable output.

## Docker fallback

Build the checker image, then run it without network access against a read-only mount of the target directory.

```sh
docker build --tag compliance-gate .
docker run --rm --network none --read-only \
  --mount "type=bind,source=$PWD/src/ReferenceApp,target=/target,readonly" \
  compliance-gate check /target --format json
```

## Optional semantic review

The `--llm-judge` option requests a single, stateless semantic review. It requires the checker-specific `ComplianceLlm:ApiKey` in the local `appsettings.Local.json` or `COMPLIANCE_LLM_API_KEY` environment variable. The checker does not use `OPENAI_API_KEY` as a fallback. Without its dedicated key, semantic review skips with a status message and deterministic scanning continues.

Source sent for semantic review is bounded and secret-redacted, and is treated as untrusted data. The judge has no tools and its findings are advisory, routed only to human review.

## What it checks

The scanner applies 13 heuristic rules across C#, Python, JavaScript and TypeScript, and common configuration files.

| Area | Rule IDs | Examples |
| --- | --- | --- |
| Secrets | `SEC-001`–`SEC-003` | Embedded credentials, committed local secrets, and credentials written to logs |
| Authentication | `AUTH-001`–`AUTH-003` | Unprotected routes, weak credentials, and unsafe comparison or CORS settings |
| LLM safety | `LLM-001`–`LLM-004` | Dangerous execution sinks, prompt injection, missing call bounds, and sensitive data or tool use requiring review |
| Operations | `OBS-001`–`OBS-002` | Swallowed exceptions and operational visibility gaps |
| Governance | `GOV-001` | Missing or elevated-risk compliance manifest settings |

The checker reads target files as data. It does not execute target applications. File traversal stays within the selected target directory, with symlink and size protections.

## Approach

The PO / Solution Architect defines a slice and its acceptance checks, Dev implements it, Reviewer inspects the design and security boundaries, and QA verifies the result. The initial checker walk passed ordinary symlink tests. Review found a race between inspecting and opening a path, which led to handle-relative file access and concurrent replacement tests. Cross-stack fixtures then helped verify the rules against Python, JavaScript, and C#.

The Luna pilot detected both planted semantic issues on five runs and also raised advisories on ReferenceApp. The project owner accepted the reviewed findings for the demo. This decision keeps the offline baseline strict and gives reviewers the context needed to distinguish a confirmed issue from an acceptable demo trade-off. See [DESIGN.md](docs/DESIGN.md) and the [test-app requirements](SPECS/ComplianceGateway_Test_Apps_Requirements_Spec.md).

## GitHub Actions

The **Build, test and scan** job runs on PRs and pushes with no LLM key. The scan step reports finding counts by rule in the workflow summary. Exit `1` fails the job. PR exit `2` starts **Human compliance sign-off**. Configure required reviewers on the `compliance-review` GitHub environment and require both named checks in the target branch ruleset to make that sign-off enforceable. A PR with exit `0` skips the sign-off job.

For eligible builds of a protected default branch, configure a `compliance-judge` environment restricted to that branch, with a reviewer who can approve source submission and a dedicated `COMPLIANCE_LLM_API_KEY` environment secret. Set the repository variable `ENABLE_COMPLIANCE_JUDGE=true` for push runs or select `run_judge` on a manual **Compliance** run. The job makes one advisory Luna request and reports if the judge is skipped or unavailable. The PR build and scan job uses no LLM key.

## Compliance judge configuration

The optional compliance judge runs only when `--llm-judge` is specified. Configure `ComplianceLlm:Model` and `ComplianceLlm:ApiKey` in the ignored `src/ComplianceGate/appsettings.Local.json`. The adjacent example file shows the configuration shape. The checker uses its dedicated `COMPLIANCE_LLM_API_KEY` environment variable when provided. Its normal deterministic scan requires no API key.

Set `COMPLIANCE_LLM_MODEL=gpt-6-luna` to select the model exercised in demo QA for a single run. A completed judge can return `HumanReview` with exit code `2` even when the offline scan passes. Successful judge runs report elapsed time and provider token counts on stderr.

Run the opt-in live judge integration test with the checker’s dedicated key configured:

```sh
RUN_LIVE_COMPLIANCE_JUDGE=true dotnet test --filter Category=LiveJudge
```

This test sends a synthetic sample to the configured provider and can incur API usage charges. The ordinary test suite skips it.
