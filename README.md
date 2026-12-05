# AI App Compliance Gate

A lightweight, offline-first compliance checker for AI applications. The `.NET 10` solution pairs a small compliant reference app with a C# command-line scanner that checks repositories across languages for high-signal security, LLM safety, observability, and governance issues.

## Requirements

- .NET 10 SDK
- Docker is optional and can run the checker without a local SDK once the Dockerfile is available

## Quick start

Run the reference app in deterministic mock mode. It requires no API key.

```sh
MOCK_LLM=true APP_AUTH_USER=reviewer APP_AUTH_PASS=local-only dotnet run --project src/ReferenceApp
```

Check the compliant reference app and any local repository.

```sh
dotnet run --project src/ComplianceGate -- check src/ReferenceApp
dotnet run --project src/ComplianceGate -- check /path/to/your/app
```

Run the test suite.

```sh
dotnet test
```

The checker runs deterministic static checks without network access or credentials. Findings use exit code `0` for pass, `1` for an automatic block, and `2` when human review is required. `--strict` promotes configured warnings. Use `--format json` for machine-readable output.

## Optional semantic review

The `--llm-judge` option requests a single, stateless semantic review. It requires the checker-specific `ComplianceLlm:ApiKey` in the local `appsettings.Local.json` or `COMPLIANCE_LLM_API_KEY` environment variable. The checker does not use `OPENAI_API_KEY` as a fallback. Without its dedicated key, semantic review skips with a status message and deterministic scanning continues.

Source sent for semantic review is bounded and secret-redacted, and is treated as untrusted data. The judge has no tools and its findings are advisory, routed only to human review.

## What it checks

The scanner applies 13 high-signal rules across C#, Python, JavaScript and TypeScript, and common configuration files.

| Area | Rule IDs | Examples |
| --- | --- | --- |
| Secrets | `SEC-001`–`SEC-003` | Embedded credentials, committed local secrets, and credentials written to logs |
| Authentication | `AUTH-001`–`AUTH-003` | Unprotected routes, weak credentials, and unsafe comparison or CORS settings |
| LLM safety | `LLM-001`–`LLM-004` | Dangerous execution sinks, prompt injection, missing call bounds, and sensitive data or tool use requiring review |
| Operations | `OBS-001`–`OBS-002` | Swallowed exceptions and operational visibility gaps |
| Governance | `GOV-001` | Missing or elevated-risk compliance manifest settings |

The checker reads target files as data. It does not execute target applications. File traversal stays within the selected target directory, with symlink and size protections.

## Approach

This project follows a spec-driven workflow with four focused roles: PO / Solution Architect, Dev, Reviewer, and QA. Each role works from a bounded slice specification and exchanges concise handoff, review, and QA records. A slice advances only after implementation, review, and verification. The workflow favors deterministic controls, minimal production code, and explicit human judgment for context-dependent risks.

The reference app is deliberately small. The compliance checker carries the cross-language rules and security boundaries. The optional LLM judge supports human review and cannot override deterministic findings.

## Repository status

The seven planned milestones are solution initialization, the reference app, checker models and CLI, secrets and authentication scanners, LLM safety and operations scanners, cross-language tests and adversarial fixtures, and CI, Docker, and final documentation. See the supplied requirements specifications for the detailed acceptance criteria and planned slices.

## Compliance judge configuration

The optional compliance judge runs only when `--llm-judge` is specified. Configure `ComplianceLlm:Model` and `ComplianceLlm:ApiKey` in the ignored `src/ComplianceGate/appsettings.Local.json`. The adjacent example file shows the configuration shape. The checker uses its dedicated `COMPLIANCE_LLM_API_KEY` environment variable when provided. Its normal deterministic scan requires no API key.

Set `COMPLIANCE_LLM_MODEL=gpt-6-luna` to select the model exercised in demo QA for a single run. A completed judge can return `HumanReview` with exit code `2` even when the offline scan passes. Successful judge runs report elapsed time and provider token counts on stderr.

Run the opt-in live judge integration test with the checker’s dedicated key configured:

```sh
RUN_LIVE_COMPLIANCE_JUDGE=true dotnet test --filter Category=LiveJudge
```

This test sends a synthetic sample to the configured provider and can incur API usage charges. The ordinary test suite skips it.
