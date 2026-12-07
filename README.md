# AI App Compliance Gate

A lightweight, offline-first compliance layer for internal AI-powered applications. Built in `.NET 10` (`C#`), it pairs a minimal compliant reference Web API (`src/ReferenceApp`) with a portable, cross-language CLI compliance checker (`src/ComplianceGate`) that evaluates any repository—across C#, Python, JavaScript/TypeScript, and configuration files—against a clear pre-ship bar covering **secrets, authentication, LLM safety, observability, and ownership governance**.

See [docs/DESIGN.md](docs/DESIGN.md) for the full architectural write-up (compliance bar rationale, `team-owned` vs. `centrally-owned` operating model, scaling to 50 concurrent teams, automated vs. human-review boundaries, and two-week roadmap).

---

## Prerequisites

- **`.NET 10 SDK`** (verified with `.NET 10.0.x` on macOS arm64 and Linux arm64/x64)
- **Docker** *(optional)* — run `ComplianceGate` in an isolated `--network none --read-only` container with no local `.NET` SDK required
- **Python 3.9+** *(optional)* — only needed if you choose to run the secondary mock-only FastAPI reference target (`src/PythonReferenceApp`)

---

## Quick Start

### 1. Run the Automated Compliance Checker

Point `ComplianceGate` at `src/ReferenceApp`, `src/PythonReferenceApp`, or **any external application directory** (runs 100% offline with zero API keys by default):

```sh
# Scan the compliant C# reference app (expected: Exit 0, 0 findings)
dotnet run --project src/ComplianceGate -- check src/ReferenceApp

# Scan the compliant Python FastAPI reference target (expected: Exit 0, 0 findings)
dotnet run --project src/ComplianceGate -- check src/PythonReferenceApp

# Scan any external app directory (text or JSON output, optional --strict mode)
dotnet run --project src/ComplianceGate -- check /path/to/any-app --format json
dotnet run --project src/ComplianceGate -- check /path/to/any-app --strict
```

**CLI Flags & Deterministic Exit Codes:**
- `--strict`: Treats `AutoWarn` findings as blocking (`Exit 1`)—used for `centrally-owned` promotion gates.
- `--format text|json`: Human-readable grouped output (default) or machine-readable JSON for CI.
- `--llm-judge`: Enables optional stateless semantic review (see below).
- **Exit `0`**: Pass (clean, or warnings-only without `--strict`).
- **Exit `1`**: `AutoBlock` finding (or `AutoWarn` with `--strict`), invalid arguments, or scan error.
- **Exit `2`**: No blocks, at least one `HumanReview` finding requiring reviewer sign-off.

### 2. Run the Automated Test Suite

```sh
dotnet test
```

The default suite runs 59 unit, compliance, security-traversal, and HTTP regression tests completely offline (and skips 1 opt-in live LLM-judge test).

### 3. Docker Fallback (No Local `.NET` SDK Needed)

Build the non-root checker image and run it completely offline against a read-only bind mount of any target directory:

```sh
docker build --tag compliance-gate .
docker run --rm --network none --read-only \
  --mount "type=bind,source=$PWD/src/ReferenceApp,target=/target,readonly" \
  compliance-gate check /target --format json
```

### 4. Optional: Run the Reference App Locally

`src/ReferenceApp` is a minimal, runnable ASP.NET Core API (`POST /summarize` behind HTTP Basic Auth + per-user rate limiting, `GET /health` exempt, structured JSONL telemetry to `logs/telemetry.jsonl` and `stdout`) included to prove the baseline target is a real working service rather than static stub files. Run it in deterministic mock mode with zero API key:

```sh
MOCK_LLM=true APP_AUTH_USER=reviewer APP_AUTH_PASS=local-only ASPNETCORE_URLS=http://127.0.0.1:5080 \
  dotnet run --project src/ReferenceApp
```

Verify in a second terminal (`/health` -> `200`, missing auth -> `401`, valid Basic Auth -> `200`):

```sh
curl -i http://127.0.0.1:5080/health
curl -i -u reviewer:local-only -X POST http://127.0.0.1:5080/summarize \
  -H "Content-Type: application/json" -d '{"text":"Short internal status update."}'
```

*(To call a live OpenAI-compatible model instead of mock mode, set `MOCK_LLM=false` and configure `LLM_API_KEY` via environment variable or gitignored `src/ReferenceApp/appsettings.Local.json`.)*

### 5. Optional: Run the Secondary Python Reference Target

`src/PythonReferenceApp` is a small, mock-only FastAPI app (`/health` + authenticated `/summarize`, structured JSON logs, `compliance-manifest.yaml`) included to demonstrate clean cross-stack scanning (`dotnet run --project src/ComplianceGate -- check src/PythonReferenceApp --strict` exits `0`). It intentionally omits live LLM calls and rate limiting:

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install -r src/PythonReferenceApp/requirements.txt
APP_AUTH_USER=reviewer APP_AUTH_PASS=local-only \
  uvicorn app:app --app-dir src/PythonReferenceApp --host 127.0.0.1 --port 5081
```

---

## What It Checks

`ComplianceGate` reads target repositories strictly as untrusted read-only data (never executing target code, blocking symlinks from escaping the target folder, and enforcing `1 MiB` per-file / `20 MiB` total caps) and runs 13 heuristic rules across C#, Python, JavaScript/TypeScript, and configuration files:

| Category | Rule IDs | What Is Checked | Routing |
| :--- | :--- | :--- | :--- |
| **Secrets** | `SEC-001`–`SEC-003` | Hardcoded provider keys/literals, committed `.env` or non-empty `appsettings.Local.json` / missing `.gitignore` exclusions, credentials in logs | `AutoBlock` |
| **Authentication** | `AUTH-001`–`AUTH-002` | Unprotected HTTP routes (exempting `/health`, `/healthz`, `/ready`), weak hardcoded passwords, disabled JWT signature validation | `AutoBlock` |
| **Authentication** | `AUTH-003` | Plain `==` credential comparison or credentialed wildcard CORS | `AutoWarn` |
| **LLM Safety** | `LLM-001`–`LLM-002` | Dangerous sinks (`eval`, `exec`, `subprocess(..., shell=True)`, `Process.Start`, `dangerouslySetInnerHTML`, interpolated SQL); untrusted input in system prompts | `AutoBlock` |
| **LLM Safety** | `LLM-003` | Missing `max_tokens`/`max_output_tokens`, missing `timeout`, or floating `-latest` model aliases | `AutoWarn` |
| **LLM Safety** | `LLM-004` | Sensitive PII indicators (`ssn`, `bsn`, `iban`, `salary`, `credit_card`, `medical`) or LLM `tools`/`functions` definitions | `HumanReview` |
| **Observability** | `OBS-001` | Silently swallowed exceptions (`catch {}`, `except: pass`) | `AutoBlock` |
| **Observability** | `OBS-002` | Missing `/health` (`/healthz`, `/ready`), unstructured logging, or missing LLM latency/token/error telemetry | `AutoWarn` |
| **Governance** | `GOV-001` | Missing/invalid `compliance-manifest.yaml` (`AutoWarn`); elevated-risk settings (`centrally-owned`, `confidential`/`restricted`, `state-mutating`, `external_data_ingestion: true`) | `AutoWarn` / `HumanReview` |
| **Semantic (Opt-In)** | `JUDGE-001` | `--llm-judge` semantic review for subtle prompt-injection, hallucination, or authz gaps static rules miss | `HumanReview` only |

*Note: Static heuristics catch high-signal patterns fast and portably, but a clean scan is not a formal security certification.*

---

## Optional Semantic Review (`--llm-judge`)

Pass `--llm-judge` to add a single, stateless, tool-free semantic check after deterministic scanning:

- **Dedicated Key Isolation:** Configure `ComplianceLlm:ApiKey` in the gitignored `src/ComplianceGate/appsettings.Local.json` (see `appsettings.Local.example.json`) or set `COMPLIANCE_LLM_API_KEY` (kept separate from application or personal keys). When unset, `--llm-judge` prints a skip notice on `stderr` and exits strictly on deterministic results.
- **Model Selection:** Defaults to `gpt-4.1-mini` (`src/ComplianceGate/appsettings.json`); override for a single run via `COMPLIANCE_LLM_MODEL` (e.g., `COMPLIANCE_LLM_MODEL=gpt-6-luna`). Completed runs log `elapsed_ms`, `input_tokens`, and `completion_tokens` to `stderr`.
- **Hardening & Advisory Routing:** Excludes secret-flagged/config files, redacts credential-like lines, wraps bounded snippets (`24,000` chars max) in `<untrusted_source_code>` with escaped angle brackets, enforces strict JSON schema validation, re-scans judge output for secret leaks, and routes every `JUDGE-001` finding strictly to `HumanReview` (`Exit 2`) so LLM non-determinism never breaks builds silently.

To run the opt-in live judge integration test (incurs small API usage):

```sh
RUN_LIVE_COMPLIANCE_JUDGE=true dotnet test --filter Category=LiveJudge
```

---

## GitHub Actions CI Integration

`.github/workflows/compliance.yml` wires `ComplianceGate` directly into Pull Requests:
1. **`Build, test and scan` (offline, zero LLM key):** Builds `.NET 10`, runs `dotnet test`, scans `src/ReferenceApp` via `.github/scripts/compliance_check.py` (publishing finding counts by rule without echoing raw target text), and verifies the `--network none --read-only` Docker image. `Exit 1` fails the PR; `Exit 0` skips human review.
2. **`Human compliance sign-off`:** Triggered automatically on PRs when the scan returns `Exit 2`, gated by the `compliance-review` GitHub Environment (configure required reviewers and require both checks in branch rulesets).
3. **`Advisory Luna review` (opt-in, protected default branch only):** Runs under the separate `compliance-judge` environment with explicit reviewer approval before source snippets are sent to the configured provider (`ENABLE_COMPLIANCE_JUDGE=true` or manual `workflow_dispatch` with `run_judge=true`, using secret `COMPLIANCE_LLM_API_KEY`).

---

## Approach

### How I Used AI Tools
I built this repository using a structured, **spec-driven multi-role AI workflow** (`PO / Solution Architect -> Dev -> Reviewer -> QA`) executed slice by slice across clean milestone commits:

- **What I owned directly:** Setting the `.NET 10` cross-language architecture (so I could inspect and reason about every line), defining the 13-rule compliance bar and exit-code contract, enforcing a strict anti-bloat scope ceiling so the repo stays readable in under 10 minutes, designing the shared-control-plane ownership split (`team-owned` vs. `centrally-owned`) and 50-team scaling trade-offs, and making final triage decisions on demo boundaries.
- **How AI tools helped:** Translating each approved slice spec into lean C# implementation and `xUnit` coverage, drafting cross-language regex rules (`C#`, `Python`, `JS/TS`), generating adversarial Python test fixtures (`SPECS/ComplianceGateway_Test_Apps_Requirements_Spec.md`), and running structured code-review and QA passes against each slice's `git diff`.

### Two Concrete Places Where Review & Testing Changed the Implementation
1. **Closing a Symlink-Swap Race (`TargetFiles.cs`):** The initial directory walker passed ordinary symlink unit tests, but security review flagged a race condition where a symlink could be swapped in between checking a path and opening it. That led to tightening file traversal to open entries directly relative to directory handles with concurrent symlink-replacement tests and fail-closed behavior on unsupported platforms.
2. **Calibrating `--llm-judge` Against Real Advisories (`LlmJudgeCheck.cs`):** In live QA runs with `gpt-6-luna`, the judge reliably caught both planted semantic issues in a subtle Python fixture across five runs—while also raising advisories on `ReferenceApp` (rate limiting occurring after credential checks, unbounded local log file growth, and generated summary fidelity). Rather than weakening the prompt or over-engineering `ReferenceApp` to chase a "zero-advisory" LLM output, I verified those findings, kept the offline deterministic baseline strict, and documented them explicitly as accepted demo boundaries in [docs/DESIGN.md](docs/DESIGN.md)—validating in practice why LLM-judge findings should route to `HumanReview` rather than hard-blocking CI.
