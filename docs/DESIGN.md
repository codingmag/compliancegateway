# AI App Compliance Gate: Design Write-Up

## 1. Compliance Bar: What Is In, What Is Left Out, and Why

Having one person manually review every internal AI app stops working after a handful of apps. The reviewer ends up spending most of their time checking basic, repetitive things (hardcoded keys, missing auth, swallowed errors) instead of thinking about real business risk. My compliance bar splits "safe to ship" into two parts: **clear yes/no checks** that run automatically offline in milliseconds, and **situational risks** that depend on what the app actually does and therefore go to a human reviewer (optionally assisted by an LLM judge).

### What Is in the Bar

`ComplianceGate` scans a whole repo across C#, Python, JavaScript/TypeScript, and config files using 13 automated rules plus an optional LLM review (`--llm-judge`, emitting `JUDGE-001`). Every finding prints a rule ID, category, severity, routing decision, file, line, message, and fix hint in text or JSON.

| Category | Rules | What Is Checked | Default Routing |
| :--- | :--- | :--- | :--- |
| **Secrets** | `SEC-001`–`SEC-003` | Hardcoded API keys or passwords; committed `.env` or non-empty `appsettings.Local.json` / missing `.gitignore` rules; secrets or environment dumps printed in logs | `AutoBlock` |
| **Auth** | `AUTH-001`–`AUTH-002` | Exposed HTTP endpoints with no visible auth check (exempting `/health`, `/healthz`, `/ready`); weak literal passwords; disabled JWT signature verification | `AutoBlock` |
| **Auth** | `AUTH-003` | Plain `==` password comparison or wildcard CORS combined with credentials | `AutoWarn` (`AutoBlock` with `--strict`) |
| **LLM Safety** | `LLM-001`–`LLM-002` | Dangerous sinks (`eval`, `exec`, `subprocess(..., shell=True)`, `Process.Start`, `dangerouslySetInnerHTML`, raw interpolated SQL); user input placed directly into a system prompt | `AutoBlock` |
| **LLM Safety** | `LLM-003` | LLM calls missing `max_tokens`/`max_output_tokens`, missing `timeout`, or using floating `-latest` model names | `AutoWarn` (`AutoBlock` with `--strict`) |
| **LLM Safety** | `LLM-004` | Sensitive personal-data fields (`ssn`, `bsn`, `iban`, `salary`, `credit_card`, `medical`) or LLM `tools`/`functions` definitions | `HumanReview` |
| **Observability** | `OBS-001` | Empty `catch {}` or `except: pass` blocks that hide failures until users complain | `AutoBlock` |
| **Observability** | `OBS-002` | Missing `/health` (`/healthz`, `/ready`), unstructured logging, or LLM calls that do not record latency, token counts, or errors | `AutoWarn` (`AutoBlock` with `--strict`) |
| **Governance** | `GOV-001` | Missing or incomplete `compliance-manifest.yaml` (`AutoWarn`); manifest declaring `centrally-owned`, `confidential`/`restricted` data, `state-mutating` actions, or `external_data_ingestion: true` (`HumanReview`) | `AutoWarn` / `HumanReview` |
| **Semantic (Opt-In)** | `JUDGE-001` | `--llm-judge` check for subtle problems pattern rules miss (prompts that encourage guessing, indirect prompt injection, subtle access-control bugs) | `HumanReview` only |

**Exit codes:** `1` = blocked (`AutoBlock`, or `AutoWarn` when `--strict` is set, or scan error); `2` = no blocks, needs human review (`HumanReview`); `0` = passed.

**Securing the checker itself:** The checker only reads target files as plain text (it never runs the scanned app's code), blocks symlinks from escaping the scanned folder, and caps reads at `1 MiB` per file and `20 MiB` total. When `--llm-judge` is used, it requires its own dedicated `COMPLIANCE_LLM_API_KEY` (kept separate from app or personal API keys), skips secret-flagged and config files, masks credential lines, wraps bounded snippets (`24,000` chars max) inside `<untrusted_source_code>` tags with no tools given to the model, validates strict JSON output, and re-scans judge messages so secrets cannot leak back out. In CI, `compliance_check.py` prints only rule IDs, routes, and counts without echoing raw source code.

### What I Deliberately Left Out (and Why)

- **Heavy language-specific code analyzers (Roslyn, Tree-sitter, Semgrep):** Simple text/pattern rules can miss unusual syntax and do not replace a formal security audit, but maintaining separate parsers for C#, Python, and JS/TS before seeing real internal submissions is too much work too early.
- **Central LLM Gateway and Key Vault setup:** v1 checks that secrets stay out of source code and git without requiring cloud infrastructure to run locally. Moving credentials into Key Vault and routing app calls through a central LLM gateway belongs in Week 1, not v1.
- **OpenTelemetry Collector, log rotation, and rate limiting before auth:** `ReferenceApp` writes structured JSON lines (`timestamp_utc`, `level`, `request_id`, normalized `route`, `status_code`, `latency_ms`, `model`, `prompt_tokens`, `completion_tokens`, `auth_subject`, `error_type`) to `logs/telemetry.jsonl` and `stdout` with no extra infra needed. Log rotation and applying rate limits before rejected credentials are known demo trade-offs.
- **Native Windows support for the file reader:** Before any compliance rules run, the checker's file-reading layer (`TargetFiles`) uses macOS/Linux OS-level checks to block symlink escapes and symlink-swap races. Rather than shipping a weaker fallback on Windows, native Windows runs fail closed (Windows hosts can use the included Docker image) until a Windows-safe equivalent is added.

---

## 2. Supporting Team-Owned vs. Centrally-Owned Apps Without Two Toolchains

To avoid maintaining two separate setups, both tracks use **the exact same tools, CI check, and logging format**, controlled by one file in every repo: `compliance-manifest.yaml` (`app_name`, `ownership_track`, `owner_team`, `alert_channel`, `feedback_channel`, `data_classification`, `llm_actions`, `external_data_ingestion`).

```text
                       [ compliance-manifest.yaml ]
                                    │
        ┌───────────────────────────┴───────────────────────────┐
        ▼                                                       ▼
[ Shared Tooling — Identical for Both Tracks ]
  Same ComplianceGate CLI & CI pipeline | Same auth & secret rules
  Same JSONL/OpenTelemetry log format & /health | Same LLM Gateway (Week 1)
        │                                                       │
        ▼                                                       ▼
[ Track A: team-owned ]                            [ Track B: centrally-owned ]
  • Standard check (warnings allowed)                • --strict check (warnings block)
  • Alerts -> team alert_channel                     • Alerts -> central on-call team
  • Feedback -> team feedback_channel                • Feedback -> central triage + test set
  • Team deploys & rolls back                        • Central team deploys & rolls back
```

| Area | `team-owned` Track | `centrally-owned` Track |
| :--- | :--- | :--- |
| **Monitoring & Alerts** | Owning team gets alerts in `alert_channel` and keeps a short runbook. | Central ops gets alerts on the shared on-call rotation when errors or latency cross limits, with a full runbook. |
| **Feedback Routing** | User reports go straight to `feedback_channel` and the team's backlog. | Central team handles first response (uptime, speed, safety issues) and passes product/behavior questions to a named business owner. |
| **Deploys & Rollbacks** | Team deploys on green merge and handles rollbacks (automatic if `/health` fails). | Central release owner deploys through staging and owns rollback plus immediate kill-switch (disabling the route or reverting the model), with the business owner reachable. |
| **Handoff / Promotion** | Standard gate (`AutoBlock` fails; `AutoWarn` warns). | Runs `--strict` (`AutoWarn` also blocks) and `GOV-001` requires `Exit 2` platform and security sign-off. |

**Why this stays practical instead of messy:**
- **Handoff is one reviewed PR, not a rewrite:** Moving an app to central ownership does not require changing its code or moving to a different CI tool. The team opens a PR changing `ownership_track: centrally-owned`, updating `alert_channel` and `CODEOWNERS`, and passing `--strict` + human sign-off.
- **No dumping undocumented prototypes on the central team:** Because `GOV-001` forces human sign-off for `centrally-owned` and `--strict` requires zero warnings (token/timeout limits, pinned model, `/health`, structured logs), a handoff cannot go through without a runbook, spend cap, and basic test baseline.
- **Same log fields from day one:** Both tracks log the exact same JSON fields, so central dashboards and alerts start working immediately after handoff with zero code changes.

---

## 3. Scaling to 50 Concurrent Teams: Where It Bends First and What Changes

The automated static checks run in parallel across 50 CI jobs with almost no extra cost. **What bends first is the `HumanReview` (`Exit 2`) queue:** if 15–20 teams hit human review in the same week, 1–2 central reviewers immediately become the same bottleneck we started with.

*How to fix the review bottleneck:* Do not send every app to the same central queue. Provide a **shared starter repo template** (already set up with auth, `/health`, structured JSON logs, `compliance-manifest.yaml`, and CI) so most new apps pass automatically (`Exit 0`) with zero human review. For PRs that still trigger findings, split approvals by risk: minor `team-owned` warnings can be accepted by the team's own tech lead (with an expiring exception written into `compliance-manifest.yaml`), keeping central security/platform reviewers strictly for confidential/personal data, actions that modify data, external data ingestion, and central-ownership handoffs.

**Other scaling issues at 50 teams and what to change:**
- **Too many raw API keys and runaway spend:** If 50 teams each hold their own OpenAI/Anthropic key, key rotation and cost tracking break down, and one buggy loop can drain the company's API quota. Put a **Central LLM Gateway** in front of providers (holding keys in Key Vault / Managed Identity) to enforce per-app and per-user token/spend limits, pinned models, and central cost logging.
- **Checker version drift across repos and CI tools:** Package `ComplianceGate` as a versioned container image called from shared pipeline templates (supporting GitHub Actions, Azure DevOps, or other CI runners via exit codes and JSON/SARIF), enforced through branch policies. Running the checker as a central Web API instead would let you update rules in one place, but any breaking change or outage could break all 50 pipelines at once (plus source-upload and API auth overhead). A versioned container CLI stays safer unless strict `/v1` versioning and staged rollouts are in place.
- **`--llm-judge` rate limits and false alarms:** Keep normal PR checks offline. Run `--llm-judge` only on diffs that touch prompt, LLM, auth, or manifest files (gated by `compliance-judge` approval), using fast low-reasoning models (`gpt-4.1-mini` / `gpt-6-luna` with `reasoning_effort: low`), and track how often reviewers dismiss false alarms so noisy checks get tightened or removed.
- **Local JSONL log files do not scale across 50 running apps:** Send the exact same `stdout` JSON logs through an **OpenTelemetry Collector** into a central logging and monitoring tool (such as Datadog or Azure Monitor), routing alerts using each app's `compliance-manifest.yaml`.

**Stopping the same review issues from repeating:** Review `HumanReview` and `JUDGE-001` findings once a week. If the same code mistake shows up 2–3 times and can be spotted reliably, turn it into a new automated C# rule with a unit test. If it can be prevented altogether, fix it in the starter template or Central LLM Gateway. Keep genuinely gray-area cases in human review with saved test examples, checking false-alarm and miss rates before changing any rule's routing.

---

## 4. Automated vs. Human Review Boundary and Hallucination Reasoning

- **Keep fully automated (`AutoBlock`):** Clear yes/no mistakes that are unsafe in every app: hardcoded secrets (`SEC-001..003`), unauthenticated endpoints or disabled JWT checks (`AUTH-001..002`), running LLM output as code or raw SQL (`LLM-001`), putting user input into system prompts (`LLM-002`), and empty catch blocks (`OBS-001`).
- **Always send to a human (`HumanReview`, `Exit 2` -> GitHub `compliance-review` sign-off):**
  - **How much hallucination is acceptable:** Static checks can verify technical guardrails (JSON output parsing, `max_tokens`, pinned models), but they cannot know how bad a wrong answer is for the business. An internal meeting summarizer can tolerate a slightly clumsy sentence; an HR or legal helper cannot and needs grounded sources, citations, clear *"I don't know"* refusal rules, and saved accuracy tests.
  - **The LLM judge itself can be wrong (`JUDGE-001`):** An LLM judge can hallucinate or complain about deliberate trade-offs. In five live test runs with `gpt-6-luna`, the judge caught both planted issues in our subtle Python test app, and also flagged demo trade-offs on `ReferenceApp` (rate limiting after auth, unbounded local log file, summary accuracy). Keeping `JUDGE-001` advisory (`HumanReview` only) lets humans act on real catches without letting model randomness break CI builds.
  - **Personal data, indirect prompt injection, and capped user permissions:** When an app handles sensitive fields (`LLM-004`), pulls in untrusted external data (`external_data_ingestion: true`), or changes external state (`state-mutating`), a human needs to verify that user permissions are enforced in normal code outside the LLM so a user or prompt injection cannot access data they should not see.

---

## 5. What I Would Tackle First With Two More Weeks

To stay realistic for one engineer over 10 working days, I would focus on the four biggest practical gaps first:

### Week 1: Secrets, Spend Limits, and Multi-CI Rollout
1. **Thin Central LLM Gateway + Key Vault:** Set up a lightweight gateway (such as Azure APIM AI Gateway or LiteLLM) holding upstream keys in Azure Key Vault via Managed Identity, so new apps stop storing raw vendor keys and get per-app spend caps, pinned models, and central token/latency logs out of the box.
2. **CI-Agnostic Container + Central Telemetry:** Publish `ComplianceGate` as a pinned container image with reusable pipeline templates (GitHub Actions and Azure DevOps) plus SARIF PR output, and forward v1's existing `stdout` JSON logs through an OpenTelemetry Collector into Datadog or Azure Monitor with manifest-based alert routing.

### Week 2: Stronger Auth Enforcement and Central-Handoff Testing
1. **Shared OAuth2 / OIDC Auth Proxy + Stricter `AUTH` Check:** Enforce short-lived OAuth2/OIDC user JWT validation at the shared API gateway (such as Azure APIM backed by Entra ID or IdentityServer) so logs show which user made each request without teams writing custom auth code, and update `ComplianceGate` to **reject weak/static auth (like Basic Auth or shared API keys)** for `centrally-owned` or `confidential` apps.
2. **Basic Prompt-Regression Test Runner for Central Handoff:** Require any app moving from `team-owned` to `centrally-owned` to include a small saved test file (e.g., 15–30 real example inputs covering normal requests, unanswerable questions that should trigger an *"I don't know"* refusal instead of guessing, and basic prompt-injection attempts). A lightweight CI runner replays these examples before handoff and before future model or prompt upgrades so the central team does not inherit an unmeasurable black box.
