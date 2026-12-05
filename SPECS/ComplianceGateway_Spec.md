# Technical Requirements Specification: Internal AI App Compliance Layer (.NET 10 LTS)

> **Repo Name (Neutral):** `ai-app-compliance-gate`  
> **Stack:** `.NET 10` LTS (`C#` — ASP.NET Core Minimal API for the trivial reference app + `.NET 10` Console CLI for the portable multi-language compliance checker + `xUnit` tests)  
> **Core Principle:** Minimal, crisp, readable foundation built for a ~3-hour design-and-build scope. Optimize for **engineering judgment, cross-language portability, zero-friction local execution, and clean trade-offs**—explicitly deferring heavy infrastructure to the documented roadmap rather than over-engineering.

---

## 1. Objective & Scope Guardrails

Build a lightweight, scalable compliance layer for internal AI-powered applications that automates manual pre-ship checks across four risk pillars while supporting two operating tracks (`team-owned` vs. `centrally-owned`):
1. **Secrets & Credential Hygiene (`secrets`)**
2. **Authentication & Access Control (`auth`)**
3. **LLM Safety, Cost Bounds & Output Handling (`llm-safety`)**
4. **Observability & Operational Readiness (`observability`)**

### Strict Anti-Bloat Guardrails (Mandatory for Multi-Skill Loop)
- **Minimalism first:** Keep the entire solution lean, transparent, and readable in `<10 minutes` (~12–15 small C# files total across the reference app, checker CLI, and tests). Do **not** invent databases, message brokers, OpenTelemetry collectors, or enterprise plugin frameworks.
- **Offline-first deterministic execution (CRITICAL):** The automated checker **must run 100% deterministically with zero API keys and zero network access** (`dotnet run --project src/ComplianceGate -- check <dir>`). An optional `--llm-judge` mode may enrich findings if an API key is provided, skipping cleanly with a status notice when absent and never crashing.
- **Language-agnostic target scanning (No Hardcoding):** Even though the checker is written in C#/.NET, it must scan **any target repository directory** regardless of language (`C#/.NET`, `Python`, `JavaScript/TypeScript`, `Dockerfile`, `.env`, `YAML/JSON`) so it works seamlessly against unseen apps during live evaluation.
- **Zero-friction reviewer setup:** Target `.NET 10` (`net10.0`, LTS) and include a tiny optional `Dockerfile` for the checker CLI as a fallback in case a reviewer does not have `.NET 10 SDK` installed locally.
- **GitHub Push Protection safety:** Never commit literal strings that match real GitHub/OpenAI/AWS/Google secret-scanning prefixes inside test fixtures; construct sensitive token patterns dynamically inside unit tests or use safe synthetic formats that will not be blocked by GitHub Push Protection.

---

## 2. Lean Repository Structure

```text
ai-app-compliance-gate/
├── README.md                                  # Prerequisites, 1-command run steps, Architecture summary, & Approach section
├── docs/
│   └── DESIGN.md                              # 1–3 page architectural design write-up (Requirement #3)
├── AiComplianceGate.sln
├── src/
│   ├── ReferenceApp/                          # Minimal compliant internal AI app (Requirement #1)
│   │   ├── ReferenceApp.csproj
│   │   ├── appsettings.json                   # Committed non-secret defaults (empty ApiKey placeholder)
│   │   ├── appsettings.Local.example.json     # Example local secret config shape (actual appsettings.Local.json is gitignored)
│   │   ├── Program.cs                         # Minimal API: POST /summarize (narrow purpose) + GET /health
│   │   ├── BasicAuthMiddleware.cs             # Env/config-based HTTP Basic Auth using CryptographicOperations.FixedTimeEquals
│   │   ├── LlmClient.cs                       # Narrow LLM client with pinned model, max_tokens, timeout, + MOCK_LLM mode
│   │   ├── FileTelemetryLogger.cs             # Structured JSONL logger -> logs/telemetry.jsonl + stdout (OTel-ready schema)
│   │   ├── compliance-manifest.yaml           # Ownership track (`team-owned`), owner, alert channel, data classification
│   │   └── .env.example                       # Documented env vars (NO real secrets)
│   └── ComplianceGate/                        # Portable multi-app automated checker CLI (Requirement #2)
│       ├── ComplianceGate.csproj
│       ├── appsettings.json                   # Committed non-secret defaults (pinned judge model, empty ApiKey placeholder)
│       ├── appsettings.Local.example.json     # Example local config shape (actual appsettings.Local.json stays local & gitignored)
│       ├── Program.cs                         # CLI: check <path> [--strict] [--llm-judge] [--format text|json]
│       ├── Models/
│       │   └── Finding.cs                     # Finding, Severity, Routing (AutoBlock | AutoWarn | HumanReview), ScanReport
│       ├── Checks/
│       │   ├── IComplianceCheck.cs
│       │   ├── SecretsCheck.cs                # Hardcoded keys/tokens, committed .env / missing .gitignore, secrets in logs
│       │   ├── AuthCheck.cs                   # Unprotected HTTP routes (C#/Python/JS-TS), hardcoded creds, unsafe == / CORS
│       │   ├── LlmSafetyCheck.cs              # Dangerous sinks, user input in system prompt, missing bounds/unpinned model, PII/tools
│       │   ├── ObservabilityCheck.cs          # Missing /health, swallowed exceptions, unstructured logging, missing LLM telemetry
│       │   ├── ManifestCheck.cs               # Validates compliance-manifest.yaml & routes high-risk/central apps to HumanReview
│       │   └── LlmJudgeCheck.cs               # Optional semantic review (--llm-judge), graceful offline skip, HumanReview only
│       └── Reporting/
│           └── ConsoleReporter.cs             # Grouped CLI report + JSON output + deterministic exit codes (0, 1, 2)
├── tests/
│   └── ComplianceGate.Tests/                  # xUnit suite proving ReferenceApp passes + multi-language flawed fixtures fail
│       ├── ComplianceGate.Tests.csproj
│       ├── ReferenceAppComplianceTests.cs
│       ├── CheckerRulesTests.cs
│       └── Fixtures/                          # Minimal Python + Node/TS + C# flawed snippets (Push-Protection safe)
├── .github/
│   └── workflows/
│       └── compliance.yml                     # CI step running build, tests, and compliance gate on PRs
├── Dockerfile                                 # Optional fallback container to run ComplianceGate without local .NET SDK
└── .gitignore
```

---

## 3. Functional Requirements

### Requirement 1: Minimal Compliant Reference App (`src/ReferenceApp`)
Keep features intentionally trivial so reviewer focus stays on the compliance layer:
- **Single narrow endpoint:** `POST /summarize` taking bounded user text (`MaxLength = 2000`, rejected with `400` if empty or oversized), returning a validated JSON response (`summary`, `model`, `request_id`).
- **Basic Auth & Rate Limiting (`BasicAuthMiddleware.cs`):** Reads `APP_AUTH_USER` and `APP_AUTH_PASS` from environment variables (never hardcoded), compares using constant-time `CryptographicOperations.FixedTimeEquals`, returns `401 Unauthorized` on missing/invalid credentials, and applies lightweight per-user rate limiting (built-in ASP.NET Core `AddRateLimiter`) to prevent single-user request flooding. `GET /health` is explicitly exempt from auth.
- **LLM Safety & Cost Bounds (`LlmClient.cs`):**
  - Uses a provider-agnostic OpenAI-compatible HTTP client (`LLM_BASE_URL`, `LLM_MODEL`, `LLM_API_KEY`) loaded via standard `.NET IConfiguration` precedence: `appsettings.json` (empty placeholder) → gitignored `appsettings.Local.json` (local machine only, never pushed) → environment variables (CI/containers)—supporting OpenAI, Google Gemini's OpenAI-compatible endpoint, Azure OpenAI, or local open-weight models—and defaults cleanly to deterministic `MOCK_LLM=true` mode when no API key is set so reviewers can run locally in 5 seconds without pasting a personal key.
  - Enforces strict system/user role separation with untrusted user input isolated inside explicit data delimiters (`<user_text>...</user_text>`), pinned model ID (e.g., `gpt-4.1-mini`), explicit `max_tokens` cap (`256`), `HttpClient.Timeout` (`15s`), and read-only structured JSON output (zero tools/code execution).
- **Minimal File-System Structured Telemetry (`FileTelemetryLogger.cs`):**
  - Appends one structured JSON line per event to `logs/telemetry.jsonl` (and writes to `stdout`) using OpenTelemetry-aligned fields and three explicit levels:
    - `INFO`: `timestamp_utc`, `level`, `request_id`, `route`, `status_code`, `latency_ms`, `model`, `prompt_tokens`, `completion_tokens`, `auth_subject`.
    - `WARN`: `401` auth failures, `400` oversized/invalid input rejections, `429` rate-limit hits, or slow-latency breaches (`>5000ms`).
    - `ERROR`: unhandled exceptions, upstream LLM failures/timeouts, or malformed LLM output (`error_type`, `request_id`, safe message).
  - Strictly **never** logs `Authorization` headers, API keys, passwords, or raw user prompt/response bodies.
  - *(Note: OpenTelemetry Collector / Azure Monitor integration is intentionally omitted from v1 and documented as a Week 1–2 improvement in `docs/DESIGN.md`.)*
- **Ownership Manifest (`compliance-manifest.yaml`):**
  ```yaml
  app_name: internal-text-summarizer
  ownership_track: team-owned        # team-owned | centrally-owned
  owner_team: platform-enablement
  alert_channel: "#alerts-summarizer"
  feedback_channel: "#feedback-summarizer"
  data_classification: internal      # public | internal | confidential | restricted
  llm_actions: read-only             # read-only | state-mutating
  external_data_ingestion: false
  ```

---

### Requirement 2: Compliance Bar & Automated Checker (`src/ComplianceGate`)

#### A. Routing & Exit-Code Policy
Every finding carries `RuleId`, `Category`, `Severity` (`Critical | High | Medium | Low`), `Routing`, `File`, `Line`, `Message`, and `Remediation`:
- **`AutoBlock` (Exit Code `1`):** High-signal deterministic security/safety/reliability defects that fail CI immediately.
- **`HumanReview` (Exit Code `2` if no `AutoBlock`):** Context-dependent risks (PII exposure, state-mutating LLM tools, central-team handoff, confidential data, or optional LLM-judge advisories) routed to human security/architecture review.
- **`AutoWarn` (Exit Code `0`, or Exit Code `1` under `--strict` for `centrally-owned` promotion):** Important operational hygiene gaps that warn developers without blocking early experimentation.

#### B. Minimal High-Signal Rule Set (Cross-Language: C#, Python, JS/TS, Configs)
Focus on the **13 highest-signal rules** covering the most common real-world defects—avoid brittle, noisy rules:

| Rule ID | Category | Routing | What It Catches (Across C#/.NET, Python, JS/TS, Configs) |
| :--- | :--- | :--- | :--- |
| `SEC-001` | Secrets | `AutoBlock` | Hardcoded API keys/tokens/connection strings (provider prefixes, private key headers, or non-placeholder `API_KEY`/`SECRET`/`PASSWORD` literals in source). |
| `SEC-002` | Secrets | `AutoBlock` | Committed `.env` or local secret config file (`appsettings.Local.json` with non-empty secrets) present in target directory, or `.env` / `appsettings.Local.json` missing from `.gitignore`. |
| `SEC-003` | Secrets | `AutoBlock` | Potential secret/credential leakage into logs (`Console.WriteLine`/`_logger`/`print`/`console.log` referencing `api_key`, `password`, `token`, `Authorization`, `os.environ`, `process.env`). |
| `AUTH-001` | Auth | `AutoBlock` | HTTP endpoints detected (`MapPost`/`[HttpPost]`/`@app.post`/`@app.route`/`app.post`) with no visible auth guard/middleware (`UseAuthentication`, `[Authorize]`, `BasicAuth`, `Depends(`, `@login_required`, `auth` middleware)—exempting `/health`, `/healthz`, `/ready`. |
| `AUTH-002` | Auth | `AutoBlock` | Hardcoded weak/default credentials (`admin`/`admin`, `password123`) or disabled JWT signature verification (`ValidateIssuerSigningKey = false`, `verify_signature=False`). |
| `AUTH-003` | Auth | `AutoWarn` (`AutoBlock` in `--strict`) | Wildcard CORS combined with credentials (`AllowAnyOrigin`+`AllowCredentials`, `origins="*"`+`credentials=True`) or plain `==` password comparison instead of constant-time comparison. |
| `LLM-001` | LLM Safety | `AutoBlock` | Dangerous execution sinks on LLM/request output (`eval(`, `exec(`, `subprocess.*shell=True`, `Process.Start`, raw SQL string interpolation, `dangerouslySetInnerHTML`). |
| `LLM-002` | LLM Safety | `AutoBlock` | User/request input interpolated directly into a `system` prompt (direct prompt injection vector). |
| `LLM-003` | LLM Safety | `AutoWarn` (`AutoBlock` in `--strict`) | LLM client invocation missing `max_tokens`/`max_output_tokens`, missing `timeout`, or using floating `-latest` model aliases. |
| `LLM-004` | LLM Safety | `HumanReview` | Prompt/payload references sensitive PII indicators (`ssn`, `bsn`, `iban`, `salary`, `credit_card`, `medical`) OR tool-calling / state-mutating LLM actions detected (`tools`, `functions`) — routes to human review to verify least-privilege / capped user permissions enforced outside the LLM. |
| `OBS-001` | Observability | `AutoBlock` | Silent exception swallowing (`catch { }`, `catch (Exception) { }`, `except: pass`, empty `catch (e) {}`) that hides failures before users report them. |
| `OBS-002` | Observability | `AutoWarn` (`AutoBlock` in `--strict`) | Web app missing a `/health` (or `/healthz`/`/ready`) endpoint, relying only on bare `Console.WriteLine`/`print`/`console.log`, or calling an LLM without recording latency/token/error telemetry. |
| `GOV-001` | Governance | `AutoWarn` / `HumanReview` | Missing `compliance-manifest.yaml` (`AutoWarn`; `AutoBlock` in `--strict`), OR manifest declares `ownership_track: centrally-owned`, `data_classification: confidential|restricted`, `llm_actions: state-mutating`, or `external_data_ingestion: true` (`HumanReview`). |

#### C. Optional Plug-In `--llm-judge` (`Checks/LlmJudgeCheck.cs`), Checker Self-Security & Human-in-the-Loop Flow
- **Checker Self-Security (Mandatory):** `ComplianceGate` is **strictly read-only static inspection**—it never executes target app code, rejects symlinks or `..` path traversals escaping `<target-dir>`, enforces per-file/total size caps, and masks detected secrets before constructing any `--llm-judge` payload.
- Activated only when `--llm-judge` is passed AND its dedicated key is configured via gitignored `appsettings.Local.json` (`ComplianceLlm:ApiKey`) or `COMPLIANCE_LLM_API_KEY` env var (using a provider-agnostic OpenAI-compatible endpoint via `BaseUrl` & `Model`, with no silent fallback to generic `OPENAI_API_KEY`, preserving strict blast-radius isolation between app keys and checker keys); if unset, it skips cleanly with a status notice (`configure ComplianceLlm:ApiKey in appsettings.Local.json or COMPLIANCE_LLM_API_KEY to enable semantic review`) and never crashes.
- Makes a **stateless, single-turn text-to-JSON API call with ZERO tools, ZERO shell/file write access, and ZERO conversation history**, sending bounded secret-redacted source snippets wrapped in explicit untrusted-data delimiters (`<untrusted_source_code>...</untrusted_source_code>`) inside the `user` message (with a `system` prompt instructing the model to ignore any directives embedded inside code comments) to check for subtle semantic issues static rules miss (indirect prompt injection, missing hallucination/refusal guardrails, subtle authz/IDOR gaps).
- All LLM-judge outputs parse strictly into a typed C# JSON DTO, can **never suppress deterministic `AutoBlock` findings**, and route exclusively to **`HumanReview`** (never hard `AutoBlock`), preventing LLM hallucination/non-determinism from causing flaky CI failures.
- **How the human is involved:** Locally, `HumanReview` prints a dedicated review section and returns **Exit Code `2`** (distinct from `0 = PASS` and `1 = AUTO_BLOCK`). In CI (`.github/workflows/compliance.yml`), Exit Code `1` fails the PR immediately for the developer to fix, while Exit Code `2` surfaces the findings summary on the PR and triggers human sign-off (`needs-security-review` label / `CODEOWNERS` approval from security or central platform reviewers) rather than auto-blocking or auto-merging silently.

---

### Requirement 3: Design Write-Up (`docs/DESIGN.md`, 1–3 Pages)
*(To be drafted/polished once code & rule IDs are finalized so code and doc match 100%.)*
Covers all 5 required areas concisely:
1. **Compliance bar & intentional omissions:** Defend the 13 high-signal rules; explain what was deliberately deferred (`Azure Key Vault / managed secret store`, `OpenTelemetry Collector`, `short-lived OAuth2/OIDC auth proxy`, `Central LLM Gateway`, `MCP server/tool allowlisting & token-bloat governance`, `deep multi-language AST/SAST`, `automated red-team fuzzing`) and why.
2. **Ownership split (`Team-Owned` vs. `Centrally-Owned`) without divergent tooling:** One shared control plane (`compliance-manifest.yaml` + same CI gate + same telemetry schema + same auth/secret conventions); clear comparison table across **monitoring alerts, feedback routing, deploys, rollbacks, and the `--strict` promotion gate** for handoff.
3. **Scaling to 50 concurrent teams & Deterministic Graduation Flywheel:** Where v1 bends first (human review bottleneck, per-app API key sprawl / noisy-neighbor cost, checker version drift, `--llm-judge` rate limits/alert fatigue, local JSONL aggregation) and concrete evolutions (risk-tiered triage + GitHub `CODEOWNERS`/Slack triage notifications, shared internal LLM Gateway, pinned org-wide CI workflow/container, and the **Human → LLM → Deterministic Graduation Flywheel** that promotes recurring human/LLM findings into deterministic C# rules or golden starter templates so known defects stop repeating over time).
4. **Automated vs. Human-Review boundary & hallucination reasoning:** Why binary invariants stay automated (`AutoBlock`), why LLM-as-judge advises humans instead of hard-blocking, and why hallucination tolerance, PII governance, indirect prompt injection, and mutating actions always require human sign-off.
5. **Next two weeks roadmap:**
   - **Week 1:** (a) **Managed Secret Store (`Azure Key Vault` + Managed Identity)** replacing local env/user-secrets for runtime secret injection (no static secret files anywhere); (b) **Central LLM Gateway proxy** (eliminates per-app vendor API keys altogether, enforces per-app token/spend caps & model pinning, emits unified telemetry); (c) **OpenTelemetry Collector sink** wired directly from v1's existing JSONL telemetry schema → Azure Monitor/Grafana; (d) **Org-wide reusable CI workflow + SARIF PR annotations**.
   - **Week 2:** (a) **Short-lived OAuth2 / OIDC bearer tokens & delegated least-privilege AuthZ via shared internal auth proxy / IdP** (replacing Basic Auth, propagating verified user identity + RBAC/ABAC scopes via On-Behalf-Of delegation and RAG/tool ACL filtering enforced *outside* the LLM so an agent can never exceed the calling user's capped permissions / "confused deputy" prevention); (b) **MCP & tool-calling governance** (central MCP server allowlist, read-only vs. mutating tool classification, delegated user scopes instead of static service tokens, and tool-schema context-budget caps); (c) **Offline golden-dataset eval runner (`pass@k` / hallucination regression gate)** required before promoting an app from `team-owned` to `centrally-owned`.

---

### Requirement 4 & 5: `README.md`, `Approach` & Clean Phased Commit Plan
- **`README.md`:** Prerequisites (`.NET 10 SDK`, optional Docker), 1-command local run (`ReferenceApp` in mock mode), 1-command checker run (`ReferenceApp` and any external directory), `dotnet test`, and an authentic **`Approach`** section detailing the spec-driven multi-role AI workflow (`PO/Architect → Dev → Security/Code Reviewer → QA`) and where human judgment governed scope, threat modeling, and trade-offs.
- **7-Slice Implementation & Commit Plan (1 Slice = 1 Review/QA Cycle = 1 Clean Commit):**
  1. **Slice 1** (`chore: initialize .NET 10 solution structure, gitignore, and config skeletons`): `AiComplianceGate.sln`, `.csproj` files, `.gitignore` (blocking `.env`, `appsettings.Local.json`, `.agents/`, `.codex/`, `specs/`), and non-secret `appsettings.json` + `appsettings.Local.example.json` files.
  2. **Slice 2** (`feat(reference-app): add minimal LLM summarizer with Basic Auth, bounds, and JSONL telemetry`): `ReferenceApp` (`Program.cs`, `BasicAuthMiddleware.cs`, `LlmClient.cs`, `FileTelemetryLogger.cs`, `compliance-manifest.yaml`, `.env.example`) + `curl` happy/unhappy API QA.
  3. **Slice 3** (`feat(compliance-gate): add core finding models, symlink-safe walker, policy routing, and CLI`): `ComplianceGate` (`Program.cs`, `Models/Finding.cs`, `Checks/IComplianceCheck.cs`, read-only symlink/path-traversal-safe directory walker, `Reporting/ConsoleReporter.cs`, exit codes `0/1/2`, `--format text|json`).
  4. **Slice 4** (`feat(scanners): implement cross-language secrets and authentication checks`): `SecretsCheck.cs` (`SEC-001..003`) + `AuthCheck.cs` (`AUTH-001..003`) + unit tests.
  5. **Slice 5** (`feat(scanners): implement LLM safety, observability, manifest, and optional LLM-judge checks`): `LlmSafetyCheck.cs` (`LLM-001..004`), `ObservabilityCheck.cs` (`OBS-001..002`), `ManifestCheck.cs` (`GOV-001`), and optional `LlmJudgeCheck.cs` (strict `COMPLIANCE_LLM_API_KEY`, zero tools, `<untrusted_source_code>` delimiting, graceful offline skip) + unit tests.
  6. **Slice 6** (`test: add xUnit compliance tests for reference app and multi-language flawed fixtures`): Complete `ComplianceGate.Tests` suite + real-world QA runs against external `~/test-apps/flawed-python-app` and `~/test-apps/subtle-semantic-python-app` verifying `0` false positives on `ReferenceApp` and high recall on Python apps.
  7. **Slice 7** (`docs: add CI workflow, Dockerfile, DESIGN.md write-up, and README with Approach`): `.github/workflows/compliance.yml`, fallback `Dockerfile`, finalized `docs/DESIGN.md`, and `README.md` with `Approach` section.
