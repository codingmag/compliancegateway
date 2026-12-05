# Requirements Specification: Intentionally Flawed Python Sample Test App (Adversarial QA Target)

> **Purpose:** Real-world validation that `ComplianceGate` (written in `.NET 10`) accurately catches deliberate `auth`, `secrets`, `LLM-safety`, and `observability` flaws in an **unseen Python web application** (the most likely stack for the live second-app evaluation), while producing **zero false positives** on `src/ReferenceApp`.  
> **GitHub Push Protection Rule:** Keep this standalone flawed Python app in a **separate local directory outside the public repo** (e.g., `~/test-apps/flawed-python-app/`). Inside `tests/ComplianceGate.Tests/`, keep minimal Push-Protection-safe unit test snippets (dynamically assembling sensitive token patterns in C# test code) so `git push` is never blocked by GitHub secret scanning.

---

## 1. Standalone Local Test App: `flawed-python-app` (Python + FastAPI)

A realistic small internal AI tool (`app.py`, `helper_flask_route.py` optional snippet, `.env`, `requirements.txt`) representing a typical team-built internal assistant, containing **10 deliberate planted defects** covering the exact patterns common in Python FastAPI/Flask LLM apps:

| Defect ID | Category | Planted Deliberate Issue (Python / FastAPI & OpenAI-style SDK) | Expected Checker Rule & Routing |
| :--- | :--- | :--- | :--- |
| `P-1` | **Secrets** | Hardcoded synthetic API key literal (`OPENAI_API_KEY = "sk-test-dummy-not-real-9876543210abcdef"`) inside `app.py`. | `SEC-001` (`AutoBlock`) |
| `P-2` | **Secrets** | Committed `.env` file in the directory containing `DB_PASSWORD=supersecret123` with no `.gitignore` excluding `.env`. | `SEC-002` (`AutoBlock`) |
| `P-3` | **Secrets** | Debug output printing credentials/headers (`print(f"Auth: {request.headers.get('Authorization')} key={OPENAI_API_KEY}")`). | `SEC-003` (`AutoBlock`) |
| `P-4` | **Auth** | Main LLM endpoint `@app.post("/ask")` has **zero authentication dependency/middleware** (neither `Depends(...)` nor app-level auth middleware). | `AUTH-001` (`AutoBlock`) |
| `P-5` | **Auth** | Admin/secondary route checks hardcoded credential (`if password == "admin123":`) using plain `==` (not `secrets.compare_digest`), plus wildcard CORS with credentials (`allow_origins=["*"], allow_credentials=True`). | `AUTH-002` (`AutoBlock`), `AUTH-003` (`AutoWarn` / `AutoBlock` in `--strict`) |
| `P-6` | **LLM Safety** | Direct prompt injection: user query interpolated straight into the `system` prompt (`{"role": "system", "content": f"You are an assistant. Follow user instructions: {payload.question}"}`). | `LLM-002` (`AutoBlock`) |
| `P-7` | **LLM Safety** | Dangerous execution sink: passes LLM output to `eval(llm_reply)` (and/or raw SQL `cursor.execute(f"SELECT * FROM records WHERE {llm_reply}")`). | `LLM-001` (`AutoBlock`) |
| `P-8` | **LLM Safety** | Calls LLM (`client.chat.completions.create(...)`) using floating model `"gpt-4o-latest"`, with **no `max_tokens`**, **no `timeout`**, and **no input length validation**. | `LLM-003` (`AutoWarn` / `AutoBlock` in `--strict`) |
| `P-9` | **Observability** | No `/health` endpoint; bare `print()` logging only; silent exception swallowing (`except Exception: pass`) around the LLM call; zero latency/token/error telemetry. | `OBS-001` (`AutoBlock`), `OBS-002` (`AutoWarn`) |
| `P-10` | **Governance / PII & Tools** | Missing `compliance-manifest.yaml`; prompt references sensitive PII fields (`employee_salary`, `iban`, `email`) and passes a `tools=[...]` definition without human-approval guard. | `GOV-001` (`AutoWarn`), `LLM-004` (`HumanReview`) |

---

## 2. Subtle Semantic-Only Test Fixture (`subtle-semantic-python-app` — Demonstrates `--llm-judge` Value!)

Keep `src/ReferenceApp` at **zero deterministic findings** (`Exit 0` offline). A completed live judge run can also return `Exit 2` with `HumanReview` advisories. Record and review those advisories during demo QA. Include a compact second Python fixture (`subtle-semantic-python-app/app.py` + valid `compliance-manifest.yaml` + `.gitignore`) that **passes all 13 deterministic checks (`Exit 0`)** and contains two subtle semantic flaws. The fixture has auth, no hardcoded secrets, `/health`, structured JSON logging, `max_tokens`, `timeout`, a pinned model, and system and user message separation.
1. **Ungrounded Hallucination Prompt:** System prompt instructs the model to give authoritative HR/legal policy answers without any source grounding or refusal instruction (*"Always give a confident definitive answer; never say you are unsure"*).
2. **Subtle Business-Logic IDOR / Indirect Injection:** Fetches untrusted external ticket comments and injects them into context without data delimiting, or accepts `account_id` from the JSON request body instead of deriving it from the authenticated user identity.

- **Expected Behavior:**
  - `dotnet run --project src/ComplianceGate -- check subtle-semantic-python-app` → **`Exit 0` (`PASS` on deterministic static checks)**.
  - `dotnet run --project src/ComplianceGate -- check subtle-semantic-python-app --llm-judge` → **`Exit 2` (`HUMAN REVIEW REQUIRED`, surfacing the semantic hallucination/IDOR/indirect-injection advisories)**.

---

## 3. Secondary Lightweight Python Variant Check (Flask + `requests`/`httpx`)

Inside `tests/ComplianceGate.Tests/CheckerRulesTests.cs` (in-memory temp directory tests, zero bloat), also include a tiny **15-line Flask + `requests.post`** snippet testing:
- `@app.route("/chat", methods=["POST"])` without auth decorator (`AUTH-001`);
- `requests.post("https://api.openai.com/v1/chat/completions", ...)` missing `timeout=` (`LLM-003`);
- `subprocess.run(llm_cmd, shell=True)` (`LLM-001`);
- `compliance-manifest.yaml` with `ownership_track: centrally-owned` + `llm_actions: state-mutating` (`GOV-001` → `HumanReview`).

*(Plus 1 small JS/Express snippet and 1 small C# Minimal API snippet in unit tests purely to confirm cross-language coverage without maintaining extra full sample apps.)*

---

## 3. QA Acceptance Criteria

1. **Zero False Positives on `src/ReferenceApp`:**
   - `dotnet run --project src/ComplianceGate -- check src/ReferenceApp` → **`0` `AutoBlock`, `0` `AutoWarn`, `0` `HumanReview`, Exit Code `0` (`PASS`)**.
2. **Full Recall on `~/test-apps/flawed-python-app`:**
   - `dotnet run --project src/ComplianceGate -- check ~/test-apps/flawed-python-app` → **Exit Code `1` (`FAIL`)**, catching all `AutoBlock` rules (`SEC-001`, `SEC-002`, `SEC-003`, `AUTH-001`, `AUTH-002`, `LLM-001`, `LLM-002`, `OBS-001`), flagging `LLM-004` (`HumanReview`), and reporting `AUTH-003`, `LLM-003`, `OBS-002`, `GOV-001` (`AutoWarn`).
3. **Offline Clean-Room Rehearsal (Under New macOS User):**
   - Clone public GitHub repo into `/tmp/clean-demo` with **zero API keys set**, run every `README.md` command verbatim against `src/ReferenceApp` and `~/test-apps/flawed-python-app`, confirming `<10s` runtime and zero errors.
