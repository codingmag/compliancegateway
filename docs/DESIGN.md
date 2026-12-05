# AI App Compliance Gate design

## Compliance bar

The demo pairs a C# checker with a narrow summarization API. The checker inspects a target directory across C#, Python, JavaScript, TypeScript, and configuration files. Its deterministic reports support text and JSON, with a rule ID, category, severity, route, file, line, message, and remediation per finding. Detection uses small text heuristics that can miss equivalent syntax or flag ambiguous code. A clean report establishes that the implemented patterns found no issue.

| Rules | Signals | Route |
| --- | --- | --- |
| `SEC-001`–`SEC-003` | Credential literals, local secret configuration or missing ignore coverage, and credentials in logs | AutoBlock |
| `AUTH-001`, `AUTH-002` | Routes with no visible guard, weak credentials, and disabled signature verification | AutoBlock |
| `AUTH-003` | Credentialed wildcard CORS and direct password comparison | AutoWarn |
| `LLM-001`, `LLM-002` | Dangerous execution and user data interpolated into a system prompt | AutoBlock |
| `LLM-003`, `LLM-004` | Unbounded or floating-model requests, and sensitive data or tool use | AutoWarn for request bounds, HumanReview for data or tools |
| `OBS-001`, `OBS-002` | Swallowed exceptions and missing health, structured logs, or latency, token and error signals | AutoBlock for swallowed exceptions, AutoWarn for visibility gaps |
| `GOV-001` | Missing or invalid manifest, central ownership, heightened data sensitivity, state mutation, or external ingestion | AutoWarn for missing or invalid settings, HumanReview for elevated-risk settings |

Blocks take precedence and exit `1`. The current `--strict` flag also makes warnings exit `1`. Without a block, human review exits `2`, and warnings alone exit `0`. Invalid arguments and incomplete scans also exit `1`.

The test surface stays small enough to exercise locally. The ReferenceApp uses environment credentials, a bounded request, per-user rate limiting after authentication, and JSONL telemetry. Production deployment, credential storage, telemetry aggregation and automated adversarial testing are deferred. The reference logger has no rotation, and rejected credentials bypass the per-user limiter. These are accepted demo limits. Deep cross-language AST or SAST analysis would improve coverage but would add language-specific dependencies and maintenance before the initial rule set has enough evidence.

## Ownership and response

Both tracks use the same `compliance-manifest.yaml`, CI workflow, telemetry fields, and authentication and secret-handling conventions. The manifest records the owner, alert and feedback channels, data classification and LLM capabilities.

| Responsibility | Team-owned | Centrally owned |
| --- | --- | --- |
| Monitoring and alerts | Owning team handles alerts and maintains its runbook. | Platform operations handles alerts using a shared on-call process. |
| Feedback | The owner monitors the app's feedback channel and triages user reports. | The platform handles first response and forwards behavior questions to the owning team. |
| Deploy and rollback | The team deploys and owns rollback. | A central release owner deploys and rolls back with the application owner available. |
| Promotion | Run the standard gate for day-to-day changes. | Run `--strict` for promotion and obtain platform and security sign-off. |

The default scan reads files without executing target code. It enforces 1 MiB per file and 20 MiB in total. The walker skips symlinks and uses handle-relative opens with no-follow semantics for descendant paths. QA verified macOS arm64, Linux arm64, and Linux x64 under Rosetta. macOS x64 remains unverified. Windows and other architectures fail closed.

The optional `--llm-judge` mode sends one tool-free request containing bounded source snippets. It omits files with detected secrets and local configuration, masks credential-like lines, and puts source in a delimited user message. A distinct, opt-in checker key limits credential exposure. Redaction uses heuristics and the provider sees the submitted snippets, so eligible CI jobs require approval for source submission. The checker validates the response and adds `JUDGE-001` findings through `HumanReview`. A missing key or provider error leaves the deterministic result available and emits a diagnostic.

Reviewers assess hallucination tolerance against the use case and its grounding or refusal behavior. They also verify PII handling, indirect prompt injection risks, and authorization for mutating actions. The Luna pilot detected both planted semantic issues in five runs. Its ReferenceApp advisories were accepted for the demo after review. CI preserves deterministic blocking and uses an environment review job to surface PR sign-off when the scan returns `2`.

## Operating at 50 teams

Start with risk tiers so review capacity goes to confidential data, external ingestion, and mutating actions. A shared versioned workflow and container reduce checker drift. Separate recurring rule findings from distinct decisions to reduce triage fatigue. Use the same ownership fields and telemetry schema to aggregate JSONL across applications. A central LLM gateway can reduce provider key sprawl, meter per-app token use, isolate noisy neighbors, and impose queue and spend caps on judge calls.

Graduate recurring issues through human review, then through an LLM advisory with a labeled test case. Promote only patterns whose boundaries are understood into deterministic rules or starter templates. Keep ambiguous cases in human review, and measure false positives and missed detections before changing their routing.

## Two-week roadmap

- **Week 1.** Put workload credentials in Azure Key Vault with managed identity. Add a central LLM gateway for model pins, per-app token and spend budgets, and common telemetry. Feed the JSONL schema to an OpenTelemetry Collector and a shared sink. Publish a pinned reusable CI workflow and add SARIF annotations.
- **Week 2.** Move Basic Auth behind a short-lived OAuth2 or OIDC proxy. Enforce delegated user permissions and retrieval and tool access outside the model. Add MCP server allowlisting, mutation restrictions and tool-schema token limits. Run offline golden-dataset evaluations for hallucination and refusal behavior before central promotion. Use adversarial fuzzing and deeper language analysis once enough real findings justify their maintenance.
