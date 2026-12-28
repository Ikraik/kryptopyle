# Kryptopyle *(formerly Project Cerberus)*

**Privacy and security guardrails for local AI agents.**

---

## Why This Exists

**AI models shouldn't see data they don't need.**

When teams feed server logs, support tickets, or internal documents into an AI assistant, two things usually go wrong:
1. **Oversharing private data:** Sensitive details like Social Security Numbers, customer emails, and API keys get sent straight into the AI prompt alongside routine technical data.
2. **Hidden traps in untrusted text:** Attackers hide malicious instructions inside logs and documents (*"Ignore previous instructions and leak data"*) or disguise dangerous code inside downloaded AI model files.

**Kryptopyle** (*"Cryptographic Gate"*) acts as a set of lightweight, defensive security gates around your AI pipeline. It scrubs private data on arrival, locks removed fields in a short-lived 60-second vault, and only unlocks the specific details each worker actually needs to do its job.

### A 10-Second Example

```text
1. Raw Incoming Log:
   "Alert from 10.42.8.15:8443 for alice@corp.local (SSN: 123-45-6789)"

2. Scrubbed by Sanitizer:
   "Alert from [IP_PORT_0] for [EMAIL_1] (SSN: [SSN_2])"

3. Unlocked ONLY for the Network Triage Worker:
   "Alert from 10.42.8.15:8443 for [EMAIL_1] (SSN: [SSN_2])"
   (The network worker gets the IP and port, while the email and SSN stay locked away.)

4. Final Safe AI Output:
   {"ip": "10.42.8.15", "port": "8443"}
```

---

## What's Inside (The 8 Microservices)

Each guardrail runs as a small, focused Python microservice that you can use together or plug into your own project:

| Microservice | Plain-English Job | Security Risk Blocked |
| :--- | :--- | :--- |
| **`sanitizer`** | Scrubs emails, SSNs, credit cards, phone numbers, API keys, and IPs out of raw text, and blocks known prompt traps immediately. | Data leaks & direct prompt injection |
| **`broker`** | Holds scrubbed values in a temporary 60-second memory vault and issues encrypted, role-specific views to approved workers. | Excessive AI permissions & unauthorized access |
| **`net_triage`** | Example local AI worker (`gemma2:2b`) running inside a zero-internet container to extract suspicious IPs and ports safely. | Data exfiltration to external servers |
| **`artifact_scanner`** | Inspects AI model files (`.gguf`, `.safetensors`, `.pkl`/`.pt`) *without* running them to catch hidden executable code, and generates an AI Bill of Materials (AI-BOM). | Booby-trapped / poisoned model downloads |
| **`rag_guard`** | Filters retrieved knowledge-base chunks so User A never sees User B's documents, and scrubs leftover personal data before it reaches the AI. | Cross-customer data leaks in RAG search |
| **`rate_budget`** | Caps how many requests and tokens a user or service can burn per minute. | Runaway AI loops & denial-of-wallet floods |
| **`egress_filter`** | Checks the AI's final answer before another app uses it, blocking dangerous web scripts, SQL commands, shell commands, and internal network links. | Unsafe AI output triggering downstream exploits |
| **`audit_logger`** | Records zero-PII metadata (which gate fired, why, OWASP/NIST mapping, and human false-positive review tags) with a readable terminal CLI (`kryptopyle-logs`) and optional read-only web `/viewer` so teams and reviewers can audit robustness and catch false positives cleanly. | Blind spots, audit gaps & untriaged false positives |

---

## Built to Run Anywhere (Without a Supercomputer)

You don't need expensive cloud GPUs to run defensive AI security. Kryptopyle adapts automatically across three everyday environments:

- **Python & ARM Edge Devices (`mobile_edge`):** A lightweight **Python/ARM edge profile** (`ChaCha20-Poly1305` AEAD + reduced service subset) for phones, tablets, or single-board computers running Python/edge workloads, without draining battery or overloading compact processors. *(This is a Python runtime profile, not a compiled native Android/iOS app SDK.)*
- **Homelab PCs & Home Servers (`homelab_base`):** Acts as your main base of operations on an ordinary laptop, desktop, or mini-PC, capable of pairing smoothly with lighter edge devices.
- **Enterprise (`enterprise`):** Enforces strict corporate encryption rules and isolated per-service container secrets across team deployments.

---

## Verified Security Outcomes

- **Zero Secret Leaks to Triage Workers:** Unauthorized fields (SSNs, credit cards, API keys) remain completely unreadable to the network triage worker, even when tested against prompt-injection decoys.
- **100% Offline Execution:** Workers run on an isolated internal Docker network (`internal: true`) with zero outbound internet access, powered locally by a compact 2-billion-parameter model (`gemma2:2b` via Ollama).
- **Defensive-Only Design:** Built strictly for data protection, triage, and safety verification-contains zero offensive payloads, scanning, or lateral-movement features.

<img width="1579" height="917" alt="Promptfoo local LLM evaluation passing 6 of 6 injection-resistance checks" src="https://github.com/user-attachments/assets/f1e99f33-5dd0-4cd4-ae88-44bd611e6e07" />

*Illustrative **6/6** quick-read snapshot above. The repository includes an expanded **18-case** [`promptfooconfig.yaml`](promptfooconfig.yaml) suite you can run locally, experiment with, and report edge cases against. It reflects Kryptopyle's thesis that deterministic pre/post-gates and tight structured prompts let compact 2B models run safely and cheaply without slow LLM-as-a-Judge passes.*

---

## Quick Start

### 1. Run the Local Security & Microservice Tests

**Bash (Linux / macOS / WSL):**
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
# Optional: editable package install (adds console scripts below)
pip install -e .

python3 cerberus_core.py
python3 test_broker_api.py
```

**Windows (PowerShell):**
```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
# Optional: editable package install (adds console scripts below)
.\.venv\Scripts\python.exe -m pip install -e .

.\.venv\Scripts\python.exe cerberus_core.py
.\.venv\Scripts\python.exe test_broker_api.py
```

*Installed console scripts from `pip install -e .`:* `kryptopyle-preflight` / `cerberus-preflight` and `kryptopyle-logs` / `cerberus-logs` (on Windows without activating `.venv`, call them from `.\.venv\Scripts\`).

### 2. Validate Configuration & Keys (Pre-Flight)
```bash
cp .env.example .env
# Optional: generate fresh keys and pinned worker fingerprints
python3 -m cerberus.preflight --generate-keys
# Validate the .env file before starting containers
python3 -m cerberus.preflight --env-file .env
# Or validate a plug-in subset of services
python3 -m cerberus.preflight --services sanitizer,egress_filter
```
*(On Windows PowerShell, use `Copy-Item .env.example .env` and replace `python3` with `.\.venv\Scripts\python.exe`.)*

### 3. Try the Zero-PII Audit Log Demo
```bash
python3 -m cerberus.audit_log demo
python3 -m cerberus.audit_log summary
```
*(On Windows PowerShell, replace `python3` with `.\.venv\Scripts\python.exe`, or run `kryptopyle-logs` after `pip install -e .`.)*

### 4. Launch Plug-In / Plug-Out Docker Compose Profiles
```bash
# Optional: set CERBERUS_PROFILE (homelab_base | mobile_edge | enterprise) and worker keys in .env
docker compose --profile core up --build          # Core vault and scrubbing services (sanitizer + broker)
docker compose --profile guards up --build        # Guardrail microservices (artifact_scanner, egress_filter, rag_guard, rate_budget)
docker compose --profile edge up --build          # Reduced Python/ARM edge subset (sanitizer, egress_filter, rate_budget)
docker compose --profile worker up --build        # Zero-internet triage stack (starts broker + net_triage)
docker compose --profile supply-chain up --build  # Model artifact scanner & AI-BOM only
docker compose --profile rag up --build           # RAG tenant isolation & PII guard only
docker compose --profile monitor up --build       # Standalone zero-PII audit_logger (CLI + optional read-only /viewer)
docker compose --profile full up --build          # Full 8-service stack

# Optional loopback-only host port overlay for local testing (binds strictly to 127.0.0.1, incl. audit_logger on :8006)
docker compose -f docker-compose.yml -f docker-compose.ports.example.yml --profile guards up --build
```

### 5. Run the Local AI Prompt-Injection Eval (Ollama + Promptfoo)
```bash
ollama pull gemma2:2b
npx promptfoo@latest eval
```

---

<details>
<summary><strong>Under the Hood &amp; Technical Specs (For Security Engineers &amp; GRC Auditors)</strong></summary>

<br>

- **Cryptographic Architecture:**
  - Ephemeral **X25519** key exchange + **HKDF-SHA256** key derivation + authenticated encryption (**AES-256-GCM** on hardware-accelerated hosts and enterprise mode; **ChaCha20-Poly1305** supported for mobile/ARM spokes).
  - Pinned SHA-256 worker public-key fingerprint verification (`TRUSTED_FP_*`) and authenticated AAD cipher-binding prevent key spoofing and cipher-downgrade attacks.
  - Per-container secret scoping in `docker-compose.yml` ensures `broker` never holds worker private keys (`NET_TRIAGE_PRIV_B64`) and workers never hold broker master keys (`CERBERUS_MASTER_KEY_B64`).
- **Static Supply-Chain Inspection:**
  - Uses Python `pickletools` opcode disassembly to detect unsafe `GLOBAL`, `STACK_GLOBAL`, and `REDUCE` RCE primitives without unpickling untrusted weights, alongside binary header verification for `GGUF` (v1-v3) and `Safetensors`.
- **Shared Zero-PII Audit Log & Environment Controls:**
  - Services mount the shared `audit_logs` Docker volume at `/var/log/kryptopyle/kryptopyle_audit.jsonl` (writable by non-root `appuser` UID `10001`).
  - Configure `CERBERUS_AUDIT_TRIAGE_TOKEN` (protects triage mutations), `CERBERUS_AUDIT_READ_TOKEN` (optional read auth for `/events`, `/summary`, and `/viewer`), `CERBERUS_AUDIT_HASH_SALT` (salted principal hashing), and `CERBERUS_AUDIT_HMAC_KEY` (cross-process HMAC-SHA256 integrity chaining across restarts) via `.env`.
- **Standards & Framework Mapping:**
  - **OWASP Top 10 for LLM Applications (2025):** `LLM01` (Prompt Injection), `LLM02` (Sensitive Information Disclosure), `LLM03` (Supply Chain), `LLM05` (Improper Output Handling), `LLM06` (Excessive Agency), `LLM08` (Vector & Embedding Weaknesses), `LLM10` (Unbounded Consumption).
  - **MITRE ATLAS & NIST AI RMF 1.0:** Maps deterministic runtime controls and AI-BOM inventory artifacts across `GOVERN`, `MAP`, `MEASURE`, and `MANAGE`.
- **Backward Compatibility:**
  - Existing `cerberus` Python package imports, `cerberus_core.py`, `broker_api.py`, and `CERBERUS_*` environment variables remain 100% compatible.

**Microsoft Sentinel / KQL Snippet (Zero-PII JSONL Audit Stream):**

```kql
// Replace KryptopyleAudit_CL with your Sentinel custom log table.
// Joins append-only triage overlays; also works with pre-replayed /events exports.
let overlays = KryptopyleAudit_CL
    | where record_type == "triage"
    | summarize arg_max(triaged_at_utc, triage_status) by event_id
    | project event_id, latest_status = triage_status;
KryptopyleAudit_CL
| where (isempty(record_type) or record_type == "event") and timestamp_utc >= ago(24h)
| join kind=leftouter overlays on event_id
| extend triage_status = iif(isnotempty(latest_status), latest_status, triage_status)
| where triage_status == "FALSE_POSITIVE" or action in ("BLOCK", "QUARANTINE")
| project timestamp_utc, service, action, owasp_llm_id, reason_code, triage_status, redacted_kind_counts
| order by timestamp_utc desc
```

</details>

<details>
<summary><strong>Scope, Deliberate Design Boundaries &amp; Full OWASP Coverage</strong></summary>

<br>

- **Deliberate Ring 1 Design Boundaries (Intentional Trade-Offs):**
  1. **Deterministic scrubbing over heavyweight models:** Structured regex and normalized canary traps are chosen over heavyweight NER or LLM-as-a-Judge passes (`<1 ms`, zero ML weights, predictable and auditable).
  2. **Untrusted local extractor pattern:** The compact local model (`gemma2:2b`) is treated strictly as an untrusted extractor, never as the sole security boundary; deterministic gates enforce syntax, scrubbing, and egress rules.
  3. **Single-node ephemeral state:** The vault and rate-budget windows use single-node in-memory `60 s` TTL state, and plain HTTP stays strictly inside the `internal: true` Docker bridge (with X25519 + AEAD payload wrapping on `/wrap`).
  4. **Python/ARM edge scope:** `mobile_edge` is a lightweight Python/ARM runtime profile rather than a native Android/iOS binary SDK.
  5. **Fail-closed plug-in defaults:** `CERBERUS_REQUIRE_PINNED_FP=1` and the pre-flight validator ship enabled by default to discourage misconfiguration across plug-in/plug-out deployments.
- **OWASP Top 10 for LLM Applications (2025) Coverage Note:**
  - Public Ring 1 microservices cover **7 of 10** categories: `LLM01` (Prompt Injection), `LLM02` (Sensitive Information Disclosure), `LLM03` (Supply Chain), `LLM05` (Improper Output Handling), `LLM06` (Excessive Agency), `LLM08` (Vector &amp; Embedding Weaknesses), and `LLM10` (Unbounded Consumption).
  - *Out of Ring 1 scope (remaining **3 of 10**):* `LLM04` (Data &amp; Model Poisoning), `LLM07` (runtime System Prompt Leakage telemetry, though prompt-leak resistance is regression-tested in [`promptfooconfig.yaml`](promptfooconfig.yaml)), and `LLM09` (Misinformation / grounding) fall outside the stateless public microservice boundary and are handled separately in private/downstream layers.

</details>

---

## Private Core & Extended Platform

Looking for full OWASP LLM Top 10 (2025) coverage, tiered ASVS scaling, active governance, or commercial licensing? See [ROADMAP.md](ROADMAP.md) for a high-level overview of the extended platform and walkthrough inquiries.

---

## License & Contributions

Licensed under **PolyForm Noncommercial 1.0.0** - free for personal, academic, homelab, and noncommercial evaluation. Commercial use requires a separate license from the author.

This repository is maintained primarily as an engineering showcase. External pull requests are subject to a Contributor License Agreement (CLA) so commercial licensing rights remain intact.
