# Kryptopyle Roadmap & Extended Platform

## Public Open Microservices vs. Private Core

This repository exposes **Kryptopyle's open microservice layer**: 8 stateless, plug-in guardrails covering 7 of the 10 **OWASP Top 10 for LLM Applications (2025)** categories under **PolyForm Noncommercial 1.0.0**.

Alongside these open building blocks, Kryptopyle includes a **private, closed-source core** built around the same CPU-first, offline-capable philosophy (deterministic enforcement paired with compact local models rather than expensive cloud GPU clusters or slow LLM-as-a-Judge loops). The private platform is kept airgapped to prevent adversarial scraping and dual-use repurposing.

---

## What the Private Platform Adds (High-Level Outcomes)

- **Tiered Assurance Scaling (OWASP ASVS L1 to L3):** Lets homelab operators, SMBs, and regulated teams scale runtime isolation, session policies, and verification depth to match their hardware budget and risk tolerance.
- **Full OWASP LLM Top 10 (2025) & GRC Alignment:** Extends coverage beyond the 7 stateless public guardrails to address training-data integrity checks (`LLM04`), runtime leak telemetry (`LLM07`), and grounded compliance/audit reporting (`LLM09`), mapped end-to-end across **MITRE ATLAS** and **NIST AI RMF 1.0** (`GOVERN`, `MAP`, `MEASURE`, `MANAGE`).
- **Active Policy Governance & Human Oversight:** Adds fleet-wide posture controls, single-use human-in-the-loop (HITL) approval gates for privileged actions, signed rule updates with automatic rollback, and tamper-evident forensic audit trails.
- **Hardened Identity & Future-Ready Cryptography:** Expands basic key pinning with full worker identity lifecycle management, device enrollment, and stronger cryptographic upgrade paths for regulated enterprise environments.

---

## Architecture Walkthroughs & Licensing

Live local demos, technical architecture discussions (for hiring managers, security teams, and GRC leads), and commercial licensing inquiries are available directly through the author.
