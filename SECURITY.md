# Security Policy

## 1. Project Scope and Security-Relevant Components

This policy covers the Crystal Node repository, including:

- The C99 embedded recording library (`crystal_node/include/`, `crystal_node/src/`, `crystal_node/port/`).
- The `.crystal` v0.1 binary format definition (`docs/binary-specification.md`).
- The TypeScript binary decoder, integrity verification engine, and web forensic workstation (`src/engine/`, `src/components/`, `src/types/`).

This repository does **not** claim to provide a turnkey hardware security module (HSM), cryptographic key-management system, or certified safety/security product.

---

## 2. Responsible Vulnerability Reporting

**Current reporting channel status:** A dedicated private security reporting email address or private advisory channel has **not yet been configured or published** for this repository.

- **Do not** disclose sensitive details, working exploits, or unpatched vulnerability reports in a public issue, pull request, or forum before coordinating privately with the project maintainers.
- Once a private reporting channel is published by the maintainers, this file should be updated with that channel before inviting detailed private submissions.

---

## 3. Coordinated Disclosure

Please allow maintainers reasonable opportunity to investigate, verify, and address a reported vulnerability before publishing technical details or proof-of-concept exploits. Coordinated disclosure protects users of embedded recordings and forensic tooling while fixes are prepared and reviewed.

---

## 4. What to Include in a Security Report

When a private reporting channel is available, a helpful report includes:

- **Project version / commit or snapshot** (and note if modified from the upstream state).
- **Affected component and platform** (e.g., C99 SDK on POSIX host, ESP32/STM32 port source, TypeScript decoder, or UI).
- **Environment details** (OS, compiler version, Node.js version, browser if applicable).
- **Minimal reproduction steps** or a sanitized test input demonstrating the issue.
- **Expected vs. actual behavior** and your assessment of security or integrity impact.
- **Relevant logs, test outputs, or evidence**—with all secrets, tokens, keys, credentials, and private/production recording data removed before sharing.

---

## 5. Known Security and Integrity Limitations

Reporters and evaluators should understand the intentional cryptographic boundaries of `.crystal` v0.1 as currently implemented:

- **`CRC32C` does not provide authentication.** It detects accidental corruption (bit flips or truncation), not intentional forgery or tampering.
- **The unsigned chained `SHA-256` epoch hash does not prove data origin.** It is a recomputable hash chain without device-bound signatures, HMACs, or trusted hardware keys.
- **No cryptographic protection against an attacker who can rewrite data and recompute checksums.** An adversary with write access to a `.crystal` recording (or memory/flash) can modify recorded data and recompute valid `CRC32C` checksums and chained `SHA-256` digests.
- **No hardware-verified or comprehensive industrial validation claim.** ESP32 and STM32 ports are implemented against official API headers, while automated verification currently runs on a POSIX host. This project does **not** claim compliance or certification under IEC 61508, ISO 26262, IEC 62443, or any other standard.

In addition, the TypeScript forensic workstation is expected to fail safely on untrusted input (malformed headers, broken epoch continuity, invalid CRCs, unexpected trailing bytes, malformed metadata, or unsupported versions). Bugs that bypass those checks or falsely present unverified/invalid recordings as verified are in scope for this policy.

---

## 6. No Bug Bounty or Guaranteed Response SLA

Submitting a vulnerability report does **not** imply any monetary reward, bug bounty program, or guaranteed response or remediation timeline. Reports are triaged on a best-effort basis according to maintainer availability and technical severity.

---

`SPDX-License-Identifier: CC-BY-4.0` — This documentation is licensed under Creative Commons Attribution 4.0 International (`LICENSES/CC-BY-4.0.txt`).
