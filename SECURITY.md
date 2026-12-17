# Security Policy

## Scope

Kernel Hardening Atlas is an educational, historical, and formal-verification
repository. Security-relevant surfaces include:

- The Python verification pipeline (`pipeline/`) and CLI (`bin/kha-atlas`),
  especially XDG directory handling, local HTTP serving, and JSON parsing.
- Static web exhibition rendering (`web/`), ensuring strict escaping of corpus
  strings and zero unsafe HTML injection.
- Formal verification gates (`formal/`), ensuring proof soundness and anti-cheat
  scanners cannot be bypassed.
- CI/CD workflows (`.github/workflows/`), ensuring SHA-pinned actions and least
  privilege permissions.

## Reporting a Vulnerability

Please report suspected vulnerabilities privately via GitHub Security Advisories
rather than opening a public issue. Include reproduction steps, affected file
paths, and proposed remediation if available.

## Historical Vulnerability Data

This repository documents publicly disclosed historical CVEs and architectural
exploit classes solely for defensive systems research and historical scholarship.
It does not publish weaponized exploit payloads.
