# Security Policy

## Supported Versions

`pacgate` is currently in pre-1.0 active development (`0.x`). Security fixes target the latest `0.x` release on `main`.

## Reporting a Vulnerability

**Do not open a public GitHub issue for an unpatched security vulnerability.**

Instead, report vulnerabilities privately through [GitHub Private Vulnerability Reporting](https://github.com/shangrila-labs/pacgate/security/advisories/new).

Please include:
- A clear description of the vulnerability and affected component (`pacgate-core`, `pacgate-win32`, `pacgate-secret`, or CLI/policy handling)
- Minimal reproduction steps or proof-of-concept inputs
- Potential security impact (for example, NTLM downgrade, allowlist bypass, loopback/SSRF escape, or FFI memory corruption)

Maintainer triage cadence: weekly scheduled review for routine dependency/scanner alerts, and prompt private triage for reported security vulnerabilities.
