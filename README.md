# pacgate

Local Windows HTTP/HTTPS forward proxy (`pacgate.exe`) with live Windows WinHTTP PAC routing and Kerberos-only SSPI authentication for WSL2, PowerShell, CLI tools, and KVM microsandboxes.

## Security Invariants

- **Loopback-only listener:** Binds strictly to `127.0.0.1:<port>` (default `3128`); non-loopback bind addresses are rejected at startup.
- **Zero TLS MITM:** Pure HTTP/1.1 `CONNECT` raw TCP passthrough; never terminates or inspects TLS.
- **Kerberos-only SSPI (zero NTLM, zero stored passwords):** Uses reactive-then-cached preemptive Windows SSPI `Negotiate` with `PackageList = "!ntlm"`, a safe-core binary NTLM rejection guard, forward-only CNAME canonicalization (`dnsapi.dll`), and no TGT delegation (`ISC_REQ_DELEGATE` never set), so Active Directory KDC prevents credentials from ever leaking to unregistered proxies.
- **Zero hardcoded organization rules & optional proxy pinning:** Follows the live Windows PAC verbatim (including literal IPv4/IPv6 proxies without CNAME/SSPI) and never duplicates destination website filtering. Disables WPAD by default, sets `fAutoLogonIfChallenged = FALSE` on PAC fetch, and supports GPO lock-down and optional upstream proxy pinning (`AllowedProxies` DNS-label suffixes and/or IP/CIDR ranges checked before and after CNAME canonicalization) under `HKLM\SOFTWARE\Policies\pacgate`.
- **ANSSI-PA-074 Rust safety:** Compiler-enforced `#![forbid(unsafe_code)]` on the core proxy engine (`pacgate-core`) and binary (`pacgate`), minimal isolated Win32 FFI (`pacgate-win32`), volatile token zeroization (`pacgate-secret`), and **strictly zero external crate dependencies**.

## Prerequisites

- **Rust stable** (`>= 1.85`, edition `2024`) with `clippy` and `rustfmt` (`rustup target add x86_64-pc-windows-msvc` for Linux cross-checks)
- **Python 3.11+** (stdlib only, for CI verification and CycloneDX SBOM scripts)
- **pre-commit** and **Go** (for local Gitleaks secret scanning hooks)

## Development & Verification

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo check --workspace --target x86_64-pc-windows-msvc --locked
python3 -m unittest discover -s .github/scripts -p 'test_*.py' -v
python3 .github/scripts/check_zero_deps.py
python3 .github/scripts/generate_sbom.py --output target/pacgate.cdx.json
```

Install local security hooks in every clone and worktree:

```bash
pre-commit install --install-hooks
pre-commit run gitleaks
```

## CI & Releases

- **CI (`.github/workflows/ci.yml`):** Runs Linux formatting/Clippy/tests/Windows cross-check/SBOM generation, strictly-zero-deps verification, and native Windows MSVC static-CRT build + PE32+ DLL import checks on every PR and push to `main`.
- **Secret & vulnerability scanning:** Open-source Gitleaks full-history scan (`.github/workflows/gitleaks.yml`) and OSV-Scanner scheduled inventory + PR ratchet (`.github/workflows/osv-scanner.yml`).
- **Dependabot (`.github/dependabot.yml`):** Weekly grouped minor/patch updates with a 7-day cooldown across `cargo`, `github-actions`, and `pre-commit` (auto-merge disabled).
- **Releases:** Managed by `release-please` (`0.1.0` initial release, `bump-minor-pre-major: true`, signed via org GitHub App using `vars.RELEASE_PLEASE_APP_CLIENT_ID` and `secrets.RELEASE_PLEASE_APP_PRIVATE_KEY`). Published releases attach an unsigned Windows CI `pacgate-x86_64-pc-windows-msvc.exe`, `pacgate.cdx.json`, and `SHA256SUMS.txt` for pilot testing and hash verification against internally signed enterprise builds.

## Repository Structure

- `.cargo/` — Target build configuration (`x86_64-pc-windows-msvc` static CRT linking)
- `.github/` — CI workflows, Dependabot config, and Python stdlib CI/SBOM scripts with unit tests
- `crates/pacgate-secret/` — Volatile zeroization primitives for sensitive in-memory buffers
- `crates/pacgate-core/` — `#![forbid(unsafe_code)]` proxy engine, protocol parsers, policy, and traits
- `crates/pacgate-win32/` — Isolated zero-dependency Win32 FFI boundary (`winhttp`, `dnsapi`, `secur32`, `advapi32`, `kernel32`)
- `src/` — `#![forbid(unsafe_code)]` `pacgate` console binary entrypoint
- `private/` — Gitignored local directory for sensitive audit evidence, workstation diagnostics, and derived files (created on demand; never committed)

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
