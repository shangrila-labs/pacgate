# pacgate

Local Windows HTTP/HTTPS forward proxy (`pacgate.exe`) with live Windows WinHTTP PAC routing and Kerberos-only SSPI authentication for WSL2, PowerShell, CLI tools, and KVM microsandboxes.

## Quick Install (Windows — No Administrator Rights Required)

Download the latest release from [GitHub Releases](https://github.com/shangrila-labs/pacgate/releases):

- **Self-contained `.zip` bundle (zero PowerShell):** If Group Policy / AppLocker blocks execution from `Downloads`, move `pacgate-<version>-x86_64-pc-windows-msvc.zip` into an allowed folder (such as `%USERPROFILE%\Applications`), extract it, and double-click **`install.cmd`** (verifies `pacgate.exe` SHA-256 against `SHA256SUMS.txt` via `certutil.exe`, installs into `%LOCALAPPDATA%\Programs\pacgate`, registers a per-user headless logon Scheduled Task, sets User `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY`/`PATH`, and configures WSL2 `.wslconfig` + Linux distros non-destructively). Delete the `.zip` and extracted staging folder afterwards.
- **Per-user `.msi` installer (interactive or silent):** Double-click `pacgate-<version>-x86_64.msi` or run `msiexec /i pacgate-<version>-x86_64.msi /qn`.
- **Direct CLI install / status / uninstall:**
  ```powershell
  # Install into %LOCALAPPDATA%\Programs\pacgate (optional: --install-dir <DIR>, --port <N>, --dry-run)
  .\pacgate.exe install

  # Verify binary, per-user Scheduled Task, listener, User env, and WSL2 health
  pacgate status

  # Revert all pacgate changes cleanly from %LOCALAPPDATA%\pacgate\install-state.ini
  pacgate uninstall
  ```

## Security Invariants

- **Loopback-only listener:** Binds strictly to `127.0.0.1:<port>` (default `3128`); non-loopback bind addresses are rejected at startup.
- **Zero TLS MITM:** Pure HTTP/1.1 `CONNECT` raw TCP passthrough; never terminates or inspects TLS.
- **Kerberos-only SSPI (zero NTLM, zero stored passwords):** Uses reactive-then-cached preemptive Windows SSPI `Negotiate` with `PackageList = "!ntlm"`, a safe-core binary NTLM rejection guard, forward-only CNAME canonicalization (`dnsapi.dll`), and no TGT delegation (`ISC_REQ_DELEGATE` never set), so Active Directory KDC prevents credentials from ever leaking to unregistered proxies.
- **Zero hardcoded organization rules & optional proxy pinning:** Follows the live Windows PAC verbatim (including literal IPv4/IPv6 proxies without CNAME/SSPI) and never duplicates destination website filtering. Disables WPAD by default, sets `fAutoLogonIfChallenged = FALSE` on PAC fetch, and supports GPO lock-down and optional upstream proxy pinning (`AllowedProxies` DNS-label suffixes and/or IP/CIDR ranges checked before and after CNAME canonicalization) under `HKLM\SOFTWARE\Policies\pacgate`.
- **Least-privilege reversible setup:** `pacgate install`, `.zip`, and per-user `.msi` require zero UAC / Admin elevation, never touch `HKLM`, Windows IPv6 (`DisabledComponents`), Defender/SEP rules, or WinINet settings, enforce HKLM GPO locks on install, and preserve original pre-pacgate settings (including `REG_EXPAND_SZ` kinds and Ubuntu `/etc/environment` `PATH`) for clean rollback.
- **ANSSI-PA-074 Rust safety:** Compiler-enforced `#![forbid(unsafe_code)]` on the core proxy engine (`pacgate-core`) and binary (`pacgate`), minimal isolated Win32 FFI (`pacgate-win32`), volatile token zeroization (`pacgate-secret`), and **strictly zero external crate dependencies**.

## Prerequisites

- **Rust stable** (`>= 1.85`, edition `2024`) with `clippy` and `rustfmt` (`rustup target add x86_64-pc-windows-msvc` for Linux cross-checks)
- **Python 3.11+** (stdlib only, for CI verification, deterministic ZIP packaging, and CycloneDX SBOM scripts)
- **WiX Toolset v5** (`wix` `5.0.2` via `dotnet tool`, Windows only, for building `.msi` packages)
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

- **CI (`.github/workflows/ci.yml`):** Runs Linux formatting/Clippy/tests/Windows cross-check/SBOM/packaging script tests, strictly-zero-deps verification, and native Windows MSVC static-CRT build + PE32+ DLL import checks + deterministic `.zip` & `install.cmd` tamper tests + pinned WiX v5 `.msi` build and live `msiexec /i` → `pacgate status` → `msiexec /x` round-trip verification on every PR and push to `main`.
- **Secret & vulnerability scanning:** Open-source Gitleaks full-history scan (`.github/workflows/gitleaks.yml`) and OSV-Scanner scheduled inventory + PR ratchet (`.github/workflows/osv-scanner.yml`).
- **Dependabot (`.github/dependabot.yml`):** Weekly grouped minor/patch updates with a 7-day cooldown across `cargo`, `github-actions`, and `pre-commit` (auto-merge disabled).
- **Releases:** Managed by `release-please` (`0.1.0` initial release, `bump-minor-pre-major: true`, signed via org GitHub App using `vars.RELEASE_PLEASE_APP_CLIENT_ID` and `secrets.RELEASE_PLEASE_APP_PRIVATE_KEY`). Published releases attach `pacgate-x86_64-pc-windows-msvc.exe`, `pacgate-<version>-x86_64-pc-windows-msvc.zip`, `pacgate-<version>-x86_64.msi`, `pacgate.cdx.json`, and unified `SHA256SUMS.txt`.

## Usage & CLI

```powershell
# Run local loopback proxy on 127.0.0.1:3128 (follows live Windows PAC verbatim)
pacgate.exe

# Self-contained per-user setup, health check, and clean removal
pacgate.exe install --dry-run
pacgate.exe install
pacgate.exe status
pacgate.exe uninstall

# Run single-shot diagnostics (HKLM locks, WinHTTP IE config, PAC, CNAME, Kerberos SSPI)
pacgate.exe --diagnose https://github.com/ https://ghcr.io/

# Check routing, CNAME canonicalization, and optional proxy pinning for one URL
pacgate.exe --check-url https://github.com/

# Optional opt-in upstream proxy pinning (DNS suffixes and/or IP/CIDR)
pacgate.exe --allowed-proxies ".corp.example,10.0.0.0/8"

# Pilot opt-in off-VPN DIRECT fallback (rejected if locked fail-closed by HKLM GPO)
pacgate.exe --allow-direct-off-vpn --log-stderr
```

## Documentation

- [`docs/security-anssi.md`](docs/security-anssi.md) — ANSSI-PA-074 v1.0, ANSSI-PA-066, ANSSI-PG-040, ANSSI-PA-054, and installer/packaging security traceability matrix
- [`docs/bercy-deployment.md`](docs/bercy-deployment.md) — Enterprise Windows 11 + WSL2 (`consomme`) deployment, `.zip`/`.msi` rollout, GPO `.reg` templates, offline code signing, and workstation acceptance checklist
- [`docs/guide-developpeur-fr.md`](docs/guide-developpeur-fr.md) — Guide développeur en français (langage clair ISO 24495-1) pour l’installation en une étape sur poste Windows 11 + WSL2

## Repository Structure

- `.cargo/` — Target build configuration (`x86_64-pc-windows-msvc` static CRT linking)
- `.github/` — CI/release workflows, Dependabot config, and Python stdlib CI/SBOM/packaging scripts with unit tests
- `crates/pacgate-secret/` — Volatile zeroization primitives for sensitive in-memory buffers
- `crates/pacgate-core/` — `#![forbid(unsafe_code)]` proxy engine, protocol parsers, policy, setup domain, and traits
- `crates/pacgate-win32/` — Isolated zero-dependency Win32 FFI boundary (`winhttp`, `dnsapi`, `secur32`, `advapi32`, `user32`, `kernel32`)
- `src/` — `#![forbid(unsafe_code)]` `pacgate` console binary entrypoint (`cli`, `diagnose`, `logfile`, `setup`, `main`)
- `packaging/windows/` — Zero-PowerShell `.cmd` wrappers (`install.cmd`, `uninstall.cmd`), bundle `README.txt`, and WiX v5 per-user `pacgate.wxs`
- `docs/` — Security traceability, enterprise deployment runbook, and French developer guide
- `private/` — Gitignored local directory for sensitive audit evidence, workstation diagnostics, and derived files (created on demand; never committed)

## License

Licensed under the [Apache License, Version 2.0](LICENSE) (see [NOTICE](NOTICE)).
