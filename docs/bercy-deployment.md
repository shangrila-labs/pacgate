# Bercy / DITP Deployment & Acceptance Runbook

This runbook documents deploying `pacgate` on centrally administered Bercy / DITP Windows 11 developer workstations (reference host `DITP-346172`, Windows 11 Build `10.0.26200.9974`, WSL2 `Ubuntu-26.04`) running behind Skyhigh Secure Web Gateway, live PAC (`http://proxy.alize/internet`), literal-IP ADER proxies (`161.48.x.x`), and Active Directory Kerberos (`SOLANO.ALIZE`).

`pacgate` itself is generic Apache-2.0 software with zero hardcoded organization rules; all Bercy-specific configuration lives in Windows PAC, optional `HKLM\SOFTWARE\Policies\pacgate` GPO keys, and the deployment steps below.

---

## 1. Host Prerequisites & Verified Constraints

- **Host IPv6 hardening preserved (`ANSSI-PG-040 R25`):** Do **not** modify `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\DisabledComponents = 0xff`, Windows Defender/SEP policies, WinINet/WinHTTP settings, or AD SPNs.
- **Interactive user logon session required:** `pacgate.exe` must run as the logged-in interactive Windows user (never `LocalSystem` or `NetworkService`) so `secur32.dll` can access the user's LSA Kerberos ticket cache (`SOLANO.ALIZE`).
- **Loopback-only listener:** `pacgate.exe` binds strictly to `127.0.0.1:3128` (or GPO-mandated port). Under WSL2 `networkingMode=consomme`, WSL reaches `127.0.0.1:3128` both on-VPN and off-VPN with zero Symantec Endpoint Protection (SEP) rule changes on LAN / F5 VPN (`Réseau Général`).

---

## 2. Self-Contained Installation (Recommended — Zero Admin Rights)

Release artifacts ship in two per-user formats (in addition to the standalone `.exe`), both executing the exact same built-in `pacgate install` orchestrator:

### Option A — Self-Contained `.zip` Bundle (Pilot / Individual Developer)

1. Download `pacgate-<version>-x86_64-pc-windows-msvc.zip` and `SHA256SUMS.txt` from GitHub Releases (or internal mirror) and verify the archive SHA-256.
2. Move `pacgate-<version>-x86_64-pc-windows-msvc.zip` out of `Downloads` into **`%USERPROFILE%\Applications`** (workstation Group Policy blocks executing scripts/binaries directly inside `Downloads`, whereas `%USERPROFILE%\Applications` and `%LOCALAPPDATA%\Programs\pacgate` are both permitted) and extract it there.
3. Double-click **`install.cmd`** (zero PowerShell; immune to `ExecutionPolicy`; no flags required).
   - `install.cmd` verifies `pacgate.exe` against its bundled `SHA256SUMS.txt` via `%SystemRoot%\System32\certutil.exe` and installs `pacgate.exe` into `%LOCALAPPDATA%\Programs\pacgate\pacgate.exe`.
4. Delete the temporary `.zip` archive and extracted folder from `%USERPROFILE%\Applications` once installation completes (leaving zero duplicate `pacgate` folders in `Applications`).
   - Only if a stricter workstation policy also restricts `%LOCALAPPDATA%\Programs`, pass `install.cmd --install-dir "%USERPROFILE%\Applications\pacgate"` and delete the extracted staging folder afterwards.

### Option B — Per-User WiX v5 `.msi` Installer (Ivanti EPM / Silent Rollout)

Deploy silently in the logged-in user's session (zero UAC elevation, `Scope="perUser"`):

```cmd
msiexec /i pacgate-<version>-x86_64.msi /qn /l*v "%TEMP%\pacgate-install.log"
```

Uninstall silently (reverts Scheduled Task, `HKCU\Environment`, `.wslconfig`, and WSL2 drop-ins cleanly from `%LOCALAPPDATA%\pacgate\install-state.ini`):

```cmd
msiexec /x pacgate-<version>-x86_64.msi /qn /l*v "%TEMP%\pacgate-uninstall.log"
```

### What `pacgate install` Automates

1. Enforces `HKLM\SOFTWARE\Policies\pacgate` first (`ANSSI-PA-066 R30`); conflicting flags fail fast with exit code `2`.
2. Stops any running per-user `pacgate-<user>-<hash>` Scheduled Task and verifies the target port is free before mutating host state.
3. Atomically installs `pacgate.exe` into `%LOCALAPPDATA%\Programs\pacgate\pacgate.exe` (or `--install-dir`).
4. Registers and starts a least-privilege headless logon Scheduled Task (`conhost.exe --headless`, per-user task name `pacgate-<user>-<fnv1a64>` so multiple accounts on a shared workstation never collide).
5. Updates `HKCU\Environment` permanently (`HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`, and User `Path` preserving `REG_EXPAND_SZ`) and broadcasts `WM_SETTINGCHANGE`.
   - **Desktop app OAuth loopback compatibility:** Setting permanent User `HTTP_PROXY`/`HTTPS_PROXY=http://127.0.0.1:3128` + `NO_PROXY=localhost,127.0.0.1,::1` lets desktop apps route HTTPS through `pacgate` while bypassing the proxy for local `http://127.0.0.1:<port>` OAuth browser callbacks.
6. When WSL2 is installed:
   - Reads host `DisabledComponents` (`HKLM\...\Tcpip6\Parameters`) read-only and selects `networkingMode=consomme` automatically when IPv6 is disabled (creating a one-time `.wslconfig.pacgate-backup` and preserving all unrelated `[wsl2]` keys).
   - Configures targeted Linux distros non-destructively: managed `# BEGIN pacgate` / `# END pacgate` block in `/etc/environment` (strictly preserving Ubuntu's `PATH`), `/etc/profile.d/99-pacgate.sh` (for interactive WSL2 login shells that bypass PAM), `/etc/apt/apt.conf.d/99pacgate`, and `/etc/systemd/system.conf.d/99-pacgate.conf`.
7. Saves secret-free reversible state to `%LOCALAPPDATA%\pacgate\install-state.ini`.

Check health or cleanly revert at any time:

```powershell
pacgate status
pacgate --diagnose https://github.com/ https://ghcr.io/ https://mel.finances.gouv.fr/ https://example.i2/
pacgate uninstall
```

Redacted UTC-timestamped logs rotate automatically under `%LOCALAPPDATA%\pacgate\logs\pacgate.log` (`5 MiB` × `3` backups).

---

## 3. Manual / Custom Configuration Reference

If central IT prefers managing files explicitly (for example, deploying a signed binary into `C:\Program Files\pacgate\pacgate.exe` via Ivanti EPM alongside manual WSL templates):

### Windows Host `%USERPROFILE%\.wslconfig`

```ini
[wsl2]
networkingMode=consomme
dnsTunneling=true
autoProxy=false
```

Restart WSL once (`wsl --shutdown`) after editing `.wslconfig`.

### Ubuntu WSL2 Guest (`Ubuntu-26.04`)

1. Append (do **not** overwrite existing `PATH=...`) to **`/etc/environment`**:
   ```env
   # BEGIN pacgate
   HTTP_PROXY="http://127.0.0.1:3128"
   HTTPS_PROXY="http://127.0.0.1:3128"
   http_proxy="http://127.0.0.1:3128"
   https_proxy="http://127.0.0.1:3128"
   NO_PROXY="localhost,127.0.0.1,::1"
   no_proxy="localhost,127.0.0.1,::1"
   # END pacgate
   ```
2. **`/etc/profile.d/99-pacgate.sh`** (sourced by interactive WSL2 login shells, which do not run `pam_env`):
   ```sh
   export HTTP_PROXY="http://127.0.0.1:3128"
   export HTTPS_PROXY="http://127.0.0.1:3128"
   export http_proxy="http://127.0.0.1:3128"
   export https_proxy="http://127.0.0.1:3128"
   export NO_PROXY="localhost,127.0.0.1,::1"
   export no_proxy="localhost,127.0.0.1,::1"
   ```
3. **`/etc/apt/apt.conf.d/99pacgate`:**
   ```apt
   Acquire::http::Proxy "http://127.0.0.1:3128";
   Acquire::https::Proxy "http://127.0.0.1:3128";
   ```
4. **`/etc/systemd/system.conf.d/99-pacgate.conf`:**
   ```ini
   [Manager]
   DefaultEnvironment="HTTP_PROXY=http://127.0.0.1:3128" "HTTPS_PROXY=http://127.0.0.1:3128" "NO_PROXY=localhost,127.0.0.1,::1"
   ```

### Windows Permanent User Environment Variables

```powershell
[Environment]::SetEnvironmentVariable("HTTP_PROXY",  "http://127.0.0.1:3128", "User")
[Environment]::SetEnvironmentVariable("HTTPS_PROXY", "http://127.0.0.1:3128", "User")
[Environment]::SetEnvironmentVariable("NO_PROXY",    "localhost,127.0.0.1,::1", "User")
```

*(Note: `$env:HTTP_PROXY = ...` only affects the current PowerShell process; `[Environment]::SetEnvironmentVariable(..., "User")` persists across sessions and desktop apps.)*

---

## 4. Central GPO / Ivanti EPM Policy (`HKLM\SOFTWARE\Policies\pacgate`)

Any value present under `HKLM\SOFTWARE\Policies\pacgate` (read with `KEY_READ | KEY_WOW64_64KEY`) locks that field against CLI modification (`ANSSI-PA-066 R30/R31`): attempting to override a locked field on `pacgate` or `pacgate install` exits immediately with code `2`.

| Registry Value | Type | Default (Unset) | Description |
| --- | --- | --- | --- |
| `ListenPort` | `REG_DWORD` | `3128` | Loopback TCP port (`1..65535`; bind host is always `127.0.0.1`). |
| `OffVpnPolicy` | `REG_SZ` | `"fail-closed"` | `"fail-closed"` (`503 pac-unreachable` per `ANSSI-PA-054 R19/R20-`) or `"direct"` (SSI-authorized Edge parity). |
| `AllowedProxies` | `REG_MULTI_SZ` or `REG_SZ` | Unset (follow live PAC verbatim) | Optional upstream proxy pinning list (DNS-label suffixes and/or IP/CIDR entries, checked pre- and post-CNAME). |
| `AllowedConnectPorts` | `REG_SZ` | `"443,80,8080,8443"` | Comma-separated allowed `CONNECT` destination ports. |
| `WpadEnabled` | `REG_DWORD` | `0` | Keep `0` (`ANSSI-PA-066 R31`; Bercy disables WPAD `AutoDetect=0`). |
| `MaxConnections` | `REG_DWORD` | `256` | Concurrent loopback client connection cap (`1..65535`). |
| `IdleTimeoutSecs` | `REG_DWORD` | `600` | Monotonic bidirectional idle tunnel timeout in seconds. |
| `LogLevel` | `REG_SZ` | `"info"` | `"error"`, `"warn"`, `"info"`, or `"debug"`. |

### Sample Policy A — Nominal Fail-Closed (Follows Live PAC Verbatim)

```reg
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\pacgate]
"ListenPort"=dword:00000c38
"OffVpnPolicy"="fail-closed"
"WpadEnabled"=dword:00000000
"AllowedConnectPorts"="443,80,8080,8443"
"MaxConnections"=dword:00000100
"IdleTimeoutSecs"=dword:00000258
"LogLevel"="info"
```

### Sample Policy B — Strict Upstream Proxy Pinning (`ANSSI-PA-066 R31`)

Explicitly pins both Bercy Kerberos proxies and literal-IP ADER proxies (`161.48.11.181:8080`, `161.48.20.167:8080`, `161.48.17.225:3128`):

```reg
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\pacgate]
"OffVpnPolicy"="fail-closed"
"WpadEnabled"=dword:00000000
"AllowedProxies"=".alize;.finances.gouv.fr;.ader.gouv.fr;161.48.0.0/16"
```

### Sample Policy C — Optional SSI-Authorized Off-VPN `DIRECT` Parity

Deploy **only** if Bercy SSI explicitly authorizes off-VPN direct egress for the BENA-signed `pacgate.exe` binary under the SEP `Internet` profile:

```reg
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\pacgate]
"OffVpnPolicy"="direct"
"WpadEnabled"=dword:00000000
```

---

## 5. Offline Internal Build & `BENA - SIGNATURE DE CODE` Signing

Because `pacgate` has **strictly zero external Cargo crate dependencies**, an air-gapped or internal Bercy build requires no Cargo registry access. Sign **both** `pacgate.exe` (before building `.zip` / `.msi`) and the resulting `.msi` package:

```powershell
# 1. Build standalone static-CRT Windows x64 binary completely offline
cargo build --release --locked --offline --bin pacgate

# 2. Verify strictly zero external deps & static-CRT PE32+ OS-DLL imports
python .github/scripts/check_zero_deps.py
python .github/scripts/check_windows_imports.py target\release\pacgate.exe

# 3. Sign pacgate.exe internally with Bercy code-signing certificate BEFORE packaging
signtool.exe sign /fd SHA256 /tr http://timestamp.sectigo.com /td SHA256 `
    /n "BENA - SIGNATURE DE CODE" `
    target\release\pacgate.exe
signtool.exe verify /pa /v target\release\pacgate.exe

# 4. Generate CycloneDX SBOM, deterministic .zip bundle, and WiX v5 .msi
$ver = (python -c "import json, subprocess; m=json.loads(subprocess.check_output(['cargo','metadata','--locked','--no-deps','--format-version','1'])); print(next(p['version'] for p in m['packages'] if p['name']=='pacgate'))").Trim()
New-Item -ItemType Directory -Force -Path dist | Out-Null
python .github/scripts/generate_sbom.py --output dist\pacgate.cdx.json
python .github/scripts/package_windows.py `
    --exe target\release\pacgate.exe `
    --sbom dist\pacgate.cdx.json `
    --zip-out "dist\pacgate-$ver-x86_64-pc-windows-msvc.zip"

wix.exe build packaging\windows\pacgate.wxs `
    -arch x64 `
    -d "Version=$ver" `
    -d "ExePath=target\release\pacgate.exe" `
    -d "LicensePath=LICENSE" `
    -d "NoticePath=NOTICE" `
    -d "SbomPath=dist\pacgate.cdx.json" `
    -o "dist\pacgate-$ver-x86_64.msi"

# 5. Sign the .msi package with BENA - SIGNATURE DE CODE before Ivanti EPM rollout
signtool.exe sign /fd SHA256 /tr http://timestamp.sectigo.com /td SHA256 `
    /n "BENA - SIGNATURE DE CODE" `
    "dist\pacgate-$ver-x86_64.msi"
signtool.exe verify /pa /v "dist\pacgate-$ver-x86_64.msi"
```

---

## 6. `DITP-346172` Live Acceptance Checklist

Execute these checks on `DITP-346172` (on F5 VPN / Bercy Ethernet, then off-VPN):

1. **Installer round-trip (`install.cmd` or `.msi`):**
   - Run `install.cmd` (or `msiexec /i pacgate-<ver>-x86_64.msi /qn`), restart WSL once if prompted (`wsl --shutdown`), and run `pacgate status`.
   - Confirm: binary installed, per-user Scheduled Task `pacgate-<user>-<hash>` `Running`, `127.0.0.1:3128` `LISTENING`, `HKCU\Environment` (`HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`) `OK`, `.wslconfig` has `networkingMode=consomme`, and Ubuntu `/etc/environment` retains its existing `PATH` alongside `# BEGIN pacgate` / `# END pacgate`.
2. **Single-shot diagnostics probe (on F5 VPN):**
   ```powershell
   pacgate --diagnose https://github.com/ https://ghcr.io/ https://mel.finances.gouv.fr/ https://example.i2/
   ```
   Confirm:
   - `lpszAutoConfigUrl: http://proxy.alize/internet`, `fAutoDetect (WPAD): false`, `fAutoLogonIfChallenged: FALSE`.
   - `https://github.com/` → `PROXY http-pbind.proxyvip.alize:8080 -> CNAME http.proxyvip.alize -> SPN HTTP/http.proxyvip.alize`.
   - `[Negotiate (!ntlm)] OK: mechanism=SPNEGO-Kerberos` (zero token bytes printed).
   - ADER `.i2` destination → literal IPv4 proxy (`161.48.x.x`) marked `[literal IP — unauthenticated (no CNAME/Kerberos)]`.
   - `https://mel.finances.gouv.fr/` → `DIRECT`.
3. **Workloads from WSL2 (`Ubuntu-26.04`), PowerShell, and Desktop Apps (on F5 VPN and Ethernet):**
   - Verify: GitHub Release download (`>10 MiB`), `sudo apt update`, `uv`/`pip`, `npm`, `gh auth status`, OCI pulls (`ghcr.io`, `registry-1.docker.io`, `quay.io`, `mcr.microsoft.com`), `numerique.gouv.fr`, `DIRECT` internal `mel.finances.gouv.fr`, PowerShell `Invoke-WebRequest`, desktop app OAuth browser callbacks (`NO_PROXY` loopback bypass), and outbound HTTPS from inside a running `/dev/kvm` microsandbox.
   - If `sudo apt update` succeeds inside WSL2 while `curl` still returns `407`, check `~/.bashrc` / `~/.profile` for legacy manual `HTTP_PROXY`/`HTTPS_PROXY` exports overriding `/etc/environment`.
4. **Off-VPN & live VPN transition (zero restarts):**
   - Disconnect F5 VPN while WSL2 and `pacgate.exe` remain running:
     - Default (`FailClosed`): WSL `curl` receives `503 Service Unavailable` with `X-Proxy-Error: pac-unreachable`.
     - Reconnect F5 VPN without restarting WSL or `pacgate.exe`: Skyhigh routing and Kerberos authentication resume automatically.
5. **Clean uninstall & log hygiene audit:**
   - Inspect `%LOCALAPPDATA%\pacgate\logs\pacgate.log` and confirm zero occurrences of `Proxy-Authorization`, `Negotiate `, `TlRMTV`, `Cookie`, or query string parameters.
   - Run `pacgate uninstall` (or `msiexec /x ... /qn`) and verify Scheduled Task, `HKCU\Environment` proxy entries, `.wslconfig` managed keys, and Ubuntu `# BEGIN/END pacgate` blocks revert cleanly to pre-pacgate state.
