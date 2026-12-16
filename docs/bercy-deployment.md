# Bercy / DITP Deployment & Acceptance Runbook

This runbook documents deploying `pacgate.exe` on centrally administered Bercy / DITP Windows 11 developer workstations (reference host `DITP-346172`, Windows 11 Build `10.0.26200.9974`, WSL2 `Ubuntu-26.04`) running behind Skyhigh Secure Web Gateway, live PAC (`http://proxy.alize/internet`), literal-IP ADER proxies (`161.48.x.x`), and Active Directory Kerberos (`SOLANO.ALIZE`).

`pacgate` itself is generic Apache-2.0 software with zero hardcoded organization rules; all Bercy-specific configuration lives in Windows PAC, optional `HKLM\SOFTWARE\Policies\pacgate` GPO keys, and WSL/Scheduled Task deployment below.

---

## 1. Host Prerequisites & Verified Constraints

- **Host IPv6 hardening preserved (`ANSSI-PG-040 R25`):** Do **not** modify `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\DisabledComponents = 0xff`, Windows Defender/SEP policies, WinINet/WinHTTP settings, or AD SPNs.
- **Interactive user logon session required:** `pacgate.exe` must run as the logged-in interactive Windows user (never `LocalSystem` or `NetworkService`) so `secur32.dll` can access the user's LSA Kerberos ticket cache (`SOLANO.ALIZE`).
- **Loopback-only listener:** `pacgate.exe` binds strictly to `127.0.0.1:3128`. Under WSL2 `networkingMode=consomme`, WSL reaches `127.0.0.1:3128` both on-VPN and off-VPN with zero Symantec Endpoint Protection (SEP) rule changes on LAN / F5 VPN (`Réseau Général`).

---

## 2. WSL2 Configuration (`consomme` + Static Proxy)

### Windows Host: `%USERPROFILE%\.wslconfig`

Because `DisabledComponents = 0xff` rejects `networkingMode=mirrored`, and `autoProxy=true` injects `http-pbind.proxyvip.alize:8080` without Kerberos auth, configure:

```ini
[wsl2]
networkingMode=consomme
dnsTunneling=true
autoProxy=false
```

Restart WSL once (`wsl --shutdown`) after editing `.wslconfig`.

### Ubuntu WSL2 Guest (`Ubuntu-26.04`)

Configure all Linux tools (`curl`, `git`, `gh`, `uv`/`pip`, `npm`, OCI image pullers, `apt`, and `/dev/kvm` microsandboxes) to point at `http://127.0.0.1:3128`:

1. **`/etc/environment`:**
   ```env
   HTTP_PROXY="http://127.0.0.1:3128"
   HTTPS_PROXY="http://127.0.0.1:3128"
   http_proxy="http://127.0.0.1:3128"
   https_proxy="http://127.0.0.1:3128"
   NO_PROXY="localhost,127.0.0.1,::1"
   no_proxy="localhost,127.0.0.1,::1"
   ```
2. **`/etc/apt/apt.conf.d/99pacgate`:**
   ```apt
   Acquire::http::Proxy "http://127.0.0.1:3128";
   Acquire::https::Proxy "http://127.0.0.1:3128";
   ```
3. **`/etc/systemd/system.conf.d/99-pacgate.conf`** (for systemd services / OCI runtime daemons):
   ```ini
   [Manager]
   DefaultEnvironment="HTTP_PROXY=http://127.0.0.1:3128" "HTTPS_PROXY=http://127.0.0.1:3128" "NO_PROXY=localhost,127.0.0.1,::1"
   ```

### Windows PowerShell / Developer CLIs

```powershell
$env:HTTP_PROXY  = "http://127.0.0.1:3128"
$env:HTTPS_PROXY = "http://127.0.0.1:3128"
$env:NO_PROXY    = "localhost,127.0.0.1,::1"
```

---

## 3. Headless User-Session Launch (Scheduled Task)

Install the signed binary into an administrator-owned directory (e.g. `C:\Program Files\pacgate\pacgate.exe`, read/execute for `BUILTIN\Users`, writable only by `SYSTEM` / `Administrators`).

Register an interactive-session Scheduled Task at user logon using `conhost.exe --headless` so no console window flashes on desktop login while retaining native PowerShell CLI output when invoking `pacgate.exe --diagnose` manually:

```powershell
$action = New-ScheduledTaskAction `
    -Execute "conhost.exe" `
    -Argument '--headless "C:\Program Files\pacgate\pacgate.exe"'

$trigger = New-ScheduledTaskTrigger -AtLogOn

$principal = New-ScheduledTaskPrincipal `
    -GroupId "BUILTIN\Users" `
    -RunLevel Limited

$settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -MultipleInstances IgnoreNew `
    -RestartCount 3 `
    -RestartInterval (New-TimeSpan -Minutes 1)

Register-ScheduledTask `
    -TaskName "pacgate-local-proxy" `
    -TaskPath "\DITP\" `
    -Action $action `
    -Trigger $trigger `
    -Principal $principal `
    -Settings $settings `
    -Description "Local loopback WinHTTP PAC + Kerberos SSPI forward proxy for WSL2 and CLIs."
```

Redacted UTC-timestamped logs rotate automatically under `%LOCALAPPDATA%\pacgate\logs\pacgate.log` (`5 MiB` × `3` backups).

---

## 4. Central GPO / Ivanti EPM Policy (`HKLM\SOFTWARE\Policies\pacgate`)

Any value present under `HKLM\SOFTWARE\Policies\pacgate` (read with `KEY_READ | KEY_WOW64_64KEY`) locks that field against CLI modification (`ANSSI-PA-066 R30/R31`): attempting to override a locked field on the command line causes `pacgate.exe` to exit immediately with code `2`.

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

Because `pacgate` has **strictly zero external Cargo crate dependencies**, an air-gapped or internal Bercy build requires no Cargo registry access:

```powershell
# 1. Build standalone static-CRT Windows x64 binary completely offline
cargo build --release --locked --offline --bin pacgate

# 2. Verify strictly zero external deps & static-CRT PE32+ OS-DLL imports
python .github/scripts/check_zero_deps.py
python .github/scripts/check_windows_imports.py target\release\pacgate.exe

# 3. Compare SHA-256 against the public GitHub Release SHA256SUMS.txt (optional provenance check)
Get-FileHash -Algorithm SHA256 target\release\pacgate.exe

# 4. Sign internally with Bercy code-signing certificate
signtool.exe sign /fd SHA256 /tr http://timestamp.sectigo.com /td SHA256 `
    /n "BENA - SIGNATURE DE CODE" `
    target\release\pacgate.exe

# 5. Verify Authenticode signature before Ivanti EPM packaging
signtool.exe verify /pa /v target\release\pacgate.exe
```

---

## 6. `DITP-346172` Live Acceptance Checklist

Execute these checks on `DITP-346172` (on F5 VPN / Bercy Ethernet, then off-VPN):

1. **Single-shot diagnostics probe (on F5 VPN):**
   ```powershell
   pacgate.exe --diagnose https://github.com/ https://ghcr.io/ https://mel.finances.gouv.fr/ https://example.i2/
   ```
   Confirm:
   - `lpszAutoConfigUrl: http://proxy.alize/internet`, `fAutoDetect (WPAD): false`, `fAutoLogonIfChallenged: FALSE`.
   - `https://github.com/` → `PROXY http-pbind.proxyvip.alize:8080 -> CNAME http.proxyvip.alize -> SPN HTTP/http.proxyvip.alize`.
   - `[Negotiate (!ntlm)] OK: mechanism=SPNEGO-Kerberos` (and note `[Raw Kerberos (comparison)]` result; zero token bytes printed).
   - ADER `.i2` destination → literal IPv4 proxy (`161.48.x.x`) marked `[literal IP — unauthenticated (no CNAME/Kerberos)]`.
   - `https://mel.finances.gouv.fr/` → `DIRECT`.
2. **Workloads from WSL2 (`Ubuntu-26.04`) & PowerShell (on F5 VPN and Ethernet):**
   - Cold first request completes reactive `407` → CNAME → Kerberos → `200`; subsequent requests hit cached preemptive Kerberos in 1 RTT.
   - Verify: GitHub Release download (`>10 MiB`), `sudo apt update`, `uv`/`pip`, `npm`, `gh auth status`, OCI pulls (`ghcr.io`, `registry-1.docker.io`, `quay.io`, `mcr.microsoft.com`), `numerique.gouv.fr`, `DIRECT` internal `mel.finances.gouv.fr`, PowerShell `Invoke-WebRequest`, and outbound HTTPS from inside a running `/dev/kvm` microsandbox.
3. **Optional proxy pinning test:**
   ```powershell
   pacgate.exe --check-url https://github.com/ --allowed-proxies ".alize,161.48.0.0/16"
   ```
   Confirm `pin=ALLOWED` for Bercy Skyhigh + ADER hops, and `BLOCKED` (`403`) if restricted to an unrelated suffix.
4. **Off-VPN & live VPN transition (zero restarts):**
   - Disconnect F5 VPN while WSL2 and `pacgate.exe` remain running:
     - Default (`FailClosed`): WSL `curl` receives `503 Service Unavailable` with `X-Proxy-Error: pac-unreachable`.
     - If unlocked and piloted with `--allow-direct-off-vpn`: routes `DIRECT` (subject to SEP `Internet` policy).
     - When `HKLM\SOFTWARE\Policies\pacgate\OffVpnPolicy = "fail-closed"` is set: verify `pacgate.exe --allow-direct-off-vpn` fails fast at startup with exit code `2`.
   - Reconnect F5 VPN without restarting WSL or `pacgate.exe`: verify Skyhigh routing and Kerberos authentication resume automatically.
5. **Log hygiene audit:**
   Inspect `%LOCALAPPDATA%\pacgate\logs\pacgate.log` and confirm zero occurrences of `Proxy-Authorization`, `Negotiate `, `TlRMTV`, `Cookie`, or `?token=` / query string parameters.
