pacgate — Local Windows PAC + Kerberos SSPI Forward Proxy
==========================================================

Quick Install (no Administrator rights required)
------------------------------------------------
1. Extract this entire .zip archive to a local folder.
2. Double-click install.cmd (or run `install.cmd` from Command Prompt / PowerShell).

What install.cmd does:
- Verifies pacgate.exe against SHA256SUMS.txt using certutil.exe.
- Installs pacgate.exe into %LOCALAPPDATA%\Programs\pacgate\pacgate.exe
  (or pass `--install-dir <DIR>` for a custom allowed directory).
- Registers and starts a per-user headless Windows logon Scheduled Task.
- Configures User HTTP_PROXY, HTTPS_PROXY, NO_PROXY, and User PATH.
- When WSL2 is installed, updates %USERPROFILE%\.wslconfig non-destructively
  (selecting networkingMode=consomme automatically if host IPv6 is disabled)
  and configures the default Linux distribution (/etc/environment, apt, systemd).
- Saves reversible state to %LOCALAPPDATA%\pacgate\install-state.ini.

Checking status & uninstalling
------------------------------
- Check health:   pacgate status
- Live PAC probe: pacgate --diagnose
- Clean removal:  double-click uninstall.cmd (or run `pacgate uninstall`)

Documentation & source: https://github.com/shangrila-labs/pacgate
License: Apache-2.0 (see LICENSE)
