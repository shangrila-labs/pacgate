pacgate — Local Windows PAC + Kerberos SSPI Forward Proxy
==========================================================

Quick Install (no Administrator rights required)
------------------------------------------------
1. If workstation Group Policy blocks running files from Downloads, move the
   .zip archive to an allowed local folder (such as %USERPROFILE%\Applications)
   and extract it there.
2. Double-click install.cmd (or run `install.cmd` from Command Prompt / PowerShell).
3. Once installation completes, delete the .zip archive and temporary extracted
   folder; pacgate is installed in %LOCALAPPDATA%\Programs\pacgate\pacgate.exe.

What install.cmd does:
- Verifies pacgate.exe against SHA256SUMS.txt using certutil.exe.
- Installs pacgate.exe into %LOCALAPPDATA%\Programs\pacgate\pacgate.exe
  (or pass `--install-dir <DIR>` only if your policy also restricts %LOCALAPPDATA%\Programs).
- Registers and starts a per-user headless Windows logon Scheduled Task.
- Configures User HTTP_PROXY, HTTPS_PROXY, NO_PROXY, and User PATH.
- When WSL2 is installed, updates %USERPROFILE%\.wslconfig non-destructively
  (selecting networkingMode=consomme automatically if host IPv6 is disabled)
  and configures the default Linux distribution (/etc/environment, profile.d, apt, systemd).
- Saves reversible state to %LOCALAPPDATA%\pacgate\install-state.ini.

Checking status & uninstalling
------------------------------
- Check health:   pacgate status
- Live PAC probe: pacgate --diagnose
- Clean removal:  double-click uninstall.cmd (or run `pacgate uninstall`)

Documentation & source: https://github.com/shangrila-labs/pacgate
License: Apache-2.0 (see LICENSE and NOTICE)
