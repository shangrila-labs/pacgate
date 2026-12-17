// SPDX-License-Identifier: Apache-2.0

//! Safe managed-block editors, Windows User `PATH`/`NO_PROXY` mergers, WSL distro
//! validation, and static zero-interpolation POSIX `sh` scripts for WSL2 guests.

use crate::error::SetupError;

use super::{DEFAULT_NO_PROXY_ENTRIES, WslDistroInfo, WslDistroTarget, loopback_proxy_url};

/// Opening marker line for the `pacgate`-managed block inside Linux `/etc/environment`.
pub const ENV_BLOCK_BEGIN: &str = "# BEGIN pacgate (managed by pacgate install - do not edit)";

/// Closing marker line for the `pacgate`-managed block inside Linux `/etc/environment`.
pub const ENV_BLOCK_END: &str = "# END pacgate";

const MAX_WSL_DISTRO_NAME_LEN: usize = 128;

/// Inserts or updates the `# BEGIN pacgate` ... `# END pacgate` block in `/etc/environment`
/// while preserving all existing lines (such as Ubuntu's `PATH=...`).
///
/// Fails closed with [`SetupError::ManagedBlockCorrupt`] if an unclosed `# BEGIN pacgate`
/// marker is encountered so existing lines are never silently truncated.
pub fn apply_etc_environment(existing: &str, port: u16) -> Result<String, SetupError> {
    if port == 0 {
        return Err(SetupError::InvalidPort(port));
    }
    let stripped = remove_etc_environment(existing)?;
    let proxy = loopback_proxy_url(port);
    let no_proxy = DEFAULT_NO_PROXY_ENTRIES.join(",");

    let mut out = stripped;
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(ENV_BLOCK_BEGIN);
    out.push('\n');
    out.push_str(&format!("HTTP_PROXY=\"{proxy}\"\n"));
    out.push_str(&format!("HTTPS_PROXY=\"{proxy}\"\n"));
    out.push_str(&format!("http_proxy=\"{proxy}\"\n"));
    out.push_str(&format!("https_proxy=\"{proxy}\"\n"));
    out.push_str(&format!("NO_PROXY=\"{no_proxy}\"\n"));
    out.push_str(&format!("no_proxy=\"{no_proxy}\"\n"));
    out.push_str(ENV_BLOCK_END);
    out.push('\n');
    Ok(out)
}

/// Removes any `# BEGIN pacgate` ... `# END pacgate` managed block from `/etc/environment`,
/// preserving all other lines intact.
pub fn remove_etc_environment(existing: &str) -> Result<String, SetupError> {
    let mut kept: Vec<&str> = Vec::new();
    let mut in_block = false;

    for raw_line in existing.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed.starts_with("# BEGIN pacgate") {
            if in_block {
                return Err(SetupError::ManagedBlockCorrupt(
                    "nested '# BEGIN pacgate' marker in /etc/environment".to_owned(),
                ));
            }
            in_block = true;
            continue;
        }
        if trimmed == ENV_BLOCK_END {
            if !in_block {
                return Err(SetupError::ManagedBlockCorrupt(
                    "stray '# END pacgate' marker without matching BEGIN in /etc/environment"
                        .to_owned(),
                ));
            }
            in_block = false;
            continue;
        }
        if !in_block {
            kept.push(line);
        }
    }

    if in_block {
        return Err(SetupError::ManagedBlockCorrupt(
            "unclosed '# BEGIN pacgate' marker in /etc/environment".to_owned(),
        ));
    }

    if kept.is_empty() {
        return Ok(String::new());
    }
    let mut out = kept.join("\n");
    out.push('\n');
    Ok(out)
}

/// Renders `/etc/profile.d/99-pacgate.sh` content for `port` so interactive WSL2 login shells
/// (which launch via `wsl.exe` without PAM `pam_env`) export loopback proxy variables.
pub fn render_profile_d_proxy_sh(port: u16) -> Result<String, SetupError> {
    if port == 0 {
        return Err(SetupError::InvalidPort(port));
    }
    let proxy = loopback_proxy_url(port);
    let no_proxy = DEFAULT_NO_PROXY_ENTRIES.join(",");
    Ok(format!(
        "# Managed by pacgate install\nexport HTTP_PROXY=\"{proxy}\"\nexport HTTPS_PROXY=\"{proxy}\"\nexport http_proxy=\"{proxy}\"\nexport https_proxy=\"{proxy}\"\nexport NO_PROXY=\"{no_proxy}\"\nexport no_proxy=\"{no_proxy}\"\n"
    ))
}

/// Renders `/etc/apt/apt.conf.d/99pacgate` content for `port`.
pub fn render_apt_proxy_conf(port: u16) -> Result<String, SetupError> {
    if port == 0 {
        return Err(SetupError::InvalidPort(port));
    }
    let proxy = loopback_proxy_url(port);
    Ok(format!(
        "# Managed by pacgate install\nAcquire::http::Proxy \"{proxy}\";\nAcquire::https::Proxy \"{proxy}\";\n"
    ))
}

/// Renders `/etc/systemd/system.conf.d/99-pacgate.conf` content for `port`.
pub fn render_systemd_proxy_conf(port: u16) -> Result<String, SetupError> {
    if port == 0 {
        return Err(SetupError::InvalidPort(port));
    }
    let proxy = loopback_proxy_url(port);
    let no_proxy = DEFAULT_NO_PROXY_ENTRIES.join(",");
    Ok(format!(
        "# Managed by pacgate install\n[Manager]\nDefaultEnvironment=\"HTTP_PROXY={proxy}\" \"HTTPS_PROXY={proxy}\" \"http_proxy={proxy}\" \"https_proxy={proxy}\" \"NO_PROXY={no_proxy}\" \"no_proxy={no_proxy}\"\n"
    ))
}

/// Static, zero-interpolation POSIX `sh` script piped to
/// `wsl.exe -d <distro> -u root -- sh -s -- <port>` to configure `/etc/environment`,
/// `/etc/profile.d/99-pacgate.sh`, `/etc/apt/apt.conf.d/99pacgate`, and
/// `/etc/systemd/system.conf.d/99-pacgate.conf` atomically without clobbering existing
/// system `PATH` entries.
#[must_use]
pub const fn wsl_apply_script() -> &'static str {
    r#"set -eu
PORT="${1:-}"
case "$PORT" in
  ''|*[!0-9]*) echo "invalid port" >&2; exit 2 ;;
esac
if [ "$PORT" -lt 1 ] || [ "$PORT" -gt 65535 ]; then
  echo "port out of range" >&2
  exit 2
fi
PROXY="http://127.0.0.1:${PORT}"
NO_PROXY_VAL="localhost,127.0.0.1,::1"

TMP_ENV=""
TMP_PROF=""
TMP_APT=""
TMP_SD=""
trap 'rm -f "$TMP_ENV" "$TMP_PROF" "$TMP_APT" "$TMP_SD"' EXIT

TMP_ENV="$(mktemp /etc/.pacgate-env.XXXXXX)"
if [ -f /etc/environment ]; then
  awk '
    BEGIN { in_blk = 0 }
    { sub(/\r$/, "") }
    /^[[:space:]]*# BEGIN pacgate/ {
      if (in_blk) { exit 42 }
      in_blk = 1
      next
    }
    /^[[:space:]]*# END pacgate[[:space:]]*$/ {
      if (!in_blk) { exit 43 }
      in_blk = 0
      next
    }
    !in_blk { print }
    END { if (in_blk) { exit 44 } }
  ' /etc/environment > "$TMP_ENV"
fi

cat >> "$TMP_ENV" <<EOF
# BEGIN pacgate (managed by pacgate install - do not edit)
HTTP_PROXY="${PROXY}"
HTTPS_PROXY="${PROXY}"
http_proxy="${PROXY}"
https_proxy="${PROXY}"
NO_PROXY="${NO_PROXY_VAL}"
no_proxy="${NO_PROXY_VAL}"
# END pacgate
EOF
chmod 0644 "$TMP_ENV"
mv -f "$TMP_ENV" /etc/environment
TMP_ENV=""

if [ -d /etc/profile.d ]; then
  TMP_PROF="$(mktemp /etc/profile.d/.99-pacgate.XXXXXX)"
  cat > "$TMP_PROF" <<EOF
# Managed by pacgate install
export HTTP_PROXY="${PROXY}"
export HTTPS_PROXY="${PROXY}"
export http_proxy="${PROXY}"
export https_proxy="${PROXY}"
export NO_PROXY="${NO_PROXY_VAL}"
export no_proxy="${NO_PROXY_VAL}"
EOF
  chmod 0644 "$TMP_PROF"
  mv -f "$TMP_PROF" /etc/profile.d/99-pacgate.sh
  TMP_PROF=""
fi

if [ -d /etc/apt/apt.conf.d ]; then
  TMP_APT="$(mktemp /etc/apt/apt.conf.d/.99pacgate.XXXXXX)"
  cat > "$TMP_APT" <<EOF
# Managed by pacgate install
Acquire::http::Proxy "${PROXY}";
Acquire::https::Proxy "${PROXY}";
EOF
  chmod 0644 "$TMP_APT"
  mv -f "$TMP_APT" /etc/apt/apt.conf.d/99pacgate
  TMP_APT=""
fi

if [ -d /etc/systemd ]; then
  mkdir -p /etc/systemd/system.conf.d
  TMP_SD="$(mktemp /etc/systemd/system.conf.d/.99-pacgate.XXXXXX)"
  cat > "$TMP_SD" <<EOF
# Managed by pacgate install
[Manager]
DefaultEnvironment="HTTP_PROXY=${PROXY}" "HTTPS_PROXY=${PROXY}" "http_proxy=${PROXY}" "https_proxy=${PROXY}" "NO_PROXY=${NO_PROXY_VAL}" "no_proxy=${NO_PROXY_VAL}"
EOF
  chmod 0644 "$TMP_SD"
  mv -f "$TMP_SD" /etc/systemd/system.conf.d/99-pacgate.conf
  TMP_SD=""
fi
"#
}

/// Static, zero-interpolation POSIX `sh` script piped to
/// `wsl.exe -d <distro> -u root -- sh -s` to cleanly remove `pacgate`-managed blocks
/// and drop-in files from a WSL2 Linux guest.
#[must_use]
pub const fn wsl_remove_script() -> &'static str {
    r#"set -eu
if [ -f /etc/environment ]; then
  TMP_ENV="$(mktemp /etc/.pacgate-env.XXXXXX)"
  trap 'rm -f "$TMP_ENV"' EXIT
  awk '
    BEGIN { in_blk = 0 }
    { sub(/\r$/, "") }
    /^[[:space:]]*# BEGIN pacgate/ {
      if (in_blk) { exit 42 }
      in_blk = 1
      next
    }
    /^[[:space:]]*# END pacgate[[:space:]]*$/ {
      if (!in_blk) { exit 43 }
      in_blk = 0
      next
    }
    !in_blk { print }
    END { if (in_blk) { exit 44 } }
  ' /etc/environment > "$TMP_ENV"
  chmod 0644 "$TMP_ENV"
  mv -f "$TMP_ENV" /etc/environment
  TMP_ENV=""
fi
rm -f /etc/profile.d/99-pacgate.sh /etc/apt/apt.conf.d/99pacgate /etc/systemd/system.conf.d/99-pacgate.conf
"#
}

/// Static POSIX `sh` script piped to `wsl.exe -d <distro> -u root -- sh -s -- <port>`
/// that exits `0` iff `/etc/environment` has a well-formed `# BEGIN pacgate`..`# END pacgate`
/// block with active, unshadowed `HTTP_PROXY`/`HTTPS_PROXY`/`http_proxy`/`https_proxy`
/// assignments pointing at `<port>`, (when `/etc/profile.d` exists) `/etc/profile.d/99-pacgate.sh`
/// exports active, unshadowed `HTTP_PROXY`/`HTTPS_PROXY`/`http_proxy`/`https_proxy` values for
/// `<port>`, and (when `/etc/apt/apt.conf.d` exists) `/etc/apt/apt.conf.d/99pacgate` has active
/// uncommented `Acquire::http::Proxy` and `Acquire::https::Proxy` lines for `<port>`.
#[must_use]
pub const fn wsl_check_script() -> &'static str {
    r#"set -eu
PORT="${1:-}"
case "$PORT" in
  ''|*[!0-9]*) exit 2 ;;
esac
if [ "$PORT" -lt 1 ] || [ "$PORT" -gt 65535 ]; then
  exit 2
fi
PROXY="http://127.0.0.1:${PORT}"
[ -f /etc/environment ] || exit 1
awk -v proxy="$PROXY" '
  BEGIN {
    in_blk = 0; blocks = 0;
    eff_HTTP = ""; eff_HTTPS = ""; eff_http = ""; eff_https = "";
    blk_HTTP = 0; blk_HTTPS = 0; blk_http = 0; blk_https = 0;
  }
  { sub(/\r$/, "") }
  /^[[:space:]]*# BEGIN pacgate/ {
    if (in_blk) { exit 1 }
    in_blk = 1
    blocks++
    next
  }
  /^[[:space:]]*# END pacgate[[:space:]]*$/ {
    if (!in_blk) { exit 1 }
    in_blk = 0
    next
  }
  /^[[:space:]]*(#|$)/ { next }
  {
    line = $0
    sub(/^[[:space:]]+/, "", line)
    sub(/[[:space:]]+$/, "", line)
    eq = index(line, "=")
    if (eq == 0) { next }
    k = substr(line, 1, eq - 1)
    v = substr(line, eq + 1)
    if (k == "HTTP_PROXY")  { eff_HTTP = v;  if (in_blk && v == "\"" proxy "\"") blk_HTTP = 1 }
    if (k == "HTTPS_PROXY") { eff_HTTPS = v; if (in_blk && v == "\"" proxy "\"") blk_HTTPS = 1 }
    if (k == "http_proxy")  { eff_http = v;  if (in_blk && v == "\"" proxy "\"") blk_http = 1 }
    if (k == "https_proxy") { eff_https = v; if (in_blk && v == "\"" proxy "\"") blk_https = 1 }
  }
  END {
    want = "\"" proxy "\""
    if (in_blk || blocks != 1) { exit 1 }
    if (!blk_HTTP || !blk_HTTPS || !blk_http || !blk_https) { exit 1 }
    if (eff_HTTP != want || eff_HTTPS != want || eff_http != want || eff_https != want) { exit 1 }
  }
' /etc/environment || exit 1

if [ -d /etc/profile.d ]; then
  [ -f /etc/profile.d/99-pacgate.sh ] || exit 1
  awk -v proxy="$PROXY" '
    BEGIN { eff_HTTP = ""; eff_HTTPS = ""; eff_http = ""; eff_https = "" }
    { sub(/\r$/, "") }
    /^[[:space:]]*(#|$)/ { next }
    {
      line = $0
      sub(/^[[:space:]]+/, "", line)
      sub(/[[:space:]]+$/, "", line)
      if (line ~ /^unset[[:space:]]+/) {
        sub(/^unset[[:space:]]+/, "", line)
        n = split(line, toks, /[[:space:]]+/)
        for (i = 1; i <= n; i++) {
          if (toks[i] == "HTTP_PROXY")  eff_HTTP = ""
          if (toks[i] == "HTTPS_PROXY") eff_HTTPS = ""
          if (toks[i] == "http_proxy")  eff_http = ""
          if (toks[i] == "https_proxy") eff_https = ""
        }
        next
      }
      is_export = 0
      if (line ~ /^export[[:space:]]+/) {
        is_export = 1
        sub(/^export[[:space:]]+/, "", line)
      }
      eq = index(line, "=")
      if (eq == 0) { next }
      k = substr(line, 1, eq - 1)
      v = substr(line, eq + 1)
      if (is_export) {
        if (k == "HTTP_PROXY")  eff_HTTP = v
        if (k == "HTTPS_PROXY") eff_HTTPS = v
        if (k == "http_proxy")  eff_http = v
        if (k == "https_proxy") eff_https = v
      } else {
        if (k == "HTTP_PROXY"  && eff_HTTP != "")  eff_HTTP = v
        if (k == "HTTPS_PROXY" && eff_HTTPS != "") eff_HTTPS = v
        if (k == "http_proxy"  && eff_http != "")  eff_http = v
        if (k == "https_proxy" && eff_https != "") eff_https = v
      }
    }
    END {
      want = "\"" proxy "\""
      if (eff_HTTP != want || eff_HTTPS != want || eff_http != want || eff_https != want) { exit 1 }
    }
  ' /etc/profile.d/99-pacgate.sh || exit 1
fi

if [ -d /etc/apt/apt.conf.d ]; then
  [ -f /etc/apt/apt.conf.d/99pacgate ] || exit 1
  awk -v proxy="$PROXY" '
    BEGIN { eff_http = ""; eff_https = "" }
    { sub(/\r$/, "") }
    /^[[:space:]]*(#|\/\/|$)/ { next }
    {
      line = $0
      sub(/^[[:space:]]+/, "", line)
      sub(/[[:space:]]+$/, "", line)
      low = tolower(line)
      if (index(low, "acquire::http::proxy") == 1 && (length(low) == 20 || substr(low, 21, 1) ~ /[[:space:]="]/)) {
        eff_http = line
      }
      if (index(low, "acquire::https::proxy") == 1 && (length(low) == 21 || substr(low, 22, 1) ~ /[[:space:]="]/)) {
        eff_https = line
      }
    }
    END {
      if (tolower(eff_http) != tolower("Acquire::http::Proxy \"" proxy "\";")) { exit 1 }
      if (tolower(eff_https) != tolower("Acquire::https::Proxy \"" proxy "\";")) { exit 1 }
    }
  ' /etc/apt/apt.conf.d/99pacgate || exit 1
fi
"#
}

/// Normalizes a Windows directory path entry for case-insensitive `PATH` deduplication.
fn normalize_windows_path_entry(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() <= 3 && trimmed.as_bytes().get(1) == Some(&b':') {
        return trimmed.to_ascii_lowercase();
    }
    trimmed.trim_end_matches(['\\', '/']).to_ascii_lowercase()
}

/// Appends `dir` to a semicolon-delimited Windows User `PATH` string if not already present.
///
/// Returns `(updated_path, was_added)`. Rejects empty or semicolon-containing directory entries
/// without modifying `existing`.
#[must_use]
pub fn merge_windows_path(existing: Option<&str>, dir: &str) -> (String, bool) {
    let trimmed_dir = dir.trim();
    let raw = existing.unwrap_or("").trim();
    if trimmed_dir.is_empty() || trimmed_dir.contains(';') {
        return (raw.to_owned(), false);
    }
    let target_norm = normalize_windows_path_entry(trimmed_dir);
    if raw.is_empty() {
        return (trimmed_dir.to_owned(), true);
    }

    let entries: Vec<&str> = raw.split(';').filter(|e| !e.trim().is_empty()).collect();
    if entries
        .iter()
        .any(|e| normalize_windows_path_entry(e) == target_norm)
    {
        return (raw.to_owned(), false);
    }

    let mut out = raw.trim_end_matches(';').to_owned();
    if !out.is_empty() {
        out.push(';');
    }
    out.push_str(trimmed_dir);
    (out, true)
}

/// Removes every entry matching `dir` (case-insensitive, trailing-slash normalized)
/// from a Windows User `PATH` string, preserving all other entries in order.
#[must_use]
pub fn remove_windows_path(existing: &str, dir: &str) -> String {
    let target_norm = normalize_windows_path_entry(dir);
    let kept: Vec<&str> = existing
        .split(';')
        .filter(|e| {
            let t = e.trim();
            !t.is_empty() && normalize_windows_path_entry(t) != target_norm
        })
        .collect();
    kept.join(";")
}

/// Ensures `localhost`, `127.0.0.1`, and `::1` are present in a comma-separated `NO_PROXY`
/// list while preserving all existing user bypass entries.
#[must_use]
pub fn merge_no_proxy(existing: Option<&str>) -> String {
    let mut entries: Vec<String> = Vec::new();
    if let Some(raw) = existing {
        for part in raw.split(',') {
            let trimmed = part.trim();
            if !trimmed.is_empty() && !entries.iter().any(|e| e.eq_ignore_ascii_case(trimmed)) {
                entries.push(trimmed.to_owned());
            }
        }
    }
    for required in DEFAULT_NO_PROXY_ENTRIES {
        if !entries.iter().any(|e| e.eq_ignore_ascii_case(required)) {
            entries.push(required.to_owned());
        }
    }
    entries.join(",")
}

/// Reverts `NO_PROXY` on uninstall by removing only the default loopback entries that
/// `pacgate` added (i.e., absent from `original`), while preserving any custom entries
/// present before install or added by the user afterwards.
///
/// Returns `None` if no entries remain (caller should delete `NO_PROXY`).
#[must_use]
pub fn revert_no_proxy(current: &str, original: Option<&str>) -> Option<String> {
    let orig_entries: Vec<String> = original
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();

    let added_by_pacgate: Vec<&str> = DEFAULT_NO_PROXY_ENTRIES
        .iter()
        .copied()
        .filter(|req| !orig_entries.iter().any(|o| o.eq_ignore_ascii_case(req)))
        .collect();

    let kept: Vec<&str> = current
        .split(',')
        .map(str::trim)
        .filter(|e| {
            !e.is_empty()
                && !added_by_pacgate
                    .iter()
                    .any(|added| added.eq_ignore_ascii_case(e))
        })
        .collect();

    if kept.is_empty() {
        None
    } else {
        Some(kept.join(","))
    }
}

/// Validates a WSL distribution name against strict safe characters (`[A-Za-z0-9._-]+`,
/// cannot begin with `-` or `.`) to prevent argument or shell injection.
pub fn validate_wsl_distro_name(name: &str) -> Result<(), SetupError> {
    if name.is_empty() || name.len() > MAX_WSL_DISTRO_NAME_LEN {
        return Err(SetupError::InvalidDistroName(name.to_owned()));
    }
    if name.starts_with('-') || name.starts_with('.') {
        return Err(SetupError::InvalidDistroName(name.to_owned()));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(SetupError::InvalidDistroName(name.to_owned()));
    }
    Ok(())
}

/// Returns `true` for internal container-runtime utility distros that must never be
/// modified as interactive Linux user distributions.
#[must_use]
pub fn is_internal_wsl_distro(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "docker-desktop" | "docker-desktop-data" | "rancher-desktop" | "rancher-desktop-data"
    ) || lower.starts_with("podman-machine")
}

/// Selects the ordered list of WSL distribution names to configure for `target`.
pub fn select_target_wsl_distros(
    installed: &[WslDistroInfo],
    target: &WslDistroTarget,
) -> Result<Vec<String>, SetupError> {
    match target {
        WslDistroTarget::DefaultOnly => {
            if let Some(def) = installed.iter().find(|d| {
                d.is_default
                    && !is_internal_wsl_distro(&d.name)
                    && validate_wsl_distro_name(&d.name).is_ok()
            }) {
                return Ok(vec![def.name.clone()]);
            }
            if let Some(first_user) = installed.iter().find(|d| {
                d.version == 2
                    && !is_internal_wsl_distro(&d.name)
                    && validate_wsl_distro_name(&d.name).is_ok()
            }) {
                return Ok(vec![first_user.name.clone()]);
            }
            Ok(Vec::new())
        }
        WslDistroTarget::All => Ok(installed
            .iter()
            .filter(|d| {
                !is_internal_wsl_distro(&d.name) && validate_wsl_distro_name(&d.name).is_ok()
            })
            .map(|d| d.name.clone())
            .collect()),
        WslDistroTarget::Named(wanted) => {
            validate_wsl_distro_name(wanted)?;
            if is_internal_wsl_distro(wanted) {
                return Err(SetupError::InvalidDistroName(format!(
                    "{wanted} (internal runtime distribution cannot be modified)"
                )));
            }
            if let Some(found) = installed
                .iter()
                .find(|d| d.name.eq_ignore_ascii_case(wanted))
            {
                Ok(vec![found.name.clone()])
            } else {
                Err(SetupError::WslFailure(format!(
                    "WSL distribution '{wanted}' is not installed"
                )))
            }
        }
    }
}

/// Parses `wsl.exe -l -v` output across any Windows locale (English `NAME/STATE/VERSION`,
/// French `NOM/ÉTAT/VERSION`, etc.) by requiring a trailing numeric WSL version column (`1` or `2`).
#[must_use]
pub fn parse_wsl_list_verbose(raw: &str) -> Vec<WslDistroInfo> {
    let mut distros = Vec::new();
    for raw_line in raw.lines() {
        // Strip NUL bytes in case a UTF-16LE caller converted loosely, plus BOM/CR.
        let cleaned: String = raw_line
            .trim_start_matches('\u{feff}')
            .chars()
            .filter(|&c| c != '\0' && c != '\r')
            .collect();
        let trimmed = cleaned.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (is_default, rest) = if let Some(after_star) = trimmed.strip_prefix('*') {
            (true, after_star.trim())
        } else {
            (false, trimmed)
        };
        let cols: Vec<&str> = rest.split_whitespace().collect();
        if cols.len() < 3 {
            continue;
        }
        let Some(version) = cols
            .last()
            .and_then(|v| v.parse::<u8>().ok())
            .filter(|&v| v == 1 || v == 2)
        else {
            // Skips localized header lines such as `NAME STATE VERSION` or `NOM ÉTAT VERSION`.
            continue;
        };
        let Some(&name) = cols.first() else {
            continue;
        };
        if validate_wsl_distro_name(name).is_ok() {
            distros.push(WslDistroInfo {
                name: name.to_owned(),
                is_default,
                version,
            });
        }
    }
    distros
}

#[cfg(test)]
mod tests {
    use super::{
        WslDistroInfo, WslDistroTarget, apply_etc_environment, is_internal_wsl_distro,
        merge_no_proxy, merge_windows_path, parse_wsl_list_verbose, remove_etc_environment,
        remove_windows_path, render_apt_proxy_conf, render_profile_d_proxy_sh,
        render_systemd_proxy_conf, revert_no_proxy, select_target_wsl_distros,
        validate_wsl_distro_name, wsl_apply_script, wsl_check_script, wsl_remove_script,
    };

    #[test]
    fn etc_environment_preserves_ubuntu_path_updates_idempotently_and_removes_cleanly() {
        let ubuntu_orig = "PATH=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\"\nLANG=\"en_US.UTF-8\"\n";
        let applied = apply_etc_environment(ubuntu_orig, 3128).expect("apply 3128");
        assert!(applied.starts_with(ubuntu_orig));
        assert!(applied.contains("HTTP_PROXY=\"http://127.0.0.1:3128\""));
        assert!(applied.contains("NO_PROXY=\"localhost,127.0.0.1,::1\""));

        // Upgrading port replaces the block cleanly without duplicating markers.
        let upgraded = apply_etc_environment(&applied, 8118).expect("upgrade 8118");
        assert_eq!(upgraded.matches("# BEGIN pacgate").count(), 1);
        assert!(upgraded.contains("HTTP_PROXY=\"http://127.0.0.1:8118\""));
        assert!(!upgraded.contains("3128"));

        // Removing restores the exact original lines byte-for-byte.
        let removed = remove_etc_environment(&upgraded).expect("remove");
        assert_eq!(removed, ubuntu_orig);
    }

    #[test]
    fn etc_environment_rejects_unclosed_or_stray_markers() {
        let unclosed = "PATH=\"/usr/bin\"\n# BEGIN pacgate\nHTTP_PROXY=\"x\"\nFOO=bar\n";
        assert!(apply_etc_environment(unclosed, 3128).is_err());
        assert!(remove_etc_environment(unclosed).is_err());

        let stray = "PATH=\"/usr/bin\"\n# END pacgate\n";
        assert!(remove_etc_environment(stray).is_err());
    }

    #[test]
    fn windows_path_and_no_proxy_merge_and_revert_preserve_user_additions() {
        let (p1, added1) = merge_windows_path(
            Some(r"C:\Windows\System32;C:\Users\dev\Tools\"),
            r"C:\Users\dev\AppData\Local\Programs\pacgate",
        );
        assert!(added1);
        assert!(p1.ends_with(r";C:\Users\dev\AppData\Local\Programs\pacgate"));

        // Case-insensitive + trailing-backslash dedup.
        let (p2, added2) =
            merge_windows_path(Some(&p1), r"c:\users\dev\appdata\local\programs\pacgate\");
        assert!(!added2);
        assert_eq!(p2, p1);

        let removed = remove_windows_path(&p1, r"C:\Users\dev\AppData\Local\Programs\pacgate");
        assert_eq!(removed, r"C:\Windows\System32;C:\Users\dev\Tools\");

        // NO_PROXY: user had `.corp.local`, pacgate adds defaults, user later adds `.extra.local`.
        let merged_np = merge_no_proxy(Some(".corp.local,localhost"));
        assert_eq!(merged_np, ".corp.local,localhost,127.0.0.1,::1");
        let after_user_edit = format!("{merged_np},.extra.local");
        let reverted_np = revert_no_proxy(&after_user_edit, Some(".corp.local,localhost"));
        // `localhost` was originally present so it stays; only 127.0.0.1 and ::1 are removed.
        assert_eq!(
            reverted_np.as_deref(),
            Some(".corp.local,localhost,.extra.local")
        );

        // Fresh NO_PROXY with no original reverts cleanly to None.
        let fresh_np = merge_no_proxy(None);
        assert_eq!(revert_no_proxy(&fresh_np, None), None);
    }

    #[test]
    fn parses_wsl_list_and_skips_internal_distros() {
        let sample = "  NAME                   STATE           VERSION\r\n* docker-desktop         Running         2\r\n  docker-desktop-data    Stopped         2\r\n  Ubuntu-26.04           Running         2\r\n  Debian                 Stopped         2\r\n";
        let list = parse_wsl_list_verbose(sample);
        assert_eq!(list.len(), 4);
        assert!(is_internal_wsl_distro("docker-desktop"));
        assert!(is_internal_wsl_distro("podman-machine-default"));
        assert!(!is_internal_wsl_distro("Ubuntu-26.04"));

        // Even when docker-desktop is default, DefaultOnly falls back to first user WSL2 distro!
        let picked = select_target_wsl_distros(&list, &WslDistroTarget::DefaultOnly).expect("def");
        assert_eq!(picked, vec!["Ubuntu-26.04".to_owned()]);

        let all = select_target_wsl_distros(&list, &WslDistroTarget::All).expect("all");
        assert_eq!(all, vec!["Ubuntu-26.04".to_owned(), "Debian".to_owned()]);

        let named = select_target_wsl_distros(&list, &WslDistroTarget::Named("debian".to_owned()))
            .expect("named case-insensitive");
        assert_eq!(named, vec!["Debian".to_owned()]);

        assert!(
            select_target_wsl_distros(&list, &WslDistroTarget::Named("Arch".to_owned())).is_err()
        );
        assert!(
            select_target_wsl_distros(&list, &WslDistroTarget::Named("docker-desktop".to_owned()))
                .is_err()
        );
        assert!(validate_wsl_distro_name("Ubuntu;rm -rf /").is_err());
        assert!(validate_wsl_distro_name("-flag").is_err());
        assert!(validate_wsl_distro_name("").is_err());
        let fr_sample = "\u{feff}  NOM                    ÉTAT                  VERSION\r\n* Ubuntu-26.04           En cours d'exécution  2\r\n  docker-desktop-data    Arrêté                2\r\n";
        let fr_list = parse_wsl_list_verbose(fr_sample);
        assert_eq!(fr_list.len(), 2);
        assert_eq!(fr_list[0].name, "Ubuntu-26.04");
        assert!(fr_list[0].is_default);
        assert_eq!(fr_list[0].version, 2);

        let _ = WslDistroInfo {
            name: "Ubuntu".to_owned(),
            is_default: true,
            version: 2,
        };
    }

    #[test]
    fn renders_drop_ins_and_static_wsl_scripts() {
        let prof = render_profile_d_proxy_sh(3128).expect("profile.d");
        assert!(prof.contains("export HTTP_PROXY=\"http://127.0.0.1:3128\""));
        assert!(prof.contains("export NO_PROXY=\"localhost,127.0.0.1,::1\""));
        assert!(render_profile_d_proxy_sh(0).is_err());

        let apt = render_apt_proxy_conf(3128).expect("apt");
        assert!(apt.contains("Acquire::http::Proxy \"http://127.0.0.1:3128\";"));
        assert!(render_apt_proxy_conf(0).is_err());

        let sd = render_systemd_proxy_conf(3128).expect("systemd");
        assert!(sd.contains("[Manager]"));
        assert!(sd.contains("HTTP_PROXY=http://127.0.0.1:3128"));

        assert!(wsl_apply_script().contains("# BEGIN pacgate"));
        assert!(wsl_apply_script().contains("/etc/profile.d/99-pacgate.sh"));
        assert!(
            wsl_remove_script().contains(
                "rm -f /etc/profile.d/99-pacgate.sh /etc/apt/apt.conf.d/99pacgate /etc/systemd/system.conf.d/99-pacgate.conf"
            )
        );
        assert!(wsl_check_script().contains("/etc/profile.d/99-pacgate.sh"));

        #[cfg(unix)]
        {
            use std::io::Write;
            use std::process::{Command, Stdio};
            for script in [wsl_apply_script(), wsl_remove_script(), wsl_check_script()] {
                let mut child = Command::new("sh")
                    .arg("-n")
                    .stdin(Stdio::piped())
                    .spawn()
                    .expect("spawn sh -n");
                child
                    .stdin
                    .as_mut()
                    .expect("stdin")
                    .write_all(script.as_bytes())
                    .expect("write script");
                let status = child.wait().expect("wait sh -n");
                assert!(status.success(), "POSIX sh -n failed for WSL script");
            }

            // Execute the real wsl_apply_script, wsl_check_script, and wsl_remove_script
            // against isolated temporary `/etc` fixtures.
            let tmp_root =
                std::env::temp_dir().join(format!("pacgate-wsl-check-test-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&tmp_root);
            let etc_dir = tmp_root.join("etc");
            let profile_dir = etc_dir.join("profile.d");
            let apt_dir = etc_dir.join("apt").join("apt.conf.d");
            let systemd_dir = etc_dir.join("systemd");
            std::fs::create_dir_all(&profile_dir).expect("mkdir profile.d");
            std::fs::create_dir_all(&apt_dir).expect("mkdir apt");
            std::fs::create_dir_all(&systemd_dir).expect("mkdir systemd");
            let etc_str = etc_dir.to_string_lossy().to_string();
            let apply_script = wsl_apply_script().replace("/etc", &etc_str);
            let check_script = wsl_check_script().replace("/etc", &etc_str);
            let remove_script = wsl_remove_script().replace("/etc", &etc_str);

            let run_script = |script: &str, port: Option<&str>| -> bool {
                let mut cmd = Command::new("sh");
                cmd.arg("-s");
                if let Some(p) = port {
                    cmd.args(["--", p]);
                }
                let mut child = cmd.stdin(Stdio::piped()).spawn().expect("spawn sh");
                child
                    .stdin
                    .as_mut()
                    .expect("stdin")
                    .write_all(script.as_bytes())
                    .expect("write");
                child.wait().expect("wait").success()
            };

            // 0. Full apply -> check -> source profile.d -> remove round-trip.
            let orig_env = "PATH=\"/usr/local/bin:/usr/bin:/bin\"\n";
            std::fs::write(etc_dir.join("environment"), orig_env).expect("seed env");
            assert!(run_script(&apply_script, Some("3128")), "apply must pass");
            assert!(run_script(&check_script, Some("3128")), "check must pass");
            assert!(!run_script(&check_script, Some("8118")), "wrong port fails");

            // Sourcing 99-pacgate.sh in a POSIX shell must export all 6 proxy variables.
            let sourced = Command::new("sh")
                .args([
                    "-c",
                    ". \"$1\" && printf '%s|%s|%s|%s|%s|%s' \"$HTTP_PROXY\" \"$HTTPS_PROXY\" \"$http_proxy\" \"$https_proxy\" \"$NO_PROXY\" \"$no_proxy\"",
                    "sh",
                    profile_dir.join("99-pacgate.sh").to_str().expect("utf8"),
                ])
                .output()
                .expect("source profile.d");
            assert!(sourced.status.success());
            assert_eq!(
                String::from_utf8_lossy(&sourced.stdout),
                "http://127.0.0.1:3128|http://127.0.0.1:3128|http://127.0.0.1:3128|http://127.0.0.1:3128|localhost,127.0.0.1,::1|localhost,127.0.0.1,::1"
            );

            // Missing /etc/profile.d/99-pacgate.sh (e.g. upgrade from v0.2.0) must FAIL check.
            std::fs::remove_file(profile_dir.join("99-pacgate.sh")).expect("rm profile.d");
            assert!(
                !run_script(&check_script, Some("3128")),
                "missing profile.d drop-in must fail check"
            );

            // Non-exported, unset, or shadowed profile.d lines must FAIL check.
            std::fs::write(
                profile_dir.join("99-pacgate.sh"),
                "HTTP_PROXY=\"http://127.0.0.1:3128\"\nHTTPS_PROXY=\"http://127.0.0.1:3128\"\nhttp_proxy=\"http://127.0.0.1:3128\"\nhttps_proxy=\"http://127.0.0.1:3128\"\n",
            )
            .expect("write non-exported profile.d");
            assert!(
                !run_script(&check_script, Some("3128")),
                "non-exported profile.d assignments must fail check"
            );

            std::fs::write(
                profile_dir.join("99-pacgate.sh"),
                format!("{prof}unset HTTPS_PROXY\n"),
            )
            .expect("write unset profile.d");
            assert!(
                !run_script(&check_script, Some("3128")),
                "unset in profile.d must fail check"
            );

            std::fs::write(
                profile_dir.join("99-pacgate.sh"),
                format!("{prof}export HTTP_PROXY=\"http://override:8080\"\n"),
            )
            .expect("write shadowed profile.d");
            assert!(
                !run_script(&check_script, Some("3128")),
                "shadowed export in profile.d must fail check"
            );

            // Restore valid profile.d, then test /etc/environment and APT failure cases.
            std::fs::write(profile_dir.join("99-pacgate.sh"), &prof).expect("restore profile.d");
            let valid_env = apply_etc_environment("PATH=\"/usr/bin\"\n", 3128).expect("env");
            let valid_apt = render_apt_proxy_conf(3128).expect("apt");

            // 1. Commented-out localhost lines + active wrong proxy must FAIL.
            std::fs::write(
                etc_dir.join("environment"),
                "# HTTP_PROXY=\"http://127.0.0.1:3128\"\n# HTTPS_PROXY=\"http://127.0.0.1:3128\"\nHTTP_PROXY=\"http://other:8080\"\nHTTPS_PROXY=\"http://other:8080\"\n",
            )
            .expect("write commented env");
            std::fs::write(
                apt_dir.join("99pacgate"),
                "# Acquire::http::Proxy \"http://127.0.0.1:3128\";\n",
            )
            .expect("write commented apt");
            assert!(
                !run_script(&check_script, Some("3128")),
                "commented proxies must fail health check"
            );

            // 2. Valid managed /etc/environment but commented-out APT config must FAIL.
            std::fs::write(etc_dir.join("environment"), &valid_env).expect("write valid env");
            assert!(
                !run_script(&check_script, Some("3128")),
                "commented APT proxy must fail health check"
            );

            // 3. Valid managed block + profile.d + active APT lines must PASS.
            std::fs::write(apt_dir.join("99pacgate"), &valid_apt).expect("write valid apt");
            assert!(
                run_script(&check_script, Some("3128")),
                "valid managed block, profile.d, and apt config must pass"
            );

            // 4. Valid managed block shadowed by a later active override must FAIL.
            std::fs::write(
                etc_dir.join("environment"),
                format!("{valid_env}HTTP_PROXY=\"http://override:8080\"\n"),
            )
            .expect("write shadowed env");
            assert!(
                !run_script(&check_script, Some("3128")),
                "shadowed proxy assignment must fail"
            );

            // 5. Valid /etc/environment + shadowed APT proxy override must FAIL.
            std::fs::write(etc_dir.join("environment"), &valid_env).expect("restore valid env");
            std::fs::write(
                apt_dir.join("99pacgate"),
                format!("{valid_apt}Acquire::http::Proxy \"http://other:8080\";\n"),
            )
            .expect("write shadowed apt");
            assert!(
                !run_script(&check_script, Some("3128")),
                "shadowed APT proxy override must fail"
            );

            // 6. Remove script cleans all 3 drop-ins and restores /etc/environment cleanly.
            assert!(run_script(&remove_script, None), "remove must pass");
            assert!(!profile_dir.join("99-pacgate.sh").exists());
            assert!(!apt_dir.join("99pacgate").exists());
            assert!(
                !systemd_dir
                    .join("system.conf.d")
                    .join("99-pacgate.conf")
                    .exists()
            );
            assert_eq!(
                std::fs::read_to_string(etc_dir.join("environment")).expect("read env"),
                "PATH=\"/usr/bin\"\n"
            );

            let _ = std::fs::remove_dir_all(&tmp_root);
        }
    }
}
