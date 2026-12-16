// SPDX-License-Identifier: Apache-2.0

//! Non-destructive `.wslconfig` INI merger and exact reverter.
//!
//! Preserves all unrelated sections, comments, formatting, and user keys (such as
//! `memory`, `processors`, or `swap`) while managing only `networkingMode`,
//! `dnsTunneling`, and `autoProxy` inside `[wsl2]`.

use super::WslNetworkingChoice;

/// Snapshot of pre-pacgate `.wslconfig` state used to revert cleanly on uninstall.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WslConfigSnapshot {
    pub existed: bool,
    pub managed_networking_mode: bool,
    pub orig_networking_mode: Option<String>,
    pub orig_dns_tunneling: Option<String>,
    pub orig_auto_proxy: Option<String>,
}

/// Output of merging `pacgate`'s required `[wsl2]` keys into `.wslconfig`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WslConfigMergeResult {
    pub content: String,
    pub effective_networking_mode: Option<String>,
    pub snapshot: WslConfigSnapshot,
    pub changed: bool,
}

/// Observed state of `[wsl2]` keys inside `.wslconfig` for `pacgate status`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WslConfigStatus {
    pub networking_mode: Option<String>,
    pub dns_tunneling: Option<String>,
    pub auto_proxy: Option<String>,
}

/// Inspects `.wslconfig` content and extracts the effective `[wsl2]` values.
#[must_use]
pub fn inspect_wslconfig(content: &str) -> WslConfigStatus {
    let cleaned = strip_utf8_bom(content);
    let mut in_wsl2 = false;
    let mut status = WslConfigStatus::default();

    for raw_line in cleaned.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        if let Some(sec) = parse_section_header(trimmed) {
            in_wsl2 = sec.eq_ignore_ascii_case("wsl2");
            continue;
        }
        if !in_wsl2 || is_comment_or_blank(trimmed) {
            continue;
        }
        if let Some((key, val)) = parse_key_value(line) {
            if key.eq_ignore_ascii_case("networkingMode") {
                status.networking_mode = Some(val.to_owned());
            } else if key.eq_ignore_ascii_case("dnsTunneling") {
                status.dns_tunneling = Some(val.to_owned());
            } else if key.eq_ignore_ascii_case("autoProxy") {
                status.auto_proxy = Some(val.to_owned());
            }
        }
    }

    status
}

/// Non-destructively merges `[wsl2]` settings required for `pacgate` into `.wslconfig`.
#[must_use]
pub fn merge_wslconfig(
    existing: Option<&str>,
    choice: WslNetworkingChoice,
    ipv6_disabled: bool,
) -> WslConfigMergeResult {
    let existed = existing.is_some();
    let raw_existing = existing.unwrap_or("");
    let cleaned = strip_utf8_bom(raw_existing);
    let newline = detect_line_ending(cleaned);

    let current = inspect_wslconfig(cleaned);
    let desired_net_mode: Option<String> = match choice {
        WslNetworkingChoice::Consomme => Some("consomme".to_owned()),
        WslNetworkingChoice::Mirrored => Some("mirrored".to_owned()),
        WslNetworkingChoice::Keep => None,
        WslNetworkingChoice::Auto => {
            if ipv6_disabled {
                Some("consomme".to_owned())
            } else if let Some(ref cur) = current.networking_mode {
                let lower = cur.trim().to_ascii_lowercase();
                if lower == "consomme" || lower == "mirrored" {
                    // Preserve the user's already-compatible loopback-forwarding mode.
                    Some(cur.trim().to_owned())
                } else {
                    Some("mirrored".to_owned())
                }
            } else {
                Some("mirrored".to_owned())
            }
        }
    };

    let snapshot = WslConfigSnapshot {
        existed,
        managed_networking_mode: desired_net_mode.is_some(),
        orig_networking_mode: current.networking_mode.clone(),
        orig_dns_tunneling: current.dns_tunneling.clone(),
        orig_auto_proxy: current.auto_proxy.clone(),
    };

    let effective_networking_mode = desired_net_mode
        .clone()
        .or_else(|| current.networking_mode.clone());

    let net_action = match desired_net_mode.as_deref() {
        Some(v) => KeyAction::Set(v),
        None => KeyAction::LeaveUntouched,
    };

    let content = apply_wsl2_updates(
        cleaned,
        newline,
        net_action,
        KeyAction::Set("true"),
        KeyAction::Set("false"),
    );

    let changed = !existed || content != cleaned;

    WslConfigMergeResult {
        content,
        effective_networking_mode,
        snapshot,
        changed,
    }
}

/// Reverts only the `[wsl2]` keys previously managed by `pacgate`, restoring exact
/// pre-pacgate values while preserving unrelated keys and anything added after install.
///
/// Returns `None` when `.wslconfig` did not exist before install and reverting leaves the
/// file empty (signaling the caller to remove the file).
#[must_use]
pub fn revert_wslconfig(current: &str, snapshot: &WslConfigSnapshot) -> Option<String> {
    let cleaned = strip_utf8_bom(current);
    let newline = detect_line_ending(cleaned);

    let net_action = if snapshot.managed_networking_mode {
        match snapshot.orig_networking_mode.as_deref() {
            Some(v) => KeyAction::Set(v),
            None => KeyAction::Remove,
        }
    } else {
        KeyAction::LeaveUntouched
    };
    let dns_action = match snapshot.orig_dns_tunneling.as_deref() {
        Some(v) => KeyAction::Set(v),
        None => KeyAction::Remove,
    };
    let auto_action = match snapshot.orig_auto_proxy.as_deref() {
        Some(v) => KeyAction::Set(v),
        None => KeyAction::Remove,
    };

    let reverted = apply_wsl2_updates(cleaned, newline, net_action, dns_action, auto_action);

    if !snapshot.existed && is_empty_or_only_empty_wsl2(&reverted) {
        return None;
    }
    Some(reverted)
}

#[derive(Clone, Copy)]
enum KeyAction<'a> {
    Set(&'a str),
    Remove,
    LeaveUntouched,
}

fn apply_wsl2_updates(
    cleaned: &str,
    newline: &str,
    networking_mode: KeyAction<'_>,
    dns_tunneling: KeyAction<'_>,
    auto_proxy: KeyAction<'_>,
) -> String {
    let mut lines: Vec<String> = if cleaned.is_empty() {
        Vec::new()
    } else {
        cleaned
            .lines()
            .map(|l| l.trim_end_matches('\r').to_owned())
            .collect()
    };

    // Locate all `[wsl2]` section ranges; apply updates to the last `[wsl2]` section
    // (which wins under INI semantics) and strip shadowed managed keys from earlier ones.
    let mut wsl2_ranges: Vec<(usize, usize)> = Vec::new();
    let mut i = 0usize;
    while i < lines.len() {
        if let Some(line) = lines.get(i)
            && let Some(sec) = parse_section_header(line.trim())
            && sec.eq_ignore_ascii_case("wsl2")
        {
            let start = i;
            let mut end = lines.len();
            let mut j = i.saturating_add(1);
            while j < lines.len() {
                if let Some(next_line) = lines.get(j)
                    && parse_section_header(next_line.trim()).is_some()
                {
                    end = j;
                    break;
                }
                j = j.saturating_add(1);
            }
            wsl2_ranges.push((start, end));
            i = end;
            continue;
        }
        i = i.saturating_add(1);
    }

    if let Some(&(last_start, last_end)) = wsl2_ranges.last() {
        let mut out: Vec<String> = Vec::with_capacity(lines.len().saturating_add(4));
        let mut cursor = 0usize;
        for &(start, end) in &wsl2_ranges {
            if let Some(before) = lines.get(cursor..=start) {
                out.extend(before.iter().cloned());
            }
            let is_last = start == last_start && end == last_end;
            let mut wrote_net = false;
            let mut wrote_dns = false;
            let mut wrote_auto = false;
            let mut section_body: Vec<String> = Vec::new();

            if let Some(body) = lines.get(start.saturating_add(1)..end) {
                for line in body {
                    let trimmed = line.trim();
                    if !is_comment_or_blank(trimmed)
                        && let Some((key, _)) = parse_key_value(line)
                    {
                        if key.eq_ignore_ascii_case("networkingMode") {
                            match networking_mode {
                                KeyAction::LeaveUntouched => section_body.push(line.clone()),
                                KeyAction::Remove => {}
                                KeyAction::Set(val) => {
                                    if is_last && !wrote_net {
                                        section_body.push(format!("networkingMode={val}"));
                                        wrote_net = true;
                                    }
                                }
                            }
                            continue;
                        }
                        if key.eq_ignore_ascii_case("dnsTunneling") {
                            match dns_tunneling {
                                KeyAction::LeaveUntouched => section_body.push(line.clone()),
                                KeyAction::Remove => {}
                                KeyAction::Set(val) => {
                                    if is_last && !wrote_dns {
                                        section_body.push(format!("dnsTunneling={val}"));
                                        wrote_dns = true;
                                    }
                                }
                            }
                            continue;
                        }
                        if key.eq_ignore_ascii_case("autoProxy") {
                            match auto_proxy {
                                KeyAction::LeaveUntouched => section_body.push(line.clone()),
                                KeyAction::Remove => {}
                                KeyAction::Set(val) => {
                                    if is_last && !wrote_auto {
                                        section_body.push(format!("autoProxy={val}"));
                                        wrote_auto = true;
                                    }
                                }
                            }
                            continue;
                        }
                    }
                    section_body.push(line.clone());
                }
            }

            if is_last {
                let mut trailing_blanks: Vec<String> = Vec::new();
                while section_body.last().is_some_and(|l| l.trim().is_empty()) {
                    if let Some(blank) = section_body.pop() {
                        trailing_blanks.push(blank);
                    }
                }
                if let KeyAction::Set(val) = networking_mode
                    && !wrote_net
                {
                    section_body.push(format!("networkingMode={val}"));
                }
                if let KeyAction::Set(val) = dns_tunneling
                    && !wrote_dns
                {
                    section_body.push(format!("dnsTunneling={val}"));
                }
                if let KeyAction::Set(val) = auto_proxy
                    && !wrote_auto
                {
                    section_body.push(format!("autoProxy={val}"));
                }
                trailing_blanks.reverse();
                section_body.extend(trailing_blanks);
            }

            out.extend(section_body);
            cursor = end;
        }
        if let Some(suffix) = lines.get(cursor..) {
            out.extend(suffix.iter().cloned());
        }
        lines = out;
    } else if matches!(networking_mode, KeyAction::Set(_))
        || matches!(dns_tunneling, KeyAction::Set(_))
        || matches!(auto_proxy, KeyAction::Set(_))
    {
        if !lines.is_empty() && lines.last().is_some_and(|l| !l.trim().is_empty()) {
            lines.push(String::new());
        }
        lines.push("[wsl2]".to_owned());
        if let KeyAction::Set(val) = networking_mode {
            lines.push(format!("networkingMode={val}"));
        }
        if let KeyAction::Set(val) = dns_tunneling {
            lines.push(format!("dnsTunneling={val}"));
        }
        if let KeyAction::Set(val) = auto_proxy {
            lines.push(format!("autoProxy={val}"));
        }
    }

    if lines.is_empty() {
        return String::new();
    }
    let mut joined = lines.join(newline);
    joined.push_str(newline);
    joined
}

fn is_empty_or_only_empty_wsl2(content: &str) -> bool {
    let mut saw_other = false;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(sec) = parse_section_header(trimmed)
            && sec.eq_ignore_ascii_case("wsl2")
        {
            continue;
        }
        saw_other = true;
    }
    !saw_other
}

fn strip_utf8_bom(s: &str) -> &str {
    s.strip_prefix('\u{feff}').unwrap_or(s)
}

fn detect_line_ending(s: &str) -> &'static str {
    if s.contains("\r\n") {
        "\r\n"
    } else if s.contains('\n') {
        "\n"
    } else {
        "\r\n"
    }
}

fn parse_section_header(trimmed: &str) -> Option<&str> {
    let rest = trimmed.strip_prefix('[')?;
    let name = rest.strip_suffix(']')?.trim();
    if name.is_empty() { None } else { Some(name) }
}

fn is_comment_or_blank(trimmed: &str) -> bool {
    trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';')
}

fn parse_key_value(line: &str) -> Option<(&str, &str)> {
    let (k, v) = line.split_once('=')?;
    let key = k.trim();
    if key.is_empty() {
        return None;
    }
    Some((key, v.trim()))
}

#[cfg(test)]
mod tests {
    use super::{WslNetworkingChoice, inspect_wslconfig, merge_wslconfig, revert_wslconfig};

    #[test]
    fn creates_new_wslconfig_choosing_consomme_when_ipv6_disabled_and_reverts_to_none() {
        let merged = merge_wslconfig(None, WslNetworkingChoice::Auto, true);
        assert!(merged.changed);
        assert_eq!(
            merged.effective_networking_mode.as_deref(),
            Some("consomme")
        );
        assert!(!merged.snapshot.existed);
        assert_eq!(
            merged.content,
            "[wsl2]\r\nnetworkingMode=consomme\r\ndnsTunneling=true\r\nautoProxy=false\r\n"
        );

        // Reverting when the file did not exist and user added nothing returns None (delete file).
        assert_eq!(revert_wslconfig(&merged.content, &merged.snapshot), None);
    }

    #[test]
    fn auto_mode_defaults_to_mirrored_when_ipv6_enabled_or_preserves_existing_consomme() {
        let fresh = merge_wslconfig(None, WslNetworkingChoice::Auto, false);
        assert_eq!(fresh.effective_networking_mode.as_deref(), Some("mirrored"));

        let existing = "[wsl2]\nmemory=8GB\nnetworkingMode=consomme\n";
        let preserved = merge_wslconfig(Some(existing), WslNetworkingChoice::Auto, false);
        assert_eq!(
            preserved.effective_networking_mode.as_deref(),
            Some("consomme")
        );
        assert!(preserved.content.contains("memory=8GB\n"));
        assert!(preserved.content.contains("networkingMode=consomme\n"));
        assert!(preserved.content.contains("dnsTunneling=true\n"));
        assert!(preserved.content.contains("autoProxy=false\n"));
    }

    #[test]
    fn preserves_unrelated_sections_comments_and_restores_exact_prior_values() {
        let existing = "\u{feff}# User config\n[wsl2]\nmemory=12GB\nnetworkingMode=nat\nautoProxy=true\n\n[experimental]\nsparseVhd=true\n";
        let merged = merge_wslconfig(Some(existing), WslNetworkingChoice::Auto, true);
        assert!(merged.changed);
        assert_eq!(merged.snapshot.orig_networking_mode.as_deref(), Some("nat"));
        assert_eq!(merged.snapshot.orig_dns_tunneling, None);
        assert_eq!(merged.snapshot.orig_auto_proxy.as_deref(), Some("true"));

        let status = inspect_wslconfig(&merged.content);
        assert_eq!(status.networking_mode.as_deref(), Some("consomme"));
        assert_eq!(status.dns_tunneling.as_deref(), Some("true"));
        assert_eq!(status.auto_proxy.as_deref(), Some("false"));
        assert!(merged.content.contains("memory=12GB\n"));
        assert!(merged.content.contains("[experimental]\nsparseVhd=true\n"));

        // Re-running merge is completely idempotent.
        let second = merge_wslconfig(Some(&merged.content), WslNetworkingChoice::Auto, true);
        assert!(!second.changed);
        assert_eq!(second.content, merged.content);

        // User adds processors=4 after install; uninstall must preserve it and restore prior keys.
        let edited = merged
            .content
            .replace("memory=12GB\n", "memory=12GB\nprocessors=4\n");
        let reverted = revert_wslconfig(&edited, &merged.snapshot).expect("existing file kept");
        let after = inspect_wslconfig(&reverted);
        assert_eq!(after.networking_mode.as_deref(), Some("nat"));
        assert_eq!(after.dns_tunneling, None);
        assert_eq!(after.auto_proxy.as_deref(), Some("true"));
        assert!(reverted.contains("memory=12GB\n"));
        assert!(reverted.contains("processors=4\n"));
        assert!(reverted.contains("[experimental]\nsparseVhd=true\n"));
    }

    #[test]
    fn keep_mode_leaves_existing_networking_mode_untouched_and_handles_duplicate_wsl2_sections() {
        let existing = "[wsl2]\nnetworkingMode=nat\n";
        let merged = merge_wslconfig(Some(existing), WslNetworkingChoice::Keep, true);
        assert!(!merged.snapshot.managed_networking_mode);
        let status = inspect_wslconfig(&merged.content);
        assert_eq!(status.networking_mode.as_deref(), Some("nat"));
        assert_eq!(status.dns_tunneling.as_deref(), Some("true"));
        assert_eq!(status.auto_proxy.as_deref(), Some("false"));

        // If user later changes networkingMode, uninstalling a Keep install must NOT touch it.
        let edited = merged
            .content
            .replace("networkingMode=nat", "networkingMode=consomme");
        let reverted = revert_wslconfig(&edited, &merged.snapshot).expect("kept");
        let after = inspect_wslconfig(&reverted);
        assert_eq!(after.networking_mode.as_deref(), Some("consomme"));
        assert_eq!(after.dns_tunneling, None);
        assert_eq!(after.auto_proxy, None);

        // Duplicate [wsl2] sections must converge to a single effective value.
        let dup = "[wsl2]\nnetworkingMode=nat\nmemory=4GB\n[experimental]\nfoo=1\n[wsl2]\nautoProxy=true\n";
        let m_dup = merge_wslconfig(Some(dup), WslNetworkingChoice::Auto, true);
        let st_dup = inspect_wslconfig(&m_dup.content);
        assert_eq!(st_dup.networking_mode.as_deref(), Some("consomme"));
        assert_eq!(st_dup.dns_tunneling.as_deref(), Some("true"));
        assert_eq!(st_dup.auto_proxy.as_deref(), Some("false"));
        assert!(m_dup.content.contains("memory=4GB\n"));
        assert_eq!(m_dup.content.matches("networkingMode=").count(), 1);
    }
}
