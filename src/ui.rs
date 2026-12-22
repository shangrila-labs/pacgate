// SPDX-License-Identifier: Apache-2.0

//! Plain-language Guided Setup console formatting (English and French) for
//! `pacgate install`, `pacgate uninstall`, and `pacgate status`.
//!
//! Technical logs stay intact behind `--verbose`. Only display language selection
//! uses `pacgate_win32::system_ui_is_french()`; no security decision depends on this module.

use std::io::Write;

use pacgate_core::error::SetupError;

const DOT_COLUMN_WIDTH: usize = 50;

/// Prefix for `SetupError::WslFailure` returned when uninstall left WSL distro cleanup incomplete
/// and retained the recovery manifest.
pub const INCOMPLETE_UNINSTALL_PREFIX: &str = "incomplete uninstall:";

/// Prefix for `SetupError::WslFailure` returned when `wsl --shutdown` failed after uninstall had
/// already removed the binary and manifest.
pub const WSL_RESTART_FAILED_PREFIX: &str = "WSL restart failed after cleanup:";

/// Active UI language for Guided Setup output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UiLang {
    #[default]
    En,
    Fr,
}

impl UiLang {
    /// Selects French when Windows display language is French, otherwise English.
    #[must_use]
    pub fn detect() -> Self {
        if pacgate_win32::system_ui_is_french() {
            Self::Fr
        } else {
            Self::En
        }
    }

    #[must_use]
    pub const fn done(self) -> &'static str {
        match self {
            Self::En => "Done",
            Self::Fr => "Fait",
        }
    }

    #[must_use]
    pub const fn ok(self) -> &'static str {
        "OK"
    }

    #[must_use]
    pub const fn needs_attention(self) -> &'static str {
        match self {
            Self::En => "Needs attention",
            Self::Fr => "À vérifier",
        }
    }

    #[must_use]
    pub const fn skipped_not_installed(self) -> &'static str {
        match self {
            Self::En => "Skipped (not installed)",
            Self::Fr => "Ignoré (non installé)",
        }
    }

    #[must_use]
    pub const fn skipped(self) -> &'static str {
        match self {
            Self::En => "Skipped",
            Self::Fr => "Ignoré",
        }
    }

    #[must_use]
    pub const fn stopped(self) -> &'static str {
        match self {
            Self::En => "Stopped",
            Self::Fr => "Arrêté",
        }
    }

    #[must_use]
    pub const fn needs_update(self) -> &'static str {
        match self {
            Self::En => "Needs update",
            Self::Fr => "À mettre à jour",
        }
    }
}

/// Returns `true` when the `.cmd` wrapper set its non-secret display marker after
/// SHA-256 verification succeeded. Never used for security decisions.
#[must_use]
pub fn wrapper_verified_from_env() -> bool {
    std::env::var_os("PACGATE_WRAPPER_VERIFIED").is_some_and(|v| v == "1")
}

/// Formats an indented dot-leader row aligned by Unicode scalar count (safe for French accents).
#[must_use]
pub fn dot_row(label: &str, status: &str) -> String {
    let char_len = label.chars().count();
    let dots = DOT_COLUMN_WIDTH.saturating_sub(char_len).max(2);
    format!("{label} {} {status}", ".".repeat(dots))
}

/// Formats a WSL distro display label (e.g. `Ubuntu` or `Ubuntu, Debian`).
#[must_use]
pub fn format_wsl_label(lang: UiLang, distros: &[String], base: &str) -> String {
    if distros.is_empty() {
        base.to_owned()
    } else {
        let sep = match lang {
            UiLang::En => ": ",
            UiLang::Fr => " : ",
        };
        format!("{base} (WSL{sep}{})", distros.join(", "))
    }
}

/// Returns `true` if a user reply confirms a yes/no prompt (`y`/`yes`, plus `o`/`oui` in French).
#[must_use]
pub fn is_yes_answer(raw: &str, lang: UiLang) -> bool {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("y") || trimmed.eq_ignore_ascii_case("yes") {
        return true;
    }
    if lang == UiLang::Fr
        && (trimmed.eq_ignore_ascii_case("o") || trimmed.eq_ignore_ascii_case("oui"))
    {
        return true;
    }
    false
}

/// Writes a plain-language install error to `out` (used when `--verbose` is not set).
pub fn write_install_error<W: Write>(out: &mut W, err: &SetupError, lang: UiLang) {
    let _ = writeln!(out);
    match (err, lang) {
        (SetupError::PortInUse(port), UiLang::En) => {
            let _ = writeln!(out, "Setup stopped before making any changes.");
            let _ = writeln!(out);
            let _ = writeln!(
                out,
                "Why: Another app on your computer is already using the"
            );
            let _ = writeln!(out, "     connection slot pacgate needs (port {port}).");
            let _ = writeln!(out);
            let _ = writeln!(out, "Your existing settings were not changed.");
            let _ = writeln!(out, "Close the other app and run this installer again,");
            let _ = writeln!(
                out,
                "or ask IT to install with a different port (--port <number>)."
            );
        }
        (SetupError::PortInUse(port), UiLang::Fr) => {
            let _ = writeln!(
                out,
                "L'installation s'est arrêtée avant toute modification."
            );
            let _ = writeln!(out);
            let _ = writeln!(
                out,
                "Cause : Un autre programme utilise déjà le port réseau {port}."
            );
            let _ = writeln!(out);
            let _ = writeln!(out, "Vos réglages actuels n'ont pas été modifiés.");
            let _ = writeln!(
                out,
                "Fermez cet autre programme puis relancez l'installation."
            );
            let _ = writeln!(
                out,
                "Si besoin, demandez au support d'utiliser un autre port (--port)."
            );
        }
        (_, UiLang::En) => {
            let _ = writeln!(out, "Setup could not finish.");
            let _ = writeln!(out, "Detail: {err}");
            let _ = writeln!(
                out,
                "Re-run with 'pacgate install --verbose' for technical details."
            );
        }
        (_, UiLang::Fr) => {
            let _ = writeln!(out, "L'installation n'a pas pu se terminer.");
            let _ = writeln!(out, "Détail : {err}");
            let _ = writeln!(
                out,
                "Relancez avec 'pacgate install --verbose' pour les détails techniques."
            );
        }
    }
}

/// Writes a plain-language uninstall error to `out` (used when `--verbose` is not set).
pub fn write_uninstall_error<W: Write>(out: &mut W, err: &SetupError, lang: UiLang) {
    let _ = writeln!(out);
    match (err, lang) {
        (SetupError::WslFailure(msg), UiLang::En)
            if msg.starts_with(INCOMPLETE_UNINSTALL_PREFIX) =>
        {
            let _ = writeln!(
                out,
                "Removal is almost done, but Linux (WSL) could not be reached."
            );
            let _ = writeln!(out, "Your backup was kept safely so nothing is lost.");
            let _ = writeln!(out);
            let _ = writeln!(out, "Next steps:");
            let _ = writeln!(
                out,
                "  1. Start WSL and run 'pacgate uninstall' again to finish."
            );
            let _ = writeln!(
                out,
                "  2. If WSL was removed permanently, run: pacgate uninstall --no-wsl"
            );
        }
        (SetupError::WslFailure(msg), UiLang::Fr)
            if msg.starts_with(INCOMPLETE_UNINSTALL_PREFIX) =>
        {
            let _ = writeln!(
                out,
                "La suppression est presque terminée, mais WSL ne répond pas."
            );
            let _ = writeln!(out, "Votre sauvegarde est conservée pour finir proprement.");
            let _ = writeln!(out);
            let _ = writeln!(out, "Étapes suivantes :");
            let _ = writeln!(out, "  1. Démarrez WSL puis relancez 'pacgate uninstall'.");
            let _ = writeln!(
                out,
                "  2. Si WSL a été désinstallé, lancez : pacgate uninstall --no-wsl"
            );
        }
        (SetupError::WslFailure(msg), UiLang::En) if msg.starts_with(WSL_RESTART_FAILED_PREFIX) => {
            let detail = msg
                .strip_prefix(WSL_RESTART_FAILED_PREFIX)
                .map_or(msg.as_str(), str::trim);
            let _ = writeln!(
                out,
                "pacgate has been removed, but WSL could not be restarted automatically."
            );
            let _ = writeln!(out, "Detail: {detail}");
            let _ = writeln!(out);
            let _ = writeln!(out, "Next steps:");
            let _ = writeln!(
                out,
                "  1. Run 'wsl --shutdown' to finish applying the change to Linux."
            );
            let _ = writeln!(out, "  2. Close and reopen your apps and terminals.");
        }
        (SetupError::WslFailure(msg), UiLang::Fr) if msg.starts_with(WSL_RESTART_FAILED_PREFIX) => {
            let detail = msg
                .strip_prefix(WSL_RESTART_FAILED_PREFIX)
                .map_or(msg.as_str(), str::trim);
            let _ = writeln!(
                out,
                "pacgate est désinstallé, mais WSL n'a pas pu redémarrer automatiquement."
            );
            let _ = writeln!(out, "Détail : {detail}");
            let _ = writeln!(out);
            let _ = writeln!(out, "Étapes suivantes :");
            let _ = writeln!(
                out,
                "  1. Lancez 'wsl --shutdown' pour appliquer le changement à Linux."
            );
            let _ = writeln!(
                out,
                "  2. Fermez puis rouvrez vos applications et terminaux."
            );
        }
        (_, UiLang::En) => {
            let _ = writeln!(out, "Removal could not finish.");
            let _ = writeln!(out, "Detail: {err}");
            let _ = writeln!(
                out,
                "Re-run with 'pacgate uninstall --verbose' for technical details."
            );
        }
        (_, UiLang::Fr) => {
            let _ = writeln!(out, "La désinstallation n'a pas pu se terminer.");
            let _ = writeln!(out, "Détail : {err}");
            let _ = writeln!(
                out,
                "Relancez avec 'pacgate uninstall --verbose' pour les détails techniques."
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use pacgate_core::error::SetupError;

    use super::{
        INCOMPLETE_UNINSTALL_PREFIX, UiLang, WSL_RESTART_FAILED_PREFIX, dot_row, format_wsl_label,
        is_yes_answer, write_install_error, write_uninstall_error,
    };

    #[test]
    fn dot_row_aligns_unicode_french_labels_by_char_count() {
        let en = dot_row("   Check installer file", "Done");
        let fr = dot_row("   Vérifier le fichier d'installation", "Fait");
        let en_prefix = en.split(" Done").next().expect("prefix");
        let fr_prefix = fr.split(" Fait").next().expect("prefix");
        assert_eq!(en_prefix.chars().count(), fr_prefix.chars().count());
    }

    #[test]
    fn yes_prompt_accepts_french_only_in_french_mode() {
        assert!(is_yes_answer("y", UiLang::En));
        assert!(is_yes_answer("YES\n", UiLang::En));
        assert!(!is_yes_answer("o", UiLang::En));
        assert!(!is_yes_answer("oui", UiLang::En));

        assert!(is_yes_answer("o", UiLang::Fr));
        assert!(is_yes_answer(" Oui\r\n", UiLang::Fr));
        assert!(is_yes_answer("y", UiLang::Fr));
        assert!(is_yes_answer("yes", UiLang::Fr));
        assert!(!is_yes_answer("n", UiLang::Fr));
        assert!(!is_yes_answer("", UiLang::Fr));
    }

    #[test]
    fn formats_wsl_label_and_errors_in_en_and_fr() {
        assert_eq!(
            format_wsl_label(UiLang::En, &["Ubuntu".to_owned()], "Configure Linux"),
            "Configure Linux (WSL: Ubuntu)"
        );
        assert_eq!(
            format_wsl_label(UiLang::Fr, &["Ubuntu".to_owned()], "Configurer Linux"),
            "Configurer Linux (WSL : Ubuntu)"
        );

        let mut en_buf = Vec::new();
        write_install_error(&mut en_buf, &SetupError::PortInUse(3128), UiLang::En);
        let en = String::from_utf8(en_buf).expect("utf8");
        assert!(en.contains("Setup stopped before making any changes."));
        assert!(en.contains("port 3128"));

        let mut fr_buf = Vec::new();
        write_install_error(&mut fr_buf, &SetupError::PortInUse(3128), UiLang::Fr);
        let fr = String::from_utf8(fr_buf).expect("utf8");
        assert!(fr.contains("avant toute modification"));
        assert!(fr.contains("port réseau 3128"));

        let mut u_fr = Vec::new();
        write_uninstall_error(
            &mut u_fr,
            &SetupError::WslFailure(format!("{INCOMPLETE_UNINSTALL_PREFIX} offline")),
            UiLang::Fr,
        );
        let u_text = String::from_utf8(u_fr).expect("utf8");
        assert!(u_text.contains("WSL ne répond pas"));
        assert!(u_text.contains("pacgate uninstall --no-wsl"));

        let mut s_en = Vec::new();
        write_uninstall_error(
            &mut s_en,
            &SetupError::WslFailure(format!(
                "{WSL_RESTART_FAILED_PREFIX} wsl --shutdown exited with 1"
            )),
            UiLang::En,
        );
        let s_en_text = String::from_utf8(s_en).expect("utf8");
        assert!(s_en_text.contains("pacgate has been removed"));
        assert!(s_en_text.contains("wsl --shutdown exited with 1"));
        assert!(s_en_text.contains("Run 'wsl --shutdown'"));
        assert!(!s_en_text.contains("backup was kept"));

        let mut s_fr = Vec::new();
        write_uninstall_error(
            &mut s_fr,
            &SetupError::WslFailure(format!(
                "{WSL_RESTART_FAILED_PREFIX} wsl --shutdown exited with 1"
            )),
            UiLang::Fr,
        );
        let s_fr_text = String::from_utf8(s_fr).expect("utf8");
        assert!(s_fr_text.contains("pacgate est désinstallé"));
        assert!(s_fr_text.contains("wsl --shutdown exited with 1"));
        assert!(!s_fr_text.contains("sauvegarde"));
    }
}
