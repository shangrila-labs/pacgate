// SPDX-License-Identifier: Apache-2.0

//! Read-only Windows display language detection using `kernel32.dll` `GetUserDefaultUILanguage`.

/// Windows primary language identifier for French (`LANG_FRENCH`).
pub const LANG_FRENCH: u16 = 0x0c;

/// Returns `true` when a Windows `LANGID` corresponds to any French locale
/// (`fr-FR`, `fr-CA`, `fr-BE`, `fr-CH`, etc.).
#[must_use]
pub const fn lang_id_is_french(lang_id: u16) -> bool {
    (lang_id & 0x03ff) == LANG_FRENCH
}

/// Returns `true` when the current Windows user's display language is French.
///
/// Always returns `false` (defaulting to English) on non-Windows targets.
#[must_use]
pub fn system_ui_is_french() -> bool {
    platform::system_ui_is_french()
}

#[cfg(windows)]
mod platform {
    use super::lang_id_is_french;
    use crate::ffi::win::GetUserDefaultUILanguage;

    pub fn system_ui_is_french() -> bool {
        // SAFETY: `GetUserDefaultUILanguage` takes no arguments and returns the calling user's
        // display `LANGID` value.
        let lang_id = unsafe { GetUserDefaultUILanguage() };
        lang_id_is_french(lang_id)
    }
}

#[cfg(not(windows))]
mod platform {
    pub const fn system_ui_is_french() -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::lang_id_is_french;

    #[test]
    fn maps_french_and_non_french_lang_ids() {
        assert!(lang_id_is_french(0x040c)); // fr-FR
        assert!(lang_id_is_french(0x0c0c)); // fr-CA
        assert!(lang_id_is_french(0x080c)); // fr-BE
        assert!(lang_id_is_french(0x100c)); // fr-CH
        assert!(!lang_id_is_french(0x0409)); // en-US
        assert!(!lang_id_is_french(0x0809)); // en-GB
        assert!(!lang_id_is_french(0x0407)); // de-DE
        assert!(!lang_id_is_french(0x0000)); // neutral/unknown
    }
}
