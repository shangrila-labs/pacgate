// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]

//! Safe core proxy engine for `pacgate`.

/// Canonical application name.
pub const APP_NAME: &str = "pacgate";

/// Linked secret-zeroization crate identifier.
pub const SECRET_CRATE_NAME: &str = pacgate_secret::CRATE_NAME;

#[cfg(test)]
mod tests {
    use super::APP_NAME;

    #[test]
    fn core_links_secret_crate() {
        assert_eq!(APP_NAME, "pacgate");
        assert_eq!(pacgate_secret::CRATE_NAME, "pacgate-secret");
    }
}
