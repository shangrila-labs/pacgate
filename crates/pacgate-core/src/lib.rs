// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]

//! Safe core proxy engine for `pacgate`.
//!
//! All Windows FFI lives in `pacgate-win32`, and volatile zeroization lives in
//! `pacgate-secret`, allowing this entire crate to enforce `#![forbid(unsafe_code)]`
//! (ANSSI-PA-074 R10).

pub mod auth_cache;
pub mod auth_guard;
pub mod base64;
pub mod cname_cache;
pub mod error;
pub mod http;
pub mod log;
pub mod pac_parse;
pub mod policy;
pub mod proxy_pin;
pub mod router;
pub mod server;
pub mod setup;
pub mod traits;
pub mod tunnel;

pub use pacgate_secret::{SecretBytes, SecretString};

/// Canonical application name.
pub const APP_NAME: &str = "pacgate";

/// Linked secret-zeroization crate identifier.
pub const SECRET_CRATE_NAME: &str = pacgate_secret::CRATE_NAME;

#[cfg(test)]
mod tests {
    use super::{APP_NAME, SECRET_CRATE_NAME};

    #[test]
    fn core_links_secret_crate() {
        assert_eq!(APP_NAME, "pacgate");
        assert_eq!(SECRET_CRATE_NAME, "pacgate-secret");
    }
}
