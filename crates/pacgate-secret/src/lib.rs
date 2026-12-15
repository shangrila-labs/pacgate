// SPDX-License-Identifier: Apache-2.0

//! Volatile zeroization primitives for sensitive in-memory authentication tokens.

/// Marker constant proving workspace wiring during bootstrap.
pub const CRATE_NAME: &str = "pacgate-secret";

#[cfg(test)]
mod tests {
    use super::CRATE_NAME;

    #[test]
    fn crate_name_matches() {
        assert_eq!(CRATE_NAME, "pacgate-secret");
    }
}
