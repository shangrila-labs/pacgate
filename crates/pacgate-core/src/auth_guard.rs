// SPDX-License-Identifier: Apache-2.0

//! Defense-in-depth binary inspection ensuring no NTLM token ever leaves `pacgate`.

use crate::error::AuthError;

/// Raw NTLMSSP message signature (`"NTLMSSP\0"`, Base64 prefix `TlRMTVNTUA...`).
const NTLMSSP_SIGNATURE: &[u8] = b"NTLMSSP\0";

/// ASN.1 DER encoding of Microsoft NTLMSSP OID `1.3.6.1.4.1.311.2.2.10`.
const NTLMSSP_OID_DER: &[u8] = &[
    0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a,
];

/// ASN.1 DER encoding of SPNEGO OID `1.3.6.1.5.5.2`.
const SPNEGO_OID_DER: &[u8] = &[0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02];

/// ASN.1 DER encoding of Kerberos V5 OID `1.2.840.113554.1.2.2`.
const KERBEROS_V5_OID_DER: &[u8] = &[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02,
];

/// Verifies that an SSPI output token is non-empty and contains neither raw NTLMSSP bytes
/// nor the NTLMSSP ASN.1 OID inside SPNEGO (ANSSI-PA-066 R31 Kerberos-only invariant).
pub fn assert_not_ntlm_token(token: &[u8]) -> Result<(), AuthError> {
    if token.is_empty() {
        return Err(AuthError::EmptyToken);
    }
    if token.starts_with(NTLMSSP_SIGNATURE)
        || contains_subslice(token, NTLMSSP_SIGNATURE)
        || contains_subslice(token, NTLMSSP_OID_DER)
    {
        return Err(AuthError::NtlmTokenBlocked);
    }
    Ok(())
}

/// Safe diagnostic classifier for `--diagnose` output (never exposes raw token bytes).
#[must_use]
pub fn inspect_token_mechanism(token: &[u8]) -> &'static str {
    if token.is_empty() {
        return "empty";
    }
    if assert_not_ntlm_token(token).is_err() {
        return "NTLM-REJECTED";
    }
    if contains_subslice(token, SPNEGO_OID_DER) && contains_subslice(token, KERBEROS_V5_OID_DER) {
        return "SPNEGO-Kerberos";
    }
    if contains_subslice(token, SPNEGO_OID_DER) {
        return "SPNEGO";
    }
    if contains_subslice(token, KERBEROS_V5_OID_DER) {
        return "Raw-Kerberos";
    }
    "Opaque-Non-NTLM"
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::{
        KERBEROS_V5_OID_DER, NTLMSSP_OID_DER, SPNEGO_OID_DER, assert_not_ntlm_token,
        inspect_token_mechanism,
    };
    use crate::error::AuthError;

    #[test]
    fn accepts_spnego_kerberos_and_raw_kerberos_tokens() {
        let mut spnego_krb = vec![0x60, 0x40];
        spnego_krb.extend_from_slice(SPNEGO_OID_DER);
        spnego_krb.extend_from_slice(KERBEROS_V5_OID_DER);
        spnego_krb.extend_from_slice(b"synthetic-ap-req");

        assert!(assert_not_ntlm_token(&spnego_krb).is_ok());
        assert_eq!(inspect_token_mechanism(&spnego_krb), "SPNEGO-Kerberos");

        let mut raw_krb = vec![0x60, 0x30];
        raw_krb.extend_from_slice(KERBEROS_V5_OID_DER);
        assert!(assert_not_ntlm_token(&raw_krb).is_ok());
        assert_eq!(inspect_token_mechanism(&raw_krb), "Raw-Kerberos");
    }

    #[test]
    fn rejects_empty_raw_ntlm_and_spnego_wrapped_ntlm() {
        assert_eq!(assert_not_ntlm_token(&[]), Err(AuthError::EmptyToken));

        let raw_ntlm = b"NTLMSSP\0\x01\x00\x00\x00\x07\x82\x08\xa2";
        assert_eq!(
            assert_not_ntlm_token(raw_ntlm),
            Err(AuthError::NtlmTokenBlocked)
        );
        assert_eq!(inspect_token_mechanism(raw_ntlm), "NTLM-REJECTED");

        let mut spnego_ntlm_oid = vec![0x60, 0x28];
        spnego_ntlm_oid.extend_from_slice(SPNEGO_OID_DER);
        spnego_ntlm_oid.extend_from_slice(NTLMSSP_OID_DER);
        assert_eq!(
            assert_not_ntlm_token(&spnego_ntlm_oid),
            Err(AuthError::NtlmTokenBlocked)
        );

        let mut spnego_embedded_sig = vec![0x60, 0x30];
        spnego_embedded_sig.extend_from_slice(SPNEGO_OID_DER);
        spnego_embedded_sig.extend_from_slice(b"NTLMSSP\0\x01\x00\x00\x00");
        assert_eq!(
            assert_not_ntlm_token(&spnego_embedded_sig),
            Err(AuthError::NtlmTokenBlocked)
        );
    }
}
