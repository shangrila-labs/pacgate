// SPDX-License-Identifier: Apache-2.0

//! Kerberos-only Windows SSPI outbound authentication (`secur32.dll`).
//!
//! Enforces:
//! - Interactive user logon session credentials (`pszPrincipal = NULL`, zero stored secrets)
//! - NTLM exclusion via `SEC_WINNT_AUTH_IDENTITY_EXW { PackageList: "!ntlm" }` on `Negotiate`
//! - Never requests Kerberos delegation (`ISC_REQ_DELEGATE` omitted)
//! - Immediate volatile zeroization of SSPI output buffers BEFORE `FreeContextBuffer`

#[cfg(windows)]
mod platform {
    use std::ptr;

    use pacgate_core::error::AuthError;
    use pacgate_core::traits::{AuthPackage, AuthSession, AuthStep, KerberosAuth};
    use pacgate_secret::{SecretBytes, zeroize_slice};

    use crate::ffi::to_wide_nul;
    use crate::ffi::win::{
        AcquireCredentialsHandleW, DeleteSecurityContext, FreeContextBuffer, FreeCredentialsHandle,
        ISC_REQ_ALLOCATE_MEMORY, ISC_REQ_CONNECTION, InitializeSecurityContextW,
        SEC_E_LOGON_DENIED, SEC_E_NO_CREDENTIALS, SEC_E_OK, SEC_E_TARGET_UNKNOWN,
        SEC_I_COMPLETE_AND_CONTINUE, SEC_I_COMPLETE_NEEDED, SEC_I_CONTINUE_NEEDED,
        SEC_WINNT_AUTH_IDENTITY_UNICODE, SEC_WINNT_AUTH_IDENTITY_VERSION, SECBUFFER_TOKEN,
        SECBUFFER_VERSION, SECPKG_CRED_OUTBOUND, SECURITY_NATIVE_DREP, SecBuffer, SecBufferDesc,
        SecHandle, SecWinntAuthIdentityExW, TimeStamp,
    };

    /// RAII wrapper for an outbound SSPI `CredHandle`.
    struct CredHandleGuard {
        handle: SecHandle,
        valid: bool,
    }

    // SAFETY: SSPI credential handles are opaque LSA references owned exclusively by a single
    // `WinSspiSession` and accessed sequentially through `&mut self`.
    unsafe impl Send for CredHandleGuard {}

    impl CredHandleGuard {
        fn acquire(spn: &str, package: AuthPackage) -> Result<Self, AuthError> {
            let mut handle = SecHandle::default();
            let mut expiry = TimeStamp::default();

            let status = match package {
                AuthPackage::NegotiateKerberosOnly => {
                    let pkg =
                        to_wide_nul("Negotiate").map_err(|detail| AuthError::SspiFailure {
                            spn: spn.to_owned(),
                            code: 0,
                            detail: detail.to_owned(),
                        })?;
                    let pkg_list =
                        to_wide_nul("!ntlm").map_err(|detail| AuthError::SspiFailure {
                            spn: spn.to_owned(),
                            code: 0,
                            detail: detail.to_owned(),
                        })?;
                    // UTF-16 code unit count excluding terminating NUL ("!ntlm" == 5).
                    let pkg_list_len = u32::try_from(pkg_list.len().saturating_sub(1)).unwrap_or(0);
                    let struct_len =
                        u32::try_from(core::mem::size_of::<SecWinntAuthIdentityExW>()).unwrap_or(0);

                    let identity = SecWinntAuthIdentityExW {
                        version: SEC_WINNT_AUTH_IDENTITY_VERSION,
                        length: struct_len,
                        user: ptr::null(),
                        user_length: 0,
                        domain: ptr::null(),
                        domain_length: 0,
                        password: ptr::null(),
                        password_length: 0,
                        flags: SEC_WINNT_AUTH_IDENTITY_UNICODE,
                        package_list: pkg_list.as_ptr(),
                        package_list_length: pkg_list_len,
                    };

                    // SAFETY: `pkg` and `pkg_list` are valid NUL-terminated UTF-16 buffers that
                    // outlive the synchronous call; `identity` matches `SEC_WINNT_AUTH_IDENTITY_EXW`
                    // (compile-time ABI-verified); `handle` and `expiry` are valid out-pointers.
                    unsafe {
                        AcquireCredentialsHandleW(
                            ptr::null(),
                            pkg.as_ptr(),
                            SECPKG_CRED_OUTBOUND,
                            ptr::null(),
                            &identity,
                            ptr::null(),
                            ptr::null(),
                            &mut handle,
                            &mut expiry,
                        )
                    }
                }
                AuthPackage::RawKerberos => {
                    let pkg = to_wide_nul("Kerberos").map_err(|detail| AuthError::SspiFailure {
                        spn: spn.to_owned(),
                        code: 0,
                        detail: detail.to_owned(),
                    })?;
                    // SAFETY: `pkg` is a valid NUL-terminated UTF-16 string; `p_auth_data` is null
                    // to use the interactive logon session's LSA Kerberos cache.
                    unsafe {
                        AcquireCredentialsHandleW(
                            ptr::null(),
                            pkg.as_ptr(),
                            SECPKG_CRED_OUTBOUND,
                            ptr::null(),
                            ptr::null(),
                            ptr::null(),
                            ptr::null(),
                            &mut handle,
                            &mut expiry,
                        )
                    }
                }
            };

            if status != SEC_E_OK {
                return Err(map_sspi_error(
                    spn,
                    status,
                    "AcquireCredentialsHandleW failed",
                ));
            }

            Ok(Self {
                handle,
                valid: true,
            })
        }

        fn as_mut_ptr(&mut self) -> *mut SecHandle {
            &mut self.handle
        }
    }

    impl Drop for CredHandleGuard {
        fn drop(&mut self) {
            if self.valid {
                // SAFETY: `self.handle` was initialized by `AcquireCredentialsHandleW` and is
                // freed exactly once.
                let _ = unsafe { FreeCredentialsHandle(&mut self.handle) };
                self.valid = false;
            }
        }
    }

    /// RAII wrapper for an outbound SSPI `CtxtHandle`.
    struct CtxHandleGuard {
        handle: SecHandle,
        valid: bool,
    }

    // SAFETY: Opaque SSPI security context handle owned exclusively by one `WinSspiSession`.
    unsafe impl Send for CtxHandleGuard {}

    impl CtxHandleGuard {
        fn empty() -> Self {
            Self {
                handle: SecHandle::default(),
                valid: false,
            }
        }

        fn is_valid(&self) -> bool {
            self.valid
        }

        fn mark_valid(&mut self) {
            self.valid = true;
        }

        fn as_mut_ptr(&mut self) -> *mut SecHandle {
            &mut self.handle
        }
    }

    impl Drop for CtxHandleGuard {
        fn drop(&mut self) {
            if self.valid {
                // SAFETY: `self.handle` was populated by `InitializeSecurityContextW` and is
                // deleted exactly once.
                let _ = unsafe { DeleteSecurityContext(&mut self.handle) };
                self.valid = false;
            }
        }
    }

    /// RAII guard for an SSPI-allocated output token buffer (`ISC_REQ_ALLOCATE_MEMORY`).
    ///
    /// Explicitly volatile-zeroizes the token bytes BEFORE invoking `FreeContextBuffer`
    /// (`ANSSI-PA-074 R27`).
    struct SspiOutBufferGuard {
        ptr: *mut u8,
        len: usize,
    }

    impl SspiOutBufferGuard {
        fn new(ptr: *mut u8, len: u32) -> Self {
            Self {
                ptr,
                len: usize::try_from(len).unwrap_or(0),
            }
        }

        fn copy_to_secret(&self) -> SecretBytes {
            if self.ptr.is_null() || self.len == 0 {
                return SecretBytes::new(Vec::new());
            }
            // SAFETY: `self.ptr` was allocated by `InitializeSecurityContextW` with
            // `ISC_REQ_ALLOCATE_MEMORY` and is valid for `self.len` bytes until `FreeContextBuffer`.
            let slice = unsafe { std::slice::from_raw_parts(self.ptr, self.len) };
            SecretBytes::new(slice.to_vec())
        }
    }

    impl Drop for SspiOutBufferGuard {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                if self.len > 0 {
                    // SAFETY: Buffer is exclusively owned by this guard and writable for `self.len`
                    // bytes before returning ownership to SSPI via `FreeContextBuffer`.
                    let slice = unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) };
                    zeroize_slice(slice);
                }
                // SAFETY: `self.ptr` was allocated by SSPI (`ISC_REQ_ALLOCATE_MEMORY`) and is
                // freed exactly once.
                let _ = unsafe { FreeContextBuffer(self.ptr) };
                self.ptr = ptr::null_mut();
                self.len = 0;
            }
        }
    }

    struct WinSspiSession {
        spn: String,
        spn_wide: Vec<u16>,
        // Field drop order is security-critical: Rust drops fields in declaration order,
        // so `ctx` (`DeleteSecurityContext`) MUST be declared before `cred`
        // (`FreeCredentialsHandle`) per Microsoft's documented SSPI lifetime rules.
        ctx: CtxHandleGuard,
        cred: CredHandleGuard,
    }

    impl AuthSession for WinSspiSession {
        fn next_token(&mut self, server_challenge: Option<&[u8]>) -> Result<AuthStep, AuthError> {
            // Copy incoming challenge into a mutable scratch buffer so we never cast `&[u8]` to
            // `*mut u8`, and zeroize it immediately after the SSPI call returns.
            let mut in_bytes = server_challenge.map(<[u8]>::to_vec).unwrap_or_default();
            let mut in_buf = SecBuffer {
                cb_buffer: u32::try_from(in_bytes.len()).map_err(|_| AuthError::SspiFailure {
                    spn: self.spn.clone(),
                    code: 0,
                    detail: "server challenge exceeds u32::MAX".to_owned(),
                })?,
                buffer_type: SECBUFFER_TOKEN,
                pv_buffer: if in_bytes.is_empty() {
                    ptr::null_mut()
                } else {
                    in_bytes.as_mut_ptr()
                },
            };
            let mut in_desc = SecBufferDesc {
                ul_version: SECBUFFER_VERSION,
                c_buffers: 1,
                p_buffers: &mut in_buf,
            };
            let in_desc_ptr = if in_bytes.is_empty() {
                ptr::null_mut()
            } else {
                &mut in_desc
            };

            let mut out_buf = SecBuffer {
                cb_buffer: 0,
                buffer_type: SECBUFFER_TOKEN,
                pv_buffer: ptr::null_mut(),
            };
            let mut out_desc = SecBufferDesc {
                ul_version: SECBUFFER_VERSION,
                c_buffers: 1,
                p_buffers: &mut out_buf,
            };

            let mut ctx_attr: u32 = 0;
            let mut expiry = TimeStamp::default();

            let was_valid = self.ctx.is_valid();
            let new_ctx_ptr = self.ctx.as_mut_ptr();
            let prev_ctx_ptr = if was_valid {
                new_ctx_ptr
            } else {
                ptr::null_mut()
            };

            // Security invariant: request ONLY connection + allocate memory; NEVER ISC_REQ_DELEGATE.
            let flags = ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_CONNECTION;

            // SAFETY: `self.cred` holds a valid credential handle, `self.spn_wide` is a valid
            // NUL-terminated UTF-16 SPN, `in_desc_ptr` (when non-null) references `in_buf` backed
            // by `in_bytes`, and `out_desc` references `out_buf` for SSPI-allocated token output.
            let status = unsafe {
                InitializeSecurityContextW(
                    self.cred.as_mut_ptr(),
                    prev_ctx_ptr,
                    self.spn_wide.as_ptr(),
                    flags,
                    0,
                    SECURITY_NATIVE_DREP,
                    in_desc_ptr,
                    0,
                    new_ctx_ptr,
                    &mut out_desc,
                    &mut ctx_attr,
                    &mut expiry,
                )
            };

            zeroize_slice(&mut in_bytes);

            // Guard immediately so SSPI memory is ALWAYS zeroized and freed even on error.
            let out_guard = SspiOutBufferGuard::new(out_buf.pv_buffer, out_buf.cb_buffer);

            match status {
                SEC_E_OK | SEC_I_COMPLETE_NEEDED => {
                    self.ctx.mark_valid();
                    let token = out_guard.copy_to_secret();
                    drop(out_guard);
                    Ok(AuthStep {
                        token,
                        continue_needed: false,
                    })
                }
                SEC_I_CONTINUE_NEEDED | SEC_I_COMPLETE_AND_CONTINUE => {
                    self.ctx.mark_valid();
                    let token = out_guard.copy_to_secret();
                    drop(out_guard);
                    Ok(AuthStep {
                        token,
                        continue_needed: true,
                    })
                }
                other => {
                    drop(out_guard);
                    Err(map_sspi_error(
                        &self.spn,
                        other,
                        "InitializeSecurityContextW failed",
                    ))
                }
            }
        }
    }

    fn map_sspi_error(spn: &str, status: i32, detail: &str) -> AuthError {
        let code = status as u32;
        match status {
            SEC_E_NO_CREDENTIALS | SEC_E_TARGET_UNKNOWN | SEC_E_LOGON_DENIED => {
                AuthError::NoCredentials {
                    spn: spn.to_owned(),
                    code,
                }
            }
            _ => AuthError::SspiFailure {
                spn: spn.to_owned(),
                code,
                detail: detail.to_owned(),
            },
        }
    }

    /// Windows `secur32.dll` Kerberos-only SSPI authenticator implementing [`KerberosAuth`].
    #[derive(Debug, Default, Clone, Copy)]
    pub struct WinSspiKerberosAuth;

    impl WinSspiKerberosAuth {
        #[must_use]
        pub const fn new() -> Self {
            Self
        }
    }

    impl KerberosAuth for WinSspiKerberosAuth {
        fn begin_session(
            &self,
            spn: &str,
            package: AuthPackage,
        ) -> Result<Box<dyn AuthSession>, AuthError> {
            let spn_wide = to_wide_nul(spn).map_err(|detail| AuthError::SspiFailure {
                spn: spn.to_owned(),
                code: 0,
                detail: detail.to_owned(),
            })?;
            let cred = CredHandleGuard::acquire(spn, package)?;
            Ok(Box::new(WinSspiSession {
                spn: spn.to_owned(),
                spn_wide,
                cred,
                ctx: CtxHandleGuard::empty(),
            }))
        }
    }
}

#[cfg(not(windows))]
mod platform {
    use pacgate_core::error::AuthError;
    use pacgate_core::traits::{AuthPackage, AuthSession, KerberosAuth};

    /// Non-Windows stub returning a clear error when Windows SSPI is invoked off-Windows.
    #[derive(Debug, Default, Clone, Copy)]
    pub struct WinSspiKerberosAuth;

    impl WinSspiKerberosAuth {
        #[must_use]
        pub const fn new() -> Self {
            Self
        }
    }

    impl KerberosAuth for WinSspiKerberosAuth {
        fn begin_session(
            &self,
            spn: &str,
            _package: AuthPackage,
        ) -> Result<Box<dyn AuthSession>, AuthError> {
            Err(AuthError::SspiFailure {
                spn: spn.to_owned(),
                code: 0,
                detail: "Windows SSPI Kerberos auth is only available on Windows".to_owned(),
            })
        }
    }
}

pub use platform::WinSspiKerberosAuth;
