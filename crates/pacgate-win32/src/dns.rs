// SPDX-License-Identifier: Apache-2.0

//! Forward-only Windows DNS `CNAME` resolver (`dnsapi.dll`).
//!
//! Strictly issues `DNS_TYPE_CNAME` queries and NEVER performs reverse PTR lookups.

#[cfg(windows)]
mod platform {
    use std::ptr;

    use pacgate_core::error::DnsError;
    use pacgate_core::traits::CnameResolver;

    use crate::ffi::win::{
        DNS_ERROR_RCODE_NAME_ERROR, DNS_FREE_RECORD_LIST, DNS_INFO_NO_RECORDS, DNS_QUERY_STANDARD,
        DNS_TYPE_CNAME, DnsQuery_W, DnsRecordListFree, DnsRecordW,
    };
    use crate::ffi::{MAX_WIN32_WIDE_LEN, from_wide_ptr, to_wide_nul};

    const MAX_DNS_RECORDS_WALKED: usize = 64;

    /// RAII guard calling `DnsRecordListFree` on drop.
    struct DnsRecordListGuard {
        head: *mut DnsRecordW,
    }

    impl Drop for DnsRecordListGuard {
        fn drop(&mut self) {
            if !self.head.is_null() {
                // SAFETY: `self.head` was returned by `DnsQuery_W` and is freed exactly once.
                unsafe { DnsRecordListFree(self.head, DNS_FREE_RECORD_LIST) };
                self.head = ptr::null_mut();
            }
        }
    }

    /// Windows `dnsapi.dll` forward-only `CNAME` resolver implementing [`CnameResolver`].
    #[derive(Debug, Default, Clone, Copy)]
    pub struct WinDnsCnameResolver;

    impl WinDnsCnameResolver {
        #[must_use]
        pub const fn new() -> Self {
            Self
        }
    }

    impl CnameResolver for WinDnsCnameResolver {
        fn resolve_cname_step(&self, host: &str) -> Result<Option<String>, DnsError> {
            let wide_host =
                to_wide_nul(host).map_err(|_| DnsError::InvalidHostname(host.to_owned()))?;
            let mut raw_records: *mut DnsRecordW = ptr::null_mut();

            // SAFETY: `wide_host` is a valid NUL-terminated UTF-16 string; `raw_records` is a
            // valid out-pointer; `p_extra` and `p_reserved` are null as documented.
            let status = unsafe {
                DnsQuery_W(
                    wide_host.as_ptr(),
                    DNS_TYPE_CNAME,
                    DNS_QUERY_STANDARD,
                    ptr::null_mut(),
                    &mut raw_records,
                    ptr::null_mut(),
                )
            };

            let _guard = DnsRecordListGuard { head: raw_records };

            if status == DNS_INFO_NO_RECORDS || status == DNS_ERROR_RCODE_NAME_ERROR {
                return Ok(None);
            }
            if status != 0 {
                return Err(DnsError::QueryFailed {
                    host: host.to_owned(),
                    code: status as u32,
                    detail: "DnsQuery_W(DNS_TYPE_CNAME) failed".to_owned(),
                });
            }

            let mut cur = raw_records;
            let mut steps = 0usize;
            while !cur.is_null() && steps < MAX_DNS_RECORDS_WALKED {
                steps = steps.saturating_add(1);
                // SAFETY: `cur` is non-null (`ANSSI-PA-074 R40`) and belongs to the record list
                // returned by `DnsQuery_W`, which remains alive until `_guard` drops.
                let rec = unsafe { &*cur };
                if rec.w_type == DNS_TYPE_CNAME && !rec.data_cname_host.is_null() {
                    // SAFETY: When `w_type == DNS_TYPE_CNAME`, Windows populates `Data.CNAME.pNameHost`
                    // at offset 32 with a NUL-terminated UTF-16 target name valid until list free.
                    if let Some(target) =
                        unsafe { from_wide_ptr(rec.data_cname_host, MAX_WIN32_WIDE_LEN) }
                    {
                        return Ok(Some(target));
                    }
                }
                cur = rec.p_next;
            }

            Ok(None)
        }
    }
}

#[cfg(not(windows))]
mod platform {
    use pacgate_core::error::DnsError;
    use pacgate_core::traits::CnameResolver;

    /// Non-Windows stub returning a clear error when Win32 DNS lookup is invoked off-Windows.
    #[derive(Debug, Default, Clone, Copy)]
    pub struct WinDnsCnameResolver;

    impl WinDnsCnameResolver {
        #[must_use]
        pub const fn new() -> Self {
            Self
        }
    }

    impl CnameResolver for WinDnsCnameResolver {
        fn resolve_cname_step(&self, host: &str) -> Result<Option<String>, DnsError> {
            Err(DnsError::QueryFailed {
                host: host.to_owned(),
                code: 0,
                detail: "Win32 DNS CNAME lookup is only available on Windows".to_owned(),
            })
        }
    }
}

pub use platform::WinDnsCnameResolver;
