# Changelog

## [0.1.1](https://github.com/shangrila-labs/pacgate/compare/pacgate-v0.1.0...pacgate-v0.1.1) (2026-12-16)


### Bug Fixes

* **router:** forward client User-Agent header on upstream CONNECT requests ([a012d66](https://github.com/shangrila-labs/pacgate/commit/a012d66b39c07d53659f0a4e3766fce2b5904380))
* **router:** forward client User-Agent header on upstream CONNECT requests ([46a068b](https://github.com/shangrila-labs/pacgate/commit/46a068b95a7abe80c556156ccafa11001b9e2c1e))

## 0.1.0 (2026-12-16)


### Features

* **cli:** implement pacgate binary, rotating logs, diagnostics, and deployment/ANSSI docs ([6acab81](https://github.com/shangrila-labs/pacgate/commit/6acab8189b5a83cdd9a059b633d0f3acab87bd7b)), closes [#4](https://github.com/shangrila-labs/pacgate/issues/4)
* **cli:** pacgate binary, rotating logs, diagnostics, and deployment/ANSSI docs (Layer 4/4) ([84a206f](https://github.com/shangrila-labs/pacgate/commit/84a206fab8b325928e05c38cb4a35bd5fe0f3bfc))
* **core:** add secret zeroization, policy, proxy pinning, NTLM guard, HTTP and PAC parsers ([b73db65](https://github.com/shangrila-labs/pacgate/commit/b73db6518f2475cd3a4339f2924b16862c24a9e2)), closes [#4](https://github.com/shangrila-labs/pacgate/issues/4)
* **core:** implement proxy routing engine, tunnel splice, and loopback server ([d0bd1b0](https://github.com/shangrila-labs/pacgate/commit/d0bd1b00246b4e568f2084ce6e1e305d631528bd)), closes [#4](https://github.com/shangrila-labs/pacgate/issues/4)
* **win32:** implement isolated WinHTTP PAC, DNS CNAME, Kerberos SSPI, and HKLM policy FFI ([5f061cc](https://github.com/shangrila-labs/pacgate/commit/5f061ccdc0b573c5faef61fc8cacb3253fe0634e)), closes [#4](https://github.com/shangrila-labs/pacgate/issues/4)


### Bug Fixes

* **ci:** fix Windows PowerShell tag expansion and LF output in release scripts ([6d426be](https://github.com/shangrila-labs/pacgate/commit/6d426be2c2738781aabfcc0098f0978f93017b55)), closes [#1](https://github.com/shangrila-labs/pacgate/issues/1)
* **cli:** redact PAC URL in --diagnose output and signal shutdown completion on server exit ([f4c77a1](https://github.com/shangrila-labs/pacgate/commit/f4c77a19117e1dc39a85c67a4bfafb38198a19ef)), closes [#4](https://github.com/shangrila-labs/pacgate/issues/4)
* **core:** block scoped IPv6 loopback literals and parse whitespace-separated scheme proxy lists ([cb135a1](https://github.com/shangrila-labs/pacgate/commit/cb135a19bbd44f8377acf2ac82d8d89831bbd63b)), closes [#4](https://github.com/shangrila-labs/pacgate/issues/4)
* **core:** gracefully close client socket after relaying HTTP response ([0922853](https://github.com/shangrila-labs/pacgate/commit/0922853da9c1dde25cae1ae4961feed3564a0951)), closes [#4](https://github.com/shangrila-labs/pacgate/issues/4)
* **core:** handle early 407 on streaming uploads, Expect 100-continue, 1xx hints, DIRECT IP guard, Host regen, and bounded chunked drain ([ff7a26a](https://github.com/shangrila-labs/pacgate/commit/ff7a26ac70efbbfe3e6d24f9c20f42da089d8101)), closes [#4](https://github.com/shangrila-labs/pacgate/issues/4)
* **core:** harden loopback numeric guard, SOCKS fail-closed, obs-text headers, OWS framing, and quoted auth parsing ([4390428](https://github.com/shangrila-labs/pacgate/commit/4390428246b0f9727c7cec893bc6b61bd8ecd61c)), closes [#4](https://github.com/shangrila-labs/pacgate/issues/4)
* **core:** keep upstream response reader alive during active streaming uploads ([2731a19](https://github.com/shangrila-labs/pacgate/commit/2731a19c32475a6cfe3842ec88761b78b474f748)), closes [#4](https://github.com/shangrila-labs/pacgate/issues/4)
* **core:** never strip Content-Length, Transfer-Encoding, or Host via Connection header ([84b98b2](https://github.com/shangrila-labs/pacgate/commit/84b98b2e9a48f79d8d972787c610eae6603e366f)), closes [#4](https://github.com/shangrila-labs/pacgate/issues/4)
* **core:** reject duplicate Host headers in parse_request_head ([5d0128d](https://github.com/shangrila-labs/pacgate/commit/5d0128dc57b91e5af9599334c064fd60b216e268)), closes [#4](https://github.com/shangrila-labs/pacgate/issues/4)
* **pac:** preserve IPv6 literals in host_matches_ie_bypass ([b79733e](https://github.com/shangrila-labs/pacgate/commit/b79733eb81026bf1e98a56c366ed1af4bca7dd4a))
* **router:** enforce pre-dial post-CNAME pinning, refresh PAC errors, HTTP/1.0 dechunking, and truncation detection ([3433f1a](https://github.com/shangrila-labs/pacgate/commit/3433f1aaff98ef6a9000c9fb9d07e790f8c1da66))
* **router:** retry with refreshed PAC hops after proxy connect failure ([63901b2](https://github.com/shangrila-labs/pacgate/commit/63901b26f59d103fc77d7a54557aaf62f1f42749))
* **win32:** drop SSPI context before credential handle and await shutdown ack on close/logoff events ([985e4fe](https://github.com/shangrila-labs/pacgate/commit/985e4fe5630ef760a5cbc68d9c6bdfe104905a45)), closes [#4](https://github.com/shangrila-labs/pacgate/issues/4)
* **win32:** sign-extend HKEY_LOCAL_MACHINE handle to 0xFFFFFFFF80000002 on 64-bit Windows ([62bfbec](https://github.com/shangrila-labs/pacgate/commit/62bfbecc08b397ad32f34bdc4144442f77af2843)), closes [#4](https://github.com/shangrila-labs/pacgate/issues/4)
* **winhttp:** reject HTTPS proxy entries until TLS-to-proxy is supported ([8950860](https://github.com/shangrila-labs/pacgate/commit/89508609cd397b72d09eb55ceb825df5fc563a03))
* **winhttp:** use synchronous WinHttpGetProxyForUrl in-process fallback on service error ([0adb3be](https://github.com/shangrila-labs/pacgate/commit/0adb3be106627b3752d965ef845bf23d26dba17e))
* **winhttp:** use WinHttpGetProxyForUrlEx to preserve DIRECT failover and WinHttpResetAutoProxy on forced refresh ([f0eaaff](https://github.com/shangrila-labs/pacgate/commit/f0eaaffb50ef824861358c15bb3ebf6aeb6f94d6))


### Performance Improvements

* **http:** scan only newly received bytes for header terminator in read_head ([2e6f0c7](https://github.com/shangrila-labs/pacgate/commit/2e6f0c7c59268c79995494d9b2f48fcd557548fd))
