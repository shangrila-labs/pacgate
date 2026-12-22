# Changelog

## [0.3.1](https://github.com/shangrila-labs/pacgate/compare/pacgate-v0.3.0...pacgate-v0.3.1) (2026-12-22)


### Bug Fixes

* fix REG QUERY quoting in cmd wrappers and read manifest defaults in --diagnose ([31a902a](https://github.com/shangrila-labs/pacgate/commit/31a902ae493415357cd4d71498bd7433c9fdae00))
* fix REG QUERY quoting in cmd wrappers and read manifest defaults in --diagnose ([5f0ea26](https://github.com/shangrila-labs/pacgate/commit/5f0ea268fb4224546268186b6b2aecf03227e116))


### Miscellaneous Chores

* **deps:** bump googleapis/release-please-action from 5.0.0 to 5.0.3 in the minor-and-patch group ([92a1480](https://github.com/shangrila-labs/pacgate/commit/92a1480da4bcdaf82dcb9bbdef9480a078bead9e))

## [0.3.0](https://github.com/shangrila-labs/pacgate/compare/pacgate-v0.2.2...pacgate-v0.3.0) (2026-12-22)


### Features

* add --user-agent &lt;forward|curl&gt; setup and runtime option ([e985a32](https://github.com/shangrila-labs/pacgate/commit/e985a32955f4cb7931e37b8359b61073642d86dd))
* add --user-agent &lt;forward|curl&gt; setup and runtime option ([d9695ff](https://github.com/shangrila-labs/pacgate/commit/d9695ff94bfc45a693092af4860ceb5f98180a15))
* add friendly EN/FR Guided Setup output with --verbose ([0fa35d6](https://github.com/shangrila-labs/pacgate/commit/0fa35d624a90ab4a0e9522e80d7030814f98bc47))
* add friendly EN/FR Guided Setup output with --verbose ([8e96979](https://github.com/shangrila-labs/pacgate/commit/8e96979869a86bdcb44224be6a8c5b92e74b746d)), closes [#26](https://github.com/shangrila-labs/pacgate/issues/26)


### Bug Fixes

* keep port-drift warnings and deferred WSL restart hints visible ([75524c8](https://github.com/shangrila-labs/pacgate/commit/75524c88d5e29176f8230a0491855ff49d194358))
* point off-VPN retry to --diagnose and distinguish WSL shutdown errors ([bfd7b05](https://github.com/shangrila-labs/pacgate/commit/bfd7b05067c356652bb99341f368e36963c076b1))

## [0.2.2](https://github.com/shangrila-labs/pacgate/compare/pacgate-v0.2.1...pacgate-v0.2.2) (2026-12-17)


### Bug Fixes

* **packaging:** bundle and verify Apache-2.0 NOTICE in Windows ZIP and MSI releases ([37f12db](https://github.com/shangrila-labs/pacgate/commit/37f12dba7cb6bf75fc90accebcae9dff5037007f))
* **packaging:** bundle and verify Apache-2.0 NOTICE in Windows ZIP and MSI releases ([21e653f](https://github.com/shangrila-labs/pacgate/commit/21e653fe0ed90df4bff7d6fa0a44dba1f8022e2e))


### Miscellaneous Chores

* **license:** add Apache-2.0 NOTICE file and bundle in ZIP and MSI ([fdff144](https://github.com/shangrila-labs/pacgate/commit/fdff1447b14ced3fc781f1fd4e097b8c9588262c))
* **license:** add Apache-2.0 NOTICE file and bundle in ZIP and MSI ([b1f8b62](https://github.com/shangrila-labs/pacgate/commit/b1f8b62233344aa1c6648c807bb94d8b487f2577))
* **release:** trigger patch releases on chore commits ([6b5dc60](https://github.com/shangrila-labs/pacgate/commit/6b5dc60bd18dc998badb21bc31c4c023bf4ae0a2))
* **release:** trigger patch releases on chore commits ([df1636a](https://github.com/shangrila-labs/pacgate/commit/df1636a9fb07954ebd2ca6a37882e00c29c4b6ee))

## [0.2.1](https://github.com/shangrila-labs/pacgate/compare/pacgate-v0.2.0...pacgate-v0.2.1) (2026-12-17)


### Bug Fixes

* **installer:** streamline ZIP install flow and generalize desktop app messaging ([19ccf5e](https://github.com/shangrila-labs/pacgate/commit/19ccf5e487c63193c000d6477204912e6e2982fa))
* **installer:** streamline ZIP install flow and generalize desktop app messaging ([2f6d710](https://github.com/shangrila-labs/pacgate/commit/2f6d710ff9b37610bc0aa0aca8c80fd51ab23742))
* **wsl:** write /etc/profile.d/99-pacgate.sh for interactive WSL2 login shells ([85206ec](https://github.com/shangrila-labs/pacgate/commit/85206ec4f4fb6d149d4670784c5a49d4a4a36c06))
* **wsl:** write /etc/profile.d/99-pacgate.sh for interactive WSL2 login shells ([3856592](https://github.com/shangrila-labs/pacgate/commit/3856592908bc14a0bfdca4d5e4d8889a2f231055))

## [0.2.0](https://github.com/shangrila-labs/pacgate/compare/pacgate-v0.1.1...pacgate-v0.2.0) (2026-12-16)


### Features

* **cli:** add pacgate install, uninstall, and status subcommands ([70ea186](https://github.com/shangrila-labs/pacgate/commit/70ea18649a739d01de5ecd2e5bdf9b0dad264037))
* **core:** add safe setup domain logic, config mergers, manifest, and task XML ([20f2306](https://github.com/shangrila-labs/pacgate/commit/20f2306654ee6c855149f42b4e428f508c3c9b2d))
* **packaging:** add Windows ZIP bundle, per-user WiX v5 MSI, CI msiexec checks, and docs ([675b0f0](https://github.com/shangrila-labs/pacgate/commit/675b0f0efd843eea3fe7f49d3eca4fb0e1518112))
* **packaging:** add Windows ZIP bundle, per-user WiX v5 MSI, live msiexec CI checks, and docs ([7ed033f](https://github.com/shangrila-labs/pacgate/commit/7ed033f1d2b470db8422993bafd9096160b480f8))
* **win32:** add HKCU environment, IPv6 probe, and WM_SETTINGCHANGE FFI ([53838ba](https://github.com/shangrila-labs/pacgate/commit/53838baa350eafeab4eb401e1e2cdd5f792bac3d))


### Bug Fixes

* **cli:** dispatch pacgate uninstall independently of HKLM runtime policy validation ([2095ee9](https://github.com/shangrila-labs/pacgate/commit/2095ee9c138560d40a2973c9e78dd7ff6b669c36))
* **installer:** retain pending WSL recovery state when rollback restore fails ([5a05774](https://github.com/shangrila-labs/pacgate/commit/5a0577473a90f4e787908a3422556643eb19149a))
* **installer:** roll back host state on failed MSI migrations ([50b8070](https://github.com/shangrila-labs/pacgate/commit/50b8070c955104e138f5e3647283c299c92c207f))
* **packaging:** guard MSI rollback/uninstall via AppSearch and fix CI exit code ([a915990](https://github.com/shangrila-labs/pacgate/commit/a91599037c8773f0e52cd2e6cfcbd656f28c7e6e))
* **setup:** accumulate pending PATH migration directories across chained retries ([0e5e8b8](https://github.com/shangrila-labs/pacgate/commit/0e5e8b8839c98742442153dd202a663b9b801c41))
* **setup:** checkpoint manifest before mutations, preserve env kinds, and migrate WSL ports ([83c43c6](https://github.com/shangrila-labs/pacgate/commit/83c43c6dc859ecf6b45978c5fc2e4929a9e746ea))
* **setup:** encode Task Scheduler XML as UTF-16LE with BOM for schtasks /XML ([f513bef](https://github.com/shangrila-labs/pacgate/commit/f513befb5569a3e1d320d911814d691651ef37c7))
* **setup:** guard port upgrades when managed WSL distros are unavailable ([2b42069](https://github.com/shangrila-labs/pacgate/commit/2b42069e850170ab103160f5a3046ab0ffee986d))
* **setup:** namespace scheduled task per user, reject occupied ports pre-mutation, and safeguard PATH migration ([048666f](https://github.com/shangrila-labs/pacgate/commit/048666fbfc58ca3a7a10983a39f132136a2aac4f))
* **setup:** preserve NO_PROXY REG_EXPAND_SZ during install and track all in-flight managed proxy ports ([0625910](https://github.com/shangrila-labs/pacgate/commit/06259101262ad34251a8ee3cb9159f12bb907003))
* **setup:** preserve WSL recovery metadata when unavailable and validate --in-place executable name ([eda3871](https://github.com/shangrila-labs/pacgate/commit/eda3871f90b3b99e64961401918674a3d7a8ff74))
* **setup:** reject shadowed APT proxies and internal named WSL distros ([07de9ff](https://github.com/shangrila-labs/pacgate/commit/07de9ff35fbbac1c3b10488c258b22e7f59c9960))
* **setup:** replace two-step Windows backup rename with single atomic fs::rename ([c7ddadb](https://github.com/shangrila-labs/pacgate/commit/c7ddadbdf76fe0a5d76f717cd4c609d196f2c40f))
* **setup:** retain dual-port env rollback state and preserve recovery manifest on WSL uninstall failure ([1e54533](https://github.com/shangrila-labs/pacgate/commit/1e54533d9a23a749e9dc85b5b32c0ad35acb1f54))
* **setup:** validate active managed WSL proxy assignments and reject semicolons in install dirs ([8e053c8](https://github.com/shangrila-labs/pacgate/commit/8e053c8a66aec33aeebe035a38f79afb8d6ee170))
* **win32,msi:** shut down cleanly on conhost exit and keep MSI upgrades transactional ([1ae2990](https://github.com/shangrila-labs/pacgate/commit/1ae29902ae0263dc238a0881f83543e79f764eab))
* **win32:** clear thread last-error before SendMessageTimeoutW and MoveFileExW ([003bb66](https://github.com/shangrila-labs/pacgate/commit/003bb660c1b976115b3a021be98d5d270a9eacb3))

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
