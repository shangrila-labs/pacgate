// SPDX-License-Identifier: Apache-2.0

//! Strict Windows path validation and Task Scheduler 1.2 XML generation for the
//! per-user headless `pacgate` logon task (`conhost.exe --headless`).

use crate::error::SetupError;
use crate::policy::{DEFAULT_LISTEN_PORT, UserAgentMode};

const MAX_WINDOWS_PATH_CHARS: usize = 512;

/// Validates a local Windows install directory path (`C:\...`).
///
/// Rejects UNC paths (`\\server\share`), relative paths, parent-directory traversal (`..`),
/// double quotes, and control characters (`[WEB R7, R8]`, `[CLOIS R1]`).
pub fn validate_windows_install_dir(dir: &str) -> Result<(), SetupError> {
    let trimmed = dir.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_WINDOWS_PATH_CHARS {
        return Err(SetupError::InvalidInstallDir(
            "path is empty or exceeds 512 characters".to_owned(),
        ));
    }
    if trimmed.starts_with(r"\\") || trimmed.starts_with("//") {
        return Err(SetupError::InvalidInstallDir(
            "UNC network paths are forbidden; use a local drive path".to_owned(),
        ));
    }
    if !has_windows_drive_prefix(trimmed) {
        return Err(SetupError::InvalidInstallDir(format!(
            "expected absolute local Windows drive path (e.g. C:\\...), got '{trimmed}'"
        )));
    }
    if trimmed.bytes().any(|b| {
        b < 0x20 || b == 0x7f || matches!(b, b'"' | b'<' | b'>' | b'|' | b'*' | b'?' | b';')
    }) {
        return Err(SetupError::InvalidInstallDir(
            "path contains forbidden control, wildcard, or PATH-delimiter characters".to_owned(),
        ));
    }
    // Reject colons after the drive prefix (`C:`) to block NTFS Alternate Data Streams.
    if trimmed.get(2..).is_some_and(|rest| rest.contains(':')) {
        return Err(SetupError::InvalidInstallDir(
            "path contains forbidden ':' after drive prefix".to_owned(),
        ));
    }
    if trimmed
        .split(['\\', '/'])
        .any(|component| component == "..")
    {
        return Err(SetupError::InvalidInstallDir(
            "path must not contain '..' traversal segments".to_owned(),
        ));
    }
    Ok(())
}

/// Validates a local Windows executable path (`C:\...\pacgate.exe`).
pub fn validate_windows_exe_path(path: &str) -> Result<(), SetupError> {
    validate_windows_install_dir(path)
        .map_err(|e| SetupError::InvalidExecutablePath(e.to_string()))?;
    let trimmed = path.trim();
    if trimmed.ends_with(['\\', '/']) {
        return Err(SetupError::InvalidExecutablePath(
            "executable path must refer to a file, not a directory".to_owned(),
        ));
    }
    Ok(())
}

/// Renders a Windows Task Scheduler 1.2 XML definition that runs `pacgate.exe` headlessly
/// in the interactive user logon session (`RunLevel = LeastPrivilege`, zero admin rights).
///
/// Uses `%SystemRoot%\System32\conhost.exe` to prevent `PATH` search-order hijacking
/// (`[CLOIS R1]`) while supporting non-`C:` Windows installations, and XML-escapes all
/// interpolated fields (`[WEB R7]`).
pub fn render_scheduled_task_xml(
    user_id: &str,
    exe_path: &str,
    port: u16,
    user_agent_mode: UserAgentMode,
) -> Result<String, SetupError> {
    if port == 0 {
        return Err(SetupError::InvalidPort(port));
    }
    let user_trimmed = user_id.trim();
    if user_trimmed.is_empty() || user_trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(SetupError::TaskSchedulerFailure(
            "invalid Windows user identifier for scheduled task".to_owned(),
        ));
    }
    validate_windows_exe_path(exe_path)?;

    let user_xml = xml_escape(user_trimmed);
    let exe_trimmed = exe_path.trim();
    let mut args_plain = format!("--headless \"{exe_trimmed}\"");
    if port != DEFAULT_LISTEN_PORT {
        args_plain.push_str(&format!(" --port {port}"));
    }
    if user_agent_mode == UserAgentMode::Curl {
        args_plain.push_str(" --user-agent curl");
    }
    let args_xml = xml_escape(&args_plain);

    Ok(format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>pacgate local Windows PAC + Kerberos SSPI forward proxy</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{user_xml}</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{user_xml}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>3</Count>
    </RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>%SystemRoot%\System32\conhost.exe</Command>
      <Arguments>{args_xml}</Arguments>
    </Exec>
  </Actions>
</Task>
"#
    ))
}

/// Encodes Task Scheduler XML as UTF-16LE with BOM (`0xFF 0xFE`), the native encoding required by
/// `schtasks.exe /Create /XML` on Windows (avoiding UTF-8 rejection and ANSI codepage loss on
/// accented user profiles).
#[must_use]
pub fn encode_task_xml_utf16le(xml: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(2 + xml.len().saturating_mul(2));
    bytes.extend_from_slice(&[0xFF, 0xFE]);
    for unit in xml.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

fn has_windows_drive_prefix(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(1) == Some(&b':')
        && matches!(bytes.get(2), Some(b'\\') | Some(b'/'))
}

fn xml_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{
        encode_task_xml_utf16le, render_scheduled_task_xml, validate_windows_exe_path,
        validate_windows_install_dir,
    };
    use crate::policy::UserAgentMode;

    #[test]
    fn validates_local_windows_paths_and_rejects_unc_traversal_and_quotes() {
        assert!(
            validate_windows_install_dir(r"C:\Users\dev\AppData\Local\Programs\pacgate").is_ok()
        );
        assert!(validate_windows_exe_path(r"C:\Users\dev\Applications\pacgate.exe").is_ok());

        // UNC share, relative, traversal, quotes, control chars, NTFS ADS colon, trailing slash
        assert!(validate_windows_install_dir(r"\\attacker\share\pacgate").is_err());
        assert!(validate_windows_install_dir(r"relative\dir").is_err());
        assert!(validate_windows_install_dir(r"C:\Users\dev\..\evil").is_err());
        assert!(validate_windows_install_dir("C:\\Users\\dev\"calc").is_err());
        assert!(validate_windows_install_dir("C:\\Users\\dev\nnext").is_err());
        assert!(validate_windows_install_dir(r"C:\Tools\pacgate;stable").is_err());
        assert!(validate_windows_exe_path(r"C:\Users\dev\pacgate.exe:stream").is_err());
        assert!(validate_windows_exe_path(r"C:\Users\dev\Applications\").is_err());
    }

    #[test]
    fn renders_escaped_least_privilege_task_xml_with_optional_port_and_user_agent() {
        let xml_default = render_scheduled_task_xml(
            r"CORP\alice&bob",
            r"C:\Users\alice&bob\AppData\Local\Programs\pacgate\pacgate.exe",
            3128,
            UserAgentMode::Forward,
        )
        .expect("default task xml");
        assert!(xml_default.starts_with(r#"<?xml version="1.0" encoding="UTF-16"?>"#));
        assert!(xml_default.contains("<UserId>CORP\\alice&amp;bob</UserId>"));
        assert!(xml_default.contains("<RunLevel>LeastPrivilege</RunLevel>"));
        assert!(xml_default.contains("<LogonType>InteractiveToken</LogonType>"));
        assert!(xml_default.contains(r"<Command>%SystemRoot%\System32\conhost.exe</Command>"));
        assert!(xml_default.contains(
            "<Arguments>--headless &quot;C:\\Users\\alice&amp;bob\\AppData\\Local\\Programs\\pacgate\\pacgate.exe&quot;</Arguments>"
        ));
        assert!(!xml_default.contains("--port"));
        assert!(!xml_default.contains("--user-agent"));

        let xml_custom = render_scheduled_task_xml(
            r"CORP\alice",
            r"C:\Users\alice\Applications\pacgate.exe",
            8118,
            UserAgentMode::Curl,
        )
        .expect("custom port and curl user-agent xml");
        assert!(xml_custom.contains("--port 8118 --user-agent curl</Arguments>"));

        let xml_curl_default_port = render_scheduled_task_xml(
            r"CORP\alice",
            r"C:\Users\alice\Applications\pacgate.exe",
            3128,
            UserAgentMode::Curl,
        )
        .expect("default port and curl user-agent xml");
        assert!(xml_curl_default_port.contains(
            "<Arguments>--headless &quot;C:\\Users\\alice\\Applications\\pacgate.exe&quot; --user-agent curl</Arguments>"
        ));

        assert!(
            render_scheduled_task_xml(r"CORP\alice", r"C:\pacgate.exe", 0, UserAgentMode::Forward)
                .is_err()
        );
    }

    #[test]
    fn encodes_task_xml_as_utf16le_with_bom_preserving_non_ascii_paths() {
        let xml = render_scheduled_task_xml(
            r"CORP\Élodie",
            r"C:\Users\Élodie\AppData\Local\Programs\pacgate\pacgate.exe",
            3128,
            UserAgentMode::Forward,
        )
        .expect("accented task xml");
        let encoded = encode_task_xml_utf16le(&xml);
        assert!(encoded.starts_with(&[0xFF, 0xFE]));
        let body = encoded.get(2..).expect("bom prefix");
        assert_eq!(body.len() % 2, 0);
        let units: Vec<u16> = body
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        let decoded = String::from_utf16(&units).expect("valid utf-16le");
        assert_eq!(decoded, xml);
    }
}
