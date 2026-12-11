use crate::error::{AppError, AppResult};
use std::fs;
use std::path::Path;
use std::process::Command;

pub const TASK_NAME: &str = "HibuaGateAutoStart";

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Membuat definisi XML Windows Task Scheduler (`RunLevel=HighestAvailable`, trigger `AtLogon`, `--minimized`).
pub fn build_task_xml(exe_path: &Path, user_id: &str) -> String {
    let escaped_exe = xml_escape(&exe_path.to_string_lossy());
    let escaped_user = xml_escape(user_id);

    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Menjalankan HibuaGate saat login Windows dengan hak elevated di system tray.</Description>
    <Author>HibuaGate</Author>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{escaped_user}</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{escaped_user}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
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
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>"{escaped_exe}"</Command>
      <Arguments>--minimized</Arguments>
    </Exec>
  </Actions>
</Task>"#
    )
}

#[cfg(windows)]
fn schtasks_cmd() -> Command {
    use std::os::windows::process::CommandExt;
    let mut cmd = Command::new("schtasks.exe");
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

#[cfg(windows)]
pub fn is_autostart_enabled() -> bool {
    schtasks_cmd()
        .args(["/Query", "/TN", TASK_NAME])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[cfg(not(windows))]
pub fn is_autostart_enabled() -> bool {
    false
}

#[cfg(windows)]
pub fn set_autostart_enabled(enabled: bool, exe_path: &Path) -> AppResult<bool> {
    if !enabled {
        let output = schtasks_cmd()
            .args(["/Delete", "/TN", TASK_NAME, "/F"])
            .output()
            .map_err(|e| AppError::Internal(format!("Gagal menjalankan schtasks.exe: {e}")))?;
        if output.status.success() || !is_autostart_enabled() {
            return Ok(false);
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(AppError::Internal(format!(
            "Gagal menghapus jadwal Task Scheduler (mungkin butuh hak Administrator): {}",
            stderr.trim()
        )));
    }

    let domain = std::env::var("USERDOMAIN").unwrap_or_default();
    let user = std::env::var("USERNAME").unwrap_or_else(|_| "CurrentUser".to_string());
    let user_id = if domain.is_empty() {
        user
    } else {
        format!(r"{domain}\{user}")
    };

    let xml = build_task_xml(exe_path, &user_id);
    let tmp_xml = std::env::temp_dir().join("hibuagate-autostart-task.xml");
    // Tulis UTF-16 LE dengan BOM agar schtasks /Create /XML valid di seluruh locale Windows
    let mut utf16_bytes = vec![0xFFu8, 0xFEu8];
    for unit in xml.encode_utf16() {
        utf16_bytes.extend_from_slice(&unit.to_le_bytes());
    }
    fs::write(&tmp_xml, utf16_bytes)
        .map_err(|e| AppError::Storage(format!("Gagal menulis XML Task Scheduler: {e}")))?;

    let output = schtasks_cmd()
        .args(["/Create", "/TN", TASK_NAME, "/XML"])
        .arg(&tmp_xml)
        .arg("/F")
        .output()
        .map_err(|e| AppError::Internal(format!("Gagal menjalankan schtasks.exe: {e}")))?;
    let _ = fs::remove_file(&tmp_xml);

    if output.status.success() {
        return Ok(true);
    }

    let stderr = String::from_utf8_lossy(&output.stderr);
    Err(AppError::Internal(format!(
        "Gagal mendaftarkan Auto-Start Elevated (jalankan HibuaGate sebagai Administrator): {}",
        stderr.trim()
    )))
}

#[cfg(not(windows))]
pub fn set_autostart_enabled(_enabled: bool, _exe_path: &Path) -> AppResult<bool> {
    Err(AppError::Internal(
        "Windows Task Scheduler hanya tersedia di Windows.".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn builds_elevated_logon_task_xml_with_minimized_arg() {
        let xml = build_task_xml(&PathBuf::from(r"C:\Program Files\HibuaGate\hibuagate.exe"), r"PC\User");
        assert!(xml.contains("<RunLevel>HighestAvailable</RunLevel>"));
        assert!(xml.contains("<LogonTrigger>"));
        assert!(xml.contains("<Arguments>--minimized</Arguments>"));
        assert!(xml.contains(r"C:\Program Files\HibuaGate\hibuagate.exe"));
    }
}
