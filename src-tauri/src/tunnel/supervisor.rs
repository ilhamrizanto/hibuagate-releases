use crate::error::{AppError, AppResult};
use crate::protocols::TunnelAuthTicket;
use regex::Regex;
use serde::Serialize;
use std::path::Path;
use std::process::Stdio;
use std::sync::LazyLock;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::mpsc;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

static TUNNEL_IP_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:connected|configured)\s+as\s+([0-9]{1,3}(?:\.[0-9]{1,3}){3})")
        .expect("valid tunnel ip regex")
});

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HipStatus {
    NotApplicable,
    Pending,
    Accepted,
    Rejected,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunnelLineEvent {
    IpAssigned(String),
    HipAccepted,
    HipRejected,
    CookieRejected,
    Disconnected,
}

pub fn find_openconnect_binary() -> Option<String> {
    let mut candidates: Vec<String> = Vec::new();

    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(
                dir.join("resources")
                    .join("openconnect")
                    .join("openconnect.exe")
                    .to_string_lossy()
                    .into_owned(),
            );
            candidates.push(
                dir.join("openconnect")
                    .join("openconnect.exe")
                    .to_string_lossy()
                    .into_owned(),
            );
        }
    }

    candidates.push(r"C:\Program Files\OpenConnect-GUI\openconnect.exe".to_string());
    candidates.push(r"C:\Program Files (x86)\OpenConnect-GUI\openconnect.exe".to_string());
    candidates.push("openconnect.exe".to_string());

    for candidate in candidates {
        let is_bare = candidate == "openconnect.exe";
        if !is_bare && !Path::new(&candidate).exists() {
            continue;
        }
        let mut probe = std::process::Command::new(&candidate);
        probe.arg("--version");
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            probe.creation_flags(CREATE_NO_WINDOW);
        }
        if probe.output().is_ok() {
            return Some(candidate);
        }
    }
    None
}

pub fn parse_openconnect_line(line: &str) -> Option<TunnelLineEvent> {
    if let Some(caps) = TUNNEL_IP_RE.captures(line) {
        return Some(TunnelLineEvent::IpAssigned(caps[1].to_string()));
    }

    let lower = line.to_ascii_lowercase();
    if lower.contains("hip report submitted")
        || lower.contains("hip check passed")
        || lower.contains("hip-report") && lower.contains("accepted")
    {
        return Some(TunnelLineEvent::HipAccepted);
    }
    if lower.contains("hip check failed") || lower.contains("hip report rejected") {
        return Some(TunnelLineEvent::HipRejected);
    }
    if lower.contains("cookie was rejected")
        || lower.contains("failed to obtain webvpn cookie")
        || lower.contains("401 unauthorized")
    {
        return Some(TunnelLineEvent::CookieRejected);
    }
    if lower.contains("session terminated") || lower.contains("dead peer detected") {
        return Some(TunnelLineEvent::Disconnected);
    }

    None
}

pub struct RunningTunnel {
    child: Child,
}

impl RunningTunnel {
    pub async fn stop(&mut self) -> AppResult<()> {
        let _ = self.child.kill().await;
        let _ = self.child.wait().await;
        Ok(())
    }
}

/// Menjalankan `openconnect.exe` dengan pengiriman cookie eksklusif lewat `stdin`
/// (zero-leak di argumen CLI / Process Explorer).
pub async fn spawn_openconnect(
    binary_path: &str,
    ticket: &TunnelAuthTicket,
) -> AppResult<(RunningTunnel, mpsc::UnboundedReceiver<String>)> {
    let mut cmd = Command::new(binary_path);
    if let Some(bin_dir) = Path::new(binary_path).parent().filter(|p| !p.as_os_str().is_empty()) {
        cmd.current_dir(bin_dir);
        let bundled_script = bin_dir.join("vpnc-script-win.js");
        if bundled_script.exists() {
            cmd.arg(format!("--script={}", bundled_script.to_string_lossy()));
        }
    }
    cmd.args(&ticket.extra_args)
        .arg(&ticket.gateway_endpoint)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    #[cfg(windows)]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| AppError::Tunnel(format!("Gagal menjalankan openconnect.exe: {e}")))?;

    if let Some(mut stdin) = child.stdin.take() {
        let payload = format!("{}\n", ticket.stdin_cookie);
        stdin
            .write_all(payload.as_bytes())
            .await
            .map_err(|e| AppError::Tunnel(format!("Gagal mengirim cookie via stdin: {e}")))?;
        let _ = stdin.shutdown().await;
    }

    let (tx, rx) = mpsc::unbounded_channel::<String>();

    if let Some(stdout) = child.stdout.take() {
        let tx_out = tx.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if tx_out.send(line).is_err() {
                    break;
                }
            }
        });
    }

    if let Some(stderr) = child.stderr.take() {
        let tx_err = tx;
        tokio::spawn(async move {
            let mut lines = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if tx_err.send(line).is_err() {
                    break;
                }
            }
        });
    }

    Ok((RunningTunnel { child }, rx))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_openconnect_ip_hip_and_rejection_lines() {
        assert_eq!(
            parse_openconnect_line("Connected as 10.20.30.45, using SSL, with DTLS in progress"),
            Some(TunnelLineEvent::IpAssigned("10.20.30.45".into()))
        );
        assert_eq!(
            parse_openconnect_line("ESP tunnel connected; Configured as 10.88.1.9"),
            Some(TunnelLineEvent::IpAssigned("10.88.1.9".into()))
        );
        assert_eq!(
            parse_openconnect_line("HIP report submitted successfully"),
            Some(TunnelLineEvent::HipAccepted)
        );
        assert_eq!(
            parse_openconnect_line("Gateway returned: Cookie was rejected by server"),
            Some(TunnelLineEvent::CookieRejected)
        );
    }
}
