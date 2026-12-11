use crate::error::{AppError, AppResult};
use std::process::Command;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

/// Membuka URL di browser default Windows secara aman.
pub fn open_external_browser(url: &str) -> AppResult<()> {
    let parsed = Url::parse(url)
        .map_err(|e| AppError::AuthFailed(format!("URL SSO browser eksternal tidak valid: {e}")))?;

    if parsed.scheme() != "https" && parsed.scheme() != "http" {
        return Err(AppError::Validation(
            "Hanya URL http/https yang diizinkan untuk browser eksternal.".into(),
        ));
    }

    #[cfg(windows)]
    {
        Command::new("cmd")
            .args(["/C", "start", "", parsed.as_str()])
            .spawn()
            .map_err(|e| AppError::AuthFailed(format!("Gagal membuka browser eksternal: {e}")))?;
        Ok(())
    }

    #[cfg(not(windows))]
    {
        Err(AppError::AuthFailed(
            "External browser launcher hanya didukung pada Windows.".into(),
        ))
    }
}

/// Menjalankan local callback listener sementara di `127.0.0.1` untuk menangkap token SSO
/// (Fortinet SAML selalu mengarahkan ke `127.0.0.1:8020/?id=...`).
pub async fn wait_for_local_callback(
    preferred_port: u16,
    timeout_secs: u64,
) -> AppResult<(u16, String)> {
    let listener = match TcpListener::bind(("127.0.0.1", preferred_port)).await {
        Ok(l) => l,
        Err(_) => TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| AppError::AuthFailed(format!("Gagal membuka local callback listener: {e}")))?,
    };
    let port = listener
        .local_addr()
        .map_err(|e| AppError::Internal(format!("Gagal membaca port callback: {e}")))?
        .port();

    let token = tokio::time::timeout(Duration::from_secs(timeout_secs), async {
        loop {
            let (mut stream, _) = listener
                .accept()
                .await
                .map_err(|e| AppError::AuthFailed(format!("Koneksi callback gagal: {e}")))?;

            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);

            if let Some(first_line) = req.lines().next() {
                if let Some(path) = first_line.split_whitespace().nth(1) {
                    if let Ok(parsed) = Url::parse(&format!("http://127.0.0.1:{port}{path}")) {
                        if let Some((_, val)) = parsed.query_pairs().find(|(k, _)| {
                            k == "id" || k == "prelogin-cookie" || k == "token"
                        }) {
                            let body = "<html><body style='font-family:Segoe UI,sans-serif;background:#0C0E12;color:#F4F6F9;padding:32px'><h2>Autentikasi Diterima</h2><p>Token SSO telah diterima oleh HibuaGate. Anda dapat menutup tab ini.</p></body></html>";
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                            return Ok::<String, AppError>(val.into_owned());
                        }
                    }
                }
            }
        }
    })
    .await
    .map_err(|_| AppError::AuthFailed("Waktu tunggu callback browser eksternal habis.".into()))??;

    Ok((port, token))
}
