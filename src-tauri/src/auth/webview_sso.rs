use crate::error::{AppError, AppResult};
use crate::profiles::ProtocolKind;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tauri::webview::PageLoadEvent;
use tauri::{AppHandle, Manager, WebviewUrl, WebviewWindowBuilder, WindowEvent};
use tokio::sync::oneshot;
use url::Url;

pub const SSO_WINDOW_LABEL: &str = "sso-auth";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InterceptedSsoToken {
    FortinetAuthId(String),
    FortinetSvpnCookie(String),
    GlobalProtectPrelogin {
        cookie: String,
        username: Option<String>,
    },
}

fn build_gp_hook_script() -> &'static str {
    r#"(function() {
  var sent = false;
  function emitCookie(cookie) {
    if (sent || !cookie) return;
    sent = true;
    window.location.replace('globalprotectcallback:' + encodeURIComponent(cookie.trim()));
  }
  function scanGp() {
    if (sent) return;
    var html = document.documentElement ? document.documentElement.innerHTML : '';
    var m1 = html.match(/<prelogin-cookie>\s*([^<\s]+)\s*<\/prelogin-cookie>/i);
    if (m1 && m1[1]) {
      emitCookie(m1[1]);
      return;
    }
    var m2 = html.match(/globalprotectcallback:([A-Za-z0-9._~+/=-]+)/i);
    if (m2 && m2[1]) {
      emitCookie(m2[1]);
      return;
    }
  }
  document.addEventListener('DOMContentLoaded', scanGp);
  window.addEventListener('load', scanGp);
  setInterval(scanGp, 350);
})();"#
}

fn build_fortinet_hook_script(gateway_host: &str) -> String {
    let escaped_host = gateway_host.replace('\\', "\\\\").replace('\'', "\\'");
    format!(
        r#"(function() {{
  var gwHost = '{escaped_host}'.toLowerCase();
  var sent = false;
  function emitId(id) {{
    if (sent || !id) return;
    sent = true;
    window.location.replace('hibuagate-callback://fortinet?id=' + encodeURIComponent(id));
  }}
  function checkUrl(raw) {{
    if (!raw || sent) return false;
    try {{
      var u = new URL(String(raw), window.location.href);
      var h = (u.hostname || '').toLowerCase();
      if (h === '127.0.0.1' || h === 'localhost' || h === gwHost || u.protocol === 'forticlient:') {{
        var id = u.searchParams.get('id');
        if (id && id.trim()) {{
          emitId(id.trim());
          return true;
        }}
      }}
    }} catch (_) {{}}
    return false;
  }}

  var origFetch = window.fetch;
  if (typeof origFetch === 'function') {{
    window.fetch = function(input) {{
      var url = typeof input === 'string' ? input : (input && input.url ? input.url : '');
      checkUrl(url);
      return origFetch.apply(this, arguments);
    }};
  }}

  var origOpen = XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open = function(method, url) {{
    checkUrl(url);
    return origOpen.apply(this, arguments);
  }};

  function scanPage() {{
    if (sent) return;
    var curHost = (window.location.hostname || '').toLowerCase();
    if (curHost !== gwHost && curHost !== '127.0.0.1' && curHost !== 'localhost') return;
    if (checkUrl(window.location.href)) return;

    var nodes = document.querySelectorAll('a[href], iframe[src], img[src], form[action]');
    for (var i = 0; i < nodes.length; i++) {{
      var attr = nodes[i].getAttribute('href') || nodes[i].getAttribute('src') || nodes[i].getAttribute('action');
      if (checkUrl(attr)) return;
    }}

    var html = document.documentElement ? document.documentElement.innerHTML : '';
    var patterns = [
      /https?:\/\/(?:127\.0\.0\.1|localhost)(?::\d+)?\/?\?[^"'\s<>]*\bid=([A-Za-z0-9._~-]+)/i,
      /\/remote\/saml\/login_id\?id=([A-Za-z0-9._~-]+)/i
    ];
    for (var p = 0; p < patterns.length; p++) {{
      var m = html.match(patterns[p]);
      if (m && m[1]) {{
        emitId(m[1]);
        return;
      }}
    }}
  }}

  document.addEventListener('DOMContentLoaded', scanPage);
  window.addEventListener('load', scanPage);
  setInterval(scanPage, 400);
}})();"#
    )
}

/// Mengekstrak token callback dari URL navigasi WebView2 tanpa Chrome Extension.
pub fn extract_intercepted_token(
    url: &Url,
    protocol: ProtocolKind,
    gateway_host: &str,
) -> Option<InterceptedSsoToken> {
    match protocol {
        ProtocolKind::GlobalProtect => {
            if url.scheme().eq_ignore_ascii_case("globalprotectcallback") {
                let raw = url.as_str();
                let payload = raw
                    .strip_prefix("globalprotectcallback:")
                    .or_else(|| raw.strip_prefix("GLOBALPROTECTCALLBACK:"))
                    .unwrap_or("")
                    .trim_start_matches('/')
                    .trim();
                if !payload.is_empty() {
                    return Some(InterceptedSsoToken::GlobalProtectPrelogin {
                        cookie: payload.to_string(),
                        username: None,
                    });
                }
            }

            if let Some((_, val)) = url
                .query_pairs()
                .find(|(k, _)| k.eq_ignore_ascii_case("prelogin-cookie"))
            {
                if !val.trim().is_empty() {
                    return Some(InterceptedSsoToken::GlobalProtectPrelogin {
                        cookie: val.into_owned(),
                        username: None,
                    });
                }
            }
            None
        }
        ProtocolKind::Fortinet => {
            if url.scheme().eq_ignore_ascii_case("hibuagate-callback") {
                if let Some((_, id)) = url.query_pairs().find(|(k, _)| k == "id") {
                    if !id.trim().is_empty() {
                        return Some(InterceptedSsoToken::FortinetAuthId(id.into_owned()));
                    }
                }
            }

            let host_matches = url
                .host_str()
                .map(|h| {
                    h.eq_ignore_ascii_case(gateway_host)
                        || h == "127.0.0.1"
                        || h.eq_ignore_ascii_case("localhost")
                })
                .unwrap_or(false);

            if host_matches || url.scheme().eq_ignore_ascii_case("forticlient") {
                if let Some((_, id)) = url.query_pairs().find(|(k, _)| k == "id") {
                    if !id.trim().is_empty() {
                        return Some(InterceptedSsoToken::FortinetAuthId(id.into_owned()));
                    }
                }
            }
            None
        }
    }
}

fn send_token_once(
    tx_slot: &Arc<Mutex<Option<oneshot::Sender<AppResult<InterceptedSsoToken>>>>>,
    token: InterceptedSsoToken,
) {
    if let Ok(mut guard) = tx_slot.lock() {
        if let Some(sender) = guard.take() {
            let _ = sender.send(Ok(token));
        }
    }
}

/// Membuka jendela WebView2 terintegrasi dan mencegat callback SSO secara langsung di Rust.
pub async fn run_in_app_webview_sso(
    app: &AppHandle,
    sso_url: &str,
    protocol: ProtocolKind,
    gateway_host: &str,
    _gateway_port: u16,
) -> AppResult<InterceptedSsoToken> {
    let parsed_url = Url::parse(sso_url)
        .map_err(|e| AppError::AuthFailed(format!("URL SSO tidak valid: {e}")))?;

    if let Some(existing) = app.get_webview_window(SSO_WINDOW_LABEL) {
        let _ = existing.close();
    }

    let (tx, rx) = oneshot::channel::<AppResult<InterceptedSsoToken>>();
    let tx_shared = Arc::new(Mutex::new(Some(tx)));
    let tx_nav = Arc::clone(&tx_shared);
    let tx_load = Arc::clone(&tx_shared);
    let tx_close = Arc::clone(&tx_shared);

    let gw_host_nav = gateway_host.to_string();
    let gw_host_load = gateway_host.to_string();

    // Untuk GlobalProtect, mulai tersembunyi selama 3.5 detik pertama: bila sesi Keycloak masih
    // aktif, redirect ACS selesai di latar belakang tanpa memunculkan jendela. Jika butuh input
    // user, jendela otomatis ditampilkan dan difokuskan.
    let start_hidden = protocol == ProtocolKind::GlobalProtect;

    let mut builder =
        WebviewWindowBuilder::new(app, SSO_WINDOW_LABEL, WebviewUrl::External(parsed_url))
            .title("HibuaGate — Autentikasi SSO")
            .inner_size(520.0, 680.0)
            .center()
            .resizable(true)
            .visible(!start_hidden)
            .focused(!start_hidden);

    if protocol == ProtocolKind::Fortinet {
        builder = builder.initialization_script(build_fortinet_hook_script(gateway_host));
    } else {
        builder = builder.initialization_script(build_gp_hook_script());
    }

    let window = builder
        .on_navigation(move |nav_url| {
            if let Some(token) = extract_intercepted_token(nav_url, protocol, &gw_host_nav) {
                send_token_once(&tx_nav, token);
                return false;
            }
            true
        })
        .on_page_load(move |_webview_win, payload| {
            if payload.event() != PageLoadEvent::Finished {
                return;
            }
            if let Some(token) = extract_intercepted_token(payload.url(), protocol, &gw_host_load) {
                send_token_once(&tx_load, token);
            }
        })
        .build()
        .map_err(|e| AppError::AuthFailed(format!("Gagal membuka jendela WebView2 SSO: {e}")))?;

    #[cfg(windows)]
    unsafe {
        // Izinkan proses sistem (mis. Windows Security / Passkey / WebAuthn) mengambil foreground
        // meskipun HibuaGate berjalan dengan hak Administrator.
        use windows::Win32::UI::WindowsAndMessaging::{AllowSetForegroundWindow, ASFW_ANY};
        let _ = AllowSetForegroundWindow(ASFW_ANY);
    }

    window.on_window_event(move |event| {
        if matches!(event, WindowEvent::Destroyed) {
            if let Ok(mut guard) = tx_close.lock() {
                if let Some(sender) = guard.take() {
                    let _ = sender.send(Err(AppError::AuthFailed(
                        "Jendela login SSO ditutup sebelum autentikasi selesai.".into(),
                    )));
                }
            }
        }
    });

    #[cfg(windows)]
    if protocol == ProtocolKind::GlobalProtect {
        let tx_hdr = Arc::clone(&tx_shared);
        let gw_host_hdr = gateway_host.to_ascii_lowercase();
        let _ = window.with_webview(move |platform_webview| {
            use webview2_com::Microsoft::Web::WebView2::Win32::{
                ICoreWebView2WebResourceResponseReceivedEventArgs, ICoreWebView2_2,
            };
            use webview2_com::{take_pwstr, WebResourceResponseReceivedEventHandler};
            use windows_core::{w, Interface, PWSTR};

            unsafe {
                let Ok(core) = platform_webview.controller().CoreWebView2() else {
                    return;
                };
                let Ok(core2) = core.cast::<ICoreWebView2_2>() else {
                    return;
                };
                let handler = WebResourceResponseReceivedEventHandler::create(Box::new(
                    move |_sender, args: Option<ICoreWebView2WebResourceResponseReceivedEventArgs>| {
                        let Some(args) = args else {
                            return Ok(());
                        };
                        let Ok(req) = args.Request() else {
                            return Ok(());
                        };
                        let mut uri_raw = PWSTR::null();
                        if req.Uri(&mut uri_raw).is_err() {
                            return Ok(());
                        }
                        let uri_str = take_pwstr(uri_raw);
                        if !uri_str.to_ascii_lowercase().contains(&gw_host_hdr) {
                            return Ok(());
                        }
                        let Ok(resp) = args.Response() else {
                            return Ok(());
                        };
                        let Ok(headers) = resp.Headers() else {
                            return Ok(());
                        };
                        let mut val_raw = PWSTR::null();
                        if headers.GetHeader(w!("prelogin-cookie"), &mut val_raw).is_ok() {
                            let val = take_pwstr(val_raw).trim().to_string();
                            if !val.is_empty() && val != "null" {
                                let mut user_raw = PWSTR::null();
                                let username = if headers
                                    .GetHeader(w!("saml-username"), &mut user_raw)
                                    .is_ok()
                                {
                                    let u = take_pwstr(user_raw).trim().to_string();
                                    if u.is_empty() { None } else { Some(u) }
                                } else {
                                    None
                                };
                                send_token_once(
                                    &tx_hdr,
                                    InterceptedSsoToken::GlobalProtectPrelogin {
                                        cookie: val,
                                        username,
                                    },
                                );
                            }
                        }
                        Ok(())
                    },
                ));
                let mut token = 0i64;
                let _ = core2.add_WebResourceResponseReceived(&handler, &mut token);
            }
        });
    }

    // Dialog Passkey (Windows Security) dibuat proses lain dan sering muncul di belakang jendela SSO.
    // Selama login berlangsung, angkat dialog tersebut menjadi topmost.
    let stop_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    #[cfg(windows)]
    {
        let stop = Arc::clone(&stop_flag);
        std::thread::spawn(move || {
            use windows::core::w;
            use windows::Win32::UI::WindowsAndMessaging::{
                FindWindowW, SetForegroundWindow, SetWindowPos, HWND_TOPMOST, SWP_NOMOVE,
                SWP_NOSIZE,
            };
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                unsafe {
                    if let Ok(hwnd) = FindWindowW(None, w!("Windows Security")) {
                        if !hwnd.is_invalid() {
                            let _ = SetWindowPos(hwnd, Some(HWND_TOPMOST), 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
                            let _ = SetForegroundWindow(hwnd);
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(300));
            }
        });
    }

    if start_hidden {
        let app_reveal = app.clone();
        let stop_reveal = Arc::clone(&stop_flag);
        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(Duration::from_millis(3500)).await;
            if stop_reveal.load(std::sync::atomic::Ordering::Relaxed) {
                return;
            }
            if let Some(win) = app_reveal.get_webview_window(SSO_WINDOW_LABEL) {
                let _ = win.show();
                let _ = win.set_focus();
            }
        });
    }

    let outcome = match tokio::time::timeout(Duration::from_secs(300), rx).await {
        Ok(Ok(result)) => result,
        Ok(Err(_)) => Err(AppError::AuthFailed(
            "Saluran autentikasi WebView2 SSO terputus.".into(),
        )),
        Err(_) => Err(AppError::AuthFailed(
            "Waktu login WebView2 SSO habis (5 menit).".into(),
        )),
    };

    stop_flag.store(true, std::sync::atomic::Ordering::Relaxed);

    // Tutup jendela SSO di luar callback WebView2 agar tidak terjadi deadlock UI thread.
    if let Some(win) = app.get_webview_window(SSO_WINDOW_LABEL) {
        let _ = win.close();
    }

    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intercepts_globalprotect_custom_scheme_callback() {
        let url = Url::parse("globalprotectcallback:CAS-token-987654").unwrap();
        let token =
            extract_intercepted_token(&url, ProtocolKind::GlobalProtect, "vpn-gw01.bps.go.id");
        assert_eq!(
            token,
            Some(InterceptedSsoToken::GlobalProtectPrelogin {
                cookie: "CAS-token-987654".into(),
                username: None,
            })
        );
    }

    #[test]
    fn intercepts_fortinet_auth_id_from_gateway_localhost_and_internal_callback() {
        let valid =
            Url::parse("https://akses.bps.go.id/remote/saml/login_id?id=forti-id-abc").unwrap();
        assert_eq!(
            extract_intercepted_token(&valid, ProtocolKind::Fortinet, "akses.bps.go.id"),
            Some(InterceptedSsoToken::FortinetAuthId("forti-id-abc".into()))
        );

        let loopback = Url::parse("http://127.0.0.1:8020/?id=forti-local-999").unwrap();
        assert_eq!(
            extract_intercepted_token(&loopback, ProtocolKind::Fortinet, "akses.bps.go.id"),
            Some(InterceptedSsoToken::FortinetAuthId("forti-local-999".into()))
        );

        let internal_cb =
            Url::parse("hibuagate-callback://fortinet?id=forti-hook-123").unwrap();
        assert_eq!(
            extract_intercepted_token(&internal_cb, ProtocolKind::Fortinet, "akses.bps.go.id"),
            Some(InterceptedSsoToken::FortinetAuthId("forti-hook-123".into()))
        );

        let unrelated = Url::parse("https://sso.bps.go.id/auth?id=ignored").unwrap();
        assert_eq!(
            extract_intercepted_token(&unrelated, ProtocolKind::Fortinet, "akses.bps.go.id"),
            None
        );
    }
}
