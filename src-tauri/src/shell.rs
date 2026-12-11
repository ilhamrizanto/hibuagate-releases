use crate::app_state::{AppState, ConnectionState};
use crate::bypass::manager::rollback_all_network_rules;
use crate::commands::emit_connection_snapshot;
use crate::error::AppResult;
use crate::tunnel::sanitizer::LogLevel;
use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tauri::menu::{MenuBuilder, MenuItemBuilder};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{
    AppHandle, Manager, Monitor, PhysicalPosition, PhysicalSize, State, WebviewUrl,
    WebviewWindow, WebviewWindowBuilder, Window, WindowEvent,
};

pub const POPOVER_LABEL: &str = "main";
pub const TRAY_ID: &str = "hibuagate-tray";

const POPOVER_WIDTH: f64 = 380.0;
const POPOVER_HEIGHT: f64 = 620.0;
const EDGE_MARGIN_PX: i32 = 12;
/// Klik ikon tray yang datang tepat setelah blur dianggap sebagai "tutup", bukan "buka lagi".
const REOPEN_DEBOUNCE_MS: u64 = 300;
/// Grace period setelah panel ditampilkan agar event blur awal dari Windows/WebView2 tidak langsung menutupnya.
const SHOW_BLUR_GRACE_MS: u64 = 350;

#[derive(Debug, Clone, Copy)]
pub struct TrayAnchor {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PixelRect {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Menghitung posisi popover di dalam area kerja monitor (di luar taskbar).
/// Tanpa anchor, panel menempel di pojok kanan bawah.
pub fn compute_popover_rect(
    work: PixelRect,
    desired_w: i32,
    desired_h: i32,
    anchor: Option<TrayAnchor>,
) -> PixelRect {
    let margin = EDGE_MARGIN_PX;
    let width = desired_w.min(work.width - 2 * margin).max(1);
    let height = desired_h.min(work.height - 2 * margin).max(1);

    let center_x = match anchor {
        Some(a) => a.x + a.width / 2.0,
        None => f64::from(work.x + work.width - margin - width / 2),
    };
    let min_x = work.x + margin;
    let max_x = (work.x + work.width - margin - width).max(min_x);
    let x = ((center_x - f64::from(width) / 2.0).round() as i32).clamp(min_x, max_x);

    let anchored_top = anchor
        .map(|a| a.y + a.height / 2.0 < f64::from(work.y) + f64::from(work.height) / 2.0)
        .unwrap_or(false);
    let y = if anchored_top {
        work.y + margin
    } else {
        work.y + work.height - margin - height
    };

    PixelRect {
        x,
        y,
        width,
        height,
    }
}

fn pick_monitor(app: &AppHandle, anchor: Option<TrayAnchor>) -> Option<Monitor> {
    if let (Some(a), Ok(monitors)) = (anchor, app.available_monitors()) {
        let cx = a.x + a.width / 2.0;
        let cy = a.y + a.height / 2.0;
        for monitor in monitors {
            let pos = monitor.position();
            let size = monitor.size();
            let left = f64::from(pos.x);
            let top = f64::from(pos.y);
            if cx >= left
                && cx < left + f64::from(size.width)
                && cy >= top
                && cy < top + f64::from(size.height)
            {
                return Some(monitor);
            }
        }
    }
    app.primary_monitor().ok().flatten()
}

fn place_window(app: &AppHandle, window: &WebviewWindow, anchor: Option<TrayAnchor>) {
    let Some(monitor) = pick_monitor(app, anchor) else {
        return;
    };
    let scale = monitor.scale_factor();
    let work = monitor.work_area();
    let work_rect = PixelRect {
        x: work.position.x,
        y: work.position.y,
        width: work.size.width as i32,
        height: work.size.height as i32,
    };
    let rect = compute_popover_rect(
        work_rect,
        (POPOVER_WIDTH * scale).round() as i32,
        (POPOVER_HEIGHT * scale).round() as i32,
        anchor,
    );
    let _ = window.set_size(PhysicalSize::new(rect.width as u32, rect.height as u32));
    let _ = window.set_position(PhysicalPosition::new(rect.x, rect.y));
}

fn log_shell_error(app: &AppHandle, message: &str) {
    let state = app.state::<AppState>();
    if let Ok(mut buf) = state.logs.lock() {
        buf.push(LogLevel::Error, "shell", message);
    };
}

/// Membuat jendela popover dalam keadaan tersembunyi saat aplikasi baru berjalan
/// agar klik pertama pada ikon tray langsung tampil instan tanpa jeda inisialisasi WebView2.
pub fn prewarm_popover(app: &AppHandle) {
    if app.get_webview_window(POPOVER_LABEL).is_some() {
        return;
    }
    let _ = WebviewWindowBuilder::new(app, POPOVER_LABEL, WebviewUrl::App("index.html".into()))
        .title("HibuaGate")
        .inner_size(POPOVER_WIDTH, POPOVER_HEIGHT)
        .decorations(false)
        .resizable(false)
        .maximizable(false)
        .minimizable(false)
        .skip_taskbar(true)
        .always_on_top(true)
        .shadow(true)
        .visible(false)
        .focused(false)
        .build();
}

/// Menampilkan panel secara instan (menggunakan ulang WebView2 yang sudah ada).
pub fn show_popover(app: &AppHandle, anchor: Option<TrayAnchor>) {
    let state = app.state::<AppState>();
    state.popover_gen.fetch_add(1, Ordering::SeqCst);

    if let Some(window) = app.get_webview_window(POPOVER_LABEL) {
        place_window(app, &window, anchor);
        state.last_show_ms.store(now_ms(), Ordering::SeqCst);
        let _ = window.show();
        let _ = window.set_focus();
        return;
    }

    let built = WebviewWindowBuilder::new(app, POPOVER_LABEL, WebviewUrl::App("index.html".into()))
        .title("HibuaGate")
        .inner_size(POPOVER_WIDTH, POPOVER_HEIGHT)
        .decorations(false)
        .resizable(false)
        .maximizable(false)
        .minimizable(false)
        .skip_taskbar(true)
        .always_on_top(true)
        .shadow(true)
        .visible(false)
        .focused(true)
        .build();

    match built {
        Ok(window) => {
            place_window(app, &window, anchor);
            state.last_show_ms.store(now_ms(), Ordering::SeqCst);
        }
        Err(err) => log_shell_error(app, &format!("Gagal membuat panel tray: {err}")),
    }
}

pub fn hide_popover(app: &AppHandle) {
    if let Some(window) = app.get_webview_window(POPOVER_LABEL) {
        let _ = window.hide();
    }

    let state = app.state::<AppState>();
    state.last_hide_ms.store(now_ms(), Ordering::SeqCst);
    state.popover_gen.fetch_add(1, Ordering::SeqCst);
}

pub fn handle_window_event(window: &Window, event: &WindowEvent) {
    if window.label() != POPOVER_LABEL {
        return;
    }
    if let WindowEvent::Focused(false) = event {
        let app = window.app_handle().clone();
        let state = app.state::<AppState>();
        if state.popover_pinned.load(Ordering::SeqCst) {
            return;
        }
        if now_ms().saturating_sub(state.last_show_ms.load(Ordering::SeqCst)) < SHOW_BLUR_GRACE_MS {
            return;
        }
        let gen = state.popover_gen.load(Ordering::SeqCst);
        // Tunda 150ms lalu verifikasi ulang fokus agar transisi fokus internal WebView2
        // (mis. klik kontrol/dropdown) tidak menyebabkan panel menutup sendiri.
        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(Duration::from_millis(150)).await;
            let st = app.state::<AppState>();
            if st.popover_pinned.load(Ordering::SeqCst)
                || st.popover_gen.load(Ordering::SeqCst) != gen
            {
                return;
            }
            if let Some(win) = app.get_webview_window(POPOVER_LABEL) {
                if win.is_visible().unwrap_or(false) && !win.is_focused().unwrap_or(false) {
                    hide_popover(&app);
                }
            }
        });
    }
}

pub async fn disconnect_from_tray(app: &AppHandle) {
    let state = app.state::<AppState>();
    {
        let mut guard = state.active_tunnel.lock().await;
        if let Some(mut running) = guard.take() {
            let _ = running.stop().await;
        }
    }
    let _ = rollback_all_network_rules(&state.data_dir);

    let snapshot = state.connection.lock().ok().and_then(|mut conn| {
        if conn.state() == ConnectionState::Disconnected {
            None
        } else {
            conn.transition(ConnectionState::Disconnected, None, None).ok()
        }
    });
    if let Some(snap) = snapshot {
        emit_connection_snapshot(app, &snap);
    }
}

pub async fn shutdown_and_exit(app: &AppHandle) {
    let state = app.state::<AppState>();
    {
        let mut guard = state.active_tunnel.lock().await;
        if let Some(mut running) = guard.take() {
            let _ = running.stop().await;
        }
    }
    let _ = rollback_all_network_rules(&state.data_dir);
    state.allow_exit.store(true, Ordering::SeqCst);
    app.exit(0);
}

pub fn is_popover_visible(app: &AppHandle) -> bool {
    app.get_webview_window(POPOVER_LABEL)
        .and_then(|w| w.is_visible().ok())
        .unwrap_or(false)
}

fn render_tray_icon(
    base_icon: &tauri::image::Image<'_>,
    mode: ConnectionState,
    pulse_dim: bool,
) -> tauri::image::Image<'static> {
    let width = base_icon.width();
    let height = base_icon.height();
    let mut rgba = base_icon.rgba().to_vec();

    match mode {
        ConnectionState::Disconnected => {
            for px in rgba.as_chunks_mut::<4>().0 {
                let luma = ((u16::from(px[0]) * 30
                    + u16::from(px[1]) * 59
                    + u16::from(px[2]) * 11)
                    / 100) as u8;
                px[0] = luma;
                px[1] = luma;
                px[2] = luma;
                px[3] = ((u16::from(px[3]) * 75) / 100) as u8;
            }
        }
        ConnectionState::Connected => {
            // Gunakan warna oranye/emas asli logo saat terhubung.
        }
        _ => {
            // Saat menghubungkan: berkedip halus antara redup dan penuh agar jelas sedang berproses
            if pulse_dim {
                for px in rgba.as_chunks_mut::<4>().0 {
                    px[3] = ((u16::from(px[3]) * 40) / 100) as u8;
                }
            }
        }
    }

    tauri::image::Image::new_owned(rgba, width, height)
}

pub fn update_tray_visual(app: &AppHandle, state: ConnectionState) {
    let Some(tray) = app.tray_by_id(TRAY_ID) else {
        return;
    };
    let label = match state {
        ConnectionState::Disconnected => "Terputus",
        ConnectionState::Authenticating => "Autentikasi SSO",
        ConnectionState::TunnelStarting => "Menjalankan tunnel",
        ConnectionState::ConfiguringNetwork => "Konfigurasi jaringan",
        ConnectionState::Connected => "Terhubung",
        ConnectionState::Reconnecting => "Menyambung ulang",
        ConnectionState::Disconnecting => "Memutus koneksi",
    };
    let _ = tray.set_tooltip(Some(format!("HibuaGate: {label}")));

    let is_in_flight = !matches!(
        state,
        ConnectionState::Disconnected | ConnectionState::Connected
    );

    if !is_in_flight {
        if let Some(base_icon) = app.default_window_icon() {
            let _ = tray.set_icon(Some(render_tray_icon(base_icon, state, false)));
        }
        return;
    }

    // Animasi pulse ringan selama proses menghubungkan/memutus
    let app_anim = app.clone();
    tauri::async_runtime::spawn(async move {
        let mut dim = false;
        loop {
            let current = app_anim
                .state::<AppState>()
                .connection
                .lock()
                .map(|c| c.state())
                .unwrap_or(ConnectionState::Disconnected);

            if matches!(
                current,
                ConnectionState::Disconnected | ConnectionState::Connected
            ) {
                break;
            }

            if let (Some(tray), Some(base_icon)) = (
                app_anim.tray_by_id(TRAY_ID),
                app_anim.default_window_icon(),
            ) {
                let _ = tray.set_icon(Some(render_tray_icon(base_icon, current, dim)));
            }
            dim = !dim;
            tokio::time::sleep(Duration::from_millis(450)).await;
        }
    });
}

pub fn install_tray(app: &tauri::App) -> tauri::Result<()> {
    let open_item = MenuItemBuilder::with_id("tray_open", "Buka Panel HibuaGate").build(app)?;
    let disconnect_item =
        MenuItemBuilder::with_id("tray_disconnect", "Putuskan Koneksi").build(app)?;
    let quit_item = MenuItemBuilder::with_id("tray_quit", "Keluar").build(app)?;
    let menu = MenuBuilder::new(app)
        .items(&[&open_item, &disconnect_item, &quit_item])
        .build()?;

    let mut builder = TrayIconBuilder::with_id(TRAY_ID)
        .menu(&menu)
        .show_menu_on_left_click(false)
        .tooltip("HibuaGate: Terputus")
        .on_menu_event(|app, event| match event.id().as_ref() {
            "tray_open" => show_popover(app, None),
            "tray_disconnect" => {
                let handle = app.clone();
                tauri::async_runtime::spawn(async move {
                    disconnect_from_tray(&handle).await;
                });
            }
            "tray_quit" => {
                let handle = app.clone();
                tauri::async_runtime::spawn(async move {
                    shutdown_and_exit(&handle).await;
                });
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                rect,
                ..
            } = event
            else {
                return;
            };

            let app = tray.app_handle();
            let state = app.state::<AppState>();
            let visible = app
                .get_webview_window(POPOVER_LABEL)
                .map(|w| w.is_visible().unwrap_or(false))
                .unwrap_or(false);

            if visible {
                hide_popover(app);
                return;
            }
            if now_ms().saturating_sub(state.last_hide_ms.load(Ordering::SeqCst))
                < REOPEN_DEBOUNCE_MS
            {
                return;
            }

            let position = rect.position.to_physical::<f64>(1.0);
            let size = rect.size.to_physical::<f64>(1.0);
            show_popover(
                app,
                Some(TrayAnchor {
                    x: position.x,
                    y: position.y,
                    width: size.width,
                    height: size.height,
                }),
            );
        });

    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    builder.build(app)?;
    update_tray_visual(app.handle(), ConnectionState::Disconnected);
    Ok(())
}

#[tauri::command]
pub fn popover_ready(app: AppHandle) {
    let state = app.state::<AppState>();
    // Jika jendela hanya di-prewarm saat --minimized (last_show_ms == 0), tetap sembunyikan.
    if state.last_show_ms.load(Ordering::SeqCst) == 0 {
        return;
    }
    state.last_show_ms.store(now_ms(), Ordering::SeqCst);
    if let Some(window) = app.get_webview_window(POPOVER_LABEL) {
        let _ = window.show();
        let _ = window.set_focus();
    }
}

#[tauri::command]
pub fn close_popover(app: AppHandle) {
    hide_popover(&app);
}

#[tauri::command]
pub fn set_popover_pinned(state: State<'_, AppState>, pinned: bool) {
    state.popover_pinned.store(pinned, Ordering::SeqCst);
}

#[tauri::command]
pub async fn quit_app(app: AppHandle) -> AppResult<()> {
    shutdown_and_exit(&app).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const WORK: PixelRect = PixelRect {
        x: 0,
        y: 0,
        width: 1920,
        height: 1040,
    };

    #[test]
    fn bottom_taskbar_places_panel_above_tray_icon_and_clamps_right_edge() {
        let anchor = TrayAnchor {
            x: 1880.0,
            y: 1050.0,
            width: 24.0,
            height: 30.0,
        };
        let rect = compute_popover_rect(WORK, 380, 620, Some(anchor));
        assert_eq!(rect.width, 380);
        assert_eq!(rect.x, 1920 - EDGE_MARGIN_PX - 380);
        assert_eq!(rect.y, 1040 - EDGE_MARGIN_PX - 620);
    }

    #[test]
    fn top_taskbar_places_panel_below_and_centers_on_icon() {
        let work = PixelRect {
            x: 0,
            y: 40,
            width: 1920,
            height: 1040,
        };
        let anchor = TrayAnchor {
            x: 900.0,
            y: 5.0,
            width: 24.0,
            height: 30.0,
        };
        let rect = compute_popover_rect(work, 380, 620, Some(anchor));
        assert_eq!(rect.y, 40 + EDGE_MARGIN_PX);
        assert_eq!(rect.x, 912 - 190);
    }

    #[test]
    fn without_anchor_defaults_to_bottom_right_and_shrinks_on_short_screens() {
        let rect = compute_popover_rect(WORK, 380, 620, None);
        assert_eq!(rect.x, 1920 - EDGE_MARGIN_PX - 380);
        assert_eq!(rect.y, 1040 - EDGE_MARGIN_PX - 620);

        let short = PixelRect {
            x: 0,
            y: 0,
            width: 1366,
            height: 500,
        };
        let shrunk = compute_popover_rect(short, 380, 620, None);
        assert_eq!(shrunk.height, 500 - 2 * EDGE_MARGIN_PX);
        assert_eq!(shrunk.y, EDGE_MARGIN_PX);
    }
}
