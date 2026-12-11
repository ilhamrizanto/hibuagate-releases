pub mod app_state;
pub mod auth;
pub mod bypass;
pub mod commands;
pub mod diagnostics;
pub mod error;
pub mod platform_win;
pub mod profiles;
pub mod protocols;
pub mod settings;
pub mod shell;
pub mod tunnel;
pub mod updater;

use app_state::AppState;
use platform_win::net_watch::NetworkWatcher;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tauri::{Emitter, Listener, Manager, RunEvent};
use tunnel::sanitizer::LogLevel;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let state = AppState::new().expect("failed to initialize HibuaGate core state");
    let start_minimized = std::env::args().any(|arg| arg == "--minimized");

    let app = tauri::Builder::default()
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            shell::show_popover(app, None);
        }))
        .manage(state)
        .setup(move |app| {
            shell::install_tray(app)?;

            // Peluncuran manual menampilkan panel sekali; Auto-Start (--minimized) pre-warm tersembunyi.
            if start_minimized {
                shell::prewarm_popover(app.handle());
            } else {
                shell::show_popover(app.handle(), None);
            }

            let app_handle = app.handle().clone();
            let logs = Arc::clone(&app.state::<AppState>().logs);
            if let Ok((watcher, mut rx)) = NetworkWatcher::start() {
                tauri::async_runtime::spawn(async move {
                    let _watcher_guard = watcher;
                    let mut last_event = Instant::now() - Duration::from_secs(10);

                    while let Some(ev) = rx.recv().await {
                        if last_event.elapsed() < Duration::from_secs(2) {
                            continue;
                        }
                        last_event = Instant::now();

                        if let Ok(mut buf) = logs.lock() {
                            buf.push(
                                LogLevel::Info,
                                "net-watch",
                                &format!(
                                    "Perubahan antarmuka jaringan Windows terdeteksi (ifIndex={}).",
                                    ev.interface_index
                                ),
                            );
                            if let Some(latest) = buf.entries().last().cloned() {
                                let _ = app_handle.emit("log:entry", latest);
                            }
                        }
                        let _ = app_handle.emit("network:changed", ev.interface_index);
                    }
                });
            }

            // Peluncuran pertama pada build rilis: aktifkan "jalan saat startup" sebagai default.
            // Sesudahnya pilihan user (toggle Auto-Start) dihormati dan tidak ditimpa lagi.
            #[cfg(not(debug_assertions))]
            {
                let st = app.state::<AppState>();
                let needs_init = st
                    .settings
                    .lock()
                    .map(|s| !s.get().autostart_initialized)
                    .unwrap_or(false);
                if needs_init {
                    if let Ok(exe) = std::env::current_exe() {
                        let ok = platform_win::autostart::set_autostart_enabled(true, &exe).is_ok();
                        if ok {
                            if let Ok(mut s) = st.settings.lock() {
                                let _ = s.mark_autostart_initialized();
                            }
                        }
                    }
                }
            }

            // Auto-connect saat aplikasi dibuka: ke profil default, setelah tray siap.
            let launch_app = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(Duration::from_secs(2)).await;
                let st = launch_app.state::<AppState>();
                let enabled = st
                    .settings
                    .lock()
                    .map(|s| s.get().auto_connect_on_launch)
                    .unwrap_or(false);
                let target = st
                    .profiles
                    .lock()
                    .ok()
                    .and_then(|p| p.default_profile().map(|d| d.id.clone()));
                if let (true, Some(id)) = (enabled, target) {
                    let _ = commands::connect_vpn(launch_app.clone(), st, id, None).await;
                }
            });

            // Auto-reconnect saat tunnel putus tak terduga: 3 percobaan dengan jeda bertahap.
            let rc_app = app.handle().clone();
            app.listen("autoreconnect:request", move |_| {
                let app = rc_app.clone();
                tauri::async_runtime::spawn(async move {
                    for delay in [3u64, 10, 30] {
                        tokio::time::sleep(Duration::from_secs(delay)).await;
                        let st = app.state::<AppState>();
                        if st.user_disconnect.load(Ordering::SeqCst) {
                            return;
                        }
                        let busy = st
                            .connection
                            .lock()
                            .map(|c| c.state() != app_state::ConnectionState::Disconnected)
                            .unwrap_or(true);
                        if busy {
                            return;
                        }
                        let id = st.last_profile_id.lock().ok().and_then(|l| l.clone());
                        let Some(id) = id else { return };
                        let _ = commands::connect_vpn(app.clone(), st, id, None).await;
                        let st = app.state::<AppState>();
                        let still_down = st
                            .connection
                            .lock()
                            .map(|c| c.state() == app_state::ConnectionState::Disconnected)
                            .unwrap_or(false);
                        if !still_down {
                            return;
                        }
                    }
                });
            });

            Ok(())
        })
        .on_window_event(shell::handle_window_event)
        .invoke_handler(tauri::generate_handler![
            commands::get_runtime_info,
            commands::connect_vpn,
            commands::disconnect_vpn,
            commands::list_profiles,
            commands::create_profile,
            commands::update_profile,
            commands::duplicate_profile,
            commands::set_default_profile,
            commands::delete_profile,
            commands::save_profile_credentials,
            commands::parse_otp_uri,
            commands::commit_otp_import,
            commands::cancel_otp_import,
            commands::save_manual_totp,
            commands::clear_profile_totp,
            commands::get_profile_totp_preview,
            commands::get_sanitized_logs,
            commands::clear_sanitized_logs,
            commands::get_bypass_state,
            commands::set_bypass_enabled,
            commands::add_bypass_rule,
            commands::toggle_bypass_rule,
            commands::delete_bypass_rule,
            commands::refresh_bypass_routes,
            commands::get_settings,
            commands::update_settings,
            commands::set_autostart,
            commands::run_diagnostics,
            commands::check_updates,
            commands::install_update,
            shell::popover_ready,
            shell::close_popover,
            shell::set_popover_pinned,
            shell::quit_app,
        ])
        .build(tauri::generate_context!())
        .expect("error while building HibuaGate");

    app.run(|app_handle, event| {
        if let RunEvent::ExitRequested { api, .. } = event {
            let st = app_handle.state::<AppState>();
            if !st.allow_exit.load(Ordering::SeqCst) {
                api.prevent_exit();
            }
        }
    });
}
