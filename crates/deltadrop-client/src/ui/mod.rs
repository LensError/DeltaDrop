pub mod dashboard;
pub mod theme;
pub mod topology;
pub mod views;

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use lumenic::{
    App, CsdAction, DialogHandle, TextEditState, TrayConfig, TrayEvent, UiContext,
};

use crate::config::{resolve_safe_share_target, ClientConfig};
use crate::sync::{RemoteSharePreview, SyncCommand, SyncHandle};
use crate::updater;
use theme::{dark_theme, Palette};

const LOGO_PNG: &[u8] = include_bytes!("../../assets/logo.png");

pub struct AssignModalState {
    pub share_id: String,
    pub share_name: String,
    pub file_count: usize,
    pub total_bytes: u64,
    pub target_path: TextEditState,
    pub cached_path: String,
    pub cached_validation: Result<(), String>,
}

impl AssignModalState {
    pub fn from_preview(preview: &RemoteSharePreview) -> Self {
        let initial = preview.suggested_path.to_string_lossy().to_string();
        Self {
            share_id: preview.share_id.clone(),
            share_name: preview.name.clone(),
            file_count: preview.file_count,
            total_bytes: preview.total_bytes,
            target_path: TextEditState::with_text(&initial),
            cached_path: String::new(),
            cached_validation: Ok(()),
        }
    }
}

pub struct IgnoreEditorState {
    pub share_id: String,
    pub local_path: PathBuf,
    pub patterns: Vec<String>,
    pub new_pattern: TextEditState,
    pub test_path: TextEditState,
    pub last_tested_path: String,
    pub last_test_ignored: Option<bool>,
    pub test_cache_dirty: bool,
}

impl IgnoreEditorState {
    pub fn new(share_id: String, local_path: PathBuf, patterns: Vec<String>) -> Self {
        Self {
            share_id,
            local_path,
            patterns,
            new_pattern: TextEditState::new(),
            test_path: TextEditState::new(),
            last_tested_path: String::new(),
            last_test_ignored: None,
            test_cache_dirty: true,
        }
    }
}

pub struct UiState {
    pub start_minimized: bool,
    pub window_visible: bool,
    pub active_tab: usize,
    pub relay_url: TextEditState,
    pub username: TextEditState,
    pub password: TextEditState,
    pub device_name: TextEditState,
    pub default_sync_root: TextEditState,
    pub keep_unlocked: bool,
    pub auto_check_updates: bool,
    pub start_on_login: bool,
    pub topology: topology::TopologyState,
    pub expanded_share_actions: Option<String>,
    pub assign_modal: Option<AssignModalState>,
    pub ignore_editor: Option<IgnoreEditorState>,
    pub confirm_delete_share: Option<String>,
    pub confirm_delete_device: Option<String>,
    pub confirm_delete_user: Option<String>,
    pub reset_pw_user: Option<String>,
    pub reset_pw_input: TextEditState,
    pub add_folder_picker: Option<DialogHandle>,
    pub assign_browse_picker: Option<DialogHandle>,
    pub default_root_picker: Option<DialogHandle>,
    pub new_user_name: TextEditState,
    pub new_user_pass: TextEditState,
    pub new_user_is_admin: bool,
    pub local_feedback: Option<String>,
    pub focus_requested: Arc<AtomicBool>,
}

impl UiState {
    pub fn from_config(
        cfg: &ClientConfig,
        start_minimized: bool,
        focus_requested: Arc<AtomicBool>,
    ) -> Self {
        let first_run = cfg.session_token.is_empty();
        let hidden_init = start_minimized && !first_run;
        Self {
            start_minimized: hidden_init,
            window_visible: !hidden_init,
            active_tab: 0,
            relay_url: TextEditState::with_text(&cfg.relay_url),
            username: TextEditState::with_text(&cfg.username),
            password: TextEditState::new(),
            device_name: TextEditState::with_text(&cfg.device_name),
            default_sync_root: TextEditState::with_text(&cfg.default_sync_root.to_string_lossy()),
            keep_unlocked: cfg.keep_unlocked,
            auto_check_updates: cfg.auto_check_updates,
            start_on_login: crate::os_integration::is_autostart_enabled(),
            topology: topology::TopologyState::default(),
            expanded_share_actions: None,
            assign_modal: None,
            ignore_editor: None,
            confirm_delete_share: None,
            confirm_delete_device: None,
            confirm_delete_user: None,
            reset_pw_user: None,
            reset_pw_input: TextEditState::new(),
            add_folder_picker: None,
            assign_browse_picker: None,
            default_root_picker: None,
            new_user_name: TextEditState::new(),
            new_user_pass: TextEditState::new(),
            new_user_is_admin: false,
            local_feedback: None,
            focus_requested,
        }
    }

    fn clear_confirmations(&mut self) {
        self.confirm_delete_share = None;
        self.confirm_delete_device = None;
        self.confirm_delete_user = None;
        self.reset_pw_user = None;
        self.reset_pw_input.set_text("");
    }
}

pub fn render_ui(ui: &mut UiContext, app: &mut App, sync: &SyncHandle, state: &mut UiState) {
    if !app.has_tray_icon() {
        app.set_tray_icon(
            TrayConfig::new()
                .tooltip("DeltaDrop")
                .icon_png(LOGO_PNG)
                .item("show", "Show DeltaDrop")
                .item("sync", "Sync Now")
                .item("pause", "Pause / Resume")
                .separator()
                .item("quit", "Quit"),
        );
    }

    for event in app.take_tray_events() {
        match event {
            TrayEvent::Click | TrayEvent::DoubleClick => {
                state.window_visible = true;
                app.show_window();
                app.focus_window();
            }
            TrayEvent::Menu(id) => match id.as_str() {
                "show" => {
                    state.window_visible = true;
                    app.show_window();
                    app.focus_window();
                }
                "sync" => sync.send(SyncCommand::SyncNow(None)),
                "pause" => sync.send(SyncCommand::ToggleGlobalPause),
                "quit" => {
                    sync.send(SyncCommand::Shutdown);
                    app.remove_tray_icon();
                    app.request_exit();
                }
                _ => {}
            },
            TrayEvent::RightClick => {}
        }
    }

    if state.start_minimized {
        state.start_minimized = false;
        state.window_visible = false;
        app.hide_window();
    }
    if state.focus_requested.swap(false, Ordering::SeqCst) {
        state.window_visible = true;
        app.show_window();
        app.focus_window();
    }

    if let Some(dlg) = state.add_folder_picker.take() {
        if let Some(res) = dlg.poll() {
            if let Some(path) = res {
                sync.send(SyncCommand::PublishLocalFolder {
                    local_path: path,
                    custom_name: None,
                    ignore_patterns: Vec::new(),
                });
            }
        } else {
            state.add_folder_picker = Some(dlg);
        }
    }

    if let Some(dlg) = state.assign_browse_picker.take() {
        if let Some(res) = dlg.poll() {
            if let Some(picked) = res {
                if let Some(ref mut modal) = state.assign_modal {
                    let safe_target = resolve_safe_share_target(&picked, &modal.share_name);
                    modal.target_path.set_text(&safe_target.to_string_lossy());
                    modal.cached_path.clear();
                }
            }
        } else {
            state.assign_browse_picker = Some(dlg);
        }
    }

    if let Some(dlg) = state.default_root_picker.take() {
        if let Some(res) = dlg.poll() {
            if let Some(picked) = res {
                state.default_sync_root.set_text(&picked.to_string_lossy());
            }
        } else {
            state.default_root_picker = Some(dlg);
        }
    }

    ui.set_theme(dark_theme());
    let p = Palette::default();
    let snap = sync.snapshot();

    if snap.auto_restart_for_update {
        sync.send(SyncCommand::Shutdown);
        if updater::restart_self().is_ok() {
            app.remove_tray_icon();
            app.request_exit();
            return;
        }
    }

    ui.col(|ui| {
        // Custom CSD Header Bar
        let title = if snap.authenticated {
            format!("DeltaDrop  -  {} @ {}", snap.username, snap.device_name)
        } else {
            "DeltaDrop".to_string()
        };
        let csd = ui.csd_titlebar(&title);
        match csd {
            CsdAction::Minimize => app.minimize_window(),
            CsdAction::ToggleMaximize => app.toggle_maximize_window(),
            CsdAction::Close => {
                state.window_visible = false;
                app.hide_window();
            }
            CsdAction::StartDrag => app.drag_window(),
            CsdAction::None => {}
        }

        if !snap.authenticated {
            views::render_login_screen(ui, &snap, state, sync);
            return;
        }

        // Minimalist Unboxed Navigation Bar (3 flat tabs: Sync, Activity, Settings)
        ui.row(|ui| {
            ui.row(|ui| {
                let sync_label = if !snap.conflicts.is_empty() {
                    format!("Sync ({} conflict)", snap.conflicts.len())
                } else if !snap.unassigned_shares.is_empty() {
                    format!("Sync ({} new)", snap.unassigned_shares.len())
                } else {
                    "Sync".to_string()
                };
                let tabs = [
                    (0usize, sync_label),
                    (1usize, "Activity".to_string()),
                    (2usize, "Settings".to_string()),
                ];

                for (idx, label) in tabs {
                    let active = state.active_tab == idx;
                    let mut btn = ui
                        .btn(&label)
                        .sz(12.5)
                        .px(10.0)
                        .py(6.0)
                        .no_bg()
                        .fg(if active { p.text } else { p.muted });
                    if active {
                        btn = btn.bd_bottom(2.0, p.accent);
                    }
                    if btn.clicked() {
                        state.active_tab = idx;
                        state.clear_confirmations();
                        if idx == 2 {
                            sync.send(SyncCommand::RefreshDevices);
                            if snap.user_role == Some(deltadrop_common::UserRole::Admin) {
                                sync.send(SyncCommand::AdminRefreshUsers);
                            }
                        }
                    }
                }
            })
            .gap(12.0)
            .align_center();

            ui.row(|ui| {
                if ui
                    .btn(if snap.syncing_now {
                        "Syncing..."
                    } else {
                        "Sync Now"
                    })
                    .sz(12.0)
                    .px(12.0)
                    .py(5.0)
                    .bg(p.accent)
                    .fg(p.bg)
                    .r(4.0)
                    .clicked()
                {
                    sync.send(SyncCommand::SyncNow(None));
                }
                if ui
                    .btn(if snap.global_paused {
                        "Resume"
                    } else {
                        "Pause"
                    })
                    .sz(12.0)
                    .px(10.0)
                    .py(5.0)
                    .no_bg()
                    .bd(1.0, p.border)
                    .fg(p.muted)
                    .r(4.0)
                    .clicked()
                {
                    sync.send(SyncCommand::ToggleGlobalPause);
                }
            })
            .gap(8.0)
            .align_center();
        })
        .w_frac(1.0)
        .px(20.0)
        .py(6.0)
        .bg(p.bg)
        .bd_bottom(1.0, p.border)
        .justify_between()
        .align_center();

        // Dismissible status banner
        if let Some(ref err) = snap.last_error {
            render_banner(ui, err, p.err_red, &p, || sync.send(SyncCommand::ClearError));
        } else if let Some(ref msg) = state.local_feedback.clone() {
            render_banner(ui, msg, p.warn_amber, &p, || state.local_feedback = None);
        } else if let Some(ref notice) = snap.last_notice {
            render_banner(ui, notice, p.ok_green, &p, || sync.send(SyncCommand::ClearNotice));
        }

        // Scrollable Main Content
        ui.scroll("main_scroll", |ui| {
            ui.col(|ui| match state.active_tab {
                0 => dashboard::render_sync_view(ui, app, &snap, state, sync),
                1 => views::render_activity_view(ui, &snap, sync),
                2 => views::render_settings_view(ui, app, &snap, state, sync),
                _ => dashboard::render_sync_view(ui, app, &snap, state, sync),
            })
            .w_frac(1.0);
        })
        .w_frac(1.0)
        .grow(1.0);
    })
    .w_frac(1.0)
    .h_frac(1.0)
    .bg(p.bg);

    // Keep cloud particle beams smoothly animated while the canvas is visible (0% CPU when hidden in tray).
    if state.window_visible && (!snap.authenticated || state.active_tab == 0) {
        app.request_redraw();
    }
}

fn render_banner<F: FnOnce()>(
    ui: &mut UiContext,
    text: &str,
    color: lumenic::Color,
    p: &Palette,
    on_dismiss: F,
) {
    let mut dismiss = false;
    ui.row(|ui| {
        ui.txt(text).sz(12.0).fg(color);
        if ui
            .btn("Dismiss")
            .sz(10.5)
            .px(8.0)
            .py(2.0)
            .no_bg()
            .fg(p.muted)
            .clicked()
        {
            dismiss = true;
        }
    })
    .w_frac(1.0)
    .px(20.0)
    .py(6.0)
    .bg(p.surface)
    .bd_bottom(1.0, p.border)
    .justify_between()
    .align_center();
    if dismiss {
        on_dismiss();
    }
}
