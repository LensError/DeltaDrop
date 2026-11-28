pub mod dashboard;
pub mod theme;
pub mod topology;
pub mod views;

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use lumenic::{
    App, CsdAction, DialogHandle, TextEditState, TrayConfig, TrayEvent, UiContext, Waker,
};

use crate::config::{resolve_safe_share_target, ClientConfig};
use crate::ignore_rules::{detect_project_ignore_patterns, estimate_sync_size};
use crate::sync::{RemoteSharePreview, SyncCommand, SyncHandle};
use crate::updater;
use theme::{dark_theme, Palette};

const LOGO_PNG: &[u8] = include_bytes!("../../assets/logo.png");

pub struct AddFolderModalState {
    pub local_path: PathBuf,
    pub folder_name: TextEditState,
    pub patterns: Vec<String>,
    pub new_pattern: TextEditState,
    pub test_path: TextEditState,
    pub last_tested_path: String,
    pub last_test_ignored: Option<bool>,
    pub test_cache_dirty: bool,
    pub estimate: Arc<Mutex<Option<(usize, u64)>>>,
    pub estimate_gen: Arc<AtomicU64>,
}

impl AddFolderModalState {
    pub fn new(local_path: PathBuf, waker: Waker) -> Self {
        let default_name = local_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("SharedFolder")
            .to_string();
        let patterns = detect_project_ignore_patterns(&local_path);
        let state = Self {
            local_path,
            folder_name: TextEditState::with_text(&default_name),
            patterns,
            new_pattern: TextEditState::new(),
            test_path: TextEditState::new(),
            last_tested_path: String::new(),
            last_test_ignored: None,
            test_cache_dirty: true,
            estimate: Arc::new(Mutex::new(None)),
            estimate_gen: Arc::new(AtomicU64::new(0)),
        };
        state.trigger_estimate(waker);
        state
    }

    pub fn trigger_estimate(&self, waker: Waker) {
        let gen = self.estimate_gen.fetch_add(1, Ordering::SeqCst) + 1;
        if let Ok(mut est) = self.estimate.lock() {
            *est = None;
        }
        let path = self.local_path.clone();
        let pats = self.patterns.clone();
        let est_arc = self.estimate.clone();
        let gen_arc = self.estimate_gen.clone();
        std::thread::spawn(move || {
            let res = estimate_sync_size(&path, &pats);
            if gen_arc.load(Ordering::SeqCst) == gen {
                if let Ok(mut est) = est_arc.lock() {
                    *est = Some(res);
                }
                waker.wake();
            }
        });
    }
}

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
    pub add_folder_modal: Option<AddFolderModalState>,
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
            add_folder_modal: None,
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
                state.add_folder_modal = Some(AddFolderModalState::new(path, app.waker()));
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

    // Pre-sync Add Folder popout modal (adjust ignore rules & check size before syncing)
    if let Some(mut modal) = state.add_folder_modal.take() {
        let mut keep_open = true;
        let est = modal.estimate.lock().ok().and_then(|g| *g);
        let existing_bindings: Vec<crate::config::LocalShareBinding> = snap
            .shares
            .iter()
            .map(|s| crate::config::LocalShareBinding {
                share_id: s.share_id.clone(),
                name: s.name.clone(),
                local_path: s.local_path.clone(),
                ignore_patterns: s.ignore_patterns.clone(),
                paused: s.paused,
            })
            .collect();
        let path_ok = crate::config::validate_share_path(&modal.local_path, &existing_bindings, None);
        let mut rules_changed = false;

        ui.overlay(|ui| {
            ui.col(|ui| {
                ui.col(|ui| {
                    ui.row(|ui| {
                        ui.txt("Configure Folder Before Syncing")
                            .sz(15.0)
                            .bold()
                            .fg(p.text);
                        if ui
                            .btn("Cancel")
                            .sz(11.5)
                            .px(9.0)
                            .py(4.0)
                            .no_bg()
                            .fg(p.muted)
                            .clicked()
                        {
                            keep_open = false;
                        }
                    })
                    .w_frac(1.0)
                    .justify_between()
                    .align_center();

                    ui.txt(&modal.local_path.display().to_string())
                        .sz(11.5)
                        .fg(p.muted);

                    if let Err(ref msg) = path_ok {
                        ui.txt(msg).sz(12.0).fg(p.err_red);
                    }

                    ui.row(|ui| {
                        ui.col(|ui| {
                            ui.txt("Share Name").sz(11.0).fg(p.muted);
                            ui.input("add_folder_name", &mut modal.folder_name)
                                .w(240.0)
                                .bg(p.bg)
                                .bd(1.0, p.border)
                                .px(9.0)
                                .py(6.0);
                        })
                        .gap(3.0);

                        ui.col(|ui| {
                            ui.txt("ESTIMATED SYNC SIZE").sz(10.0).fg(p.muted);
                            match est {
                                Some((files, bytes)) => {
                                    let big = bytes > 5 * 1024 * 1024 * 1024;
                                    ui.txt(&format!(
                                        "{files} files ({})",
                                        deltadrop_common::format_bytes(bytes)
                                    ))
                                    .sz(13.0)
                                    .bold()
                                    .fg(if big { p.warn_amber } else { p.ok_green });
                                }
                                None => {
                                    ui.txt("Calculating size...").sz(12.5).fg(p.accent);
                                }
                            }
                        })
                        .gap(3.0);
                    })
                    .w_frac(1.0)
                    .justify_between()
                    .align_center();

                    ui.txt("Ignore Presets (auto-detected up to 2 levels deep):")
                        .sz(11.5)
                        .bold()
                        .fg(p.text);

                    ui.row(|ui| {
                        for preset in crate::ignore_rules::IGNORE_PRESETS {
                            let enabled =
                                crate::ignore_rules::preset_is_enabled(&modal.patterns, preset);
                            if ui
                                .btn(preset.name)
                                .sz(11.0)
                                .px(9.0)
                                .py(4.0)
                                .bg(if enabled { p.accent } else { p.bg })
                                .bd(1.0, if enabled { p.accent } else { p.border })
                                .fg(if enabled { p.bg } else { p.muted })
                                .clicked()
                            {
                                crate::ignore_rules::toggle_preset_patterns(
                                    &mut modal.patterns,
                                    preset,
                                    !enabled,
                                );
                                rules_changed = true;
                            }
                        }
                    })
                    .w_frac(1.0)
                    .gap(6.0)
                    .wrap();

                    ui.row(|ui| {
                        let sub = ui
                            .input("add_modal_new_pat", &mut modal.new_pattern)
                            .placeholder("Add custom ignore (e.g. target/ or *.iso)")
                            .submit_on_enter()
                            .w_frac(1.0)
                            .bg(p.bg)
                            .bd(1.0, p.border)
                            .px(9.0)
                            .py(5.0)
                            .submitted();
                        let add = ui
                            .btn("Add")
                            .sz(11.5)
                            .px(10.0)
                            .py(5.0)
                            .bg(p.surface_alt)
                            .bd(1.0, p.border)
                            .fg(p.text)
                            .clicked();
                        if sub || add {
                            let pat = modal.new_pattern.text().trim().to_string();
                            if !pat.is_empty() && !modal.patterns.iter().any(|x| x == &pat) {
                                modal.patterns.push(pat);
                                modal.new_pattern.set_text("");
                                rules_changed = true;
                            }
                        }
                    })
                    .w_frac(1.0)
                    .gap(6.0)
                    .align_center();

                    if !modal.patterns.is_empty() {
                        let mut remove_idx: Option<usize> = None;
                        ui.row(|ui| {
                            for (idx, pat) in modal.patterns.iter().enumerate() {
                                if ui
                                    .btn(&format!("{pat} x"))
                                    .sz(10.5)
                                    .px(7.0)
                                    .py(3.0)
                                    .bg(p.bg)
                                    .bd(1.0, p.border)
                                    .fg(p.muted)
                                    .clicked()
                                {
                                    remove_idx = Some(idx);
                                }
                            }
                        })
                        .w_frac(1.0)
                        .gap(4.0)
                        .wrap();
                        if let Some(idx) = remove_idx {
                            modal.patterns.remove(idx);
                            rules_changed = true;
                        }
                    }

                    ui.row(|ui| {
                        ui.txt("Test path:").sz(11.5).fg(p.muted);
                        ui.input("add_modal_test_path", &mut modal.test_path)
                            .placeholder("native-ui/target/debug/app.exe")
                            .w(260.0)
                            .bg(p.bg)
                            .bd(1.0, p.border)
                            .px(8.0)
                            .py(4.0);
                        let cur_test = modal.test_path.text().to_string();
                        if modal.test_cache_dirty || cur_test != modal.last_tested_path {
                            modal.last_tested_path = cur_test.clone();
                            modal.test_cache_dirty = false;
                            modal.last_test_ignored = if cur_test.trim().is_empty() {
                                None
                            } else {
                                let filter = crate::ignore_rules::IgnoreFilter::from_patterns(
                                    &modal.local_path,
                                    &modal.patterns,
                                );
                                Some(filter.test_path_ignored(&cur_test))
                            };
                        }
                        if let Some(ignored) = modal.last_test_ignored {
                            ui.txt(if ignored { "Ignored" } else { "Will Sync" })
                                .sz(11.5)
                                .bold()
                                .fg(if ignored { p.warn_amber } else { p.ok_green });
                        }
                    })
                    .gap(8.0)
                    .align_center();

                    ui.row(|ui| {
                        let can_start = path_ok.is_ok();
                        let start_btn = ui
                            .btn("Start Sync")
                            .sz(12.5)
                            .px(16.0)
                            .py(7.0)
                            .bg(if can_start { p.ok_green } else { p.surface_alt })
                            .fg(if can_start { p.bg } else { p.muted })
                            .r(4.0);
                        if can_start && start_btn.clicked() {
                            let custom_name = modal.folder_name.text().trim().to_string();
                            sync.send(SyncCommand::PublishLocalFolder {
                                local_path: modal.local_path.clone(),
                                custom_name: if custom_name.is_empty() {
                                    None
                                } else {
                                    Some(custom_name)
                                },
                                ignore_patterns: modal.patterns.clone(),
                            });
                            keep_open = false;
                        }
                        if ui
                            .btn("Cancel")
                            .sz(12.0)
                            .px(12.0)
                            .py(7.0)
                            .no_bg()
                            .bd(1.0, p.border)
                            .fg(p.muted)
                            .r(4.0)
                            .clicked()
                        {
                            keep_open = false;
                        }
                    })
                    .pt(6.0)
                    .gap(8.0);
                })
                .w(620.0)
                .p(20.0)
                .gap(10.0)
                .bg(p.surface)
                .bd(1.0, p.accent)
                .r(8.0);
            })
            .w_frac(1.0)
            .h_frac(1.0)
            .bg(lumenic::Color::rgba(0, 0, 0, 175))
            .align_center()
            .justify_center();
        });

        if rules_changed {
            modal.test_cache_dirty = true;
            modal.trigger_estimate(app.waker());
        }
        if keep_open {
            state.add_folder_modal = Some(modal);
        }
    }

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
