use std::path::PathBuf;

use deltadrop_common::{parse_user_relay_input, UserRole};
use lumenic::{App, UiContext};

use crate::sync::{SyncCommand, SyncHandle, UiSnapshot};
use crate::ui::theme::{is_insecure_http_url, Palette};
use crate::ui::topology::render_login_cloud_hero;
use crate::ui::UiState;
use crate::updater::{self, UpdateStatus};

pub fn render_login_screen(
    ui: &mut UiContext,
    snap: &UiSnapshot,
    state: &mut UiState,
    sync: &SyncHandle,
) {
    let p = Palette::default();

    ui.row(|ui| {
        // Left: Live Relay Cloud & Particle canvas with wordmark
        render_login_cloud_hero(ui, &state.topology, &p);

        // Right: Clean, unboxed sign-in form directly on obsidian background
        ui.col(|ui| {
            ui.col(|ui| {
                ui.txt("Sign in").sz(22.0).bold().fg(p.text);
                ui.txt("Connect this PC to your DeltaDrop relay.")
                    .sz(12.5)
                    .fg(p.muted);

                ui.col(|ui| {
                    field_label(ui, "Relay URL", &p);
                    ui.input("login_relay_url", &mut state.relay_url)
                        .placeholder("https://sync.example.com or 100.x.x.x:8787")
                        .w_frac(1.0)
                        .bg(p.surface)
                        .bd(1.0, p.border)
                        .px(12.0)
                        .py(9.0);

                    if is_insecure_http_url(&state.relay_url.text()) {
                        ui.txt("Plain HTTP over a public host exposes login traffic. Use HTTPS or Tailscale.")
                            .sz(11.0)
                            .fg(p.warn_amber);
                    }
                })
                .w_frac(1.0)
                .gap(4.0);

                ui.col(|ui| {
                    field_label(ui, "Username (or user@relay-host)", &p);
                    ui.input("login_username", &mut state.username)
                        .placeholder("admin or admin@sync.example.com")
                        .w_frac(1.0)
                        .bg(p.surface)
                        .bd(1.0, p.border)
                        .px(12.0)
                        .py(9.0);
                })
                .w_frac(1.0)
                .gap(4.0);

                let mut pw_submitted = false;
                ui.col(|ui| {
                    field_label(ui, "Password", &p);
                    pw_submitted = ui
                        .password_input("login_password", &mut state.password)
                        .placeholder("Account password")
                        .submit_on_enter()
                        .w_frac(1.0)
                        .bg(p.surface)
                        .bd(1.0, p.border)
                        .px(12.0)
                        .py(9.0)
                        .submitted();
                })
                .w_frac(1.0)
                .gap(4.0);

                let mut dev_submitted = false;
                ui.col(|ui| {
                    field_label(ui, "This PC Name", &p);
                    dev_submitted = ui
                        .input("login_device_name", &mut state.device_name)
                        .submit_on_enter()
                        .w_frac(1.0)
                        .bg(p.surface)
                        .bd(1.0, p.border)
                        .px(12.0)
                        .py(9.0)
                        .submitted();
                })
                .w_frac(1.0)
                .gap(4.0);

                ui.row(|ui| {
                    ui.checkbox("Keep signed in on this PC", &mut state.keep_unlocked);
                })
                .pt(2.0);

                if let Some(ref err) = snap.last_error {
                    ui.txt(err).sz(12.0).fg(p.err_red);
                } else if let Some(ref notice) = snap.last_notice {
                    ui.txt(notice).sz(12.0).fg(p.ok_green);
                }

                let sign_in_clicked = ui
                    .btn("Sign In")
                    .w_frac(1.0)
                    .sz(13.0)
                    .py(10.0)
                    .bg(p.accent)
                    .fg(p.bg)
                    .r(4.0)
                    .clicked();

                if sign_in_clicked || pw_submitted || dev_submitted {
                    let raw_user = state.username.text().trim().to_string();
                    let (final_user, final_url) =
                        if let Some((u, url)) = parse_user_relay_input(&raw_user) {
                            state.username.set_text(&u);
                            state.relay_url.set_text(&url);
                            (u, url)
                        } else {
                            (raw_user, state.relay_url.text().to_string())
                        };
                    sync.send(SyncCommand::Login {
                        relay_url: final_url,
                        username: final_user,
                        password: state.password.text().to_string(),
                        device_name: state.device_name.text().to_string(),
                        keep_unlocked: state.keep_unlocked,
                    });
                    state.password.set_text("");
                }
            })
            .w(360.0)
            .gap(12.0);
        })
        .grow(1.0)
        .h_frac(1.0)
        .p(24.0)
        .bg(p.bg)
        .bd_left(1.0, p.border)
        .align_center()
        .justify_center();
    })
    .w_frac(1.0)
    .grow(1.0);
}

pub fn render_activity_view(ui: &mut UiContext, snap: &UiSnapshot, sync: &SyncHandle) {
    let p = Palette::default();

    ui.col(|ui| {
        ui.row(|ui| {
            ui.txt(&format!("Activity ({})", snap.activity.len()))
                .sz(15.0)
                .bold()
                .fg(p.text);
            if !snap.activity.is_empty()
                && ui
                    .btn("Clear")
                    .sz(11.5)
                    .px(10.0)
                    .py(4.0)
                    .no_bg()
                    .bd(1.0, p.border)
                    .fg(p.muted)
                    .clicked()
            {
                sync.send(SyncCommand::ClearActivity);
            }
        })
        .w_frac(1.0)
        .justify_between()
        .align_center();

        if snap.activity.is_empty() {
            ui.txt("No sync activity recorded yet.")
                .sz(12.5)
                .fg(p.muted);
        } else {
            ui.col(|ui| {
                for entry in &snap.activity {
                    ui.row(|ui| {
                        ui.txt(&entry.time_label).sz(11.0).fg(p.muted).w(82.0);
                        ui.txt(&entry.message)
                            .sz(12.0)
                            .fg(if entry.is_error { p.err_red } else { p.text });
                    })
                    .w_frac(1.0)
                    .gap(12.0)
                    .py(6.0)
                    .bd_bottom(1.0, p.border);
                }
            })
            .w_frac(1.0);
        }
    })
    .w_frac(1.0)
    .px(20.0)
    .py(18.0)
    .gap(12.0);
}

pub fn render_settings_view(
    ui: &mut UiContext,
    app: &mut App,
    snap: &UiSnapshot,
    state: &mut UiState,
    sync: &SyncHandle,
) {
    let p = Palette::default();

    ui.col(|ui| {
        // Section 1: Account & Preferences
        ui.col(|ui| {
            ui.txt("Account & Sync Preferences")
                .sz(14.0)
                .bold()
                .fg(p.text);

            ui.row(|ui| {
                ui.col(|ui| {
                    field_label(ui, "Relay URL", &p);
                    ui.input("settings_relay_url", &mut state.relay_url)
                        .w_frac(1.0)
                        .bg(p.surface)
                        .bd(1.0, p.border)
                        .px(10.0)
                        .py(7.0);
                })
                .grow(1.0)
                .gap(4.0);

                ui.col(|ui| {
                    field_label(ui, "This PC Name", &p);
                    ui.input("settings_device_name", &mut state.device_name)
                        .w_frac(1.0)
                        .bg(p.surface)
                        .bd(1.0, p.border)
                        .px(10.0)
                        .py(7.0);
                })
                .grow(1.0)
                .gap(4.0);
            })
            .w_frac(1.0)
            .gap(14.0);

            ui.col(|ui| {
                field_label(ui, "Default Sync Parent Folder", &p);
                ui.row(|ui| {
                    ui.input("settings_default_root", &mut state.default_sync_root)
                        .w_frac(1.0)
                        .bg(p.surface)
                        .bd(1.0, p.border)
                        .px(10.0)
                        .py(7.0);
                    if ui
                        .btn("Browse")
                        .sz(12.0)
                        .px(12.0)
                        .py(7.0)
                        .bg(p.surface_alt)
                        .bd(1.0, p.border)
                        .fg(p.text)
                        .clicked()
                    {
                        state.default_root_picker =
                            Some(app.pick_folder("Choose default parent folder for synced shares"));
                    }
                })
                .w_frac(1.0)
                .gap(8.0);
            })
            .w_frac(1.0)
            .gap(4.0);

            ui.row(|ui| {
                ui.checkbox("Keep signed in", &mut state.keep_unlocked);
                ui.checkbox("Auto-check updates", &mut state.auto_check_updates);
                let prev_autostart = state.start_on_login;
                ui.checkbox("Start on login (minimized)", &mut state.start_on_login);
                if state.start_on_login != prev_autostart {
                    let target = state.start_on_login;
                    std::thread::spawn(move || {
                        let _ = crate::os_integration::set_autostart(target);
                    });
                }
            })
            .gap(18.0)
            .wrap();

            ui.row(|ui| {
                if ui
                    .btn("Save Settings")
                    .sz(12.0)
                    .px(14.0)
                    .py(6.0)
                    .bg(p.ok_green)
                    .fg(p.bg)
                    .clicked()
                {
                    sync.send(SyncCommand::SaveSettings {
                        relay_url: state.relay_url.text().to_string(),
                        device_name: state.device_name.text().to_string(),
                        default_sync_root: PathBuf::from(state.default_sync_root.text().trim()),
                        keep_unlocked: state.keep_unlocked,
                        auto_check_updates: state.auto_check_updates,
                    });
                }
                if ui
                    .btn("Sign Out")
                    .sz(12.0)
                    .px(12.0)
                    .py(6.0)
                    .no_bg()
                    .bd(1.0, p.err_red)
                    .fg(p.err_red)
                    .clicked()
                {
                    sync.send(SyncCommand::SignOut);
                }
            })
            .gap(10.0)
            .pt(4.0);
        })
        .w_frac(1.0)
        .pb(18.0)
        .gap(10.0)
        .bd_bottom(1.0, p.border);

        // Section 2: Connected Devices
        render_devices_section(ui, snap, state, sync, &p);

        // Section 3: Relay Cache
        render_cache_section(ui, snap, sync, &p);

        // Section 4: App Updates
        render_updates_section(ui, app, snap, sync, &p);

        // Section 5: Admin Users (only visible to Admins)
        if snap.user_role == Some(UserRole::Admin) {
            render_admin_users_section(ui, snap, state, sync, &p);
        }
    })
    .w_frac(1.0)
    .px(20.0)
    .py(18.0)
    .gap(20.0);
}

fn render_devices_section(
    ui: &mut UiContext,
    snap: &UiSnapshot,
    state: &mut UiState,
    sync: &SyncHandle,
    p: &Palette,
) {
    ui.col(|ui| {
        ui.row(|ui| {
            ui.txt(&format!("Connected Devices ({})", snap.devices.len()))
                .sz(14.0)
                .bold()
                .fg(p.text);
            if ui
                .btn("Refresh")
                .sz(11.5)
                .px(9.0)
                .py(4.0)
                .no_bg()
                .fg(p.muted)
                .clicked()
            {
                sync.send(SyncCommand::RefreshDevices);
            }
        })
        .w_frac(1.0)
        .justify_between()
        .align_center();

        for dev in &snap.devices {
            ui.row(|ui| {
                ui.col(|ui| {
                    ui.row(|ui| {
                        ui.txt(&dev.name).sz(13.0).bold().fg(p.text);
                        if dev.is_self {
                            ui.txt("This PC").sz(11.0).bold().fg(p.ok_green);
                        }
                        ui.txt(if dev.online { "Online" } else { "Offline" })
                            .sz(11.5)
                            .fg(if dev.online { p.ok_green } else { p.muted });
                    })
                    .gap(10.0)
                    .align_center();
                    ui.txt(&format!("{}  -  {}", dev.device_id, dev.os))
                        .sz(11.0)
                        .fg(p.muted);
                })
                .gap(2.0);

                if !dev.is_self {
                    ui.row(|ui| {
                        if ui
                            .btn("Replace With This PC")
                            .sz(11.0)
                            .px(9.0)
                            .py(4.0)
                            .no_bg()
                            .bd(1.0, p.border)
                            .fg(p.text)
                            .clicked()
                        {
                            sync.send(SyncCommand::ReplaceDevice {
                                old_device_id: dev.device_id.clone(),
                            });
                        }
                        let confirming = state.confirm_delete_device.as_deref()
                            == Some(dev.device_id.as_str());
                        if confirming {
                            if ui
                                .btn("Confirm Remove")
                                .sz(11.0)
                                .px(9.0)
                                .py(4.0)
                                .bg(p.err_red)
                                .fg(p.text)
                                .clicked()
                            {
                                state.confirm_delete_device = None;
                                sync.send(SyncCommand::DeleteDevice(dev.device_id.clone()));
                            }
                            if ui
                                .btn("Cancel")
                                .sz(11.0)
                                .px(8.0)
                                .py(4.0)
                                .no_bg()
                                .fg(p.muted)
                                .clicked()
                            {
                                state.confirm_delete_device = None;
                            }
                        } else if ui
                            .btn("Remove")
                            .sz(11.0)
                            .px(9.0)
                            .py(4.0)
                            .no_bg()
                            .fg(p.err_red)
                            .clicked()
                        {
                            state.confirm_delete_device = Some(dev.device_id.clone());
                        }
                    })
                    .gap(6.0);
                }
            })
            .w_frac(1.0)
            .py(8.0)
            .justify_between()
            .align_center();
        }
    })
    .w_frac(1.0)
    .pb(14.0)
    .gap(6.0)
    .bd_bottom(1.0, p.border);
}

fn render_cache_section(ui: &mut UiContext, snap: &UiSnapshot, sync: &SyncHandle, p: &Palette) {
    ui.col(|ui| {
        ui.row(|ui| {
            ui.txt("Relay Transit Cache").sz(14.0).bold().fg(p.text);
            if ui
                .btn("Clear My Relay Cache")
                .sz(11.5)
                .px(10.0)
                .py(4.0)
                .no_bg()
                .bd(1.0, p.border)
                .fg(p.text)
                .clicked()
            {
                sync.send(SyncCommand::ClearRelayCache);
            }
        })
        .w_frac(1.0)
        .justify_between()
        .align_center();

        let summary = match &snap.cache_status {
            Some(c) => format!(
                "{} / {} used ({} chunks, auto-expires after {}h idle) - Clearing is safe; online PCs automatically re-upload chunks if an offline PC ever needs them.",
                deltadrop_common::format_bytes(c.used_bytes),
                deltadrop_common::format_bytes(c.max_bytes),
                c.chunk_count,
                c.ttl_hours
            ),
            None => "Cache status unavailable while offline.".to_string(),
        };
        ui.txt(&summary).sz(12.0).fg(p.muted);
    })
    .w_frac(1.0)
    .pb(14.0)
    .gap(6.0)
    .bd_bottom(1.0, p.border);
}

fn render_updates_section(
    ui: &mut UiContext,
    app: &mut App,
    snap: &UiSnapshot,
    sync: &SyncHandle,
    p: &Palette,
) {
    ui.col(|ui| {
        ui.row(|ui| {
            let ver_label = match &snap.server_version {
                Some(sv) => format!(
                    "Updates  -  Client v{}  |  Relay v{sv}",
                    updater::current_version()
                ),
                None => format!("Updates  -  Client v{}", updater::current_version()),
            };
            ui.txt(&ver_label).sz(14.0).bold().fg(p.text);
            if ui
                .btn("Check Now")
                .sz(11.5)
                .px(10.0)
                .py(4.0)
                .no_bg()
                .bd(1.0, p.border)
                .fg(p.text)
                .clicked()
            {
                sync.send(SyncCommand::CheckUpdates);
            }
        })
        .w_frac(1.0)
        .justify_between()
        .align_center();

        match &snap.update_status {
            UpdateStatus::Idle => {
                ui.txt("Clients automatically update on launch when your relay is running a newer version.")
                    .sz(12.0)
                    .fg(p.muted);
            }
            UpdateStatus::Checking => {
                ui.txt("Checking GitHub releases...").sz(12.0).fg(p.accent);
            }
            UpdateStatus::UpToDate(v) => {
                ui.txt(&format!("Up to date (v{v}).")).sz(12.0).fg(p.ok_green);
            }
            UpdateStatus::Available { version, .. } => {
                ui.row(|ui| {
                    ui.txt(&format!("Update available: {version}"))
                        .sz(12.0)
                        .fg(p.accent);
                    if ui
                        .btn("Download & Install")
                        .sz(11.5)
                        .px(10.0)
                        .py(4.0)
                        .bg(p.accent)
                        .fg(p.bg)
                        .clicked()
                    {
                        sync.send(SyncCommand::InstallUpdate);
                    }
                })
                .gap(10.0)
                .align_center();
            }
            UpdateStatus::Downloading(v) => {
                ui.txt(&format!("Downloading and verifying {v}..."))
                    .sz(12.0)
                    .fg(p.accent);
            }
            UpdateStatus::ReadyToRestart(v) => {
                ui.row(|ui| {
                    ui.txt(&format!("Update {v} staged and verified."))
                        .sz(12.0)
                        .fg(p.ok_green);
                    if ui
                        .btn("Restart to Apply")
                        .sz(11.5)
                        .px(12.0)
                        .py(4.0)
                        .bg(p.ok_green)
                        .fg(p.bg)
                        .clicked()
                        && updater::restart_self().is_ok()
                    {
                        app.remove_tray_icon();
                        app.request_exit();
                    }
                })
                .gap(10.0)
                .align_center();
            }
            UpdateStatus::Error(e) => {
                ui.txt(e).sz(12.0).fg(p.err_red);
            }
        }
    })
    .w_frac(1.0)
    .pb(14.0)
    .gap(6.0)
    .bd_bottom(1.0, p.border);
}

fn render_admin_users_section(
    ui: &mut UiContext,
    snap: &UiSnapshot,
    state: &mut UiState,
    sync: &SyncHandle,
    p: &Palette,
) {
    ui.col(|ui| {
        ui.row(|ui| {
            ui.txt("Relay Users (Admin)").sz(14.0).bold().fg(p.text);
            if ui
                .btn("Refresh")
                .sz(11.5)
                .px(9.0)
                .py(4.0)
                .no_bg()
                .fg(p.muted)
                .clicked()
            {
                sync.send(SyncCommand::AdminRefreshUsers);
            }
        })
        .w_frac(1.0)
        .justify_between()
        .align_center();

        ui.row(|ui| {
            ui.input("admin_new_user", &mut state.new_user_name)
                .placeholder("Username")
                .w(180.0)
                .bg(p.surface)
                .bd(1.0, p.border)
                .px(8.0)
                .py(5.0);
            let pw_sub = ui
                .password_input("admin_new_pass", &mut state.new_user_pass)
                .placeholder("Password (min 8 chars)")
                .submit_on_enter()
                .w(190.0)
                .bg(p.surface)
                .bd(1.0, p.border)
                .px(8.0)
                .py(5.0)
                .submitted();
            ui.checkbox("Admin", &mut state.new_user_is_admin);
            let create_clicked = ui
                .btn("Create User")
                .sz(12.0)
                .px(12.0)
                .py(5.0)
                .bg(p.ok_green)
                .fg(p.bg)
                .clicked();
            if create_clicked || pw_sub {
                let uname = state.new_user_name.text().trim().to_string();
                let pw = state.new_user_pass.text().to_string();
                if !uname.is_empty() && pw.len() >= 8 {
                    sync.send(SyncCommand::AdminCreateUser {
                        username: uname,
                        password: pw,
                        role: if state.new_user_is_admin {
                            UserRole::Admin
                        } else {
                            UserRole::User
                        },
                    });
                    state.new_user_name.set_text("");
                    state.new_user_pass.set_text("");
                    state.new_user_is_admin = false;
                } else {
                    state.local_feedback = Some(
                        "Username required and password must be at least 8 characters".to_string(),
                    );
                }
            }
        })
        .w_frac(1.0)
        .py(6.0)
        .gap(8.0)
        .align_center()
        .wrap();

        for u in &snap.admin_users {
            ui.col(|ui| {
                ui.row(|ui| {
                    ui.row(|ui| {
                        ui.txt(&u.username).sz(13.0).bold().fg(p.text);
                        ui.txt(if u.role == UserRole::Admin {
                            "Admin"
                        } else {
                            "User"
                        })
                        .sz(11.0)
                        .fg(p.accent);
                        if u.disabled {
                            ui.txt("Disabled").sz(11.0).fg(p.err_red);
                        }
                    })
                    .gap(10.0)
                    .align_center();

                    if u.id != snap.user_id {
                        ui.row(|ui| {
                            if ui
                                .btn("Reset Password")
                                .sz(11.0)
                                .px(8.0)
                                .py(4.0)
                                .no_bg()
                                .fg(p.text)
                                .clicked()
                            {
                                if state.reset_pw_user.as_deref() == Some(u.id.as_str()) {
                                    state.reset_pw_user = None;
                                } else {
                                    state.reset_pw_user = Some(u.id.clone());
                                    state.reset_pw_input.set_text("");
                                }
                            }
                            if ui
                                .btn(if u.disabled { "Enable" } else { "Disable" })
                                .sz(11.0)
                                .px(8.0)
                                .py(4.0)
                                .no_bg()
                                .fg(p.muted)
                                .clicked()
                            {
                                sync.send(SyncCommand::AdminSetUserDisabled {
                                    user_id: u.id.clone(),
                                    disabled: !u.disabled,
                                });
                            }
                            let confirming =
                                state.confirm_delete_user.as_deref() == Some(u.id.as_str());
                            if confirming {
                                if ui
                                    .btn("Confirm Delete")
                                    .sz(11.0)
                                    .px(8.0)
                                    .py(4.0)
                                    .bg(p.err_red)
                                    .fg(p.text)
                                    .clicked()
                                {
                                    state.confirm_delete_user = None;
                                    sync.send(SyncCommand::AdminDeleteUser(u.id.clone()));
                                }
                                if ui
                                    .btn("Cancel")
                                    .sz(11.0)
                                    .px(8.0)
                                    .py(4.0)
                                    .no_bg()
                                    .fg(p.muted)
                                    .clicked()
                                {
                                    state.confirm_delete_user = None;
                                }
                            } else if ui
                                .btn("Delete")
                                .sz(11.0)
                                .px(8.0)
                                .py(4.0)
                                .no_bg()
                                .fg(p.err_red)
                                .clicked()
                            {
                                state.confirm_delete_user = Some(u.id.clone());
                            }
                        })
                        .gap(6.0);
                    }
                })
                .w_frac(1.0)
                .justify_between()
                .align_center();

                if state.reset_pw_user.as_deref() == Some(u.id.as_str()) {
                    ui.row(|ui| {
                        let sub = ui
                            .password_input("admin_reset_pw", &mut state.reset_pw_input)
                            .placeholder("New password (min 8 chars)")
                            .submit_on_enter()
                            .w(220.0)
                            .bg(p.surface)
                            .bd(1.0, p.border)
                            .px(8.0)
                            .py(4.0)
                            .submitted();
                        let save = ui
                            .btn("Save Password")
                            .sz(11.0)
                            .px(9.0)
                            .py(4.0)
                            .bg(p.accent)
                            .fg(p.bg)
                            .clicked();
                        if save || sub {
                            let pw = state.reset_pw_input.text().to_string();
                            if pw.len() >= 8 {
                                sync.send(SyncCommand::AdminResetPassword {
                                    user_id: u.id.clone(),
                                    new_password: pw,
                                });
                                state.reset_pw_user = None;
                                state.reset_pw_input.set_text("");
                            } else {
                                state.local_feedback = Some(
                                    "New password must be at least 8 characters".to_string(),
                                );
                            }
                        }
                        if ui
                            .btn("Cancel")
                            .sz(11.0)
                            .px(8.0)
                            .py(4.0)
                            .no_bg()
                            .fg(p.muted)
                            .clicked()
                        {
                            state.reset_pw_user = None;
                            state.reset_pw_input.set_text("");
                        }
                    })
                    .w_frac(1.0)
                    .gap(6.0)
                    .align_center();
                }
            })
            .w_frac(1.0)
            .py(6.0)
            .gap(6.0);
        }
    })
    .w_frac(1.0)
    .gap(8.0);
}

fn field_label(ui: &mut UiContext, text: &str, p: &Palette) {
    ui.txt(text).sz(11.5).fg(p.muted);
}
