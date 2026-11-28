use std::collections::HashMap;
use std::time::Instant;

use lumenic::{Canvas2D, Color, Rect, UiContext};

use crate::sync::UiSnapshot;
use crate::ui::theme::Palette;

const MAX_PEERS: usize = 8;

pub struct TopologyState {
    pub node_positions: HashMap<String, (f32, f32)>,
    pub hovered_node: Option<String>,
    pub last_rect: Option<Rect>,
    pub started_at: Instant,
}

impl Default for TopologyState {
    fn default() -> Self {
        Self {
            node_positions: HashMap::new(),
            hovered_node: None,
            last_rect: None,
            started_at: Instant::now(),
        }
    }
}

struct NodeHit {
    id: String,
    label: String,
    sublabel: String,
    nx: f32,
    ny: f32,
    online: bool,
    is_relay: bool,
}

fn with_alpha(c: Color, a: f32) -> Color {
    Color::rgba(c.r, c.g, c.b, (a.clamp(0.0, 1.0) * 255.0) as u8)
}

fn draw_qbezier(canvas: &mut Canvas2D, a: [f32; 2], ctrl: [f32; 2], c: [f32; 2], width: f32, color: Color) {
    // Exact degree elevation from quadratic Bezier (a, ctrl, c) to cubic Bezier.
    let c1 = [
        a[0] + (2.0 / 3.0) * (ctrl[0] - a[0]),
        a[1] + (2.0 / 3.0) * (ctrl[1] - a[1]),
    ];
    let c2 = [
        c[0] + (2.0 / 3.0) * (ctrl[0] - c[0]),
        c[1] + (2.0 / 3.0) * (ctrl[1] - c[1]),
    ];
    canvas.bezier(a, c1, c2, c, width, color);
}

fn qbezier_pt(a: [f32; 2], b: [f32; 2], c: [f32; 2], t: f32) -> [f32; 2] {
    let it = 1.0 - t;
    [
        it * it * a[0] + 2.0 * it * t * b[0] + t * t * c[0],
        it * it * a[1] + 2.0 * it * t * b[1] + t * t * c[1],
    ]
}

fn draw_cloud(canvas: &mut Canvas2D, center: [f32; 2], scale: f32, accent: Color, t: f32) {
    let breathe = 1.0 + 0.025 * (t * 1.6).sin();
    let s = scale * breathe;
    let cx = center[0];
    let cy = center[1];

    // Soft atmospheric glow behind the cloud
    canvas.circle([cx, cy], 52.0 * s, with_alpha(accent, 0.06));
    canvas.circle([cx, cy], 36.0 * s, with_alpha(accent, 0.10));

    // Cloud puffs (layered dark fill + accent rim highlight)
    let fill = Color::rgba(24, 32, 40, 245);
    let rim = with_alpha(accent, 0.85);
    let puffs: [([f32; 2], f32); 4] = [
        ([cx - 21.0 * s, cy + 4.0 * s], 15.0 * s),
        ([cx + 21.0 * s, cy + 5.0 * s], 14.0 * s),
        ([cx - 7.0 * s, cy - 11.0 * s], 16.0 * s),
        ([cx + 8.0 * s, cy - 6.0 * s], 18.0 * s),
    ];

    for &(pt, rad) in &puffs {
        canvas.circle_stroke(pt, rad + 1.2, 1.8, rim);
    }
    canvas.rect(
        Rect {
            x: cx - 21.0 * s,
            y: cy + 3.0 * s,
            w: 42.0 * s,
            h: 16.0 * s,
        },
        fill,
        7.0 * s,
    );
    for &(pt, rad) in &puffs {
        canvas.circle(pt, rad, fill);
    }
    // Inner core luminescence
    canvas.circle([cx, cy + 1.0 * s], 9.0 * s, with_alpha(accent, 0.28));
    canvas.circle([cx, cy + 1.0 * s], 3.5 * s, with_alpha(accent, 0.95));
}

#[allow(clippy::too_many_arguments)]
fn draw_particle_beam(
    canvas: &mut Canvas2D,
    a: [f32; 2],
    ctrl: [f32; 2],
    c: [f32; 2],
    t: f32,
    speed: f32,
    count: usize,
    reverse: bool,
    tint: Color,
    intensity: f32,
) {
    for i in 0..count {
        let fi = i as f32 / count as f32;
        let raw = (fi + t * speed).fract();
        let phase = if reverse { 1.0 - raw } else { raw };
        let edge_fade = ((phase / 0.14).min(1.0) * ((1.0 - phase) / 0.14).min(1.0)).clamp(0.0, 1.0);
        let pos = qbezier_pt(a, ctrl, c, phase);
        let alpha = edge_fade * intensity;
        // Soft comet glow + bright particle head
        canvas.circle(pos, 7.5, with_alpha(tint, alpha * 0.22));
        canvas.circle(pos, 3.8, with_alpha(tint, alpha * 0.55));
        canvas.circle(pos, 1.8, with_alpha(tint, (alpha * 1.1).min(1.0)));
    }
}

fn draw_ambient_motes(canvas: &mut Canvas2D, center: [f32; 2], rx: f32, ry: f32, t: f32, tint: Color) {
    for i in 0..16 {
        let fi = i as f32;
        let ang = fi * 2.399_963 + t * (0.12 + (fi % 3.0) * 0.04);
        let rad_scale = 0.52 + ((fi * 0.19) % 0.58) + 0.06 * (t * 0.8 + fi).sin();
        let px = center[0] + ang.cos() * rx * rad_scale;
        let py = center[1] + ang.sin() * ry * rad_scale;
        let pulse = 0.25 + 0.75 * (0.5 + 0.5 * (t * 1.7 + fi * 1.4).sin());
        canvas.circle([px, py], 2.2, with_alpha(tint, 0.22 * pulse));
        canvas.circle([px, py], 1.0, with_alpha(tint, 0.55 * pulse));
    }
}

pub fn render_login_cloud_hero(ui: &mut UiContext, state: &TopologyState, p: &Palette) {
    let t = state.started_at.elapsed().as_secs_f32();
    let emerald = p.ok_green;
    let amber = p.accent;
    let hairline = p.border;

    ui.zstack(|ui| {
        ui.viewport("login_cloud_hero", |canvas, _scene| {
            let [w, h] = canvas.size();
            if w < 10.0 || h < 10.0 {
                return;
            }
            let center = [w * 0.50, h * 0.44];
            let n0 = [w * 0.20, h * 0.66];
            let n1 = [w * 0.80, h * 0.62];
            let n2 = [w * 0.52, h * 0.20];

            let c0 = [(n0[0] + center[0]) * 0.5 - 18.0, (n0[1] + center[1]) * 0.5 - 20.0];
            let c1 = [(n1[0] + center[0]) * 0.5 + 18.0, (n1[1] + center[1]) * 0.5 - 20.0];
            let c2 = [(n2[0] + center[0]) * 0.5 + 22.0, (n2[1] + center[1]) * 0.5];

            // Subtle orbit rings
            canvas.circle_stroke(center, 96.0, 1.0, with_alpha(hairline, 0.65));
            canvas.circle_stroke(center, 148.0, 1.0, with_alpha(hairline, 0.35));

            draw_ambient_motes(canvas, center, 155.0, 110.0, t, emerald);

            // Curved links
            draw_qbezier(canvas, n0, c0, center, 1.2, with_alpha(hairline, 0.85));
            draw_qbezier(canvas, n1, c1, center, 1.2, with_alpha(hairline, 0.85));
            draw_qbezier(canvas, n2, c2, center, 1.2, with_alpha(hairline, 0.85));

            // Animated particle streams
            draw_particle_beam(canvas, n0, c0, center, t, 0.28, 5, false, amber, 0.85);
            draw_particle_beam(canvas, n1, c1, center, t, 0.24, 5, true, emerald, 0.85);
            draw_particle_beam(canvas, n2, c2, center, t, 0.20, 4, false, emerald, 0.70);

            // Central cloud
            draw_cloud(canvas, center, 1.15, emerald, t);

            // 3 PC nodes
            for &(pt, col) in &[(n0, amber), (n1, emerald), (n2, emerald)] {
                canvas.circle(pt, 12.0, with_alpha(col, 0.14));
                canvas.circle(pt, 5.0, col);
                canvas.circle_stroke(pt, 9.5, 1.3, with_alpha(col, 0.70));
            }
        })
        .w_frac(1.0)
        .h_frac(1.0);

        ui.col(|ui| {
            ui.row(|ui| {
                ui.txt("DELTADROP").sz(15.0).bold().fg(p.text);
                ui.txt("E2E RELAY").sz(10.5).fg(p.ok_green);
            })
            .gap(10.0)
            .align_center();

            ui.col(|ui| {
                ui.txt("Encrypted folder sync across your PCs")
                    .sz(16.0)
                    .bold()
                    .fg(p.text);
                ui.txt("FastCDC delta chunks through your own relay.")
                    .sz(12.0)
                    .fg(p.muted);
                ui.txt("Zero-knowledge encryption before anything leaves disk.")
                    .sz(12.0)
                    .fg(p.muted);
            })
            .gap(4.0);
        })
        .w_frac(1.0)
        .h_frac(1.0)
        .p(28.0)
        .justify_between();
    })
    .w(430.0)
    .h_frac(1.0)
    .bg(p.surface);
}

pub fn render_topology_canvas(
    ui: &mut UiContext,
    snap: &UiSnapshot,
    state: &mut TopologyState,
) {
    let p = Palette::default();
    let t = state.started_at.elapsed().as_secs_f32();

    let peers: Vec<_> = snap
        .devices
        .iter()
        .filter(|d| !d.is_self)
        .take(MAX_PEERS)
        .collect();

    let relay_sub = if snap.relay_connected {
        match snap.relay_latency_ms {
            Some(ms) => format!("{ms} ms"),
            None => "Connected".to_string(),
        }
    } else {
        "Offline".to_string()
    };

    let mut hits = Vec::with_capacity(peers.len() + 2);
    hits.push(NodeHit {
        id: "__relay__".to_string(),
        label: "Relay Cloud".to_string(),
        sublabel: relay_sub,
        nx: 0.5,
        ny: 0.40,
        online: snap.relay_connected,
        is_relay: true,
    });
    hits.push(NodeHit {
        id: "__local__".to_string(),
        label: snap.device_name.clone(),
        sublabel: "This PC".to_string(),
        nx: 0.5,
        ny: 0.80,
        online: true,
        is_relay: false,
    });

    let peer_n = peers.len();
    for (idx, dev) in peers.iter().enumerate() {
        let frac = if peer_n == 1 {
            0.5
        } else {
            idx as f32 / (peer_n - 1) as f32
        };
        let angle = -std::f32::consts::PI * 0.86 + frac * std::f32::consts::PI * 0.72;
        let target_x = (0.5 + 0.34 * angle.cos()).clamp(0.14, 0.86);
        let target_y = (0.44 + 0.28 * angle.sin()).clamp(0.16, 0.56);
        let entry = state
            .node_positions
            .entry(dev.device_id.clone())
            .or_insert((target_x, target_y));
        entry.0 += (target_x - entry.0) * 0.14;
        entry.1 += (target_y - entry.1) * 0.14;

        hits.push(NodeHit {
            id: dev.device_id.clone(),
            label: dev.name.clone(),
            sublabel: if dev.online {
                format!("{} - Online", dev.os)
            } else {
                format!("{} - Offline", dev.os)
            },
            nx: entry.0,
            ny: entry.1,
            online: dev.online,
            is_relay: false,
        });
    }

    state.hovered_node = None;
    let mut hovered_idx: Option<usize> = None;
    if let (Some([px, py]), Some(r)) = (ui.pointer_pos(), state.last_rect) {
        if r.w > 10.0 && r.h > 10.0 && px >= r.x && px <= r.x + r.w && py >= r.y && py <= r.y + r.h
        {
            let ux = (px - r.x) / r.w;
            let uy = (py - r.y) / r.h;
            for (i, h) in hits.iter().enumerate() {
                let dx = (ux - h.nx) * (r.w / r.h);
                let dy = uy - h.ny;
                if (dx * dx + dy * dy).sqrt() < 0.09 {
                    state.hovered_node = Some(h.id.clone());
                    hovered_idx = Some(i);
                    break;
                }
            }
        }
    }

    let up_int = (snap.upload_bps as f32 / (8.0 * 1024.0 * 1024.0)).clamp(0.0, 1.0);
    let down_int = (snap.download_bps as f32 / (8.0 * 1024.0 * 1024.0)).clamp(0.0, 1.0);
    let syncing = snap.syncing_now;
    let relay_online = snap.relay_connected;

    let canvas_h = 250.0f32;
    let vp_w = state.last_rect.map(|r| r.w).unwrap_or(960.0);

    let mut measured_rect = state.last_rect;
    ui.zstack(|ui| {
        let vp_resp = ui
            .viewport("topology_canvas", |canvas, _scene| {
                let [w, h] = canvas.size();
                if w < 10.0 || h < 10.0 {
                    return;
                }
                let relay_pt = [w * 0.5, h * 0.40];
                let local_pt = [w * 0.5, h * 0.80];
                let r_col = if relay_online {
                    p.ok_green
                } else {
                    p.warn_amber
                };

                // Subtle orbit rings around the relay cloud
                canvas.circle_stroke(relay_pt, 74.0, 1.0, with_alpha(p.border, 0.55));
                canvas.circle_stroke(relay_pt, 126.0, 1.0, with_alpha(p.border, 0.30));

                // Ambient drifting cloud motes
                draw_ambient_motes(canvas, relay_pt, 170.0, 88.0, t, r_col);

                // Local PC <-> Relay curve + directional particle beams
                let local_ctrl = [relay_pt[0] + 24.0, (local_pt[1] + relay_pt[1]) * 0.5];
                let local_hov = matches!(hovered_idx, Some(0) | Some(1));
                let local_line_col = if local_hov {
                    with_alpha(p.ok_green, 0.80)
                } else {
                    with_alpha(p.border, 0.95)
                };
                draw_qbezier(canvas, local_pt, local_ctrl, relay_pt, 1.4, local_line_col);

                if up_int > 0.01 || syncing {
                    let spd = 0.42 + up_int * 0.85;
                    draw_particle_beam(
                        canvas,
                        local_pt,
                        local_ctrl,
                        relay_pt,
                        t,
                        spd,
                        7,
                        false,
                        p.accent,
                        0.65 + 0.35 * up_int,
                    );
                }
                if down_int > 0.01 || syncing {
                    let spd = 0.42 + down_int * 0.85;
                    draw_particle_beam(
                        canvas,
                        local_pt,
                        local_ctrl,
                        relay_pt,
                        t,
                        spd,
                        7,
                        true,
                        p.ok_green,
                        0.65 + 0.35 * down_int,
                    );
                }
                if up_int <= 0.01 && down_int <= 0.01 && !syncing && relay_online {
                    draw_particle_beam(
                        canvas,
                        local_pt,
                        local_ctrl,
                        relay_pt,
                        t,
                        0.18,
                        2,
                        false,
                        p.ok_green,
                        0.45,
                    );
                }

                // Peer PC <-> Relay curves + beams
                for (i, hit) in hits.iter().skip(2).enumerate() {
                    let peer_pt = [w * hit.nx, h * hit.ny];
                    let mid = [(peer_pt[0] + relay_pt[0]) * 0.5, (peer_pt[1] + relay_pt[1]) * 0.5];
                    let dx = relay_pt[0] - peer_pt[0];
                    let dy = relay_pt[1] - peer_pt[1];
                    let len = (dx * dx + dy * dy).sqrt().max(1.0);
                    let ctrl = [mid[0] - (dy / len) * 22.0, mid[1] + (dx / len) * 22.0];
                    let is_hov = hovered_idx == Some(i + 2) || hovered_idx == Some(0);
                    let line_col = if hit.online {
                        if is_hov {
                            with_alpha(p.ok_green, 0.80)
                        } else {
                            with_alpha(p.border, 0.90)
                        }
                    } else {
                        with_alpha(p.border, 0.45)
                    };
                    draw_qbezier(canvas, peer_pt, ctrl, relay_pt, 1.2, line_col);

                    if hit.online {
                        let (spd, cnt, inten) = if syncing {
                            (0.48, 6, 0.85)
                        } else {
                            (0.16, 2, 0.40)
                        };
                        draw_particle_beam(
                            canvas,
                            relay_pt,
                            ctrl,
                            peer_pt,
                            t,
                            spd,
                            cnt,
                            false,
                            p.ok_green,
                            inten,
                        );
                    }
                }

                // Relay Cloud (center)
                draw_cloud(canvas, relay_pt, 0.95, r_col, t);

                // Local PC node (double ring)
                canvas.circle(local_pt, 15.0, with_alpha(p.ok_green, 0.14));
                canvas.circle(local_pt, 5.5, p.ok_green);
                canvas.circle_stroke(local_pt, 9.5, 1.4, p.ok_green);
                canvas.circle_stroke(local_pt, 13.5, 1.0, with_alpha(p.ok_green, 0.45));

                // Peer PC nodes
                for (i, hit) in hits.iter().skip(2).enumerate() {
                    let peer_pt = [w * hit.nx, h * hit.ny];
                    let is_hov = hovered_idx == Some(i + 2);
                    if hit.online {
                        canvas.circle(
                            peer_pt,
                            13.0,
                            with_alpha(p.ok_green, if is_hov { 0.25 } else { 0.12 }),
                        );
                        canvas.circle(peer_pt, 5.0, p.ok_green);
                        canvas.circle_stroke(
                            peer_pt,
                            9.0,
                            1.3,
                            with_alpha(p.ok_green, if is_hov { 1.0 } else { 0.70 }),
                        );
                    } else {
                        let slate = Color::from_hex(0x4A5568);
                        canvas.circle(peer_pt, 4.2, slate);
                        // Segmented offline ring via arcs
                        for seg in 0..6 {
                            let a0 = seg as f32 * std::f32::consts::TAU / 6.0;
                            canvas.arc(peer_pt, 8.5, a0, a0 + 0.55, 1.2, with_alpha(slate, 0.75));
                        }
                    }
                }
            })
            .w_frac(1.0)
            .h(canvas_h);
        measured_rect = vp_resp.prev_rect();

        // Crisp on-canvas PC & Relay name labels positioned directly under each node
        for hit in &hits {
            let label_w = 140.0f32;
            let x = (hit.nx * vp_w - label_w * 0.5).clamp(8.0, (vp_w - label_w - 8.0).max(8.0));
            let y_offset = if hit.is_relay { 24.0 } else { 17.0 };
            let y = (hit.ny * canvas_h + y_offset).clamp(6.0, canvas_h - 32.0);
            let is_hov = state.hovered_node.as_deref() == Some(hit.id.as_str());
            let name_col = if is_hov {
                p.accent
            } else if hit.online {
                p.text
            } else {
                p.muted
            };

            ui.col(|ui| {
                ui.txt(&hit.label).sz(11.5).bold().fg(name_col);
                ui.txt(&hit.sublabel).sz(10.0).fg(if hit.online {
                    p.ok_green
                } else {
                    p.muted
                });
            })
            .w(label_w)
            .align_center()
            .gap(1.0)
            .rel_pos(x, y);
        }
    })
    .w_frac(1.0)
    .h(canvas_h)
    .bg(p.bg)
    .bd_bottom(1.0, p.border);

    state.last_rect = measured_rect;
}
