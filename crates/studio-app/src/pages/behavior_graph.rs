//! 03 Behavior Graph — filters, relationship canvas, inspector selection and evidence timeline.
//! Static schema/import relations are never presented as runtime causality; trusted evidence domains are colored separately.

use std::collections::BTreeMap;

use egui::{Color32, Layout, Pos2, Rect, RichText, ScrollArea, Sense, Shape, Stroke, Ui, Vec2};
use studio_core::ir::{AnalysisIR, ClaimState, TrustDomain};

use crate::app::app::StudioApp;
use crate::app::navigation::{BehaviorFilter, Page};
use crate::design_system::components::{button, card, graph_node, hline, section_title, status_label, tab_bar, tag, timeline_item, trust_label, ButtonKind, Status};
use crate::design_system::typography;
use crate::i18n::tr;
use crate::services::analysis_service::truncate_chars;
use crate::themes::Theme;

#[derive(Clone)]
enum NodeRef {
    Entity(String),
    Claim(usize),
    Evidence(usize),
}

#[derive(Clone)]
enum EdgeStyle {
    Static,
    Dynamic,
    Model,
}

#[derive(Clone)]
struct GNode {
    key: String,
    title: String,
    subtitle: String,
    col: usize,
    color: Color32,
    target: NodeRef,
}

#[derive(Clone)]
struct GEdge {
    from: String,
    to: String,
    style: EdgeStyle,
}

pub fn show(app: &mut StudioApp, ui: &mut Ui, ir: Option<&AnalysisIR>, theme: &Theme) {
    let p = theme.palette;
    let lang = app.lang;
    let Some(ir) = ir else {
        ui.label(RichText::new(tr(lang, "page.behavior.eyebrow")).color(p.muted).size(11.0).strong());
        ui.add_space(1.0);
        ui.label(RichText::new(tr(lang, "behavior.title")).color(p.text).font(typography::page_title()).strong());
        ui.add_space(4.0);
        ui.label(RichText::new(tr(lang, "behavior.no_sample")).color(p.muted).size(12.5));
        ui.add_space(12.0);
        card(theme).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            if crate::design_system::components::empty_state(ui, theme, tr(lang, "behavior.no_sample"), tr(lang, "behavior.desc"), Some(tr(lang, "dash.browse_local"))) {
                app.import_local_file();
            }
        });
        return;
    };

    ScrollArea::vertical().id_salt("behavior_page_scroll").auto_shrink([false, false]).show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new(format!("03 · {}", tr(lang, "page.behavior.eyebrow"))).color(p.muted).size(11.0).strong());
                ui.add_space(1.0);
                ui.label(RichText::new(tr(lang, "behavior.title")).color(p.text).font(typography::page_title()).strong());
                ui.add_space(2.0);
                ui.label(RichText::new(tr(lang, "behavior.desc")).color(p.muted).size(12.5));
            });
            ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                if button(ui, theme, tr(lang, "behavior.open_evidence"), ButtonKind::Secondary) { app.open_evidence_for_focus(ir); }
                if button(ui, theme, tr(lang, "behavior.open_workbench"), ButtonKind::Ghost) { app.open_workbench_for_focus(ir); }
            });
        });
        ui.add_space(8.0);
        super::focus_strip(app, ui, Some(ir), theme, Page::Behavior);

        // Filter bar
        card(theme).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                let tabs: Vec<(String, bool)> = BehaviorFilter::ALL.iter().map(|f| (f.label(lang).to_owned(), app.behavior_filter == *f)).collect();
                let refs: Vec<(&str, bool)> = tabs.iter().map(|(s, b)| (s.as_str(), *b)).collect();
                if let Some(i) = tab_bar(ui, theme, "behavior_filters", &refs) {
                    app.behavior_filter = BehaviorFilter::ALL[i];
                }
                ui.add_space(8.0);
                if button(ui, theme, if app.behavior_show_edges { tr(lang, "behavior.edges_on") } else { tr(lang, "behavior.edges_off") }, if app.behavior_show_edges { ButtonKind::Secondary } else { ButtonKind::Ghost }) {
                    app.behavior_show_edges = !app.behavior_show_edges;
                }
                ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(RichText::new(tr(lang, "behavior.static_note")).color(p.muted).size(10.8));
                });
            });
        });
        ui.add_space(8.0);

        let (nodes, edges) = build_graph(app, ir, theme);
        let avail_w = ui.available_width().max(360.0);
        let ncols = match app.behavior_filter {
            BehaviorFilter::All => 5,
            BehaviorFilter::StaticClues | BehaviorFilter::DynamicObserved | BehaviorFilter::Claims => 3,
        };
        let mut per_col: Vec<Vec<&GNode>> = vec![Vec::new(); ncols];
        for n in &nodes {
            let col = n.col.min(ncols - 1);
            per_col[col].push(n);
        }
        let max_rows = per_col.iter().map(|c| c.len()).max().unwrap_or(1).max(1);
        let canvas_h = (34.0 + max_rows as f32 * (44.0 + 12.0) + 18.0).max(220.0);
        let mut selected_key: Option<String> = None;

        card(theme).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                section_title(ui, theme, tr(lang, "behavior.canvas_title"), "");
                ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                    legend_item(ui, theme, p.warning, tr(lang, "behavior.legend.model"));
                    legend_item(ui, theme, p.accent, tr(lang, "behavior.legend.dynamic"));
                    legend_item(ui, theme, p.muted, tr(lang, "behavior.legend.static"));
                });
            });
            ui.add_space(6.0);
            let (resp, _) = ui.allocate_painter(Vec2::new(avail_w - 28.0, canvas_h), Sense::click());
            let rect = resp.rect;
            let painter = ui.painter_at(rect);
            painter.rect_filled(rect, 6.0, p.code_bg);
            painter.rect_stroke(rect, 6.0, Stroke::new(1.0_f32, p.border));
            let pad_x = 12.0;
            let gap_x = 14.0;
            let node_w = (((rect.width() - pad_x * 2.0 - gap_x * (ncols as f32 - 1.0)) as f64 / ncols as f64).clamp(82.0, 210.0)) as f32;
            let total_w = node_w * ncols as f32 + gap_x * (ncols as f32 - 1.0);
            let left = rect.left() + ((rect.width() - total_w) * 0.5).max(pad_x);
            let node_h = 44.0;
            let gap_y = 12.0;
            let top = rect.top() + 26.0;

            // Column captions
            let headers = match app.behavior_filter {
                BehaviorFilter::DynamicObserved => ["", tr(lang, "behavior.col.dynamic_claims"), tr(lang, "behavior.col.evidence"), "", ""],
                BehaviorFilter::Claims => ["", tr(lang, "behavior.col.claims"), tr(lang, "behavior.col.evidence"), "", ""],
                BehaviorFilter::StaticClues => [tr(lang, "behavior.col.source"), tr(lang, "behavior.col.static_clues"), tr(lang, "behavior.col.imports"), "", ""],
                BehaviorFilter::All => [tr(lang, "behavior.col.source"), tr(lang, "behavior.col.static_clues"), tr(lang, "behavior.col.imports"), tr(lang, "behavior.col.claims"), tr(lang, "behavior.col.evidence")],
            };
            for c in 0..ncols {
                let x = left + c as f32 * (node_w + gap_x);
                if c < headers.len() && !headers[c].is_empty() {
                    painter.text(Pos2::new(x + 2.0, rect.top() + 12.0), egui::Align2::LEFT_CENTER, headers[c], typography::aux(), p.muted);
                }
            }

            // Node layout
            let mut placed: BTreeMap<String, Rect> = BTreeMap::new();
            for (c, col_nodes) in per_col.iter().enumerate() {
                for (r, node) in col_nodes.iter().enumerate() {
                    let x = left + c as f32 * (node_w + gap_x);
                    let y = top + r as f32 * (node_h + gap_y);
                    placed.insert(node.key.clone(), Rect::from_min_size(Pos2::new(x, y), Vec2::new(node_w, node_h)));
                }
            }

            // Edges first (behind nodes)
            if app.behavior_show_edges {
                let mut drawn = 0usize;
                for edge in &edges {
                    if drawn >= 90 { break; }
                    let (Some(a), Some(b)) = (placed.get(&edge.from), placed.get(&edge.to)) else { continue; };
                    let (start, end) = if a.center().x <= b.center().x {
                        (Pos2::new(a.right(), a.center().y), Pos2::new(b.left(), b.center().y))
                    } else {
                        (Pos2::new(a.left(), a.center().y), Pos2::new(b.right(), b.center().y))
                    };
                    let (color, width, dashed): (Color32, f32, bool) = match edge.style {
                        EdgeStyle::Static => (p.muted, 1.0_f32, false),
                        EdgeStyle::Dynamic => (p.accent, 1.5_f32, false),
                        EdgeStyle::Model => (p.warning, 1.3_f32, true),
                    };
                    let mid_x = (start.x + end.x) * 0.5;
                    let points = vec![start, Pos2::new(mid_x, start.y), Pos2::new(mid_x, end.y), end];
                    let arrow_from = points[2];
                    if dashed {
                        for w in points.windows(2) { dashed_segment(&painter, w[0], w[1], Stroke::new(width, color)); }
                    } else {
                        painter.add(Shape::line(points, Stroke::new(width, color)));
                    }
                    arrow_head(&painter, arrow_from, end, color);
                    drawn += 1;
                }
            }

            // Hover / selected detection
            let pointer = resp.hover_pos();
            let mut hovered_key: Option<String> = None;
            for (key, nr) in &placed {
                if nr.contains(pointer.unwrap_or(Pos2::new(-9999.0, -9999.0))) { hovered_key = Some(key.clone()); }
            }
            let selected_node_key = selected_node_for(app, &nodes);

            // Nodes
            for node in &nodes {
                let Some(nr) = placed.get(&node.key) else { continue; };
                let selected = selected_node_key.as_deref() == Some(node.key.as_str()) || hovered_key.as_deref() == Some(node.key.as_str());
                let dashed = matches!(app.behavior_filter, BehaviorFilter::DynamicObserved) && matches!(node.target, NodeRef::Claim(i) if ir.claims.get(i).map(|c| c.dynamic_observation != "NotObserved").unwrap_or(false));
                graph_node(ui, theme, nr.min, nr.size(), &node.title, &node.subtitle, node.color, selected, dashed);
            }

            if let Some(hk) = &hovered_key {
                if let Some(n) = nodes.iter().find(|n| &n.key == hk) {
                    painter.text(Pos2::new(rect.left() + 12.0, rect.bottom() - 12.0), egui::Align2::LEFT_CENTER, format!("{} · {}", n.title, n.subtitle), typography::aux(), p.muted);
                }
            }
            if resp.clicked() {
                if let Some(pos) = resp.interact_pointer_pos() {
                    if let Some((key, _)) = placed.iter().find(|(_, r)| r.contains(pos)) {
                        selected_key = Some(key.clone());
                    }
                }
            }
        });
        if let Some(key) = selected_key {
            if let Some(node) = nodes.iter().find(|n| n.key == key) {
                app.behavior_selected_node = Some(key);
                match &node.target {
                    NodeRef::Entity(id) => app.select_entity(id.clone()),
                    NodeRef::Claim(i) => app.select_claim(*i),
                    NodeRef::Evidence(i) => app.select_evidence(*i),
                }
                if matches!(app.behavior_filter, BehaviorFilter::DynamicObserved) && matches!(node.target, NodeRef::Evidence(_)) {
                    app.evidence_tab = crate::app::navigation::EvidenceTab::Evidence;
                }
            }
        }
        ui.add_space(8.0);

        // Timeline
        card(theme).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                section_title(ui, theme, tr(lang, "behavior.timeline_title"), tr(lang, "behavior.timeline_desc"));
                ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                    tag(ui, theme, &format!("{} {}", ir.evidence.len(), tr(lang, "ev.tab.evidence")));
                });
            });
            ui.add_space(4.0);
            hline(ui, theme);
            ui.add_space(4.0);
            if ir.evidence.is_empty() {
                ui.label(RichText::new(tr(lang, "behavior.timeline_empty")).color(p.muted).size(12.0));
                return;
            }
            let rows: Vec<(usize, Status, String, String, String)> = ir.evidence.iter().enumerate().map(|(i, e)| {
                let (st, domain_label) = match e.trust_domain {
                    TrustDomain::HostObserved => (Status::Confirmed, tr(lang, "trust.host")),
                    TrustDomain::GuestObserved => (Status::Detected, tr(lang, "trust.guest")),
                    TrustDomain::ToolDerived => (Status::Unknown, tr(lang, "trust.tool")),
                    TrustDomain::ModelInferred => (Status::Pending, tr(lang, "trust.model")),
                };
                let time = e.created_at.get(11..19).unwrap_or("").to_string();
                let detail = format!("{} · {} · {} · {}", if matches!(e.trust_domain, TrustDomain::GuestObserved) { tr(lang, "behavior.timeline.dynamic") } else { tr(lang, "behavior.timeline.static") }, domain_label, e.kind, truncate_chars(&e.summary, 110));
                (i, st, e.title.clone(), time, detail)
            }).collect();
            let mut clicked_ev: Option<usize> = None;
            for (i, st, title, time, detail) in rows.into_iter().take(14) {
                let selected = app.selected_evidence == Some(i);
                let resp = timeline_item(ui, theme, st, &title, &time, &detail, selected);
                if resp.clicked() { clicked_ev = Some(i); }
            }
            if let Some(i) = clicked_ev { app.select_evidence(i); app.behavior_selected_node = Some(format!("evidence:{}", i)); }
        });
    });
}

fn legend_item(ui: &mut Ui, theme: &Theme, color: Color32, label: &str) {
    let p = theme.palette;
    let (rect, _) = ui.allocate_exact_size(Vec2::new(26.0, 14.0), Sense::hover());
    ui.painter().line_segment([Pos2::new(rect.left(), rect.center().y), Pos2::new(rect.right(), rect.center().y)], Stroke::new(1.6_f32, color));
    let _ = p;
    ui.label(RichText::new(label).color(p.muted).size(10.8));
}

fn selected_node_for(app: &StudioApp, nodes: &[GNode]) -> Option<String> {
    for n in nodes {
        let is_sel = match &n.target {
            NodeRef::Entity(id) => app.selected_entity.as_deref() == Some(id.as_str()),
            NodeRef::Claim(i) => app.selected_claim == Some(*i),
            NodeRef::Evidence(i) => app.selected_evidence == Some(*i),
        };
        if is_sel { return Some(n.key.clone()); }
    }
    app.behavior_selected_node.clone()
}

fn build_graph(app: &StudioApp, ir: &AnalysisIR, theme: &Theme) -> (Vec<GNode>, Vec<GEdge>) {
    let p = theme.palette;
    let lang = app.lang;
    let mut nodes: Vec<GNode> = Vec::new();
    let mut edges: Vec<GEdge> = Vec::new();
    let filter = app.behavior_filter;

    // Sample + module entity nodes for static/all filters
    let show_static = matches!(filter, BehaviorFilter::All | BehaviorFilter::StaticClues);
    if show_static {
        let mut samples: Vec<_> = ir.entities.iter().filter(|e| e.kind == "sample").take(1).collect();
        let mut modules: Vec<_> = ir.entities.iter().filter(|e| e.kind == "module").take(2).collect();
        samples.append(&mut modules);
        for e in samples {
            nodes.push(GNode {
                key: format!("entity:{}", e.id),
                title: e.name.clone(),
                subtitle: if e.kind == "sample" { format!("sample · {}", ir.sample.format.to_uppercase()) } else { "module".into() },
                col: 0,
                color: p.kind_color(&e.kind),
                target: NodeRef::Entity(e.id.clone()),
            });
        }
    } else {
        // Keep the case context anchor in dynamic/claims views as well.
        if let Some(e) = ir.entities.iter().find(|e| e.kind == "sample").or_else(|| ir.entities.first()) {
            nodes.push(GNode {
                key: format!("entity:{}", e.id),
                title: e.name.clone(),
                subtitle: format!("sample · {}", ir.sample.format.to_uppercase()),
                col: 0,
                color: p.accent,
                target: NodeRef::Entity(e.id.clone()),
            });
        }
    }

    // Library and import nodes for static/all
    if show_static {
        for e in ir.entities.iter().filter(|e| e.kind == "library").take(5) {
            nodes.push(GNode { key: format!("entity:{}", e.id), title: e.name.clone(), subtitle: "library".into(), col: 1, color: p.kind_color(&e.kind), target: NodeRef::Entity(e.id.clone()) });
        }
        for e in ir.entities.iter().filter(|e| e.kind == "import").take(8) {
            nodes.push(GNode { key: format!("entity:{}", e.id), title: e.name.clone(), subtitle: "import".into(), col: 2, color: p.kind_color(&e.kind), target: NodeRef::Entity(e.id.clone()) });
        }
    }

    // Claims and Evidence selection
    let mut claim_indices: Vec<usize> = Vec::new();
    match filter {
        BehaviorFilter::StaticClues => {}
        BehaviorFilter::DynamicObserved => {
            for (i, c) in ir.claims.iter().enumerate() {
                if c.dynamic_observation != "NotObserved" && !c.dynamic_observation.is_empty() { claim_indices.push(i); }
            }
            claim_indices.truncate(6);
        }
        BehaviorFilter::Claims => {
            for (i, _c) in ir.claims.iter().enumerate() { claim_indices.push(i); }
            claim_indices.truncate(8);
        }
        BehaviorFilter::All => {
            // Prefer dynamic-confirmed, then contradicted, then remaining claims.
            let mut ordered: Vec<usize> = ir.claims.iter().enumerate().filter(|(_, c)| c.dynamic_observation != "NotObserved" && !c.dynamic_observation.is_empty()).map(|(i, _)| i).collect();
            for (i, c) in ir.claims.iter().enumerate() {
                if !ordered.contains(&i) && matches!(c.state, ClaimState::Contradicted | ClaimState::Confirmed) { ordered.push(i); }
            }
            for i in 0..ir.claims.len() { if !ordered.contains(&i) { ordered.push(i); } }
            ordered.truncate(4);
            claim_indices = ordered;
        }
    }
    let claim_col = match filter {
        BehaviorFilter::DynamicObserved => 1,
        BehaviorFilter::Claims => 1,
        BehaviorFilter::All => 3,
        BehaviorFilter::StaticClues => 3,
    };
    for ci in &claim_indices {
        if let Some(c) = ir.claims.get(*ci) {
            let st = Status::from_claim_state(c.state.clone());
            let dynamic = c.dynamic_observation != "NotObserved" && !c.dynamic_observation.is_empty();
            nodes.push(GNode {
                key: format!("claim:{}", ci),
                title: format!("{} · {}", c.category, status_label(st, lang)),
                subtitle: format!("{} · {}", if dynamic { tr(lang, "behavior.timeline.dynamic") } else { tr(lang, "behavior.timeline.static") }, truncate_chars(&c.statement, 46)),
                col: claim_col,
                color: p.status_color(st),
                target: NodeRef::Claim(*ci),
            });
        }
    }

    // Evidence nodes
    let mut evidence_indices: Vec<usize> = Vec::new();
    match filter {
        BehaviorFilter::StaticClues => {}
        BehaviorFilter::DynamicObserved => {
            for ci in &claim_indices {
                if let Some(c) = ir.claims.get(*ci) {
                    for eid in &c.evidence_ids {
                        if let Some((ei, _)) = ir.evidence.iter().enumerate().find(|(_, e)| &e.id == eid) {
                            if !evidence_indices.contains(&ei) { evidence_indices.push(ei); }
                        }
                    }
                }
            }
            for (i, e) in ir.evidence.iter().enumerate() {
                if matches!(e.trust_domain, TrustDomain::GuestObserved) && !evidence_indices.contains(&i) { evidence_indices.push(i); }
            }
            evidence_indices.truncate(6);
        }
        BehaviorFilter::Claims => {
            for ci in &claim_indices {
                if let Some(c) = ir.claims.get(*ci) {
                    for eid in &c.evidence_ids {
                        if let Some((ei, _)) = ir.evidence.iter().enumerate().find(|(_, e)| &e.id == eid) {
                            if !evidence_indices.contains(&ei) { evidence_indices.push(ei); }
                        }
                    }
                }
            }
            evidence_indices.truncate(8);
        }
        BehaviorFilter::All => {
            // Prefer guest-observed then model-inferred then host/tool evidence.
            for want in [TrustDomain::GuestObserved, TrustDomain::ModelInferred, TrustDomain::HostObserved, TrustDomain::ToolDerived] {
                for (i, e) in ir.evidence.iter().enumerate() {
                    if e.trust_domain == want && !evidence_indices.contains(&i) { evidence_indices.push(i); }
                }
            }
            evidence_indices.truncate(5);
        }
    }
    let evidence_col = if matches!(filter, BehaviorFilter::All) { 4 } else { 2 };
    for ei in &evidence_indices {
        if let Some(e) = ir.evidence.get(*ei) {
            nodes.push(GNode {
                key: format!("evidence:{}", ei),
                title: e.title.clone(),
                subtitle: format!("{} · {}", e.kind, trust_label(&e.trust_domain, lang)),
                col: evidence_col,
                color: p.trust_color(&e.trust_domain),
                target: NodeRef::Evidence(*ei),
            });
        }
    }

    // Static relation edges (only when both endpoints are present and filter includes static clues)
    if show_static {
        for rel in &ir.relations {
            let from = format!("entity:{}", rel.from);
            let to = format!("entity:{}", rel.to);
            if nodes.iter().any(|n| n.key == from) && nodes.iter().any(|n| n.key == to) {
                edges.push(GEdge { from, to, style: EdgeStyle::Static });
            }
        }
    }
    // Claim → Evidence edges derive directly from Claim.evidence_ids
    for ci in &claim_indices {
        if let Some(c) = ir.claims.get(*ci) {
            for eid in &c.evidence_ids {
                if let Some((ei, e)) = ir.evidence.iter().enumerate().find(|(_, e)| &e.id == eid) {
                    if nodes.iter().any(|n| n.key == format!("evidence:{}", ei)) {
                        let style = match e.trust_domain {
                            TrustDomain::GuestObserved => EdgeStyle::Dynamic,
                            TrustDomain::ModelInferred => EdgeStyle::Model,
                            _ => EdgeStyle::Dynamic,
                        };
                        edges.push(GEdge { from: format!("claim:{}", ci), to: format!("evidence:{}", ei), style });
                    }
                }
            }
        }
    }
    // Edge dedup
    let mut seen = std::collections::BTreeSet::new();
    edges.retain(|e| seen.insert(format!("{}->{}", e.from, e.to)));
    (nodes, edges)
}

fn arrow_head(painter: &egui::Painter, from: Pos2, tip: Pos2, color: Color32) {
    let dir = (tip - from).normalized();
    if !dir.is_finite() { return; }
    let normal = Vec2::new(-dir.y, dir.x);
    let back = tip - dir * 6.0;
    let p1 = back + normal * 3.0;
    let p2 = back - normal * 3.0;
    painter.add(Shape::convex_polygon(vec![tip, p1, p2], color, Stroke::NONE));
}

fn dashed_segment(painter: &egui::Painter, a: Pos2, b: Pos2, stroke: Stroke) {
    let len = (b - a).length();
    if len <= 0.5 { return; }
    let dir = (b - a) / len;
    let mut d = 0.0;
    while d < len {
        let end = (d + 5.0).min(len);
        painter.line_segment([a + dir * d, a + dir * end], stroke);
        d += 9.0;
    }
}
