use egui::{Color32, Painter, Pos2, Rect, Shape, Stroke, Vec2};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Icon {
    Home,
    Workbench,
    Graph,
    Evidence,
    Runtime,
    Agent,
    Settings,
    Docs,
    ToolPacks,
    Search,
    ChevronDown,
    ChevronRight,
    Close,
    Plus,
    Refresh,
    Play,
    Shield,
    Check,
    Warning,
    Folder,
    Menu,
    Sun,
    Moon,
    PanelLeft,
    PanelRight,
    PanelBottom,
    Copy,
    External,
    More,
}

pub fn paint_icon(painter: &Painter, rect: Rect, icon: Icon, color: Color32, width: f32) {
    let r = rect.shrink(rect.width().min(rect.height()) * 0.18);
    let c = r.center();
    let s = Stroke::new(width, color);
    match icon {
        Icon::Home => {
            let roof = vec![
                Pos2::new(r.left(), r.center().y - 1.0),
                Pos2::new(c.x, r.top()),
                Pos2::new(r.right(), r.center().y - 1.0),
            ];
            painter.add(Shape::line(roof, s));
            painter.rect_stroke(Rect::from_min_max(Pos2::new(r.left() + 3.0, r.center().y - 1.0), Pos2::new(r.right() - 3.0, r.bottom())), 1.5, s);
        }
        Icon::Workbench => {
            painter.rect_stroke(r, 2.0, s);
            painter.line_segment([Pos2::new(r.left() + r.width() * 0.30, r.top()), Pos2::new(r.left() + r.width() * 0.30, r.bottom())], s);
            painter.line_segment([Pos2::new(r.left() + r.width() * 0.68, r.top()), Pos2::new(r.left() + r.width() * 0.68, r.bottom())], s);
        }
        Icon::Graph => {
            let a = Pos2::new(c.x, r.top() + 3.0);
            let b = Pos2::new(r.left() + 3.0, r.bottom() - 2.0);
            let d = Pos2::new(r.right() - 3.0, r.bottom() - 2.0);
            painter.line_segment([a, b], s);
            painter.line_segment([a, d], s);
            painter.line_segment([b, d], s);
            for p in [a, b, d] { painter.circle_filled(p, 2.4, color); }
        }
        Icon::Evidence => {
            painter.rect_stroke(r, 2.0, s);
            for i in 0..3 {
                let y = r.top() + 4.0 + i as f32 * 4.5;
                painter.line_segment([Pos2::new(r.left() + 4.0, y), Pos2::new(r.right() - 4.0 - i as f32 * 2.0, y)], s);
            }
        }
        Icon::Runtime => {
            painter.rect_stroke(r, 2.0, s);
            let tri = vec![
                Pos2::new(c.x - 2.6, r.top() + 3.5),
                Pos2::new(c.x + 4.0, c.y),
                Pos2::new(c.x - 2.6, r.bottom() - 3.5),
            ];
            painter.add(Shape::convex_polygon(tri, color, Stroke::NONE));
        }
        Icon::Agent => {
            painter.rect_stroke(r.shrink2(Vec2::new(0.0, 3.0)), 3.0, s);
            painter.circle_filled(Pos2::new(c.x - 3.0, c.y - 0.5), 1.4, color);
            painter.circle_filled(Pos2::new(c.x + 3.0, c.y - 0.5), 1.4, color);
            painter.line_segment([Pos2::new(c.x, r.top() + 2.0), Pos2::new(c.x, r.top() - 1.0)], s);
        }
        Icon::Settings => {
            painter.circle_stroke(c, r.width() * 0.24, s);
            for i in 0..8 {
                let a = i as f32 * std::f32::consts::TAU / 8.0;
                let p0 = Pos2::new(c.x + a.cos() * r.width() * 0.34, c.y + a.sin() * r.width() * 0.34);
                let p1 = Pos2::new(c.x + a.cos() * r.width() * 0.48, c.y + a.sin() * r.width() * 0.48);
                painter.line_segment([p0, p1], s);
            }
        }
        Icon::Docs => {
            painter.rect_stroke(r, 2.0, s);
            painter.line_segment([Pos2::new(r.left() + 4.0, r.top() + 5.0), Pos2::new(r.right() - 4.0, r.top() + 5.0)], s);
            painter.line_segment([Pos2::new(r.left() + 4.0, r.top() + 9.0), Pos2::new(r.right() - 6.0, r.top() + 9.0)], s);
            painter.line_segment([Pos2::new(r.left() + 4.0, r.top() + 13.0), Pos2::new(r.right() - 7.0, r.top() + 13.0)], s);
        }
        Icon::ToolPacks => {
            let gap = 2.0;
            let w = (r.width() - gap) / 2.0;
            let h = (r.height() - gap) / 2.0;
            for (dx, dy) in [(0.0, 0.0), (w + gap, 0.0), (0.0, h + gap), (w + gap, h + gap)] {
                painter.rect_stroke(Rect::from_min_size(Pos2::new(r.left() + dx, r.top() + dy), Vec2::new(w, h)), 1.2, s);
            }
        }
        Icon::Search => {
            painter.circle_stroke(Pos2::new(c.x - 1.5, c.y - 1.5), r.width() * 0.30, s);
            painter.line_segment([Pos2::new(c.x + 1.5, c.y + 1.5), Pos2::new(r.right(), r.bottom())], s);
        }
        Icon::ChevronDown => {
            painter.add(Shape::line(vec![Pos2::new(r.left() + 2.0, c.y - 2.0), Pos2::new(c.x, c.y + 2.5), Pos2::new(r.right() - 2.0, c.y - 2.0)], s));
        }
        Icon::ChevronRight => {
            painter.add(Shape::line(vec![Pos2::new(c.x - 2.0, r.top() + 2.0), Pos2::new(c.x + 2.5, c.y), Pos2::new(c.x - 2.0, r.bottom() - 2.0)], s));
        }
        Icon::Close => {
            painter.line_segment([Pos2::new(r.left() + 2.0, r.top() + 2.0), Pos2::new(r.right() - 2.0, r.bottom() - 2.0)], s);
            painter.line_segment([Pos2::new(r.right() - 2.0, r.top() + 2.0), Pos2::new(r.left() + 2.0, r.bottom() - 2.0)], s);
        }
        Icon::Plus => {
            painter.line_segment([Pos2::new(r.left(), c.y), Pos2::new(r.right(), c.y)], s);
            painter.line_segment([Pos2::new(c.x, r.top()), Pos2::new(c.x, r.bottom())], s);
        }
        Icon::Refresh => {
            painter.circle_stroke(c, r.width() * 0.38, s);
            let p = Pos2::new(c.x + r.width() * 0.38, c.y - r.width() * 0.05);
            painter.add(Shape::line(vec![Pos2::new(p.x - 3.0, p.y - 2.0), p, Pos2::new(p.x - 1.0, p.y + 3.0)], s));
        }
        Icon::Play => {
            let tri = vec![Pos2::new(r.left() + 2.0, r.top()), Pos2::new(r.right(), c.y), Pos2::new(r.left() + 2.0, r.bottom())];
            painter.add(Shape::convex_polygon(tri, color, Stroke::NONE));
        }
        Icon::Shield => {
            let pts = vec![
                Pos2::new(c.x, r.top()),
                Pos2::new(r.right(), r.top() + 4.0),
                Pos2::new(r.right() - 1.5, r.bottom() - 4.0),
                Pos2::new(c.x, r.bottom()),
                Pos2::new(r.left() + 1.5, r.bottom() - 4.0),
                Pos2::new(r.left(), r.top() + 4.0),
            ];
            painter.add(Shape::convex_polygon(pts, Color32::TRANSPARENT, s));
        }
        Icon::Check => {
            painter.add(Shape::line(vec![Pos2::new(r.left() + 1.0, c.y), Pos2::new(c.x - 1.0, r.bottom() - 2.0), Pos2::new(r.right() - 1.0, r.top() + 2.0)], s));
        }
        Icon::Warning => {
            let pts = vec![Pos2::new(c.x, r.top()), Pos2::new(r.right(), r.bottom()), Pos2::new(r.left(), r.bottom())];
            painter.add(Shape::convex_polygon(pts, Color32::TRANSPARENT, s));
            painter.line_segment([Pos2::new(c.x, r.top() + 5.0), Pos2::new(c.x, r.bottom() - 4.0)], s);
            painter.circle_filled(Pos2::new(c.x, r.bottom() - 2.0), 0.9, color);
        }
        Icon::Folder => {
            let pts = vec![
                Pos2::new(r.left(), r.top() + 3.0),
                Pos2::new(c.x - 2.0, r.top() + 3.0),
                Pos2::new(c.x, r.top() + 5.0),
                Pos2::new(r.right(), r.top() + 5.0),
                Pos2::new(r.right(), r.bottom()),
                Pos2::new(r.left(), r.bottom()),
            ];
            painter.add(Shape::convex_polygon(pts, Color32::TRANSPARENT, s));
        }
        Icon::Menu => {
            for i in 0..3 {
                let y = r.top() + 3.0 + i as f32 * 4.5;
                painter.line_segment([Pos2::new(r.left(), y), Pos2::new(r.right(), y)], s);
            }
        }
        Icon::Sun => {
            painter.circle_stroke(c, r.width() * 0.22, s);
            for i in 0..8 {
                let a = i as f32 * std::f32::consts::TAU / 8.0;
                let p0 = Pos2::new(c.x + a.cos() * r.width() * 0.34, c.y + a.sin() * r.width() * 0.34);
                let p1 = Pos2::new(c.x + a.cos() * r.width() * 0.48, c.y + a.sin() * r.width() * 0.48);
                painter.line_segment([p0, p1], s);
            }
        }
        Icon::Moon => {
            painter.circle_stroke(c, r.width() * 0.38, s);
            painter.circle_filled(Pos2::new(c.x + 3.5, c.y - 2.8), r.width() * 0.34, Color32::from_rgb(24, 31, 40));
            painter.circle_stroke(c, r.width() * 0.38, s);
        }
        Icon::PanelLeft | Icon::PanelRight | Icon::PanelBottom => {
            painter.rect_stroke(r, 2.0, s);
            match icon {
                Icon::PanelLeft => { painter.line_segment([Pos2::new(r.left() + r.width() * 0.35, r.top()), Pos2::new(r.left() + r.width() * 0.35, r.bottom())], s); }
                Icon::PanelRight => { painter.line_segment([Pos2::new(r.right() - r.width() * 0.35, r.top()), Pos2::new(r.right() - r.width() * 0.35, r.bottom())], s); }
                _ => { painter.line_segment([Pos2::new(r.left(), r.bottom() - r.height() * 0.35), Pos2::new(r.right(), r.bottom() - r.height() * 0.35)], s); }
            }
        }
        Icon::Copy => {
            painter.rect_stroke(Rect::from_min_max(Pos2::new(r.left() + 4.0, r.top() + 4.0), r.max), 1.5, s);
            painter.rect_stroke(Rect::from_min_max(r.min, Pos2::new(r.right() - 4.0, r.bottom() - 4.0)), 1.5, s);
        }
        Icon::External => {
            painter.line_segment([Pos2::new(c.x - 2.0, c.y + 2.0), Pos2::new(r.right(), r.top())], s);
            painter.add(Shape::line(vec![Pos2::new(c.x + 1.0, r.top()), Pos2::new(r.right(), r.top()), Pos2::new(r.right(), c.y + 1.0)], s));
            painter.rect_stroke(Rect::from_min_max(Pos2::new(r.left(), c.y - 1.0), r.max), 1.0, s);
        }
        Icon::More => {
            for i in -1..=1 { painter.circle_filled(Pos2::new(c.x + i as f32 * 4.0, c.y), 1.2, color); }
        }
    }
}
