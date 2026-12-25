//! Page, tab and filter enumerations for the modern six-page workstation shell.

use crate::design_system::icons::Icon;
use crate::i18n::{tr, Lang};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Page {
    Home,
    Workbench,
    Behavior,
    Evidence,
    Runtime,
    Agent,
    ToolPacks,
    Docs,
    Settings,
}

impl Page {
    pub const PRIMARY: [Page; 6] = [Page::Home, Page::Workbench, Page::Behavior, Page::Evidence, Page::Runtime, Page::Agent];

    pub fn i18n_key(self) -> &'static str {
        match self {
            Page::Home => "page.home",
            Page::Workbench => "page.workbench",
            Page::Behavior => "page.behavior",
            Page::Evidence => "page.evidence",
            Page::Runtime => "page.runtime",
            Page::Agent => "page.agent",
            Page::ToolPacks => "page.toolpacks",
            Page::Docs => "page.docs",
            Page::Settings => "page.settings",
        }
    }

    pub fn title(self, lang: Lang) -> &'static str { tr(lang, self.i18n_key()) }

    pub fn index_label(self) -> &'static str {
        match self {
            Page::Home => "01",
            Page::Workbench => "02",
            Page::Behavior => "03",
            Page::Evidence => "04",
            Page::Runtime => "05",
            Page::Agent => "06",
            Page::ToolPacks => "T",
            Page::Docs => "D",
            Page::Settings => "S",
        }
    }

    pub fn icon(self) -> Icon {
        match self {
            Page::Home => Icon::Home,
            Page::Workbench => Icon::Workbench,
            Page::Behavior => Icon::Graph,
            Page::Evidence => Icon::Evidence,
            Page::Runtime => Icon::Runtime,
            Page::Agent => Icon::Agent,
            Page::ToolPacks => Icon::ToolPacks,
            Page::Docs => Icon::Docs,
            Page::Settings => Icon::Settings,
        }
    }

    pub fn from_env(value: &str) -> Page {
        match value {
            "workbench" | "analysis" => Page::Workbench,
            "behavior" => Page::Behavior,
            "evidence" => Page::Evidence,
            "runtime" | "render" | "broker" => Page::Runtime,
            "pipeline" | "agent" => Page::Agent,
            "toolpacks" => Page::ToolPacks,
            "docs" => Page::Docs,
            "settings" => Page::Settings,
            _ => Page::Home,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BottomTab { Log, Calls, Tasks }

impl BottomTab {
    pub const ALL: [BottomTab; 3] = [BottomTab::Log, BottomTab::Calls, BottomTab::Tasks];
    pub fn label(self, lang: Lang) -> &'static str {
        match self {
            BottomTab::Log => tr(lang, "bottom.log"),
            BottomTab::Calls => tr(lang, "bottom.calls"),
            BottomTab::Tasks => tr(lang, "bottom.tasks"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WbTab {
    Preview,
    Hex,
    Disassembly,
    Decompiler,
    Strings,
    Imports,
    Exports,
    Resources,
    XRefs,
    Evidence,
    UiSurface,
}

impl WbTab {
    pub const ALL: [WbTab; 11] = [
        WbTab::Preview, WbTab::Hex, WbTab::Disassembly, WbTab::Decompiler, WbTab::Strings, WbTab::Imports,
        WbTab::Exports, WbTab::Resources, WbTab::XRefs, WbTab::Evidence, WbTab::UiSurface,
    ];
    pub fn label(self, lang: Lang) -> &'static str {
        match self {
            WbTab::Preview => tr(lang, "wb.tab.preview"),
            WbTab::Hex => tr(lang, "wb.tab.hex"),
            WbTab::Disassembly => tr(lang, "wb.tab.disassembly"),
            WbTab::Decompiler => tr(lang, "wb.tab.decompiler"),
            WbTab::Strings => tr(lang, "wb.tab.strings"),
            WbTab::Imports => tr(lang, "wb.tab.imports"),
            WbTab::Exports => tr(lang, "wb.tab.exports"),
            WbTab::Resources => tr(lang, "wb.tab.resources"),
            WbTab::XRefs => tr(lang, "wb.tab.xrefs"),
            WbTab::Evidence => tr(lang, "wb.tab.evidence"),
            WbTab::UiSurface => tr(lang, "wb.tab.ui_surface"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvidenceTab { Claims, Evidence, Unknowns }

impl EvidenceTab {
    pub const ALL: [EvidenceTab; 3] = [EvidenceTab::Claims, EvidenceTab::Evidence, EvidenceTab::Unknowns];
    pub fn label(self, lang: Lang) -> &'static str {
        match self {
            EvidenceTab::Claims => tr(lang, "ev.tab.claims"),
            EvidenceTab::Evidence => tr(lang, "ev.tab.evidence"),
            EvidenceTab::Unknowns => tr(lang, "ev.tab.unknowns"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BehaviorFilter { All, StaticClues, DynamicObserved, Claims }

impl BehaviorFilter {
    pub const ALL: [BehaviorFilter; 4] = [BehaviorFilter::All, BehaviorFilter::StaticClues, BehaviorFilter::DynamicObserved, BehaviorFilter::Claims];
    pub fn label(self, lang: Lang) -> &'static str {
        match self {
            BehaviorFilter::All => tr(lang, "behavior.filter.all"),
            BehaviorFilter::StaticClues => tr(lang, "behavior.filter.static"),
            BehaviorFilter::DynamicObserved => tr(lang, "behavior.filter.dynamic"),
            BehaviorFilter::Claims => tr(lang, "behavior.filter.claims"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn six_primary_pages_and_workbench_tabs_follow_spec() {
        assert_eq!(
            Page::PRIMARY,
            [Page::Home, Page::Workbench, Page::Behavior, Page::Evidence, Page::Runtime, Page::Agent]
        );
        for required in [
            WbTab::Disassembly, WbTab::Decompiler, WbTab::Strings, WbTab::Imports,
            WbTab::Exports, WbTab::Resources, WbTab::XRefs, WbTab::Evidence,
        ] {
            assert!(WbTab::ALL.contains(&required));
        }
        assert_eq!(Page::from_env("analysis"), Page::Workbench);
        assert_eq!(Page::from_env("broker"), Page::Runtime);
        assert_eq!(Page::from_env("pipeline"), Page::Agent);
        assert_eq!(Page::from_env("unknown-view"), Page::Home);
        for lang in [Lang::Zh, Lang::En] {
            for page in Page::PRIMARY {
                let title = page.title(lang);
                assert!(!title.is_empty());
                assert!(!title.contains("missing"));
            }
        }
    }
}
