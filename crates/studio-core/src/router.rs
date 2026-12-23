use crate::ir::{RouteAttempt, ToolRouteRecord};
use crate::toolpack::{ToolCatalog, ToolPack};
use std::collections::BTreeMap;

pub struct CapabilityRouter {
    available: Vec<ToolPack>,
    unavailable: BTreeMap<String, String>,
}

impl CapabilityRouter {
    pub fn new(available: Vec<ToolPack>) -> Self { Self { available, unavailable: BTreeMap::new() } }

    pub fn from_catalog(catalog: &ToolCatalog) -> Self {
        Self { available: catalog.installed_packs().into_iter().cloned().collect(), unavailable: BTreeMap::new() }
    }

    pub fn mark_unavailable(&mut self, tool_pack_id: &str, reason: &str) {
        self.unavailable.insert(tool_pack_id.to_string(), reason.to_string());
    }

    pub fn fallback_chain(capability: &str) -> Vec<&'static str> {
        match capability {
            "decompile" | "disassemble" | "scan" => vec![
                "org.omnire.static-disasm",
                "org.omnire.ghidra-headless",
                "user.hexrays.ida-adapter",
                "user.vector35.binaryninja-adapter",
                "internal:structure",
            ],
            "diff" => vec![
                "org.omnire.diff-verify",
                "user.zynamics.bindiff-adapter",
                "user.vector35.binaryninja-adapter",
                "internal:diff",
            ],
            "instrument" | "trace" => vec!["org.omnire.dynamic-frida", "internal:structure"],
            "gui.snapshot" | "gui.input" => vec!["org.omnire.gui-uia", "internal:structure"],
            "render.capture" => vec!["org.omnire.render-capture", "internal:structure"],
            _ => vec!["internal:structure"],
        }
    }

    pub fn route(&self, capability: &str, explicit: Option<&str>) -> ToolRouteRecord {
        let mut attempts: Vec<RouteAttempt> = Vec::new();
        if let Some(req) = explicit {
            if let Some(pack) = self.available.iter().find(|p| p.tool_pack_id == req) {
                if let Some(reason) = self.unavailable.get(&pack.tool_pack_id) {
                    attempts.push(RouteAttempt { candidate: pack.tool_pack_id.clone(), available: false, reason: format!("runtime unavailable: {}", reason) });
                    return ToolRouteRecord {
                        capability: capability.into(), selected: None, explicit: true, attempts,
                        note: Some(format!("explicit toolPackId unavailable ({}); refusing silent fallback", reason)),
                    };
                }
                if pack.supports(capability) {
                    attempts.push(RouteAttempt { candidate: pack.tool_pack_id.clone(), available: true, reason: "explicit toolPackId; installed and capable".into() });
                    return ToolRouteRecord { capability: capability.into(), selected: Some(pack.tool_pack_id.clone()), explicit: true, attempts, note: None };
                }
                attempts.push(RouteAttempt { candidate: pack.tool_pack_id.clone(), available: false, reason: "installed but does not declare capability".into() });
            } else {
                attempts.push(RouteAttempt { candidate: req.into(), available: false, reason: "not installed".into() });
            }
            return ToolRouteRecord {
                capability: capability.into(), selected: None, explicit: true, attempts,
                note: Some("explicit toolPackId unavailable; refusing silent fallback".into()),
            };
        }
        for cand in Self::fallback_chain(capability) {
            if let Some(internal) = cand.strip_prefix("internal:") {
                attempts.push(RouteAttempt { candidate: cand.to_string(), available: true, reason: "built-in fallback".into() });
                return ToolRouteRecord {
                    capability: capability.into(), selected: Some(cand.to_string()), explicit: false, attempts,
                    note: Some(format!("internal:{} fallback selected (external engine unavailable or not installed)", internal)),
                };
            }
            if let Some(pack) = self.available.iter().find(|p| p.tool_pack_id == cand) {
                if let Some(reason) = self.unavailable.get(&pack.tool_pack_id) {
                    attempts.push(RouteAttempt { candidate: cand.to_string(), available: false, reason: format!("runtime unavailable: {}", reason) });
                    continue;
                }
                if pack.supports(capability) {
                    attempts.push(RouteAttempt { candidate: cand.to_string(), available: true, reason: "installed + capability declared".into() });
                    return ToolRouteRecord { capability: capability.into(), selected: Some(cand.to_string()), explicit: false, attempts, note: None };
                }
                attempts.push(RouteAttempt { candidate: cand.to_string(), available: false, reason: "installed but capability not declared".into() });
            } else {
                attempts.push(RouteAttempt { candidate: cand.to_string(), available: false, reason: "not installed".into() });
            }
        }
        attempts.push(RouteAttempt { candidate: "internal:structure".into(), available: true, reason: "universal built-in fallback".into() });
        ToolRouteRecord { capability: capability.into(), selected: Some("internal:structure".into()), explicit: false, attempts, note: Some("no external engine available".into()) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::toolpack::{LicenseAttestation, ToolCatalog};

    #[test]
    fn builtin_decompile_routes_to_static_pack() {
        let cat = ToolCatalog::builtin().unwrap();
        let router = CapabilityRouter::from_catalog(&cat);
        let r = router.route("decompile", None);
        assert_eq!(r.selected.as_deref(), Some("org.omnire.static-disasm"));
        assert!(!r.explicit);
    }

    #[test]
    fn missing_explicit_tool_does_not_silently_fallback() {
        let cat = ToolCatalog::builtin().unwrap();
        let router = CapabilityRouter::from_catalog(&cat);
        let r = router.route("decompile", Some("user.hexrays.ida-adapter"));
        assert_eq!(r.selected, None);
        assert!(r.explicit);
        assert!(r.note.unwrap().contains("refusing silent fallback"));
    }

    #[test]
    fn user_supplied_pack_works_when_installed_and_explicit() {
        let mut cat = ToolCatalog::builtin().unwrap();
        let pack: ToolPack = serde_json::from_str(include_str!("../../../examples/tool-pack.ida-user-supplied.json")).unwrap();
        let att = LicenseAttestation { confirmed_legal_license: true, attested_by: "tester".into(), license_ref: "user-attested".into(), note: None };
        cat.install(pack, Some(att)).unwrap();
        let router = CapabilityRouter::from_catalog(&cat);
        let r = router.route("decompile", Some("user.hexrays.ida-adapter"));
        assert_eq!(r.selected.as_deref(), Some("user.hexrays.ida-adapter"));
        let normal = router.route("decompile", None);
        assert_eq!(normal.selected.as_deref(), Some("org.omnire.static-disasm"));
    }

    #[test]
    fn ghidra_official_adapter_is_routable_explicit_and_as_fallback() {
        let cat = ToolCatalog::builtin().unwrap();
        let router = CapabilityRouter::from_catalog(&cat);
        let explicit = router.route("decompile", Some("org.omnire.ghidra-headless"));
        assert_eq!(explicit.selected.as_deref(), Some("org.omnire.ghidra-headless"));
        let mut fallback_router = CapabilityRouter::from_catalog(&cat);
        fallback_router.mark_unavailable("org.omnire.static-disasm", "adapter executable not found");
        let fallback = fallback_router.route("decompile", None);
        assert_eq!(fallback.selected.as_deref(), Some("org.omnire.ghidra-headless"));
        assert!(fallback.attempts.iter().any(|a| a.candidate == "org.omnire.static-disasm" && !a.available));
    }

    #[test]
    fn bindiff_user_pack_routes_only_after_attested_install() {
        let mut cat = ToolCatalog::builtin().unwrap();
        let router = CapabilityRouter::from_catalog(&cat);
        let missing = router.route("diff", Some("user.zynamics.bindiff-adapter"));
        assert_eq!(missing.selected, None);
        assert!(missing.explicit);
        let pack: ToolPack = serde_json::from_str(include_str!("../../../examples/tool-pack.bindiff-user-supplied.json")).unwrap();
        let att = LicenseAttestation { confirmed_legal_license: true, attested_by: "tester".into(), license_ref: "user-attested".into(), note: None };
        cat.install(pack, Some(att)).unwrap();
        let router = CapabilityRouter::from_catalog(&cat);
        let chosen = router.route("diff", Some("user.zynamics.bindiff-adapter"));
        assert_eq!(chosen.selected.as_deref(), Some("user.zynamics.bindiff-adapter"));
        let default = router.route("diff", None);
        assert_eq!(default.selected.as_deref(), Some("org.omnire.diff-verify"));
    }
}
