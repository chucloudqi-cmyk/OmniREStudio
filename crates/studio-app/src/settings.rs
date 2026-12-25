//! UI preferences persisted to <data>/config/ui.json, plus read-only status probes
//! for the Settings page. Preferences map directly onto existing CLI flags / env vars.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::i18n::{default_language, tr, Lang};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThemeDensity {
    Comfortable,
    Compact,
}

impl ThemeDensity {
    pub fn label(self, lang: Lang) -> &'static str {
        match self {
            ThemeDensity::Comfortable => tr(lang, "settings.density.comfortable"),
            ThemeDensity::Compact => tr(lang, "settings.density.compact"),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThemeMode {
    #[default]
    Dark,
    Light,
}

impl ThemeMode {
    pub fn label(self, lang: Lang) -> &'static str {
        match self {
            ThemeMode::Dark => tr(lang, "settings.theme.dark"),
            ThemeMode::Light => tr(lang, "settings.theme.light"),
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            ThemeMode::Dark => "dark",
            ThemeMode::Light => "light",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "dark" | "night" => Some(ThemeMode::Dark),
            "light" | "day" => Some(ThemeMode::Light),
            _ => None,
        }
    }

    pub fn toggled(self) -> Self {
        match self {
            ThemeMode::Dark => ThemeMode::Light,
            ThemeMode::Light => ThemeMode::Dark,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct LayoutPreferences {
    /// 220 px expanded / 56 px icon rail when collapsed.
    pub left_nav_collapsed: bool,
    /// 300 px inspector under the top bar; can be collapsed to reclaim reading width.
    pub right_inspector_collapsed: bool,
    /// Bottom log / calls / tasks panel (180 px default, drag-resizable).
    pub bottom_panel_visible: bool,
    pub bottom_panel_height: f32,
    pub inspector_width: f32,
}

impl Default for LayoutPreferences {
    fn default() -> Self {
        Self {
            left_nav_collapsed: false,
            right_inspector_collapsed: false,
            bottom_panel_visible: true,
            bottom_panel_height: 180.0,
            inspector_width: 300.0,
        }
    }
}

impl LayoutPreferences {
    pub fn clamped(mut self) -> Self {
        self.bottom_panel_height = self.bottom_panel_height.clamp(96.0, 360.0);
        self.inspector_width = self.inspector_width.clamp(260.0, 420.0);
        self
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GuestTransportPref {
    VirtioSerial,
    Com2,
}

impl GuestTransportPref {
    pub fn label(self, lang: Lang) -> &'static str {
        match self {
            GuestTransportPref::VirtioSerial => tr(lang, "settings.transport.virtio"),
            GuestTransportPref::Com2 => tr(lang, "settings.transport.com2"),
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            GuestTransportPref::VirtioSerial => "virtio-serial",
            GuestTransportPref::Com2 => "com2",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "virtio" | "virtio-serial" | "virtioserial" => Some(GuestTransportPref::VirtioSerial),
            "com2" | "com2-fallback" => Some(GuestTransportPref::Com2),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UiPreferences {
    pub schema_version: u32,
    pub language: Lang,
    pub density: ThemeDensity,
    pub theme: ThemeMode,
    #[serde(default)]
    pub layout: LayoutPreferences,
    /// Empty = data/reports. Env: OMNI_STUDIO_REPORT_DIR.
    pub report_dir: String,
    /// Empty = auto-detect. Env: OMNI_QEMU_PATH.
    pub qemu_path: String,
    /// Empty = auto-detect. Env: OMNI_QEMU_IMAGE / OMNI_WINDOWS_GUEST_IMAGE.
    pub guest_image_path: String,
    /// Host-side preference; maps to --virtio (VirtIO-serial) vs COM2 fallback.
    pub guest_transport: GuestTransportPref,
    /// Empty = data/model-profiles.json. CLI: --model-profiles.
    pub model_profiles_path: String,
    /// Empty = auto-detect/user profile. CLI: --ghidra-home; env OMNI_GHIDRA_HOME.
    pub ghidra_home: String,
    /// Matches CLI --no-web: true disables assistant network fallback.
    pub no_web: bool,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct StoredUiPreferences {
    schema_version: Option<u32>,
    language: Option<Lang>,
    density: Option<ThemeDensity>,
    theme: Option<ThemeMode>,
    layout: Option<LayoutPreferences>,
    report_dir: Option<String>,
    qemu_path: Option<String>,
    guest_image_path: Option<String>,
    guest_transport: Option<GuestTransportPref>,
    model_profiles_path: Option<String>,
    ghidra_home: Option<String>,
    no_web: Option<bool>,
}

impl UiPreferences {
    /// First-run defaults seeded from the same environment variables / CLI defaults.
    pub fn from_env() -> Self {
        let guest_transport = env::var("OMNI_STUDIO_GUEST_TRANSPORT")
            .ok()
            .and_then(|v| GuestTransportPref::parse(&v))
            .unwrap_or(GuestTransportPref::VirtioSerial);
        let no_web = env::var("OMNI_STUDIO_NO_WEB")
            .map(|v| !matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false" | "off"))
            .unwrap_or(true);
        let theme = env::var("OMNI_STUDIO_THEME").ok().and_then(|v| ThemeMode::parse(&v)).unwrap_or_default();
        Self {
            schema_version: 1,
            language: default_language(),
            density: ThemeDensity::Comfortable,
            theme,
            layout: LayoutPreferences::default(),
            report_dir: env::var("OMNI_STUDIO_REPORT_DIR").unwrap_or_default(),
            qemu_path: env::var("OMNI_QEMU_PATH").unwrap_or_default(),
            guest_image_path: env::var("OMNI_QEMU_IMAGE")
                .or_else(|_| env::var("OMNI_WINDOWS_GUEST_IMAGE"))
                .unwrap_or_default(),
            guest_transport,
            model_profiles_path: env::var("OMNI_MODEL_PROFILES").unwrap_or_default(),
            ghidra_home: env::var("OMNI_GHIDRA_HOME")
                .or_else(|_| env::var("GHIDRA_HOME"))
                .unwrap_or_default(),
            no_web,
        }
    }

    pub fn config_path(data_dir: &Path) -> PathBuf {
        data_dir.join("config").join("ui.json")
    }

    /// Load ui.json; missing fields inherit env-seeded defaults so older configs stay valid.
    pub fn load(data_dir: &Path) -> Self {
        let mut prefs = Self::from_env();
        let path = Self::config_path(data_dir);
        if let Ok(text) = fs::read_to_string(&path) {
            if let Ok(stored) = serde_json::from_str::<StoredUiPreferences>(&text) {
                if let Some(v) = stored.schema_version { prefs.schema_version = v.max(1); }
                if let Some(v) = stored.language { prefs.language = v; }
                if let Some(v) = stored.density { prefs.density = v; }
                if let Some(v) = stored.theme { prefs.theme = v; }
                if let Some(v) = stored.layout { prefs.layout = v.clamped(); }
                if let Some(v) = stored.report_dir { prefs.report_dir = v; }
                if let Some(v) = stored.qemu_path { prefs.qemu_path = v; }
                if let Some(v) = stored.guest_image_path { prefs.guest_image_path = v; }
                if let Some(v) = stored.guest_transport { prefs.guest_transport = v; }
                if let Some(v) = stored.model_profiles_path { prefs.model_profiles_path = v; }
                if let Some(v) = stored.ghidra_home { prefs.ghidra_home = v; }
                if let Some(v) = stored.no_web { prefs.no_web = v; }
            }
        }
        prefs.layout = prefs.layout.clamped();
        prefs
    }

    pub fn save(&self, data_dir: &Path) -> Result<(), String> {
        let path = Self::config_path(data_dir);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("create config dir {}: {}", parent.display(), e))?;
        }
        let text = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        fs::write(&path, format!("{}\n", text)).map_err(|e| format!("write {}: {}", path.display(), e))
    }

    /// Push path/transport prefs into the process environment consumed by studio-core
    /// probes and runners. Empty values clear the variable to restore auto-detection.
    pub fn apply_to_env(&self) {
        set_or_clear("OMNI_QEMU_PATH", &self.qemu_path);
        set_or_clear("OMNI_QEMU_IMAGE", &self.guest_image_path);
        set_or_clear("OMNI_MODEL_PROFILES", &self.model_profiles_path);
        set_or_clear("OMNI_GHIDRA_HOME", &self.ghidra_home);
        set_or_clear("OMNI_STUDIO_REPORT_DIR", &self.report_dir);
        set_or_clear("OMNI_STUDIO_GUEST_TRANSPORT", self.guest_transport.code());
        set_or_clear("OMNI_STUDIO_LANG", self.language.code());
        set_or_clear("OMNI_STUDIO_THEME", self.theme.code());
        env::set_var("OMNI_STUDIO_NO_WEB", if self.no_web { "1" } else { "0" });
    }

    pub fn effective_report_dir(&self, data_dir: &Path) -> PathBuf {
        let v = self.report_dir.trim();
        if v.is_empty() { data_dir.join("reports") } else { PathBuf::from(v) }
    }

    pub fn effective_model_profiles_path(&self, data_dir: &Path) -> PathBuf {
        let v = self.model_profiles_path.trim();
        if v.is_empty() { data_dir.join("model-profiles.json") } else { PathBuf::from(v) }
    }

}

fn set_or_clear(key: &str, value: &str) {
    let v = value.trim();
    if v.is_empty() {
        env::remove_var(key);
    } else {
        env::set_var(key, v);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckState {
    Ok,
    Warn,
    Missing,
    Unknown,
}

#[derive(Clone, Debug)]
pub struct ReadOnlyCheck {
    pub state: CheckState,
    /// Short factual detail (driver version, PnP status, task principal...) without translated prose.
    pub detail: String,
}

impl Default for ReadOnlyCheck {
    fn default() -> Self {
        Self { state: CheckState::Unknown, detail: String::new() }
    }
}

#[derive(Clone, Debug, Default)]
pub struct GuestProvisioningStatus {
    pub vioserial: ReadOnlyCheck,
    pub scheduled_task: ReadOnlyCheck,
    pub evidence_path: Option<String>,
    pub image_sha256: Option<String>,
    pub generated_at: Option<String>,
}

/// Locate a read-only guest provisioning evidence file without booting the guest.
/// Candidates cover repo checkouts, target/release builds, packaged dist folders and data dirs.
pub fn find_provisioning_evidence(data_dir: &Path) -> Option<PathBuf> {
    let rel = Path::new("docs").join("evidence").join("m1-runtime").join("virtio-serial-driver-install.json");
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(cwd) = env::current_dir() {
        candidates.push(cwd.join(&rel));
    }
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join(&rel));
            candidates.push(dir.join("..").join(&rel));
            candidates.push(dir.join("..").join("..").join(&rel));
            candidates.push(dir.join("..").join("..").join("..").join(&rel));
        }
    }
    candidates.push(data_dir.join(&rel));
    candidates.push(data_dir.join("evidence").join("virtio-serial-driver-install.json"));
    if let Ok(v) = env::var("OMNI_VIRTIO_EVIDENCE_JSON") {
        if !v.trim().is_empty() { candidates.insert(0, PathBuf::from(v)); }
    }
    candidates.into_iter().find(|p| p.is_file())
}

pub fn parse_guest_provisioning_evidence(text: &str) -> Option<GuestProvisioningStatus> {
    let v: serde_json::Value = serde_json::from_str(text).ok()?;
    let pnp_status = v.pointer("/guestInstallation/pnpDevice/status").and_then(|x| x.as_str());
    let pnp_problem = v.pointer("/guestInstallation/pnpDevice/problem").and_then(|x| x.as_str());
    let service_name = v.pointer("/guestInstallation/service/name").and_then(|x| x.as_str());
    let driver_version = v.pointer("/driverPackage/driverVersion").and_then(|x| x.as_str());
    let pnp_friendly = v.pointer("/guestInstallation/pnpDevice/friendlyName").and_then(|x| x.as_str());
    let vioser_ok = pnp_status == Some("OK") && pnp_problem == Some("CM_PROB_NONE") && service_name == Some("VirtioSerial");
    let vioserial = if vioser_ok {
        ReadOnlyCheck {
            state: CheckState::Ok,
            detail: format!(
                "{} {} · PnP {} / {} · service {}",
                pnp_friendly.unwrap_or("VirtIO Serial Driver"),
                driver_version.unwrap_or("?"),
                pnp_status.unwrap_or("?"),
                pnp_problem.unwrap_or("?"),
                service_name.unwrap_or("?")
            ),
        }
    } else if pnp_status.is_some() || service_name.is_some() {
        ReadOnlyCheck {
            state: CheckState::Warn,
            detail: format!("PnP {} / {} · service {}", pnp_status.unwrap_or("?"), pnp_problem.unwrap_or("?"), service_name.unwrap_or("?")),
        }
    } else {
        ReadOnlyCheck { state: CheckState::Unknown, detail: "evidence JSON has no guestInstallation fields".into() }
    };

    let task_registered = v.pointer("/scheduledTask/registeredInGuestImage").and_then(|x| x.as_bool());
    let task_name = v.pointer("/scheduledTask/name").and_then(|x| x.as_str()).unwrap_or("OmniREVirtioRuntime");
    let task_principal = v.pointer("/scheduledTask/principal").and_then(|x| x.as_str()).unwrap_or("?");
    let task_run_level = v.pointer("/scheduledTask/runLevel").and_then(|x| x.as_str()).unwrap_or("?");
    let task_trigger = v.pointer("/scheduledTask/trigger").and_then(|x| x.as_str()).unwrap_or("?");
    let scheduled_task = match task_registered {
        Some(true) => ReadOnlyCheck {
            state: CheckState::Ok,
            detail: format!("{} · {} · {} · {}", task_name, task_principal, task_run_level, task_trigger),
        },
        Some(false) => ReadOnlyCheck { state: CheckState::Missing, detail: format!("{} not registered in recorded guest image", task_name) },
        None => ReadOnlyCheck { state: CheckState::Unknown, detail: "evidence JSON has no scheduledTask fields".into() },
    };

    Some(GuestProvisioningStatus {
        vioserial,
        scheduled_task,
        evidence_path: None,
        image_sha256: v.pointer("/guestImage/sha256").and_then(|x| x.as_str()).map(|s| s.to_string()),
        generated_at: v.pointer("/generatedAt").and_then(|x| x.as_str()).map(|s| s.to_string()),
    })
}

pub fn probe_guest_provisioning(data_dir: &Path) -> GuestProvisioningStatus {
    let Some(path) = find_provisioning_evidence(data_dir) else {
        return GuestProvisioningStatus::default();
    };
    let Ok(text) = fs::read_to_string(&path) else {
        return GuestProvisioningStatus { evidence_path: Some(path.display().to_string()), ..Default::default() };
    };
    match parse_guest_provisioning_evidence(&text) {
        Some(mut st) => {
            st.evidence_path = Some(path.display().to_string());
            st
        }
        None => GuestProvisioningStatus {
            evidence_path: Some(path.display().to_string()),
            vioserial: ReadOnlyCheck { state: CheckState::Warn, detail: "provisioning evidence JSON could not be parsed".into() },
            ..Default::default()
        },
    }
}

/// Copy a completed static report and IR to the configured default report directory.
pub fn mirror_report_to_pref_dir(prefs: &UiPreferences, data_dir: &Path, analysis_id: &str, report_path: &Path, ir_path: &Path) -> Result<Option<PathBuf>, String> {
    let configured = prefs.report_dir.trim();
    if configured.is_empty() {
        return Ok(None);
    }
    let out_dir = PathBuf::from(configured).join(analysis_id);
    fs::create_dir_all(&out_dir).map_err(|e| format!("create report dir {}: {}", out_dir.display(), e))?;
    if report_path.is_file() {
        fs::copy(report_path, out_dir.join("report.md")).map_err(|e| format!("copy report: {}", e))?;
    }
    if ir_path.is_file() {
        fs::copy(ir_path, out_dir.join("analysis-ir.json")).map_err(|e| format!("copy IR: {}", e))?;
    }
    let _ = data_dir;
    Ok(Some(out_dir))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_data_dir(tag: &str) -> PathBuf {
        let p = env::temp_dir().join(format!("omnire-ui-{}-{}", tag, std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn ui_preferences_round_trip_and_partial_overlay() {
        let dir = temp_data_dir("prefs");
        let mut prefs = UiPreferences::from_env();
        prefs.language = Lang::En;
        prefs.density = ThemeDensity::Compact;
        prefs.theme = ThemeMode::Light;
        prefs.layout.bottom_panel_height = 236.0;
        prefs.layout.right_inspector_collapsed = true;
        prefs.report_dir = dir.join("reports-out").display().to_string();
        prefs.qemu_path = "C:/qemu/qemu-system-x86_64.exe".into();
        prefs.guest_image_path = "D:/vm/windows10-pro.qcow2".into();
        prefs.guest_transport = GuestTransportPref::Com2;
        prefs.model_profiles_path = "D:/models/model-profiles.json".into();
        prefs.ghidra_home = "C:/ghidra".into();
        prefs.no_web = true;
        prefs.save(&dir).unwrap();
        let path = UiPreferences::config_path(&dir);
        assert!(path.is_file());
        let raw: serde_json::Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(raw["language"], "en");
        assert_eq!(raw["guestTransport"], "com2");
        assert_eq!(raw["theme"], "light");
        assert_eq!(raw["layout"]["bottomPanelHeight"], 236.0);
        let loaded = UiPreferences::load(&dir);
        assert_eq!(loaded.language, Lang::En);
        assert_eq!(loaded.density, ThemeDensity::Compact);
        assert_eq!(loaded.theme, ThemeMode::Light);
        assert_eq!(loaded.layout.bottom_panel_height, 236.0);
        assert!(loaded.layout.right_inspector_collapsed);
        assert_eq!(loaded.guest_transport, GuestTransportPref::Com2);
        assert_eq!(loaded.report_dir, prefs.report_dir);
        assert!(loaded.no_web);

        // Older/partial config keeps env defaults for missing fields without failing.
        fs::write(&path, "{\"language\":\"zh\",\"density\":\"compact\"}").unwrap();
        let partial = UiPreferences::load(&dir);
        assert_eq!(partial.language, Lang::Zh);
        assert_eq!(partial.density, ThemeDensity::Compact);
        assert_eq!(partial.theme, ThemeMode::Dark);
        assert!(partial.layout.bottom_panel_visible);
        assert_eq!(partial.layout.bottom_panel_height, 180.0);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn provisioning_evidence_parser_reads_guest_checks() {
        let json = serde_json::json!({
            "driverPackage": { "driverVersion": "100.103.104.30200" },
            "guestInstallation": {
                "pnpDevice": { "friendlyName": "VirtIO Serial Driver", "status": "OK", "problem": "CM_PROB_NONE" },
                "service": { "name": "VirtioSerial" }
            },
            "scheduledTask": {
                "name": "OmniREVirtioRuntime", "registeredInGuestImage": true,
                "principal": "NT AUTHORITY\\\\SYSTEM", "runLevel": "HighestAvailable", "trigger": "AtStartup"
            },
            "guestImage": { "sha256": "abc123" },
            "generatedAt": "2026-12-24T00:00:00Z"
        });
        let st = parse_guest_provisioning_evidence(&json.to_string()).unwrap();
        assert_eq!(st.vioserial.state, CheckState::Ok);
        assert!(st.vioserial.detail.contains("100.103.104.30200"));
        assert_eq!(st.scheduled_task.state, CheckState::Ok);
        assert!(st.scheduled_task.detail.contains("OmniREVirtioRuntime"));
        assert_eq!(st.image_sha256.as_deref(), Some("abc123"));
    }

    #[test]
    fn theme_mode_parse_toggle_and_layout_bounds() {
        assert_eq!(ThemeMode::parse(" Light "), Some(ThemeMode::Light));
        assert_eq!(ThemeMode::parse("night"), Some(ThemeMode::Dark));
        assert_eq!(ThemeMode::parse("sepia"), None);
        assert_eq!(ThemeMode::Dark.code(), "dark");
        assert_eq!(ThemeMode::Light.code(), "light");
        assert_eq!(ThemeMode::Dark.toggled(), ThemeMode::Light);
        assert_eq!(ThemeMode::Light.toggled(), ThemeMode::Dark);

        let defaults = LayoutPreferences::default();
        assert!(!defaults.left_nav_collapsed);
        assert!(!defaults.right_inspector_collapsed);
        assert!(defaults.bottom_panel_visible);
        assert_eq!(defaults.bottom_panel_height, 180.0);
        assert_eq!(defaults.inspector_width, 300.0);

        let low = LayoutPreferences {
            bottom_panel_height: 10.0,
            inspector_width: 10.0,
            ..Default::default()
        }
        .clamped();
        assert_eq!(low.bottom_panel_height, 96.0);
        assert_eq!(low.inspector_width, 260.0);

        let high = LayoutPreferences {
            bottom_panel_height: 999.0,
            inspector_width: 999.0,
            ..Default::default()
        }
        .clamped();
        assert_eq!(high.bottom_panel_height, 360.0);
        assert_eq!(high.inspector_width, 420.0);
    }
}
