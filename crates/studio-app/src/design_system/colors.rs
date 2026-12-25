use egui::Color32;
use studio_core::ir::{ClaimState, TrustDomain};
use crate::settings::ThemeMode;

/// Unified status semantics required across dark and light themes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Confirmed,
    Detected,
    Unknown,
    Contradicted,
    Pending,
    Running,
    Failed,
}

impl Status {
    pub fn from_claim_state(state: ClaimState) -> Self {
        match state {
            ClaimState::Confirmed => Status::Confirmed,
            ClaimState::Detected | ClaimState::Observed => Status::Detected,
            ClaimState::Contradicted => Status::Contradicted,
            ClaimState::Unverified => Status::Unknown,
            ClaimState::NotObserved => Status::Pending,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Palette {
    pub is_light: bool,
    /// #11151B dark / #F5F7FA light
    pub bg: Color32,
    /// #181F28 dark / #FFFFFF light
    pub surface: Color32,
    /// #202A36 dark / #EDF1F5 light
    pub elevated: Color32,
    /// #303D4C dark / #DCE3EB light
    pub border: Color32,
    /// #E6EDF5 dark / #1B2735 light
    pub text: Color32,
    /// #9AA9B9 dark / #687789 light
    pub muted: Color32,
    /// #6C9EFF dark / #356FE5 light
    pub accent: Color32,
    /// #42C99A dark / #168B65 light
    pub success: Color32,
    pub danger: Color32,
    pub warning: Color32,
    pub hover: Color32,
    pub selected: Color32,
    pub input_bg: Color32,
    pub code_bg: Color32,
    pub accent_soft: Color32,
    pub success_soft: Color32,
    pub danger_soft: Color32,
    pub warning_soft: Color32,
    pub overlay: Color32,
}

pub fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let lerp = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round().clamp(0.0, 255.0) as u8;
    Color32::from_rgb(lerp(a.r(), b.r()), lerp(a.g(), b.g()), lerp(a.b(), b.b()))
}

pub fn alpha(c: Color32, a: u8) -> Color32 {
    Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), a)
}

impl Palette {
    pub fn dim(&self) -> Color32 {
        mix(self.muted, self.bg, 0.25)
    }

    pub fn status_color(&self, status: Status) -> Color32 {
        match status {
            Status::Confirmed => self.success,
            Status::Detected | Status::Running => self.accent,
            Status::Unknown => self.muted,
            Status::Contradicted | Status::Failed => self.danger,
            Status::Pending => self.warning,
        }
    }

    pub fn status_soft(&self, status: Status) -> Color32 {
        let c = self.status_color(status);
        mix(self.surface, c, if self.is_light { 0.12 } else { 0.18 })
    }

    pub fn trust_color(&self, domain: &TrustDomain) -> Color32 {
        match domain {
            TrustDomain::HostObserved => self.success,
            TrustDomain::GuestObserved => self.accent,
            TrustDomain::ToolDerived => self.muted,
            TrustDomain::ModelInferred => self.warning,
        }
    }

    pub fn trust_soft(&self, domain: &TrustDomain) -> Color32 {
        let c = self.trust_color(domain);
        mix(self.surface, c, if self.is_light { 0.12 } else { 0.18 })
    }

    pub fn kind_color(&self, kind: &str) -> Color32 {
        match kind {
            "sample" => self.accent,
            "module" | "library" => self.success,
            "import" => self.muted,
            "string" => mix(self.accent, self.muted, 0.45),
            "section" => self.dim(),
            "route" | "endpoint" | "ipc-channel" | "registry-ref" => self.warning,
            _ => self.accent,
        }
    }

    pub fn theme_mode(&self) -> ThemeMode {
        if self.is_light { ThemeMode::Light } else { ThemeMode::Dark }
    }
}
