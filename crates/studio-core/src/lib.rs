pub mod util;
pub mod ir;
pub mod ir_diff;
pub mod toolpack;
pub mod tool_runner;
pub mod router;
pub mod evidence;
pub mod broker;
pub mod agent;
pub mod model;
pub mod model_router;
pub mod pipeline;
pub mod analysis;
pub mod guest_runner;
pub mod host_exec;
pub mod runtime_bridge;
pub mod ws7_evidence;
pub mod knowledge;
pub mod testrun;
pub mod dossier;
pub mod behavior_spec;
pub mod diff_runner;
pub mod assistant;
pub mod model_deploy;
pub mod selfrepair;

pub const PRODUCT: &str = "OmniRE Studio";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const RULES_VERSION: &str = "2026.12.22.r1";

pub mod sample_disk;

pub mod frida_bridge;
pub mod api_sequence;

pub mod render_capture;
pub mod workbench;
