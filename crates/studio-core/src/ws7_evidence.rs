//! WS7 render-evidence primitives (v3.0-beta draft).
//!
//! This module implements the two deterministic pieces that do not require GPU capture hardware:
//! canonical BGRA8 pixel hashing with RowPitch padding stripped and four-timestamp NTP-style
//! guest/host QPC mapping. Guest-side D3D11/D2D/WGC capture and real handshake exchange remain
//! follow-up work; this module establishes the exact math and domain-separated hash contract.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const RENDER_PIXEL_HASH_DOMAIN: &[u8] = b"omni-render-pixel/v1\0";
pub const DEFAULT_QPC_DRIFT_MARGIN_NS: u64 = 1_000_000;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PixelHashResult {
    pub pixel_hash: String,
    pub width: u32,
    pub height: u32,
    pub row_pitch: u32,
    pub source_format: String,
    pub color_space: String,
    pub alpha_mode: String,
    pub canonical_bytes: usize,
}

fn bgra8_row_bytes(width: u32) -> Result<usize, String> {
    if width == 0 { return Err("PIXEL_HASH_INVALID: width must be > 0".to_string()); }
    (width as usize).checked_mul(4).ok_or_else(|| "PIXEL_HASH_INVALID: width overflow".to_string())
}

/// Strip D3D11/D2D RowPitch padding row by row and return a tightly packed top-down BGRA8 buffer.
pub fn canonical_bgra8_rows(src: &[u8], width: u32, height: u32, row_pitch: usize) -> Result<Vec<u8>, String> {
    if height == 0 { return Err("PIXEL_HASH_INVALID: height must be > 0".to_string()); }
    let row_bytes = bgra8_row_bytes(width)?;
    if row_pitch < row_bytes { return Err(format!("PIXEL_HASH_INVALID: row_pitch {} < width*4 {}", row_pitch, row_bytes)); }
    let last_row_start = row_pitch.checked_mul((height - 1) as usize).ok_or_else(|| "PIXEL_HASH_INVALID: row_pitch overflow".to_string())?;
    let required = last_row_start.checked_add(row_bytes).ok_or_else(|| "PIXEL_HASH_INVALID: buffer size overflow".to_string())?;
    if src.len() < required {
        return Err(format!("PIXEL_HASH_INVALID: source has {} bytes, need at least {} for {}x{} at row_pitch {}", src.len(), required, width, height, row_pitch));
    }
    let mut canonical = Vec::with_capacity(row_bytes.saturating_mul(height as usize));
    for y in 0..height as usize {
        let start = y.checked_mul(row_pitch).unwrap();
        canonical.extend_from_slice(&src[start..start + row_bytes]);
    }
    Ok(canonical)
}

/// Compute the canonical `pixelHash` for a BGRA8 image.
///
/// The hash covers `SHA256("omni-render-pixel/v1\0" || width_le32 || height_le32 ||
/// len(format)||format || len(colorSpace)||colorSpace || tightly_packed_BGRA8_bytes)`.
/// RowPitch padding bytes are never hashed, and the original RowPitch is returned only as
/// diagnostic metadata.
pub fn compute_pixel_hash_bgra8(
    src: &[u8], width: u32, height: u32, row_pitch: usize,
    source_format: &str, color_space: &str, alpha_mode: &str,
) -> Result<PixelHashResult, String> {
    if source_format.trim().is_empty() { return Err("PIXEL_HASH_INVALID: source_format must not be empty".to_string()); }
    if color_space.trim().is_empty() { return Err("PIXEL_HASH_INVALID: color_space must not be empty".to_string()); }
    let canonical = canonical_bgra8_rows(src, width, height, row_pitch)?;
    let mut h = Sha256::new();
    h.update(RENDER_PIXEL_HASH_DOMAIN);
    h.update(width.to_le_bytes());
    h.update(height.to_le_bytes());
    h.update((source_format.len() as u32).to_le_bytes());
    h.update(source_format.as_bytes());
    h.update((color_space.len() as u32).to_le_bytes());
    h.update(color_space.as_bytes());
    h.update(&canonical);
    Ok(PixelHashResult {
        pixel_hash: hex::encode(h.finalize()),
        width,
        height,
        row_pitch: row_pitch as u32,
        source_format: source_format.to_string(),
        color_space: color_space.to_string(),
        alpha_mode: alpha_mode.to_string(),
        canonical_bytes: canonical.len(),
    })
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct QpcHandshakeSample {
    pub guest_qpc_freq_hz: u64,
    pub host_qpc_freq_hz: u64,
    /// T1: host ticks immediately before sending the handshake request.
    pub t1_host_ticks: u64,
    /// T2: guest ticks when the request is received.
    pub t2_guest_ticks: u64,
    /// T3: guest ticks immediately before sending the reply.
    pub t3_guest_ticks: u64,
    /// T4: host ticks when the reply is received.
    pub t4_host_ticks: u64,
    pub guest_qpc_epoch: String,
    pub guest_boot_id: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct QpcMapping {
    pub guest_qpc_freq_hz: u64,
    pub host_qpc_freq_hz: u64,
    /// `guest_clock_ns - host_clock_ns` estimated by the four-timestamp exchange.
    pub guest_minus_host_offset_ns: i64,
    /// Measured round-trip delay excluding guest processing time.
    pub round_trip_ns: u64,
    /// Hard uncertainty bound for host/guest time correlation: rtt/2 + drift margin.
    pub skew_bound_ns: u64,
    pub guest_qpc_epoch: String,
    pub guest_boot_id: String,
}

fn ticks_to_ns(ticks: u64, freq_hz: u64) -> Result<i128, String> {
    if freq_hz == 0 { return Err("QPC_INVALID: qpc frequency must be > 0".to_string()); }
    Ok(((ticks as u128) * 1_000_000_000u128 / (freq_hz as u128)) as i128)
}

pub fn compute_qpc_mapping(sample: &QpcHandshakeSample, drift_margin_ns: u64) -> Result<QpcMapping, String> {
    if sample.guest_qpc_epoch.trim().is_empty() { return Err("QPC_INVALID: guest_qpc_epoch must not be empty".to_string()); }
    if sample.guest_boot_id.trim().is_empty() { return Err("QPC_INVALID: guest_boot_id must not be empty".to_string()); }
    let t1 = ticks_to_ns(sample.t1_host_ticks, sample.host_qpc_freq_hz)?;
    let t2 = ticks_to_ns(sample.t2_guest_ticks, sample.guest_qpc_freq_hz)?;
    let t3 = ticks_to_ns(sample.t3_guest_ticks, sample.guest_qpc_freq_hz)?;
    let t4 = ticks_to_ns(sample.t4_host_ticks, sample.host_qpc_freq_hz)?;
    if t3 < t2 { return Err("QPC_INVALID: guest T3 precedes T2 (guest clock not monotonic)".to_string()); }
    if t4 < t1 { return Err("QPC_INVALID: host T4 precedes T1 (host clock not monotonic)".to_string()); }
    let host_elapsed = t4 - t1;
    let guest_processing = t3 - t2;
    let rtt_raw = host_elapsed - guest_processing;
    // Integer tick->ns truncation can under-count by a couple of nanoseconds; reject genuinely
    // negative round trips but clamp tiny rounding artifacts to zero.
    if rtt_raw < -4 { return Err(format!("QPC_INVALID: negative round-trip delay {} ns", rtt_raw)); }
    let round_trip_ns = rtt_raw.max(0) as u64;
    let offset = ((t2 - t1) + (t3 - t4)) / 2;
    if offset > i64::MAX as i128 || offset < i64::MIN as i128 {
        return Err("QPC_INVALID: offset does not fit i64 nanoseconds".to_string());
    }
    let skew_bound_ns = round_trip_ns / 2 + drift_margin_ns;
    Ok(QpcMapping {
        guest_qpc_freq_hz: sample.guest_qpc_freq_hz,
        host_qpc_freq_hz: sample.host_qpc_freq_hz,
        guest_minus_host_offset_ns: offset as i64,
        round_trip_ns,
        skew_bound_ns,
        guest_qpc_epoch: sample.guest_qpc_epoch.clone(),
        guest_boot_id: sample.guest_boot_id.clone(),
    })
}

fn check_epoch(mapping: &QpcMapping, qpc_epoch: &str) -> Result<(), String> {
    if qpc_epoch != mapping.guest_qpc_epoch {
        return Err(format!("QPC_EPOCH_MISMATCH: event epoch '{}' != mapping epoch '{}'", qpc_epoch, mapping.guest_qpc_epoch));
    }
    Ok(())
}

/// Convert a raw guest QPC tick into estimated host monotonic nanoseconds for this epoch.
/// Callers must retain the raw guest tick and the mapping's skew bound in evidence.
pub fn guest_tick_to_host_ns(mapping: &QpcMapping, qpc_epoch: &str, guest_tick: u64) -> Result<i64, String> {
    check_epoch(mapping, qpc_epoch)?;
    let guest_ns = ticks_to_ns(guest_tick, mapping.guest_qpc_freq_hz)?;
    let host_ns = guest_ns - mapping.guest_minus_host_offset_ns as i128;
    if host_ns > i64::MAX as i128 || host_ns < i64::MIN as i128 { return Err("QPC_INVALID: mapped host time overflow".to_string()); }
    Ok(host_ns as i64)
}

/// Convert a raw host QPC tick into estimated guest monotonic nanoseconds for this epoch.
pub fn host_tick_to_guest_ns(mapping: &QpcMapping, qpc_epoch: &str, host_tick: u64) -> Result<i64, String> {
    check_epoch(mapping, qpc_epoch)?;
    let host_ns = ticks_to_ns(host_tick, mapping.host_qpc_freq_hz)?;
    let guest_ns = host_ns + mapping.guest_minus_host_offset_ns as i128;
    if guest_ns > i64::MAX as i128 || guest_ns < i64::MIN as i128 { return Err("QPC_INVALID: mapped guest time overflow".to_string()); }
    Ok(guest_ns as i64)
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CorrelationConfidence {
    High,
    Medium,
    Partial,
    Unavailable,
}

/// Rule-based `correlationConfidence`. High requires an exact frameId, pixel evidence, same QPC
/// epoch and a time delta inside the measured skew bound. No time-only match can be High.
pub fn classify_correlation(
    frame_id_match: bool,
    pixel_present: bool,
    same_qpc_epoch: bool,
    time_delta_ms: f64,
    skew_bound_ms: f64,
) -> CorrelationConfidence {
    let time_bounded = skew_bound_ms.is_finite()
        && skew_bound_ms >= 0.0
        && time_delta_ms.is_finite()
        && time_delta_ms >= 0.0
        && time_delta_ms <= skew_bound_ms;
    if frame_id_match && pixel_present && same_qpc_epoch && time_bounded {
        CorrelationConfidence::High
    } else if frame_id_match && pixel_present {
        CorrelationConfidence::Medium
    } else if same_qpc_epoch && time_bounded {
        CorrelationConfidence::Partial
    } else {
        CorrelationConfidence::Unavailable
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_image(width: u32, height: u32) -> Vec<u8> {
        let mut out = Vec::new();
        for y in 0..height {
            for x in 0..width {
                out.extend_from_slice(&[x as u8, y as u8, (x + y) as u8, 0xff]);
            }
        }
        out
    }

    fn pitched_from_tight(tight: &[u8], width: u32, height: u32, row_pitch: usize) -> Vec<u8> {
        let row_bytes = width as usize * 4;
        let mut out = vec![0xA5u8; row_pitch * height as usize];
        for y in 0..height as usize {
            out[y * row_pitch..y * row_pitch + row_bytes].copy_from_slice(&tight[y * row_bytes..(y + 1) * row_bytes]);
        }
        out
    }

    #[test]
    fn pixel_hash_strips_row_pitch_padding_and_ignores_padding_changes() {
        let width = 5u32;
        let height = 3u32;
        let tight = sample_image(width, height);
        let tight_hash = compute_pixel_hash_bgra8(&tight, width, height, width as usize * 4, "B8G8R8A8_UNORM", "srgb", "straight")
            .expect("tight hash");
        assert_eq!(tight_hash.canonical_bytes, tight.len());

        let pitch = width as usize * 4 + 12;
        let mut padded = pitched_from_tight(&tight, width, height, pitch);
        let padded_hash = compute_pixel_hash_bgra8(&padded, width, height, pitch, "B8G8R8A8_UNORM", "srgb", "straight").unwrap();
        assert_eq!(padded_hash.pixel_hash, tight_hash.pixel_hash);
        assert_eq!(padded_hash.row_pitch as usize, pitch);
        assert_eq!(padded_hash.canonical_bytes, tight.len());

        // Changing only padding bytes must not affect the canonical hash.
        for y in 0..height as usize {
            for b in &mut padded[y * pitch + width as usize * 4..(y + 1) * pitch] { *b = 0x5A; }
        }
        let padded_hash2 = compute_pixel_hash_bgra8(&padded, width, height, pitch, "B8G8R8A8_UNORM", "srgb", "straight").unwrap();
        assert_eq!(padded_hash2.pixel_hash, tight_hash.pixel_hash);
    }

    #[test]
    fn pixel_hash_changes_with_pixels_dimensions_or_color_metadata() {
        let tight = sample_image(4, 2);
        let base = compute_pixel_hash_bgra8(&tight, 4, 2, 16, "B8G8R8A8_UNORM", "srgb", "straight").unwrap().pixel_hash;
        let mut changed = tight.clone();
        changed[0] ^= 0x01;
        let changed_hash = compute_pixel_hash_bgra8(&changed, 4, 2, 16, "B8G8R8A8_UNORM", "srgb", "straight").unwrap().pixel_hash;
        assert_ne!(base, changed_hash);
        let linear = compute_pixel_hash_bgra8(&tight, 4, 2, 16, "B8G8R8A8_UNORM", "linear", "straight").unwrap().pixel_hash;
        assert_ne!(base, linear);
        let srgb_format = compute_pixel_hash_bgra8(&tight, 4, 2, 16, "B8G8R8A8_UNORM_SRGB", "srgb", "straight").unwrap().pixel_hash;
        assert_ne!(base, srgb_format);
        let other_dimensions = compute_pixel_hash_bgra8(&tight, 2, 4, 8, "B8G8R8A8_UNORM", "srgb", "straight").unwrap().pixel_hash;
        assert_ne!(base, other_dimensions);
    }

    #[test]
    fn pixel_hash_validates_row_pitch_and_buffer_bounds() {
        let tight = sample_image(4, 2);
        assert!(compute_pixel_hash_bgra8(&tight, 4, 2, 15, "B8G8R8A8_UNORM", "srgb", "straight").is_err());
        assert!(compute_pixel_hash_bgra8(&tight, 4, 2, 16, " ", "srgb", "straight").is_err());
        assert!(compute_pixel_hash_bgra8(&tight[..tight.len() - 1], 4, 2, 16, "B8G8R8A8_UNORM", "srgb", "straight").is_err());
        assert!(compute_pixel_hash_bgra8(&[], 0, 2, 0, "B8G8R8A8_UNORM", "srgb", "straight").is_err());
    }

    #[test]
    fn four_timestamp_mapping_recovers_offset_and_round_trip_bound() {
        // 10 MHz QPC => 100 ns per tick on both sides. True guest clock = host clock + 50_000 ticks.
        let sample = QpcHandshakeSample {
            guest_qpc_freq_hz: 10_000_000,
            host_qpc_freq_hz: 10_000_000,
            t1_host_ticks: 100_000,      // host 10 ms
            t2_guest_ticks: 160_000,     // guest 16 ms = host 10ms + 1ms delay + 5ms offset
            t3_guest_ticks: 180_000,     // guest 18 ms (2 ms guest processing)
            t4_host_ticks: 140_000,      // host 14 ms = guest18 -5ms +1ms return delay
            guest_qpc_epoch: "boot-1".to_string(),
            guest_boot_id: "b1".to_string(),
        };
        let mapping = compute_qpc_mapping(&sample, DEFAULT_QPC_DRIFT_MARGIN_NS).unwrap();
        assert_eq!(mapping.guest_minus_host_offset_ns, 5_000_000);
        assert_eq!(mapping.round_trip_ns, 2_000_000);
        assert_eq!(mapping.skew_bound_ns, 1_000_000 + DEFAULT_QPC_DRIFT_MARGIN_NS);
        // guest 20 ms -> host 15 ms (150_000 ticks at 10 MHz)
        assert_eq!(guest_tick_to_host_ns(&mapping, "boot-1", 200_000).unwrap(), 15_000_000);
        // host 20 ms -> guest 25 ms
        assert_eq!(host_tick_to_guest_ns(&mapping, "boot-1", 200_000).unwrap(), 25_000_000);
    }

    #[test]
    fn qpc_mapping_rejects_bad_samples_and_epochs() {
        let base = QpcHandshakeSample {
            guest_qpc_freq_hz: 10_000_000,
            host_qpc_freq_hz: 10_000_000,
            t1_host_ticks: 100_000,
            t2_guest_ticks: 160_000,
            t3_guest_ticks: 180_000,
            t4_host_ticks: 140_000,
            guest_qpc_epoch: "boot-1".to_string(),
            guest_boot_id: "b1".to_string(),
        };
        let mapping = compute_qpc_mapping(&base, DEFAULT_QPC_DRIFT_MARGIN_NS).unwrap();
        assert!(matches!(guest_tick_to_host_ns(&mapping, "boot-2", 100), Err(e) if e.contains("QPC_EPOCH_MISMATCH")));
        let reversed_guest = QpcHandshakeSample { t2_guest_ticks: 190_000, t3_guest_ticks: 180_000, ..base.clone() };
        assert!(compute_qpc_mapping(&reversed_guest, 0).is_err());
        let negative_rtt = QpcHandshakeSample { t4_host_ticks: 101_000, t2_guest_ticks: 100_000, t3_guest_ticks: 200_000, ..base.clone() };
        assert!(compute_qpc_mapping(&negative_rtt, 0).is_err());
        let bad_freq = QpcHandshakeSample { guest_qpc_freq_hz: 0, ..base };
        assert!(compute_qpc_mapping(&bad_freq, 0).is_err());
    }

    #[test]
    fn correlation_confidence_rules_require_frame_id_and_bounded_time() {
        assert_eq!(classify_correlation(true, true, true, 0.5, 2.0), CorrelationConfidence::High);
        assert_eq!(classify_correlation(true, true, true, 3.0, 2.0), CorrelationConfidence::Medium);
        assert_eq!(classify_correlation(true, true, false, 0.5, 2.0), CorrelationConfidence::Medium);
        assert_eq!(classify_correlation(false, true, true, 0.5, 2.0), CorrelationConfidence::Partial);
        assert_eq!(classify_correlation(false, true, true, 3.0, 2.0), CorrelationConfidence::Unavailable);
        assert_eq!(classify_correlation(true, false, true, 0.0, 2.0), CorrelationConfidence::Partial);
        assert_eq!(classify_correlation(false, true, false, 0.5, 2.0), CorrelationConfidence::Unavailable);
        assert_eq!(classify_correlation(true, true, true, f64::NAN, 2.0), CorrelationConfidence::Medium);
    }
}
