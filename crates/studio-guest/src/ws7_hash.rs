//! Shared WS7 canonical BGRA8 pixel hash (used by the guest agent, self-authored targets and
//! the host-side `studio_core::ws7_evidence` validator so all three compute the same digest).

use sha2::{Digest, Sha256};

pub const RENDER_PIXEL_HASH_DOMAIN: &[u8] = b"omni-render-pixel/v1\0";

pub fn canonical_bgra8_rows(src: &[u8], width: u32, height: u32, row_pitch: usize) -> Result<Vec<u8>, String> {
    if width == 0 { return Err("PIXEL_HASH_INVALID: width must be > 0".to_string()); }
    if height == 0 { return Err("PIXEL_HASH_INVALID: height must be > 0".to_string()); }
    let row_bytes = (width as usize).checked_mul(4).ok_or_else(|| "PIXEL_HASH_INVALID: width overflow".to_string())?;
    if row_pitch < row_bytes { return Err(format!("PIXEL_HASH_INVALID: row_pitch {} < width*4 {}", row_pitch, row_bytes)); }
    let last = row_pitch.checked_mul((height - 1) as usize).ok_or_else(|| "PIXEL_HASH_INVALID: row_pitch overflow".to_string())?;
    let required = last.checked_add(row_bytes).ok_or_else(|| "PIXEL_HASH_INVALID: buffer size overflow".to_string())?;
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

/// Returns `(pixel_hash_hex, canonical_bytes_len)`.
pub fn compute_pixel_hash_bgra8(
    src: &[u8], width: u32, height: u32, row_pitch: usize,
    source_format: &str, color_space: &str,
) -> Result<(String, usize), String> {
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
    Ok((hex::encode(h.finalize()), canonical.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn row_pitch_padding_is_ignored() {
        let width = 3u32; let height = 2u32;
        let tight: Vec<u8> = (0..width as usize * height as usize * 4).map(|i| i as u8).collect();
        let pitch = width as usize * 8;
        let mut padded = vec![0xFFu8; pitch * height as usize];
        for y in 0..height as usize {
            padded[y * pitch..y * pitch + width as usize * 4].copy_from_slice(&tight[y * width as usize * 4..(y + 1) * width as usize * 4]);
        }
        let a = compute_pixel_hash_bgra8(&tight, width, height, width as usize * 4, "B8G8R8A8_UNORM", "srgb").unwrap();
        let b = compute_pixel_hash_bgra8(&padded, width, height, pitch, "B8G8R8A8_UNORM", "srgb").unwrap();
        assert_eq!(a, b);
        assert_eq!(a.1, tight.len());
    }
}
