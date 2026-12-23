#![allow(dead_code)]
// Shared self-authored regression-target helpers: QueryPerformanceCounter and the shared WS7
// canonical BGRA8 pixel hash.
use std::time::{SystemTime, UNIX_EPOCH};

#[link(name = "kernel32")]
extern "system" {
    fn QueryPerformanceCounter(lp: *mut i64) -> i32;
    fn QueryPerformanceFrequency(lp: *mut i64) -> i32;
}

pub fn frequency() -> u64 {
    let mut f: i64 = 0;
    let ok = unsafe { QueryPerformanceFrequency(&mut f) };
    if ok == 0 || f <= 0 { 10_000_000 } else { f as u64 }
}

pub fn now_ticks() -> u64 {
    let mut t: i64 = 0;
    let ok = unsafe { QueryPerformanceCounter(&mut t) };
    if ok == 0 || t < 0 { 0 } else { t as u64 }
}

pub fn canonical_pixel_hash(src: &[u8], width: u32, height: u32, row_pitch: usize, source_format: &str, color_space: &str) -> Result<(String, usize), String> {
    studio_guest::ws7_hash::compute_pixel_hash_bgra8(src, width, height, row_pitch, source_format, color_space)
}

pub fn unix_iso_now() -> String {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    format!("unix-{}", secs)
}
