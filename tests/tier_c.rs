//! Deterministic, replayable differential checks of the Windows record and stream ABI.
#![cfg(all(windows, target_arch = "x86_64"))]

#[path = "tier_c/timing.rs"]
mod timing;
#[path = "tier_c/workers.rs"]
mod workers;
