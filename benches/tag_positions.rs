//! Paired measurements of the private synchronous ABI on preallocated buffers.
#[allow(dead_code)]
#[path = "../tests/common/mod.rs"]
mod common;
use common::{fixture, hex, master};
use rspa_record::Opener;
use std::{collections::hash_map::RandomState, hash::BuildHasher, hint::black_box, time::Instant};

unsafe extern "C" {
    fn rspa_open_record(
        enc: *const u8,
        mac: *const u8,
        aad: *const u8,
        aad_len: usize,
        wire: *const u8,
        wire_len: usize,
        scratch: *mut u8,
        scratch_len: usize,
        dest: *mut u8,
        dest_len: usize,
        written: *mut usize,
    ) -> i32;
}

const BATCH: usize = 16;
const PAIRS: usize = 20_000;
const BLOCK: usize = 200;
struct Probe {
    enc: Vec<u8>,
    mac: Vec<u8>,
    wire: Vec<u8>,
    scratch: [u8; 5],
    dest: [u8; 5],
}
impl Probe {
    fn measure(&mut self, record: &[u8]) -> f64 {
        self.wire.copy_from_slice(record);
        let mut written = usize::MAX;
        let mut rc = 0;
        let start = Instant::now();
        for _ in 0..BATCH {
            // SAFETY: fixture keys, bounded disjoint storage and a live count.
            rc |= unsafe {
                rspa_open_record(
                    self.enc.as_ptr(),
                    self.mac.as_ptr(),
                    b"ctx".as_ptr(),
                    3,
                    black_box(self.wire.as_ptr()),
                    self.wire.len(),
                    self.scratch.as_mut_ptr(),
                    self.scratch.len(),
                    self.dest.as_mut_ptr(),
                    self.dest.len(),
                    &mut written,
                )
            };
        }
        let ns = start.elapsed().as_nanos() as f64 / BATCH as f64;
        assert_eq!((rc, written, self.dest), (-1, 0, [0x5a; 5]));
        ns
    }
}

fn compare(probe: &mut Probe, name: &str, first: &[u8], other: &[u8]) {
    let order = RandomState::new();
    let mut differences = Vec::with_capacity(PAIRS);
    for pair in 0..(500 + PAIRS) {
        let d = if order.hash_one(pair) & 1 == 0 {
            probe.measure(first) - probe.measure(other)
        } else {
            -probe.measure(other) + probe.measure(first)
        };
        if pair >= 500 {
            differences.push(d);
        }
    }
    // Use adjacent blocks for an estimate of short-range scheduling dependence.
    let means: Vec<_> = differences
        .chunks_exact(BLOCK)
        .map(|b| b.iter().sum::<f64>() / BLOCK as f64)
        .collect();
    let n = means.len() as f64;
    let mean = means.iter().sum::<f64>() / n;
    let se = (means.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / (n * (n - 1.0))).sqrt();
    differences.sort_by(f64::total_cmp);
    let median = (differences[PAIRS / 2 - 1] + differences[PAIRS / 2]) / 2.0;
    // Per-comparison t(.975,99) and approximate two-sided 80%-power MDE.
    println!(
        "{name}: delta {mean:.2} ns/open, approximate 95% CI [{:.2}, {:.2}], median {median:.2}, MDE80 {:.2}",
        mean - 1.984 * se,
        mean + 1.984 * se,
        (1.984 + 0.842) * se
    );
}

fn main() {
    let _init = Opener::from_key(&master()).unwrap();
    let mut probe = Probe {
        enc: hex("a6fa31ad16368f6f5a999e60d1f79aaa323ee6f30d947b8e84746b3089cdc864"),
        mac: hex("5b17147a86ea023800e2708328a8a74853ebd3d8489550462dbe58217cbd3f33"),
        wire: fixture(),
        scratch: [0; 5],
        dest: [0x5a; 5],
    };
    println!(
        "{PAIRS} randomized pairs, {BATCH} opens/batch, {} blocks; per-comparison intervals",
        PAIRS / BLOCK
    );
    let mut first = fixture();
    first[46] ^= 1;
    for index in [15, 16, 31] {
        let mut other = fixture();
        other[46 + index] ^= 1;
        compare(
            &mut probe,
            &format!("outer byte 0 minus {index}"),
            &first,
            &other,
        );
    }
    // Independently framed HMAC-SHA-512 tags, from Python hmac.digest.
    for (index, mac) in [
        (
            7,
            "1b003e07cdec61d0961efaf79136041b70c102b4752a38de1a1a22c1b7545bc8",
        ),
        (
            8,
            "4849ce58748c315385b1ab24117697c1adb1931284c57a3bca7ec80142628fd1",
        ),
        (
            15,
            "303ac4fe8887759921dc89e022aca35535abd2bfd9688129a81580c9c1401c41",
        ),
    ] {
        let mut other = fixture();
        other[30 + index] ^= 1;
        other[46..].copy_from_slice(&hex(mac));
        compare(
            &mut probe,
            &format!("inner byte 0 minus {index}"),
            &common::bad_inner(),
            &other,
        );
    }
}
