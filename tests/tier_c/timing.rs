use rspa_record::{OVERHEAD, OpenWorkspace, Sealer};
use std::{
    arch::x86_64::{__rdtscp, _mm_lfence},
    collections::hash_map::RandomState,
    ffi::c_void,
    hash::BuildHasher,
    hint::black_box,
};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentThread() -> *mut c_void;
    fn GetCurrentProcess() -> *mut c_void;
    fn GetProcessAffinityMask(handle: *mut c_void, process: *mut usize, system: *mut usize) -> i32;
    fn SetThreadAffinityMask(thread: *mut c_void, mask: usize) -> usize;
}
unsafe extern "C" {
    fn rspa_check_outer(
        mac: *const u8,
        ad: *const u8,
        al: usize,
        wire: *const u8,
        size: usize,
    ) -> i32;
    fn randombytes_buf(out: *mut u8, len: usize);
}

fn ticks() -> (u64, u32) {
    let mut cpu = 0;
    // SAFETY: RDTSCP support is checked before timing; LFENCE serializes surrounding loads.
    let t = unsafe {
        _mm_lfence();
        let t = __rdtscp(&mut cpu);
        _mm_lfence();
        t
    };
    (t, cpu)
}

#[derive(Default)]
struct Samples {
    n: u32,
    mean: f64,
    m2: f64,
}
impl Samples {
    fn push(&mut self, x: f64) {
        self.n += 1;
        let d = x - self.mean;
        self.mean += d / f64::from(self.n);
        self.m2 += d * (x - self.mean);
    }
    fn variance_of_mean(&self) -> f64 {
        self.m2 / f64::from(self.n - 1) / f64::from(self.n)
    }
}

#[test]
#[ignore = "timing diagnostic; run with tools/verify-tier-c.ps1"]
fn serialized_fixed_random_classes() {
    measure::<false>();
    measure::<true>();
}

fn measure<const PUBLIC: bool>() {
    let extended = std::arch::x86_64::__cpuid(0x8000_0000).eax;
    assert!(
        extended >= 0x8000_0001 && std::arch::x86_64::__cpuid(0x8000_0001).edx & (1 << 27) != 0,
        "requires RDTSCP"
    );
    let mut sender = Sealer::generate().unwrap();
    let opener = sender.opener();
    let mut ws = OpenWorkspace::new(32).unwrap();
    let mut output = [0; 32];
    let (mut process, mut system) = (0, 0);
    // SAFETY: only the current thread's affinity changes; restore it before returning.
    let previous = unsafe {
        assert_ne!(
            GetProcessAffinityMask(GetCurrentProcess(), &mut process, &mut system),
            0
        );
        SetThreadAffinityMask(GetCurrentThread(), process & process.wrapping_neg())
    };
    assert_ne!(previous, 0);
    let mut raw = [Samples::default(), Samples::default()];
    let mut paired = Samples::default();
    let mut block_sum = 0.;
    let order = RandomState::new();
    let mut wire = [0x59; OVERHEAD + 32];
    wire[0] = 3;
    for pair in 0..20_500u32 {
        let mut random = [0; 32];
        // SAFETY: this complete fixture key is writable before the timed interval.
        unsafe { randombytes_buf(random.as_mut_ptr(), random.len()) };
        let first = order.hash_one(pair) as usize & 1;
        let mut times = [0.; 2];
        for class in [first, 1 - first] {
            let key = black_box(if class == 0 { [0x36; 32] } else { random });
            if PUBLIC {
                wire.copy_from_slice(sender.seal(b"ctx", &key).unwrap().as_bytes());
            }
            let (start, cpu) = ticks();
            let mut status = 0;
            for _ in 0..8 {
                if PUBLIC {
                    status |= i32::from(
                        opener.open_record_with_workspace(
                            b"ctx",
                            black_box(&wire),
                            &mut output,
                            &mut ws,
                        ) != Ok(32),
                    );
                } else {
                    // SAFETY: fixed valid extents, same addresses/lengths in each class.
                    status |= unsafe {
                        rspa_check_outer(
                            black_box(key.as_ptr()),
                            b"ctx".as_ptr(),
                            3,
                            wire.as_ptr(),
                            wire.len(),
                        )
                    };
                }
            }
            let (end, finish_cpu) = ticks();
            assert_eq!(cpu, finish_cpu);
            if PUBLIC {
                assert_eq!(output, key);
            }
            assert_eq!(status, if PUBLIC { 0 } else { -1 });
            times[class] = (end - start) as f64 / 8.;
        }
        if pair >= 500 {
            raw[0].push(times[0]);
            raw[1].push(times[1]);
            block_sum += times[0] - times[1];
            if (pair - 500 + 1).is_multiple_of(200) {
                paired.push(block_sum / 200.);
                block_sum = 0.;
            }
        }
    }
    assert_ne!(
        unsafe { SetThreadAffinityMask(GetCurrentThread(), previous) },
        0
    );
    let welch = (raw[0].mean - raw[1].mean)
        / (raw[0].variance_of_mean() + raw[1].variance_of_mean()).sqrt();
    let se = paired.variance_of_mean().sqrt();
    let path = if PUBLIC {
        "public successful open, fixed/random plaintext"
    } else {
        "outer rejection, fixed/random MAC key"
    };
    println!(
        "{path}: 20,000 pairs, 8 operations per sample, Welch t {welch:.3}; paired mean {:.3} TSC ticks/op, block-adjusted 95% CI [{:.3}, {:.3}], approximate 80%-power MDE {:.3}",
        paired.mean,
        paired.mean - 1.984 * se,
        paired.mean + 1.984 * se,
        (1.984 + 0.842) * se
    );
}
