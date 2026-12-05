use rspa_record::{KeyId, Sealer, UsageStore, key_id, usage_store::DurableUsageStore};
use std::{
    env, fs,
    io::ErrorKind,
    path::{Path, PathBuf},
    process::{self, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

struct TestDir(PathBuf);
impl TestDir {
    fn create(case: &str) -> Self {
        for i in 0.. {
            let dir = env::temp_dir().join(format!("rspa-counter-{}-{case}-{i}", process::id()));
            match fs::create_dir(&dir) {
                Ok(()) => return Self(dir),
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("create test directory: {e}"),
            }
        }
        unreachable!()
    }
    fn state(&self) -> PathBuf {
        fs::read_dir(&self.0)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path()
    }
}
impl Drop for TestDir {
    fn drop(&mut self) {
        for entry in fs::read_dir(&self.0).unwrap() {
            fs::remove_file(entry.unwrap().path()).unwrap();
        }
        fs::remove_dir(&self.0).unwrap();
    }
}

#[test]
fn reserve_through_sealer_across_restarts_and_reject_missing_or_wrong_key() {
    let dir = TestDir::create("library");
    let master = [0x2b; 32];
    let id = key_id(&master).unwrap();
    assert!(DurableUsageStore::open(&dir.0, id).is_err());
    let mut store = DurableUsageStore::register(&dir.0, id).unwrap();
    assert_eq!(store.checkpoint().unwrap(), 0);
    assert!(DurableUsageStore::register(&dir.0, id).is_err());
    assert!(store.reserve_next(&[0x3d; 16]).is_err());
    let mut sealer = Sealer::from_persistent_key(&master, store).unwrap();
    let record = sealer.seal(b"persist", b"data").unwrap();
    assert_eq!(
        sealer
            .opener()
            .open(b"persist", record.as_bytes())
            .unwrap()
            .as_bytes(),
        b"data"
    );
    drop(sealer);
    let mut reopened = DurableUsageStore::open(&dir.0, id).unwrap();
    assert_eq!(reopened.checkpoint().unwrap(), 1);
    assert_eq!(reopened.reserve_next(&id).unwrap(), 1);
    fs::remove_file(dir.state()).unwrap();
    assert!(reopened.reserve_next(&id).is_err());
    assert!(DurableUsageStore::open(&dir.0, id).is_err());
    assert!(fs::read_dir(&dir.0).unwrap().next().is_none());
}

#[test]
fn reject_corrupt_pages_wrong_registration_and_restore_below_checkpoint() {
    let dir = TestDir::create("state");
    let id = [7; 16];
    let mut store = DurableUsageStore::register(&dir.0, id).unwrap();
    let path = dir.state();
    let snapshot = fs::read(&path).unwrap();
    assert_eq!(store.reserve_next(&id).unwrap(), 0);
    let spent = fs::read(&path).unwrap();
    for offset in [0, 8, 39, 48, 300, 4096, 4096 + 39, 4096 + 67, 8191] {
        let mut damaged = spent.clone();
        damaged[offset] ^= 1;
        fs::write(&path, &damaged).unwrap();
        assert!(DurableUsageStore::open(&dir.0, id).is_err());
        assert!(store.reserve_next(&id).is_err());
    }
    for bad in [
        &spent[..0],
        &spent[..4096],
        &spent[..8191],
        &[&spent[..], &[0]].concat(),
    ] {
        fs::write(&path, bad).unwrap();
        assert!(DurableUsageStore::open(&dir.0, id).is_err());
    }
    fs::write(&path, snapshot).unwrap();
    assert!(store.reserve_next(&id).is_err());
    assert!(DurableUsageStore::open_with_floor(&dir.0, id, 1).is_err());
    fs::write(&path, spent).unwrap();
    let mut checkpointed = DurableUsageStore::open_with_floor(&dir.0, id, 1).unwrap();
    assert_eq!(checkpointed.reserve_next(&id).unwrap(), 1);
    assert_eq!(checkpointed.checkpoint().unwrap(), 2);
    fs::rename(&path, dir.0.join(format!("{}.rsvc", "02".repeat(16)))).unwrap();
    assert!(DurableUsageStore::open(&dir.0, [2; 16]).is_err());
}

fn wait_until(mut ready: impl FnMut() -> bool) {
    let limit = Instant::now() + Duration::from_secs(30);
    while !ready() {
        assert!(
            Instant::now() < limit,
            "counter process rendezvous timed out"
        );
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn concurrent_processes_spend_distinct_slots() {
    const ID: KeyId = [3; 16];
    const PROCESSES: usize = 6;
    const COUNT: usize = 24;
    if let Some(path) = env::var_os("RSPA_TEST_COUNTER_RACE_DIR") {
        let dir = Path::new(&path);
        let worker = env::var("RSPA_TEST_COUNTER_WORKER").unwrap();
        let mut counter = DurableUsageStore::open(dir, ID).unwrap();
        fs::write(dir.join(format!("ready-{worker}")), []).unwrap();
        wait_until(|| dir.join("go").exists());
        let slots: Vec<_> = (0..COUNT)
            .map(|_| counter.reserve_next(&ID).unwrap())
            .collect();
        assert!(slots.windows(2).all(|p| p[0] < p[1]));
        let bytes: Vec<_> = slots.into_iter().flat_map(u64::to_be_bytes).collect();
        fs::write(dir.join(format!("slots-{worker}")), bytes).unwrap();
        return;
    }
    let dir = TestDir::create("race");
    let mut counter = DurableUsageStore::register(&dir.0, ID).unwrap();
    let mut children = Vec::new();
    for i in 0..PROCESSES {
        children.push(
            Command::new(env::current_exe().unwrap())
                .args(["--exact", "concurrent_processes_spend_distinct_slots"])
                .env("RSPA_TEST_COUNTER_RACE_DIR", &dir.0)
                .env("RSPA_TEST_COUNTER_WORKER", i.to_string())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
    }
    wait_until(|| (0..PROCESSES).all(|i| dir.0.join(format!("ready-{i}")).exists()));
    fs::write(dir.0.join("go"), []).unwrap();
    let mut slots = Vec::new();
    for (i, child) in children.into_iter().enumerate() {
        let result = child.wait_with_output().unwrap();
        assert!(result.status.success(), "{result:?}");
        let data = fs::read(dir.0.join(format!("slots-{i}"))).unwrap();
        slots.extend(
            data.chunks_exact(8)
                .map(|b| u64::from_be_bytes(b.try_into().unwrap())),
        );
    }
    slots.sort_unstable();
    let next = (PROCESSES * COUNT) as u64;
    assert_eq!(slots, (0..next).collect::<Vec<_>>());
    assert_eq!(counter.reserve_next(&ID).unwrap(), next);
}
