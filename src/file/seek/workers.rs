use super::{Layout, sign};
use crate::{Budget, MAX_PLAINTEXT, Record, ReservedSeal, Sealer, ffi};
use std::{
    collections::VecDeque,
    io::{self, Error, Read, Write},
    sync::mpsc::{self, Receiver, SyncSender},
    thread,
};

pub(super) const MAX: usize = 4;

struct Job {
    input: ffi::Locked,
    size: usize,
    index: u64,
    slot: ReservedSeal,
}

impl Job {
    fn read(
        mut input: ffi::Locked,
        index: u64,
        layout: &Layout,
        source: &mut impl Read,
        budget: &mut Budget,
    ) -> io::Result<Self> {
        let size = layout.block_size(index)?;
        source.read_exact(&mut input[..size])?;
        let slot = ReservedSeal::take(budget).map_err(Error::other)?;
        Ok(Self {
            input,
            size,
            index,
            slot,
        })
    }
}

struct Block {
    input: ffi::Locked,
    record: Record,
    digest: [u8; 32],
}

struct Worker {
    jobs: SyncSender<Job>,
    results: Receiver<io::Result<Block>>,
}

fn stopped() -> Error {
    Error::other("seek encryption worker stopped")
}

pub(super) fn write_blocks(
    layout: &Layout,
    sealer: &mut Sealer,
    source: &mut impl Read,
    output: &mut impl Write,
    digests: &mut Vec<u8>,
    limit: usize,
) -> io::Result<usize> {
    if layout.count == 0 {
        return Ok(0);
    }
    let size = layout.block_size(0)?;
    let mut buffers = vec![ffi::Locked::zeroed(size).map_err(Error::other)?];
    // Thread startup dominates tiny files. Let a tight Windows working-set
    // quota reduce parallelism before the first input byte is read.
    if layout.count >= 8 {
        while buffers.len() < limit {
            match ffi::Locked::zeroed(MAX_PLAINTEXT) {
                Ok(buffer) => buffers.push(buffer),
                Err(_) => break,
            }
        }
    }
    let parallelism = buffers.len();
    if parallelism == 1 {
        let mut input = buffers.pop().unwrap();
        for index in 0..layout.count {
            let size = layout.block_size(index)?;
            source.read_exact(&mut input[..size])?;
            let record = sealer
                .seal(&layout.block_aad(index), &input[..size])
                .map_err(Error::other)?;
            digests.extend_from_slice(&sign::digest(record.as_bytes())?);
            output.write_all(record.as_bytes())?;
        }
        return Ok(1);
    }
    let keys = sealer.keys.as_ref();
    let nonce_key = &sealer.nonce_key;
    let budget = &mut sealer.budget;
    thread::scope(|scope| {
        let mut pending = VecDeque::new();
        let mut next = 0;
        for buffer in buffers {
            let (jobs, inbox) = mpsc::sync_channel::<Job>(1);
            let (finished, results) = mpsc::sync_channel(1);
            thread::Builder::new().spawn_scoped(scope, move || {
                for mut job in inbox {
                    let result = (|| {
                        let record = job
                            .slot
                            .seal(
                                keys,
                                nonce_key,
                                &layout.block_aad(job.index),
                                &job.input[..job.size],
                            )
                            .map_err(Error::other)?;
                        ffi::erase(&mut job.input[..job.size]);
                        let digest = sign::digest(record.as_bytes())?;
                        Ok(Block {
                            input: job.input,
                            record,
                            digest,
                        })
                    })();
                    if finished.send(result).is_err() {
                        break;
                    }
                }
            })?;
            let job = Job::read(buffer, next, layout, source, budget)?;
            jobs.send(job).map_err(|_| stopped())?;
            pending.push_back(Worker { jobs, results });
            next += 1;
        }
        // One outstanding job per worker. Queue order is submission order.
        // Dropping the endpoints on any error lets every scoped thread exit.
        while let Some(worker) = pending.pop_front() {
            let block = worker.results.recv().map_err(|_| stopped())??;
            output.write_all(block.record.as_bytes())?;
            digests.extend_from_slice(&block.digest);
            if next < layout.count {
                let job = Job::read(block.input, next, layout, source, budget)?;
                worker.jobs.send(job).map_err(|_| stopped())?;
                pending.push_back(worker);
                next += 1;
            }
        }
        Ok(parallelism)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SEALS_PER_KEY;

    #[test]
    fn budget_exhaustion_and_io_failures_join_all_workers() {
        if !ffi::run_in_own_test_process() {
            return;
        }
        struct Full;
        impl Write for Full {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::ErrorKind::StorageFull.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut sealer = Sealer::generate().unwrap();
        let layout = Layout::create((MAX_PLAINTEXT * 12) as u64, false).unwrap();
        let mut digests = Vec::new();
        let err = write_blocks(
            &layout,
            &mut sealer,
            &mut io::repeat(1).take((MAX_PLAINTEXT * 7) as u64),
            &mut io::sink(),
            &mut digests,
            MAX,
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        let err = write_blocks(
            &layout,
            &mut sealer,
            &mut io::repeat(2),
            &mut Full,
            &mut digests,
            MAX,
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::StorageFull);
        sealer.budget = Budget::Session(SEALS_PER_KEY - 6);
        let err = write_blocks(
            &layout,
            &mut sealer,
            &mut io::repeat(3),
            &mut io::sink(),
            &mut digests,
            MAX,
        )
        .unwrap_err();
        assert_eq!(
            err.get_ref().unwrap().downcast_ref::<crate::SealError>(),
            Some(&crate::SealError::BudgetUnavailable)
        );
        assert_eq!(
            sealer.budget.reserve(),
            Err(crate::SealError::BudgetUnavailable)
        );
    }
}
