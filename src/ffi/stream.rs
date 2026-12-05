use crate::{MAX_PLAINTEXT, MAX_RECORD, OVERHEAD};

unsafe extern "C" {
    fn rspa_stream_reset(chain: *mut u8);
    fn rspa_stream_advance(index: u32, chain: *mut u8, wire: *const u8, size: u32) -> u32;
    fn rspa_stream_can_read(state: u32, index: u32) -> i32;
    fn rspa_stream_failure(state: u32, retryable: u32) -> u32;
    fn rspa_stream_finish(state: u32) -> i32;
    fn rspa_stream_inspect(
        state: u32,
        index: u32,
        data: *const u8,
        len: u32,
        used: *mut u32,
    ) -> u32;
    fn rspa_stream_encode(
        data: *const u8,
        len: u32,
        final_flag: u32,
        out: *mut u8,
        size: u32,
    ) -> i32;
}

#[derive(Clone, Copy)]
#[repr(u32)]
pub(crate) enum State {
    Reading = 0,
    Complete = 1,
    Rejected = 2,
}

impl State {
    pub(crate) fn can_read(self, index: u32) -> bool {
        // SAFETY: scalar-only ABI, called with a valid state discriminant.
        unsafe { rspa_stream_can_read(self as u32, index) == 1 }
    }
    fn from_abi(code: u32) -> Self {
        match code {
            0 => Self::Reading,
            1 => Self::Complete,
            2 => Self::Rejected,
            _ => panic!("invalid stream state from Ada"),
        }
    }
    pub(crate) fn failed(self, retryable: bool) -> Self {
        // SAFETY: scalar inputs and return value.
        Self::from_abi(unsafe { rspa_stream_failure(self as u32, retryable.into()) })
    }
    pub(crate) fn complete(self) -> bool {
        // SAFETY: scalar-only ABI.
        unsafe { rspa_stream_finish(self as u32) == 1 }
    }
    pub(crate) fn inspect(self, index: u32, payload: &[u8]) -> Option<(Self, usize)> {
        let mut used = 0;
        let size = u32::try_from(payload.len()).ok()?;
        // SAFETY: the input is live and immutable, and the count is a separate stack slot.
        let next =
            unsafe { rspa_stream_inspect(self as u32, index, payload.as_ptr(), size, &mut used) };
        let after = Self::from_abi(next);
        if matches!(after, Self::Rejected) {
            return None;
        }
        Some((after, used as usize))
    }
}

pub(crate) fn reset(chain: &mut [u8; 40]) {
    // SAFETY: Ada fills exactly the fixed-size array.
    unsafe { rspa_stream_reset(chain.as_mut_ptr()) };
}

pub(crate) fn advance(index: u32, chain: &mut [u8; 40], record: &[u8]) -> u32 {
    assert!((OVERHEAD..=MAX_RECORD).contains(&record.len()));
    // SAFETY: the fixed-width chain and bounded complete record are live, disjoint slices.
    let next = unsafe {
        rspa_stream_advance(
            index,
            chain.as_mut_ptr(),
            record.as_ptr(),
            record.len() as u32,
        )
    };
    assert_ne!(next, u32::MAX, "exhausted stream position");
    next
}

pub(crate) fn encode(data: &[u8], final_chunk: bool, payload: &mut [u8]) {
    assert!(payload.len() <= MAX_PLAINTEXT && data.len() <= payload.len().saturating_sub(5));
    // SAFETY: both declared extents are backed by disjoint live Rust slices.
    let rc = unsafe {
        rspa_stream_encode(
            data.as_ptr(),
            data.len() as u32,
            final_chunk.into(),
            payload.as_mut_ptr(),
            payload.len() as u32,
        )
    };
    assert_eq!(rc, 0, "invalid stream encode dimensions");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiled_parser_checks_padding_lengths_and_terminal_states() {
        crate::ffi::initialize().unwrap();
        let mut payload = [0u8; 9];
        encode(b"hi", true, &mut payload);
        assert_eq!(payload, [1, 0, 0, 0, 2, b'h', b'i', 0, 0]);
        let (after, used) = State::Reading.inspect(0, &payload).unwrap();
        assert_eq!(used, 2);
        assert!(after.complete());
        assert!(after.inspect(1, &payload).is_none());
        assert!(State::Reading.failed(true).can_read(0));
        assert!(!State::Reading.failed(false).can_read(0));
        assert!(!State::Reading.can_read(crate::SEALS_PER_KEY as u32));
        for (offset, value) in [(0, 2), (1, 1), (2, 1), (3, 1), (4, 5), (8, 1)] {
            let mut changed = payload;
            changed[offset] = value;
            assert!(State::Reading.inspect(0, &changed).is_none());
        }
        assert!(State::Reading.inspect(0, &payload[..4]).is_none());
    }

    #[test]
    fn compiled_chain_uses_wire_suffix_and_encodes_limit() {
        crate::ffi::initialize().unwrap();
        let mut chain = [0xff; 40];
        reset(&mut chain);
        assert_eq!(chain, [0; 40]);
        let wire: [u8; OVERHEAD + 7] = std::array::from_fn(|i| i as u8);
        let limit = crate::SEALS_PER_KEY;
        assert_eq!(advance(limit as u32 - 1, &mut chain, &wire), limit as u32);
        assert_eq!(&chain[..8], &limit.to_be_bytes());
        assert_eq!(&chain[8..], &wire[wire.len() - 32..]);
    }
}

#[cfg(test)]
mod boundary_tests {
    use super::*;
    #[test]
    fn empty_source_encodes_a_complete_frame_and_invalid_shapes_leave_outputs_alone() {
        let mut frame = [0xa5; 5];
        let mut used = 99;
        // SAFETY: the stack buffer and count are live. The wrapper permits an empty input.
        unsafe {
            assert_eq!(
                rspa_stream_encode(std::ptr::null(), 0, 1, frame.as_mut_ptr(), 5),
                0
            );
            assert_eq!(frame, [1, 0, 0, 0, 0]);
            assert_eq!(rspa_stream_inspect(0, 0, frame.as_ptr(), 5, &mut used), 1);
            assert_eq!(used, 0);
            assert_eq!(rspa_stream_inspect(0, 0, std::ptr::null(), 5, &mut used), 2);
            assert_eq!(used, 0);
            assert_eq!(
                rspa_stream_encode(frame.as_ptr(), 1, 1, frame.as_mut_ptr(), 5),
                -1
            );
            assert_eq!(frame, [1, 0, 0, 0, 0]);
        }
    }
}
