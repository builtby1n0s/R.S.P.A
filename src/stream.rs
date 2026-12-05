//! Ordered streams of format-03 records. Supply the expected stream ID and
//! direction independently at the receiver, and call `finish` at physical EOF.
//! Stage irreversible work until that final check succeeds.
use super::{
    InvalidRecord, MAX_AAD, MAX_PLAINTEXT, OpenError, Opener, Plaintext, Record, SealError, Sealer,
    ffi,
};

pub type StreamId = [u8; 24];
pub const MAX_CHUNK: usize = MAX_PLAINTEXT - 5;
const DOMAIN: &[u8; 8] = b"RSPSTR01";
const FIXED_AAD: usize = 8 + 1 + 24 + 8 + 32;
pub const MAX_CONTEXT: usize = MAX_AAD - FIXED_AAD;

#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Direction {
    InitiatorToResponder = 1,
    ResponderToInitiator = 2,
}

/// Target size in encrypted payload bytes, including the five framing bytes.
#[derive(Clone, Copy)]
pub enum Padding {
    None,
    To(usize),
}

fn directional_keys(
    base: &super::Keys,
    direction: Direction,
) -> Result<super::Keys, super::KeyError> {
    let id = direction as u64;
    Ok(super::Keys {
        enc: ffi::derive_key(base.enc.as_key(), DOMAIN, id)?,
        mac: ffi::derive_key(base.mac.as_key(), DOMAIN, id)?,
    })
}

struct Position {
    aad: Vec<u8>,
    index: u32,
}

impl Position {
    fn new(id: StreamId, direction: Direction, context: &[u8]) -> Option<Self> {
        if context.len() > MAX_CONTEXT {
            return None;
        }
        let mut aad = Vec::with_capacity(FIXED_AAD + context.len());
        aad.extend_from_slice(DOMAIN);
        aad.push(direction as u8);
        aad.extend_from_slice(&id);
        aad.resize(FIXED_AAD, 0);
        ffi::stream::reset((&mut aad[33..73]).try_into().expect("stream chain width"));
        aad.extend_from_slice(context);
        Some(Self { aad, index: 0 })
    }

    fn advance(&mut self, record: &[u8]) {
        let chain = (&mut self.aad[33..73])
            .try_into()
            .expect("stream chain width");
        self.index = ffi::stream::advance(self.index, chain, record);
    }
}

pub struct StreamSender<'a> {
    sealer: &'a mut Sealer,
    keys: super::Keys,
    id: StreamId,
    pos: Position,
}

impl<'a> StreamSender<'a> {
    pub fn new(
        sealer: &'a mut Sealer,
        direction: Direction,
        context: &[u8],
    ) -> Result<Self, SealError> {
        let id = ffi::random_nonce();
        let pos = Position::new(id, direction, context).ok_or(SealError::InputTooLong)?;
        let keys = directional_keys(&sealer.keys, direction)
            .map_err(|_| SealError::ResourcesUnavailable)?;
        Ok(Self {
            sealer,
            keys,
            pos,
            id,
        })
    }
    pub fn id(&self) -> StreamId {
        self.id
    }
    pub fn chunk(&mut self, data: &[u8], padding: Padding) -> Result<Record, SealError> {
        self.seal(data, padding, false)
    }
    /// Emit the required final record. An empty stream has one empty final chunk.
    pub fn finish(mut self, data: &[u8], padding: Padding) -> Result<Record, SealError> {
        self.seal(data, padding, true)
    }
    fn seal(
        &mut self,
        data: &[u8],
        padding: Padding,
        final_chunk: bool,
    ) -> Result<Record, SealError> {
        if data.len() > MAX_CHUNK {
            return Err(SealError::InputTooLong);
        }
        let used = 5 + data.len();
        let size = match padding {
            Padding::None => used,
            Padding::To(n) => n,
        };
        if !(used..=MAX_PLAINTEXT).contains(&size) {
            return Err(SealError::InputTooLong);
        }
        let mut payload = ffi::Locked::zeroed(size).map_err(|_| SealError::ResourcesUnavailable)?;
        ffi::stream::encode(data, final_chunk, &mut payload);
        let record = super::seal_with_budget(
            &mut self.sealer.budget,
            &self.keys,
            &self.sealer.nonce_key,
            &self.pos.aad,
            &payload,
        )?;
        self.pos.advance(record.as_bytes());
        Ok(record)
    }
}

pub struct Chunk {
    payload: Plaintext,
    used: usize,
}
impl Chunk {
    pub fn as_bytes(&self) -> &[u8] {
        &self.payload.as_bytes()[5..5 + self.used]
    }
}

use ffi::stream::State as ReceiverState;

#[must_use = "call finish at EOF to authenticate stream completion"]
pub struct StreamReceiver {
    keys: super::Keys,
    pos: Position,
    state: ReceiverState,
}

impl StreamReceiver {
    /// Obtain the expected ID from a trusted session or durable replay registry.
    /// A newly constructed receiver can read an entire previous stream again.
    pub fn new(
        opener: &Opener,
        id: StreamId,
        direction: Direction,
        context: &[u8],
    ) -> Result<Self, OpenError> {
        let pos = Position::new(id, direction, context).ok_or(InvalidRecord)?;
        let keys = directional_keys(&opener.keys, direction)
            .map_err(|_| OpenError::ResourcesUnavailable)?;
        Ok(Self {
            keys,
            pos,
            state: ReceiverState::Reading,
        })
    }
    /// Consume one complete record stream. The source reports None only at physical EOF.
    /// Plaintext delivered to the staging callback is provisional until this returns Ok.
    /// A late read error, missing final record or any record after final fails the operation.
    pub fn receive_all<E>(
        mut self,
        mut next: impl FnMut() -> Result<Option<Vec<u8>>, E>,
        mut stage: impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<(), E>
    where
        E: From<OpenError>,
    {
        while let Some(wire) = next()? {
            let chunk = self.open_chunk(&wire)?;
            stage(chunk.as_bytes())?;
        }
        Ok(self.finish()?)
    }

    /// Authenticate one provisional chunk. Prefer receive_all for complete messages.
    /// A local resource failure permits retry.
    pub fn open_chunk(&mut self, wire: &[u8]) -> Result<Chunk, OpenError> {
        let result = self.read(wire);
        if let Err(ref error) = result {
            self.state = self
                .state
                .failed(matches!(error, OpenError::ResourcesUnavailable));
        }
        result
    }
    fn read(&mut self, wire: &[u8]) -> Result<Chunk, OpenError> {
        if !self.state.can_read(self.pos.index) {
            return Err(InvalidRecord);
        }
        let payload = ffi::open_owned(&self.keys, &self.pos.aad, wire)?;
        let (after, used) = self
            .state
            .inspect(self.pos.index, payload.as_bytes())
            .ok_or(InvalidRecord)?;
        self.state = after;
        self.pos.advance(wire);
        Ok(Chunk { payload, used })
    }
    pub fn finish(self) -> Result<(), OpenError> {
        if self.state.complete() {
            Ok(())
        } else {
            Err(InvalidRecord)
        }
    }
}
