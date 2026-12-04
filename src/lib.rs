//! Authenticated records, format 0x03. See the README for proof scope.
//!
//! The record reveals the exact plaintext length (wire length minus 73).
//! One record authenticates up to 65,536 bytes. Independent records carry no
//! ordering, replay detection, or end-of-stream marker. A file protocol for
//! larger inputs must authenticate those properties across the entire stream.
//! Use random master keys dedicated to one direction. Derive password-based
//! keys with a password KDF such as Argon2id before calling this API. Both
//! subkeys live in the same process until the last related handle drops.
#![deny(unsafe_code)]

#[allow(unsafe_code)]
mod ffi;
pub mod file;

use std::{fmt, sync::Arc};

pub const MAX_PLAINTEXT: usize = 65_536;
pub const MAX_AAD: usize = 4_096;
pub const OVERHEAD: usize = 73;
pub const MAX_RECORD: usize = OVERHEAD + MAX_PLAINTEXT;
pub const SEALS_PER_KEY: u64 = 1 << 20;

#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum OpenError {
    InvalidRecord,
    ResourcesUnavailable,
}

/// Compatibility name for the record opening error type.
pub type InvalidRecord = OpenError;
#[allow(non_upper_case_globals)]
pub const InvalidRecord: OpenError = OpenError::InvalidRecord;
#[derive(Debug, PartialEq, Eq)]
pub struct KeyError;
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SealError {
    InputTooLong,
    BudgetUnavailable,
    Store(StoreError),
    Provider,
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidRecord => "invalid record",
            Self::ResourcesUnavailable => "guarded memory unavailable",
        })
    }
}
impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("key initialization failed")
    }
}
impl fmt::Display for SealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InputTooLong => "input exceeds the format limit",
            Self::BudgetUnavailable => "could not reserve a seal for this key",
            Self::Store(e) => return e.fmt(f),
            Self::Provider => "record encryption failed",
        })
    }
}
impl std::error::Error for OpenError {}
impl std::error::Error for KeyError {}
impl std::error::Error for SealError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Store(error) => Some(error),
            _ => None,
        }
    }
}

pub struct Record(Vec<u8>);
impl Record {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

pub struct Plaintext(ffi::ReadOnly);
impl Plaintext {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}
struct Secret(ffi::ReadOnly);
impl Secret {
    fn as_key(&self) -> &[u8; 32] {
        self.0.as_slice().try_into().expect("fixed key allocation")
    }
}

struct Keys {
    enc: Secret,
    mac: Secret,
}
impl Keys {
    fn derive(master: &[u8; 32]) -> Result<Arc<Self>, KeyError> {
        Ok(Arc::new(Self {
            enc: ffi::subkey(master, 1)?,
            mac: ffi::subkey(master, 2)?,
        }))
    }
}

/// A non-secret identifier for one format-0x03 master key.
pub type KeyId = [u8; 16];

/// Derive the public counter-store index for a uniformly random master key.
/// Register it durably when provisioning the key. Publishing the identifier
/// lets observers test candidate master keys offline.
pub fn key_id(master: &[u8; 32]) -> Result<KeyId, KeyError> {
    ffi::initialize()?;
    ffi::key_id(master)
}

/// A durable reservation failure, optionally retaining the underlying cause.
#[derive(Debug)]
pub struct StoreError {
    cause: Option<Box<dyn std::error::Error + Send + Sync>>,
}

/// Unspecified reservation failure, retained for existing store implementations.
#[allow(non_upper_case_globals)]
pub const StoreError: StoreError = StoreError { cause: None };

impl StoreError {
    pub fn caused_by(error: impl std::error::Error + Send + Sync + 'static) -> Self {
        Self {
            cause: Some(Box::new(error)),
        }
    }
}
impl PartialEq for StoreError {
    fn eq(&self, other: &Self) -> bool {
        match (&self.cause, &other.cause) {
            (None, None) => true,
            (Some(a), Some(b)) => std::ptr::eq(a.as_ref(), b.as_ref()),
            _ => false,
        }
    }
}
impl Eq for StoreError {}
impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("usage reservation unavailable")
    }
}
impl std::error::Error for StoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.cause.as_deref().map(|error| error as _)
    }
}

/// Application-owned durable usage counters indexed by master key identifier.
pub trait UsageStore: Send {
    /// Atomically consume a strictly increasing zero-based slot for this key
    /// across all sending handles, including restarts. Make the reservation
    /// durable before returning. Return an error on missing state for an
    /// existing key or suspected rollback. A reservation is never refunded.
    fn reserve_next(&mut self, key_id: &KeyId) -> Result<u64, StoreError>;
}

enum Budget {
    Disabled,
    Session(u64),
    Persistent {
        store: Box<dyn UsageStore>,
        key_id: KeyId,
        last_slot: Option<u64>,
    },
}
impl Budget {
    fn reserve(&mut self) -> Result<u64, SealError> {
        let slot = match self {
            Self::Session(next) if *next < SEALS_PER_KEY => {
                let slot = *next;
                *next += 1;
                slot
            }
            Self::Session(_) | Self::Disabled => return Err(SealError::BudgetUnavailable),
            Self::Persistent {
                store,
                key_id,
                last_slot,
            } => {
                let slot = store.reserve_next(key_id).map_err(|e| {
                    if e.cause.is_some() {
                        SealError::Store(e)
                    } else {
                        SealError::BudgetUnavailable
                    }
                })?;
                if slot >= SEALS_PER_KEY || last_slot.is_some_and(|last| slot <= last) {
                    *self = Self::Disabled;
                    return Err(SealError::BudgetUnavailable);
                }
                *last_slot = Some(slot);
                slot
            }
        };
        Ok(slot)
    }
}

pub struct Sealer {
    keys: Arc<Keys>,
    nonce_key: Secret,
    budget: Budget,
}

impl Sealer {
    /// Generate a fresh key dedicated to this session and sending direction.
    pub fn generate() -> Result<Self, KeyError> {
        ffi::initialize()?;
        let master = ffi::generate_master()?;
        Self::from_fresh_master(&master)
    }

    fn from_fresh_master(master: &Secret) -> Result<Self, KeyError> {
        Ok(Self {
            keys: Keys::derive(master.as_key())?,
            nonce_key: ffi::subkey(master.as_key(), 3)?,
            budget: Budget::Session(0),
        })
    }

    pub fn from_persistent_key(
        master: &[u8; 32],
        store: impl UsageStore + 'static,
    ) -> Result<Self, KeyError> {
        ffi::initialize()?;
        Ok(Self {
            keys: Keys::derive(master)?,
            nonce_key: ffi::subkey(master, 3)?,
            budget: Budget::Persistent {
                store: Box::new(store),
                key_id: key_id(master)?,
                last_slot: None,
            },
        })
    }

    /// Opens records from this sending direction (for example, local storage).
    /// Use independently keyed senders and the stream API for conversations.
    pub fn opener(&self) -> Opener {
        Opener {
            keys: Arc::clone(&self.keys),
        }
    }

    pub fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Record, SealError> {
        seal_with_budget(
            &mut self.budget,
            &self.keys,
            &self.nonce_key,
            aad,
            plaintext,
        )
    }
}

fn seal_with_budget(
    budget: &mut Budget,
    keys: &Keys,
    nonce_key: &Secret,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Record, SealError> {
    if aad.len() > MAX_AAD || plaintext.len() > MAX_PLAINTEXT {
        return Err(SealError::InputTooLong);
    }
    let slot = budget.reserve()?;
    let nonce = ffi::seal_nonce(nonce_key, slot, &ffi::random_nonce(), aad, plaintext)?;
    ffi::seal(keys, &nonce, aad, plaintext)
}

pub struct Opener {
    keys: Arc<Keys>,
}
impl Opener {
    /// Import a uniformly random 32-byte master dedicated to format 0x03.
    pub fn from_key(master: &[u8; 32]) -> Result<Self, KeyError> {
        ffi::initialize()?;
        Ok(Self {
            keys: Keys::derive(master)?,
        })
    }

    /// On success write only the plaintext prefix and return its length.
    /// Every returned error leaves the entire caller's buffer intact.
    /// Insufficient destination capacity also returns `InvalidRecord`. A
    /// well-formed record needs `record.len() - OVERHEAD` destination bytes.
    pub fn open_record(
        &self,
        aad: &[u8],
        record: &[u8],
        output: &mut [u8],
    ) -> Result<usize, OpenError> {
        ffi::preflight(&self.keys, aad, record, output.len())?;
        ffi::open(&self.keys, aad, record, output)
    }

    pub fn open(&self, aad: &[u8], record: &[u8]) -> Result<Plaintext, OpenError> {
        ffi::open_owned(&self.keys, aad, record)
    }
}
