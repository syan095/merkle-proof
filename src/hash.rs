//! Contains a utility Hash struct that abstracts hash related functions

use anyhow::{Result, anyhow};
use parity_scale_codec::{Decode, Encode};
use sha2::{Digest, Sha256};
use std::fmt::Display;

use crate::transactions::Transaction;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Default, Encode, Decode)]
pub struct Hash(pub [u8; 32]);

impl Hash {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn try_from_hex(hex: &str) -> Result<Self> {
        Self::try_from_bytes(
            &hex::decode(hex).map_err(|_| anyhow!("Hash decode failed: invalid input"))?[..],
        )
    }

    pub fn try_from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() == 32 {
            Ok(Self::from_bytes(
                bytes.try_into().expect("Correct length guaranteed"),
            ))
        } else {
            Err(anyhow!("Expect Hashes to be 32 bytes"))
        }
    }

    pub fn as_bytes(&self) -> [u8; 32] {
        self.0
    }

    /// Hashes arbitrary bytes with Sha256
    pub fn sha256(data: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(data);
        let result = hasher.finalize();
        Self::try_from_bytes(&result[..]).expect("Sha256 always produces Hashes with 32 bytes")
    }

    /// Uses the SHA256 hash twice
    pub fn double_sha256(data: &[u8]) -> Self {
        Self::sha256(&Self::sha256(data).as_bytes())
    }

    /// Combines 2 hashes to produce a new hash. Used in Merkle tree
    pub fn combine(left: Self, right: Self) -> Self {
        let combined = [left.as_bytes(), right.as_bytes()].concat();
        Self::double_sha256(&combined[..])
    }
}

impl Display for Hash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Hash: 0x{}", hex::encode(self.0))
    }
}

impl From<Transaction> for Hash {
    fn from(value: Transaction) -> Self {
        Self::double_sha256(&value.encode()[..])
    }
}
