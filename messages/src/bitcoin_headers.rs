use std::collections::HashSet;
use std::io::Write;

use bitvec::prelude::BitArray;
use rsnano_types::DeserializationError;

use super::MessageVariant;

/// Maximum Bitcoin header count allowed in one Fastcoin P2P message.
pub const MAX_BITCOIN_HEADERS_PER_MESSAGE: usize = 700;
const BITCOIN_HEADER_SIZE: usize = 80;
const REQUEST_PREFIX_SIZE: usize = 2 + 1;
const RESPONSE_PREFIX_SIZE: usize = 4;
const MAX_BITCOIN_LOCATORS: usize = 32;

// Hashes use Bitcoin's internal/consensus byte order, as carried on the wire.
const MAINNET_GENESIS: [u8; 32] = [
    0x6f, 0xe2, 0x8c, 0x0a, 0xb6, 0xf1, 0xb3, 0x72, 0xc1, 0xa6, 0xa2, 0x46, 0xae, 0x63, 0xf7, 0x4f,
    0x93, 0x1e, 0x83, 0x65, 0xe1, 0x5a, 0x08, 0x9c, 0x68, 0xd6, 0x19, 0x00, 0x00, 0x00, 0x00, 0x00,
];
const TESTNET4_GENESIS: [u8; 32] = [
    0x43, 0xf0, 0x8b, 0xda, 0xb0, 0x50, 0xe3, 0x5b, 0x56, 0x7c, 0x86, 0x4b, 0x91, 0xf4, 0x7f, 0x50,
    0xae, 0x72, 0x5a, 0xe2, 0xde, 0x53, 0xbc, 0xfb, 0xba, 0xf2, 0x84, 0xda, 0x00, 0x00, 0x00, 0x00,
];
const REGTEST_GENESIS: [u8; 32] = [
    0x06, 0x22, 0x6e, 0x46, 0x11, 0x1a, 0x0b, 0x59, 0xca, 0xaf, 0x12, 0x60, 0x43, 0xeb, 0x5b, 0xbf,
    0x28, 0xc3, 0x4f, 0x3a, 0x5e, 0x33, 0x2a, 0x1f, 0xc7, 0xb2, 0xb7, 0x3c, 0xf1, 0x88, 0x91, 0x0f,
];

/// Request a bounded Bitcoin header range using a Bitcoin-style block locator.
///
/// Locators are ordered newest first and end with the Bitcoin genesis hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BitcoinHeadersReq {
    locators: Vec<[u8; 32]>,
    count: u16,
}

impl BitcoinHeadersReq {
    pub const MIN_SERIALIZED_SIZE: usize = REQUEST_PREFIX_SIZE + 32;
    pub const MAX_SERIALIZED_SIZE: usize = REQUEST_PREFIX_SIZE + MAX_BITCOIN_LOCATORS * 32;

    pub fn new(locators: Vec<[u8; 32]>, count: u16) -> Result<Self, DeserializationError> {
        if count == 0 || count as usize > MAX_BITCOIN_HEADERS_PER_MESSAGE {
            return Err(DeserializationError::InvalidData);
        }
        if locators.is_empty() || locators.len() > MAX_BITCOIN_LOCATORS {
            return Err(DeserializationError::InvalidData);
        }
        if !is_supported_genesis(locators.last().unwrap()) {
            return Err(DeserializationError::InvalidData);
        }
        let mut unique = HashSet::with_capacity(locators.len());
        if locators.iter().any(|hash| !unique.insert(hash)) {
            return Err(DeserializationError::InvalidData);
        }
        if locators[..locators.len() - 1]
            .iter()
            .any(is_supported_genesis)
        {
            return Err(DeserializationError::InvalidData);
        }
        Ok(Self { locators, count })
    }

    pub fn locators(&self) -> &[[u8; 32]] {
        &self.locators
    }

    pub fn count(&self) -> u16 {
        self.count
    }

    pub fn serialize<T: Write>(&self, writer: &mut T) -> std::io::Result<()> {
        writer.write_all(&self.count.to_be_bytes())?;
        writer.write_all(&[self.locators.len() as u8])?;
        for locator in &self.locators {
            writer.write_all(locator)?;
        }
        Ok(())
    }

    pub fn deserialize(payload: &[u8]) -> Result<Self, DeserializationError> {
        if !(Self::MIN_SERIALIZED_SIZE..=Self::MAX_SERIALIZED_SIZE).contains(&payload.len()) {
            return Err(DeserializationError::InvalidData);
        }
        let count = u16::from_be_bytes(payload[..2].try_into().unwrap());
        let locator_count = payload[2] as usize;
        if locator_count == 0
            || locator_count > MAX_BITCOIN_LOCATORS
            || payload.len() != REQUEST_PREFIX_SIZE + locator_count * 32
        {
            return Err(DeserializationError::InvalidData);
        }
        let locators = payload[REQUEST_PREFIX_SIZE..]
            .chunks_exact(32)
            .map(|chunk| chunk.try_into().unwrap())
            .collect();
        Self::new(locators, count)
    }
}

impl MessageVariant for BitcoinHeadersReq {
    fn header_extensions(&self, payload_len: u16) -> BitArray<u16> {
        BitArray::new(payload_len)
    }
}

fn is_supported_genesis(hash: &[u8; 32]) -> bool {
    [MAINNET_GENESIS, TESTNET4_GENESIS, REGTEST_GENESIS].contains(hash)
}

/// Response containing up to 700 contiguous serialized 80-byte Bitcoin headers.
///
/// The header count is inferred from the payload length; the payload is the
/// four-byte start height followed by exactly `headers.len() * 80` bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BitcoinHeadersAck {
    start_height: u32,
    headers: Vec<[u8; BITCOIN_HEADER_SIZE]>,
}

impl BitcoinHeadersAck {
    pub fn new(
        start_height: u32,
        headers: Vec<[u8; BITCOIN_HEADER_SIZE]>,
    ) -> Result<Self, DeserializationError> {
        if headers.len() > MAX_BITCOIN_HEADERS_PER_MESSAGE {
            return Err(DeserializationError::InvalidData);
        }
        if !headers.is_empty() {
            start_height
                .checked_add(headers.len() as u32 - 1)
                .ok_or(DeserializationError::InvalidData)?;
        }
        Ok(Self {
            start_height,
            headers,
        })
    }

    pub fn start_height(&self) -> u32 {
        self.start_height
    }

    pub fn headers(&self) -> &[[u8; BITCOIN_HEADER_SIZE]] {
        &self.headers
    }

    pub fn serialize<T: Write>(&self, writer: &mut T) -> std::io::Result<()> {
        writer.write_all(&self.start_height.to_be_bytes())?;
        for header in &self.headers {
            writer.write_all(header)?;
        }
        Ok(())
    }

    pub fn deserialize(payload: &[u8]) -> Result<Self, DeserializationError> {
        if payload.len() < RESPONSE_PREFIX_SIZE {
            return Err(DeserializationError::InvalidData);
        }
        let headers_len = payload.len() - RESPONSE_PREFIX_SIZE;
        if !headers_len.is_multiple_of(BITCOIN_HEADER_SIZE) {
            return Err(DeserializationError::InvalidData);
        }
        let count = headers_len / BITCOIN_HEADER_SIZE;
        if count > MAX_BITCOIN_HEADERS_PER_MESSAGE {
            return Err(DeserializationError::InvalidData);
        }

        let start_height = u32::from_be_bytes(
            payload[..RESPONSE_PREFIX_SIZE]
                .try_into()
                .expect("four-byte response prefix checked above"),
        );
        let headers = payload[RESPONSE_PREFIX_SIZE..]
            .chunks_exact(BITCOIN_HEADER_SIZE)
            .map(|chunk| {
                chunk
                    .try_into()
                    .expect("header chunk size checked by chunks_exact")
            })
            .collect();
        Self::new(start_height, headers)
    }
}

impl MessageVariant for BitcoinHeadersAck {
    fn header_extensions(&self, payload_len: u16) -> BitArray<u16> {
        BitArray::new(payload_len)
    }
}
