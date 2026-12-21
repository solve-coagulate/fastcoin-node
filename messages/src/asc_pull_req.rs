use std::{fmt::Display, io::Read, mem::size_of};

use bitvec::prelude::BitArray;
use num_traits::FromPrimitive;
use serde_derive::Serialize;

use rsnano_types::{Account, BlockHash, DeserializationError, HashOrAccount, read_u8, read_u64_be};
use rsnano_utils::stats::DetailType;

use super::MessageVariant;

/**
 * Type of requested asc pull data
 * - blocks:
 * - account_info:
 */
#[repr(u8)]
#[derive(Clone, FromPrimitive, Debug)]
pub enum AscPullPayloadId {
    Blocks = 0x1,
    AccountInfo = 0x2,
    Frontiers = 0x3,
    BlocksRandom = 0x4,
    BlocksRandomEvidence = 0x6,
    BitcoinHeaders = 0x7,
    BitcoinGossip = 0x8,
    BitcoinEvidencePage = 0x9,
    BitcoinEvidencePageAck = 0xA,
    BitcoinHeaderRange = 0xB,
    BitcoinHeaderRangeAck = 0xC,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "snake_case", tag = "pull_type")]
pub enum AscPullReqType {
    Blocks(BlocksReqPayload),
    AccountInfo(AccountInfoReqPayload),
    Frontiers(FrontiersReqPayload),
    BlocksRandom(BlocksRandomReqPayload),
    BitcoinHeaders(BitcoinHeadersReqPayload),
    BitcoinEvidencePage(BitcoinEvidencePageReq),
    BitcoinHeaderRange(BitcoinHeaderRangeReq),
}

impl AscPullReqType {
    /// Query account info by block hash
    pub fn account_info_by_hash(next: BlockHash) -> AscPullReqType {
        AscPullReqType::AccountInfo(AccountInfoReqPayload {
            target: next.into(),
            target_type: HashType::Block,
        })
    }

    pub fn serialize<T>(&self, writer: &mut T) -> std::io::Result<()>
    where
        T: std::io::Write,
    {
        match self {
            AscPullReqType::Blocks(i) => i.serialize(writer),
            AscPullReqType::AccountInfo(i) => i.serialize(writer),
            AscPullReqType::Frontiers(i) => i.serialize(writer),
            AscPullReqType::BlocksRandom(i) => i.serialize(writer),
            AscPullReqType::BitcoinHeaders(i) => i.serialize(writer),
            AscPullReqType::BitcoinHeaderRange(i) => i.serialize(writer),
            AscPullReqType::BitcoinEvidencePage(i) => {
                writer.write_all(&i.genesis)?;
                writer.write_all(&i.txid)?;
                writer.write_all(&i.inclusion)?;
                writer.write_all(&i.offset.to_be_bytes())
            }
        }
    }

    pub const fn payload_type(&self) -> AscPullPayloadId {
        match self {
            AscPullReqType::Blocks(_) => AscPullPayloadId::Blocks,
            AscPullReqType::AccountInfo(_) => AscPullPayloadId::AccountInfo,
            AscPullReqType::Frontiers(_) => AscPullPayloadId::Frontiers,
            AscPullReqType::BlocksRandom(_) => AscPullPayloadId::BlocksRandom,
            AscPullReqType::BitcoinHeaders(_) => AscPullPayloadId::BitcoinHeaders,
            AscPullReqType::BitcoinEvidencePage(_) => AscPullPayloadId::BitcoinEvidencePage,
            AscPullReqType::BitcoinHeaderRange(_) => AscPullPayloadId::BitcoinHeaderRange,
        }
    }
}

/// An anchored range of candidate headers. The anchor must remain on the
/// serving node's active chain throughout the request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct BitcoinHeaderRangeReq {
    pub genesis: [u8; 32],
    pub anchor_height: u32,
    pub anchor_hash: [u8; 32],
    pub start_height: u32,
    pub count: u16,
}

impl BitcoinHeaderRangeReq {
    pub fn valid(&self) -> bool {
        self.genesis != [0; 32]
            && self.anchor_hash != [0; 32]
            && self.count > 0
            && self.count <= BitcoinHeadersReqPayload::MAX_HEADERS
            && self.start_height > 0
            && u64::from(self.start_height) + u64::from(self.count)
                <= u64::from(self.anchor_height) + 1
    }

    fn serialize(&self, writer: &mut impl std::io::Write) -> std::io::Result<()> {
        if !self.valid() {
            return Err(std::io::Error::other("invalid Bitcoin header range"));
        }
        writer.write_all(&self.genesis)?;
        writer.write_all(&self.anchor_height.to_be_bytes())?;
        writer.write_all(&self.anchor_hash)?;
        writer.write_all(&self.start_height.to_be_bytes())?;
        writer.write_all(&self.count.to_be_bytes())
    }

    fn deserialize(reader: &mut impl Read) -> Result<Self, DeserializationError> {
        let mut genesis = [0; 32];
        let mut anchor_hash = [0; 32];
        reader.read_exact(&mut genesis)?;
        let anchor_height = rsnano_types::read_u32_be(reader)?;
        reader.read_exact(&mut anchor_hash)?;
        let start_height = rsnano_types::read_u32_be(reader)?;
        let mut count = [0; 2];
        reader.read_exact(&mut count)?;
        let request = Self {
            genesis,
            anchor_height,
            anchor_hash,
            start_height,
            count: u16::from_be_bytes(count),
        };
        if !request.valid() {
            return Err(DeserializationError::InvalidData);
        }
        Ok(request)
    }
}

pub const BITCOIN_EVIDENCE_PAGE_SIZE: usize = 60 * 1024 - 106;
pub const MAX_BITCOIN_EVIDENCE_PAGE_TOTAL: usize = 4_000_000 + 2048;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct BitcoinEvidencePageReq {
    pub genesis: [u8; 32],
    pub txid: [u8; 32],
    pub inclusion: [u8; 32],
    pub offset: u32,
}

impl BitcoinEvidencePageReq {
    pub fn valid(&self) -> bool {
        self.genesis != [0; 32]
            && self.txid != [0; 32]
            && (self.offset as usize) <= MAX_BITCOIN_EVIDENCE_PAGE_TOTAL
            && (self.offset as usize).is_multiple_of(BITCOIN_EVIDENCE_PAGE_SIZE)
            && (self.offset == 0 || self.inclusion != [0; 32])
    }

    fn deserialize(reader: &mut impl Read) -> Result<Self, DeserializationError> {
        let mut request = Self {
            genesis: [0; 32],
            txid: [0; 32],
            inclusion: [0; 32],
            offset: 0,
        };
        reader.read_exact(&mut request.genesis)?;
        reader.read_exact(&mut request.txid)?;
        reader.read_exact(&mut request.inclusion)?;
        request.offset = rsnano_types::read_u32_be(reader)?;
        if !request.valid() {
            return Err(DeserializationError::InvalidData);
        }
        Ok(request)
    }
}

#[cfg(test)]
mod evidence_page_tests {
    use super::*;

    #[test]
    fn header_range_wire_format_and_bounds() {
        let request = BitcoinHeaderRangeReq {
            genesis: [1; 32],
            anchor_height: 1400,
            anchor_hash: [2; 32],
            start_height: 701,
            count: 700,
        };
        let mut bytes = Vec::new();
        request.serialize(&mut bytes).unwrap();
        assert_eq!(&bytes[32..36], &1400u32.to_be_bytes());
        assert_eq!(&bytes[68..72], &701u32.to_be_bytes());
        assert_eq!(&bytes[72..], &700u16.to_be_bytes());
        assert_eq!(
            BitcoinHeaderRangeReq::deserialize(&mut bytes.as_slice()).unwrap(),
            request
        );
        assert!(
            !BitcoinHeaderRangeReq {
                count: 701,
                ..request
            }
            .valid()
        );
        assert!(
            !BitcoinHeaderRangeReq {
                start_height: 702,
                ..request
            }
            .valid()
        );
        assert!(
            !BitcoinHeaderRangeReq {
                anchor_hash: [0; 32],
                ..request
            }
            .valid()
        );
        assert!(
            !BitcoinHeaderRangeReq {
                start_height: 0,
                ..request
            }
            .valid()
        );
    }

    #[test]
    fn page_request_matches_cpp_wire_format() {
        let request = BitcoinEvidencePageReq {
            genesis: [1; 32],
            txid: [2; 32],
            inclusion: [3; 32],
            offset: BITCOIN_EVIDENCE_PAGE_SIZE as u32,
        };
        let mut bytes = Vec::new();
        AscPullReqType::BitcoinEvidencePage(request)
            .serialize(&mut bytes)
            .unwrap();
        assert_eq!(&bytes[..32], &[1; 32]);
        assert_eq!(&bytes[32..64], &[2; 32]);
        assert_eq!(&bytes[64..96], &[3; 32]);
        assert_eq!(
            &bytes[96..],
            &(BITCOIN_EVIDENCE_PAGE_SIZE as u32).to_be_bytes()
        );
        assert_eq!(
            BitcoinEvidencePageReq::deserialize(&mut bytes.as_slice()).unwrap(),
            request
        );
        let mut invalid = request;
        invalid.offset += 1;
        assert!(!invalid.valid());
        invalid.offset = BITCOIN_EVIDENCE_PAGE_SIZE as u32;
        invalid.inclusion = [0; 32];
        assert!(!invalid.valid());
    }
}

#[derive(FromPrimitive, PartialEq, Eq, Clone, Copy, Debug, Default, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HashType {
    #[default]
    Account = 0,
    Block = 1,
}

impl HashType {
    fn deserialize<T>(reader: &mut T) -> Result<Self, DeserializationError>
    where
        T: Read,
    {
        FromPrimitive::from_u8(read_u8(reader)?).ok_or(DeserializationError::InvalidData)
    }
}

#[derive(Default, Clone, PartialEq, Eq, Debug, Serialize)]
pub struct BlocksReqPayload {
    pub start_type: HashType,
    pub start: HashOrAccount,
    pub count: u8,
}

impl BlocksReqPayload {
    pub fn new_test_instance() -> Self {
        Self {
            start: HashOrAccount::from(123),
            count: 100,
            start_type: HashType::Account,
        }
    }

    fn deserialize<T>(reader: &mut T) -> Result<Self, DeserializationError>
    where
        T: Read,
    {
        let start = HashOrAccount::deserialize(reader)?;
        let count = read_u8(reader)?;
        let start_type = HashType::deserialize(reader)?;
        Ok(Self {
            start_type,
            start,
            count,
        })
    }

    pub fn serialize<T>(&self, writer: &mut T) -> std::io::Result<()>
    where
        T: std::io::Write,
    {
        writer.write_all(self.start.as_bytes())?;
        writer.write_all(&[self.count, self.start_type as u8])
    }
}

#[derive(Default, Clone, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct AccountInfoReqPayload {
    pub target: HashOrAccount,
    pub target_type: HashType,
}

impl AccountInfoReqPayload {
    pub fn new_test_instance() -> Self {
        Self {
            target: HashOrAccount::from(42),
            target_type: HashType::Account,
        }
    }

    fn deserialize<T>(reader: &mut T) -> Result<Self, DeserializationError>
    where
        T: Read,
    {
        let target = HashOrAccount::deserialize(reader)?;
        let target_type = HashType::deserialize(reader)?;
        Ok(Self {
            target,
            target_type,
        })
    }

    pub fn serialize<T>(&self, writer: &mut T) -> std::io::Result<()>
    where
        T: std::io::Write,
    {
        writer.write_all(self.target.as_bytes())?;
        writer.write_all(&[self.target_type as u8])
    }
}

#[derive(Default, Clone, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct FrontiersReqPayload {
    pub start: Account,
    pub count: u16,
}

/// Request Nano blocks or cached Bitcoin evidence by their 32-byte link/hash.
#[derive(Clone, PartialEq, Eq, Debug, Default, Serialize)]
pub struct BlocksRandomReqPayload {
    pub hashes: Vec<BlockHash>,
}

impl BlocksRandomReqPayload {
    pub const MAX_HASHES: usize = 128;

    pub fn new(hashes: Vec<BlockHash>) -> Result<Self, DeserializationError> {
        if hashes.is_empty()
            || hashes.len() > Self::MAX_HASHES
            || hashes.iter().any(BlockHash::is_zero)
        {
            return Err(DeserializationError::InvalidData);
        }
        Ok(Self { hashes })
    }

    fn serialize<T>(&self, writer: &mut T) -> std::io::Result<()>
    where
        T: std::io::Write,
    {
        for hash in &self.hashes {
            hash.serialize(writer)?;
        }
        BlockHash::ZERO.serialize(writer)
    }

    fn deserialize<T>(reader: &mut T) -> Result<Self, DeserializationError>
    where
        T: Read,
    {
        let mut hashes = Vec::new();
        loop {
            let hash = BlockHash::deserialize(reader)?;
            if hash.is_zero() {
                break;
            }
            if hashes.len() >= Self::MAX_HASHES {
                return Err(DeserializationError::TooMuchData);
            }
            hashes.push(hash);
        }
        Self::new(hashes)
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct BitcoinHeaderLocator {
    pub height: u32,
    pub hash: [u8; 32],
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct BitcoinHeadersReqPayload {
    pub bitcoin_genesis: [u8; 32],
    pub locator: Vec<BitcoinHeaderLocator>,
    pub count: u16,
}

impl BitcoinHeadersReqPayload {
    pub const MAX_LOCATORS: usize = 32;
    pub const MAX_HEADERS: u16 = 700;

    fn serialize<T>(&self, writer: &mut T) -> std::io::Result<()>
    where
        T: std::io::Write,
    {
        self.validate()
            .map_err(|_| std::io::Error::other("invalid Bitcoin header request"))?;
        writer.write_all(&self.bitcoin_genesis)?;
        writer.write_all(&[self.locator.len() as u8])?;
        for point in &self.locator {
            writer.write_all(&point.height.to_be_bytes())?;
            writer.write_all(&point.hash)?;
        }
        writer.write_all(&self.count.to_be_bytes())
    }

    fn deserialize<T>(reader: &mut T) -> Result<Self, DeserializationError>
    where
        T: Read,
    {
        let mut bitcoin_genesis = [0; 32];
        reader.read_exact(&mut bitcoin_genesis)?;
        let locator_count = read_u8(reader)? as usize;
        if locator_count > Self::MAX_LOCATORS {
            return Err(DeserializationError::TooMuchData);
        }
        let mut locator = Vec::with_capacity(locator_count);
        for _ in 0..locator_count {
            let mut height = [0; 4];
            reader.read_exact(&mut height)?;
            let mut hash = [0; 32];
            reader.read_exact(&mut hash)?;
            locator.push(BitcoinHeaderLocator {
                height: u32::from_be_bytes(height),
                hash,
            });
        }
        let mut count = [0; 2];
        reader.read_exact(&mut count)?;
        let request = Self {
            bitcoin_genesis,
            locator,
            count: u16::from_be_bytes(count),
        };
        request.validate()?;
        Ok(request)
    }

    fn validate(&self) -> Result<(), DeserializationError> {
        if self.bitcoin_genesis.iter().all(|byte| *byte == 0)
            || self.locator.len() > Self::MAX_LOCATORS
            || self.count == 0
            || self.count > Self::MAX_HEADERS
            || self
                .locator
                .windows(2)
                .any(|points| points[0].height <= points[1].height)
        {
            return Err(DeserializationError::InvalidData);
        }
        Ok(())
    }
}

impl FrontiersReqPayload {
    /// Header allows for 16 bit extensions; 65536 bytes / 64 bytes (account + frontier) ~ 1024,
    /// but we need some space for null frontier terminator
    pub const MAX_FRONTIERS: u16 = 1000;

    fn deserialize<T>(reader: &mut T) -> Result<Self, DeserializationError>
    where
        T: Read,
    {
        let start = Account::deserialize(reader)?;
        let mut count_bytes = [0u8; 2];
        reader.read_exact(&mut count_bytes)?;
        let count = u16::from_be_bytes(count_bytes);
        Ok(Self { start, count })
    }

    pub fn serialize<T>(&self, writer: &mut T) -> std::io::Result<()>
    where
        T: std::io::Write,
    {
        self.start.serialize(writer)?;
        let count_bytes = self.count.to_be_bytes();
        writer.write_all(&count_bytes)
    }
}

/// Ascending bootstrap pull request
#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct AscPullReq {
    pub id: u64,
    #[serde(flatten)]
    pub req_type: AscPullReqType,
}

impl Display for AscPullReq {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.req_type {
            AscPullReqType::BitcoinHeaderRange(range) => write!(
                f,
                "\nbitcoin_header_range:{}+{}",
                range.start_height, range.count
            )?,
            AscPullReqType::BitcoinEvidencePage(page) => {
                write!(f, "\nbitcoin_evidence_offset:{}", page.offset)?;
            }
            AscPullReqType::Blocks(blocks) => {
                write!(
                    f,
                    "\nacc:{} max block count:{} hash type: {}",
                    blocks.start, blocks.count, blocks.start_type as u8
                )?;
            }
            AscPullReqType::AccountInfo(info) => {
                write!(
                    f,
                    "\ntarget:{} hash type:{}",
                    info.target, info.target_type as u8
                )?;
            }
            AscPullReqType::Frontiers(frontiers) => {
                write!(f, "\nstart:{} count:{}", frontiers.start, frontiers.count)?;
            }
            AscPullReqType::BlocksRandom(payload) => {
                write!(f, "\nrandom_hashes:{}", payload.hashes.len())?
            }
            AscPullReqType::BitcoinHeaders(payload) => {
                write!(f, "\nbitcoin_header_count:{}", payload.count)?
            }
        }
        Ok(())
    }
}

impl AscPullReq {
    pub fn new_test_instance_blocks() -> Self {
        Self {
            id: 12345,
            req_type: AscPullReqType::Blocks(BlocksReqPayload::new_test_instance()),
        }
    }

    pub fn new_test_instance_account() -> Self {
        Self {
            id: 12345,
            req_type: AscPullReqType::AccountInfo(AccountInfoReqPayload::new_test_instance()),
        }
    }

    pub fn payload_type(&self) -> AscPullPayloadId {
        self.req_type.payload_type()
    }

    pub fn serialized_size(extensions: BitArray<u16>) -> usize {
        let payload_len = extensions.data as usize;
        size_of::<u8>() // pull type
        + size_of::<u64>() // id
        + payload_len
    }

    pub fn serialize<T>(&self, writer: &mut T) -> std::io::Result<()>
    where
        T: std::io::Write,
    {
        writer.write_all(&[self.payload_type() as u8])?;
        writer.write_all(&self.id.to_be_bytes())?;
        self.req_type.serialize(writer)
    }

    pub fn deserialize(mut bytes: &[u8]) -> Result<Self, DeserializationError> {
        let pull_type = AscPullPayloadId::from_u8(read_u8(&mut bytes)?)
            .ok_or(DeserializationError::InvalidData)?;
        let id = read_u64_be(&mut bytes)?;

        let req_type = match pull_type {
            AscPullPayloadId::Blocks => {
                let payload = BlocksReqPayload::deserialize(&mut bytes)?;
                AscPullReqType::Blocks(payload)
            }
            AscPullPayloadId::AccountInfo => {
                let payload = AccountInfoReqPayload::deserialize(&mut bytes)?;
                AscPullReqType::AccountInfo(payload)
            }
            AscPullPayloadId::Frontiers => {
                let payload = FrontiersReqPayload::deserialize(&mut bytes)?;
                AscPullReqType::Frontiers(payload)
            }
            AscPullPayloadId::BlocksRandom => {
                AscPullReqType::BlocksRandom(BlocksRandomReqPayload::deserialize(&mut bytes)?)
            }
            AscPullPayloadId::BlocksRandomEvidence => {
                return Err(DeserializationError::InvalidData);
            }
            AscPullPayloadId::BitcoinHeaders => {
                AscPullReqType::BitcoinHeaders(BitcoinHeadersReqPayload::deserialize(&mut bytes)?)
            }
            AscPullPayloadId::BitcoinGossip => return Err(DeserializationError::InvalidData),
            AscPullPayloadId::BitcoinEvidencePage => AscPullReqType::BitcoinEvidencePage(
                BitcoinEvidencePageReq::deserialize(&mut bytes)?,
            ),
            AscPullPayloadId::BitcoinHeaderRange => {
                AscPullReqType::BitcoinHeaderRange(BitcoinHeaderRangeReq::deserialize(&mut bytes)?)
            }
            AscPullPayloadId::BitcoinHeaderRangeAck => {
                return Err(DeserializationError::InvalidData);
            }
            AscPullPayloadId::BitcoinEvidencePageAck => {
                return Err(DeserializationError::InvalidData);
            }
        };
        Ok(Self { id, req_type })
    }
}

impl MessageVariant for AscPullReq {
    fn header_extensions(&self, payload_len: u16) -> BitArray<u16> {
        BitArray::new(
            payload_len
            -1 // pull_type
            - 8, // ID
        )
    }
}

impl From<&AscPullReqType> for DetailType {
    fn from(value: &AscPullReqType) -> Self {
        match value {
            AscPullReqType::Blocks(_) => DetailType::Blocks,
            AscPullReqType::AccountInfo(_) => DetailType::AccountInfo,
            AscPullReqType::Frontiers(_) => DetailType::Frontiers,
            AscPullReqType::BlocksRandom(_) => DetailType::Blocks,
            AscPullReqType::BitcoinHeaders(_) => DetailType::AscPullReq,
            AscPullReqType::BitcoinEvidencePage(_) | AscPullReqType::BitcoinHeaderRange(_) => {
                DetailType::AscPullReq
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Message, assert_deserializable};

    #[test]
    fn serialize_blocks() {
        let original = Message::AscPullReq(AscPullReq {
            id: 7,
            req_type: AscPullReqType::Blocks(BlocksReqPayload {
                start: HashOrAccount::from(3),
                count: 111,
                start_type: HashType::Block,
            }),
        });

        assert_deserializable(&original);
    }

    #[test]
    fn serialize_account_info() {
        let original = Message::AscPullReq(AscPullReq {
            id: 7,
            req_type: AscPullReqType::AccountInfo(AccountInfoReqPayload {
                target: HashOrAccount::from(123),
                target_type: HashType::Block,
            }),
        });

        assert_deserializable(&original);
    }

    #[test]
    fn serialize_frontiers() {
        let original = Message::AscPullReq(AscPullReq {
            id: 7,
            req_type: AscPullReqType::Frontiers(FrontiersReqPayload {
                start: Account::from(42),
                count: 69,
            }),
        });
        assert_deserializable(&original);
    }

    #[test]
    fn bitcoin_gossip_is_response_only() {
        let mut request = vec![AscPullPayloadId::BitcoinGossip as u8];
        request.extend_from_slice(&0u64.to_be_bytes());
        assert!(matches!(
            AscPullReq::deserialize(&request),
            Err(DeserializationError::InvalidData)
        ));
    }
}
