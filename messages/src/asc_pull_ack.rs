use std::{collections::VecDeque, fmt::Display, io::Read, mem::size_of};

use bitvec::prelude::BitArray;
use num_traits::FromPrimitive;
use serde::ser::SerializeStruct;
use serde_derive::Serialize;

use rsnano_types::{
    Account, Block, BlockHash, BlockType, BlockTypeId, DeserializationError, Frontier, read_u8,
    read_u32_be, read_u64_be,
};
use rsnano_utils::stats::DetailType;

use super::{AscPullPayloadId, MessageVariant};

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum AscPullAckType {
    Blocks(BlocksAckPayload),
    BlocksRandom(BlocksAckPayload),
    BlocksRandomEvidence(BlocksRandomEvidencePayload),
    BitcoinHeaders(BitcoinHeadersAckPayload),
    BitcoinHeaderRange(BitcoinHeadersAckPayload),
    BitcoinGossip(BlocksRandomEvidencePayload),
    BitcoinEvidencePage(BlocksRandomEvidencePayload),
    AccountInfo(AccountInfoAckPayload),
    Frontiers(Vec<Frontier>),
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AscPullAck {
    pub id: u64,
    pub pull_type: AscPullAckType,
}

impl AscPullAck {
    pub const MAX_FRONTIERS: usize = 1000;

    pub fn new_test_instance_blocks() -> Self {
        Self {
            id: 12345,
            pull_type: AscPullAckType::Blocks(BlocksAckPayload(VecDeque::from([
                Block::new_test_instance(),
            ]))),
        }
    }

    pub fn new_test_instance_account() -> Self {
        Self {
            id: 12345,
            pull_type: AscPullAckType::AccountInfo(AccountInfoAckPayload::new_test_instance()),
        }
    }

    pub fn payload_type(&self) -> AscPullPayloadId {
        match self.pull_type {
            AscPullAckType::Blocks(_) => AscPullPayloadId::Blocks,
            AscPullAckType::BlocksRandom(_) => AscPullPayloadId::BlocksRandom,
            AscPullAckType::BlocksRandomEvidence(_) => AscPullPayloadId::BlocksRandomEvidence,
            AscPullAckType::BitcoinHeaders(_) => AscPullPayloadId::BitcoinHeaders,
            AscPullAckType::BitcoinHeaderRange(_) => AscPullPayloadId::BitcoinHeaderRangeAck,
            AscPullAckType::BitcoinGossip(_) => AscPullPayloadId::BitcoinGossip,
            AscPullAckType::BitcoinEvidencePage(_) => AscPullPayloadId::BitcoinEvidencePageAck,
            AscPullAckType::AccountInfo(_) => AscPullPayloadId::AccountInfo,
            AscPullAckType::Frontiers(_) => AscPullPayloadId::Frontiers,
        }
    }

    pub fn serialized_size(extensions: BitArray<u16>) -> usize {
        let payload_length = extensions.data as usize;

        size_of::<u8>() // type code 
        + size_of::<u64>() // id
        + payload_length
    }

    pub fn serialize<T>(&self, writer: &mut T) -> std::io::Result<()>
    where
        T: std::io::Write,
    {
        writer.write_all(&[self.payload_type() as u8])?;
        writer.write_all(&self.id.to_be_bytes())?;
        self.serialize_pull_type(writer)
    }

    fn serialize_pull_type<T>(&self, writer: &mut T) -> std::io::Result<()>
    where
        T: std::io::Write,
    {
        match &self.pull_type {
            AscPullAckType::Blocks(blocks) => blocks.serialize(writer),
            AscPullAckType::BlocksRandom(blocks) => blocks.serialize(writer),
            AscPullAckType::BlocksRandomEvidence(evidence) => evidence.serialize(writer),
            AscPullAckType::BitcoinHeaders(headers)
            | AscPullAckType::BitcoinHeaderRange(headers) => headers.serialize(writer),
            AscPullAckType::BitcoinGossip(gossip) => gossip.serialize(writer),
            AscPullAckType::BitcoinEvidencePage(page) => page.serialize(writer),
            AscPullAckType::AccountInfo(account_info) => account_info.serialize(writer),
            AscPullAckType::Frontiers(frontiers) => {
                debug_assert!(frontiers.len() <= Self::MAX_FRONTIERS);
                for frontier in frontiers {
                    frontier.serialize(writer)?;
                }
                Frontier::default().serialize(writer)
            }
        }
    }

    pub fn deserialize(mut bytes: &[u8]) -> Result<Self, DeserializationError> {
        let pull_type_code = AscPullPayloadId::from_u8(read_u8(&mut bytes)?)
            .ok_or(DeserializationError::InvalidData)?;
        let id = read_u64_be(&mut bytes)?;
        let pull_type = match pull_type_code {
            AscPullPayloadId::Blocks => {
                let payload = BlocksAckPayload::deserialize(bytes)?;
                AscPullAckType::Blocks(payload)
            }
            AscPullPayloadId::BlocksRandom => {
                let payload = BlocksAckPayload::deserialize(bytes)?;
                AscPullAckType::BlocksRandom(payload)
            }
            AscPullPayloadId::BlocksRandomEvidence => {
                let payload = BlocksRandomEvidencePayload::deserialize(&mut bytes)?;
                AscPullAckType::BlocksRandomEvidence(payload)
            }
            AscPullPayloadId::BitcoinHeaders => {
                let payload = BitcoinHeadersAckPayload::deserialize(&mut bytes)?;
                AscPullAckType::BitcoinHeaders(payload)
            }
            AscPullPayloadId::BitcoinGossip => {
                let payload = BlocksRandomEvidencePayload::deserialize(&mut bytes)?;
                AscPullAckType::BitcoinGossip(payload)
            }
            AscPullPayloadId::BitcoinHeaderRangeAck => AscPullAckType::BitcoinHeaderRange(
                BitcoinHeadersAckPayload::deserialize(&mut bytes)?,
            ),
            AscPullPayloadId::BitcoinHeaderRange => return Err(DeserializationError::InvalidData),
            AscPullPayloadId::BitcoinEvidencePageAck => AscPullAckType::BitcoinEvidencePage(
                BlocksRandomEvidencePayload::deserialize(&mut bytes)?,
            ),
            AscPullPayloadId::BitcoinEvidencePage => return Err(DeserializationError::InvalidData),
            AscPullPayloadId::AccountInfo => {
                let payload = AccountInfoAckPayload::deserialize(&mut bytes)?;
                AscPullAckType::AccountInfo(payload)
            }
            AscPullPayloadId::Frontiers => {
                let mut frontiers = Vec::new();
                while frontiers.len() < Self::MAX_FRONTIERS {
                    let current = Frontier::deserialize(&mut bytes)?;
                    if current == Default::default() {
                        break;
                    }
                    frontiers.push(current);
                }

                AscPullAckType::Frontiers(frontiers)
            }
        };

        Ok(AscPullAck { id, pull_type })
    }
}

impl MessageVariant for AscPullAck {
    fn header_extensions(&self, payload_len: u16) -> BitArray<u16> {
        BitArray::new(
            payload_len
            -1 // pull_type
            - 8, // ID
        )
    }
}

impl Display for AscPullAck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.pull_type {
            AscPullAckType::Blocks(blocks) => {
                for block in blocks.blocks() {
                    write!(f, "{}", block.to_json().map_err(|_| std::fmt::Error)?)?;
                }
            }
            AscPullAckType::BlocksRandom(blocks) => {
                for block in blocks.blocks() {
                    write!(f, "{}", block.to_json().map_err(|_| std::fmt::Error)?)?;
                }
            }
            AscPullAckType::BlocksRandomEvidence(evidence) => {
                write!(
                    f,
                    "\nblocks:{} evidence_records:{}",
                    evidence.blocks.len(),
                    evidence.evidence_records.len()
                )?;
            }
            AscPullAckType::BitcoinHeaders(headers)
            | AscPullAckType::BitcoinHeaderRange(headers) => {
                write!(f, "\nbitcoin_headers:{}", headers.headers.len())?;
            }
            AscPullAckType::BitcoinGossip(gossip) => {
                write!(
                    f,
                    "\nbitcoin_gossip_records:{}",
                    gossip.evidence_records.len()
                )?;
            }
            AscPullAckType::BitcoinEvidencePage(_) => {
                write!(f, "\nbitcoin_evidence_page")?;
            }
            AscPullAckType::AccountInfo(info) => {
                write!(
                    f,
                    "\naccount public key:{} account open:{} account head:{} block count:{} confirmation frontier:{} confirmation height:{}",
                    info.account.encode_account(),
                    info.account_open,
                    info.account_head,
                    info.account_block_count,
                    info.account_conf_frontier,
                    info.account_conf_height,
                )?;
            }
            AscPullAckType::Frontiers(_) => {}
        }
        Ok(())
    }
}

#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct BlocksAckPayload(VecDeque<Block>);

impl BlocksAckPayload {
    pub fn new(blocks: VecDeque<Block>) -> Self {
        if blocks.len() > Self::MAX_BLOCKS as usize {
            panic!(
                "too many blocks for BlocksAckPayload. Maximum is {}, but was {}",
                Self::MAX_BLOCKS,
                blocks.len()
            );
        }
        Self(blocks)
    }

    pub fn new_test_instance() -> Self {
        let mut blocks = VecDeque::new();
        blocks.push_back(Block::new_test_instance());
        Self::new(blocks)
    }

    pub fn empty() -> Self {
        Self::new(VecDeque::new())
    }

    /* Header allows for 16 bit extensions; 65535 bytes / 500 bytes (block size with some future margin) ~ 131 */
    pub const MAX_BLOCKS: u8 = 128;

    pub fn blocks(&self) -> &VecDeque<Block> {
        &self.0
    }

    pub fn take_blocks(self) -> VecDeque<Block> {
        self.0
    }

    pub fn serialize<T>(&self, writer: &mut T) -> std::io::Result<()>
    where
        T: std::io::Write,
    {
        for block in self.blocks() {
            block.serialize(writer)?;
        }
        // For convenience, end with null block terminator
        writer.write_all(&[BlockTypeId::NotABlock as u8])
    }

    pub fn deserialize(mut bytes: &[u8]) -> Result<Self, DeserializationError> {
        let mut blocks = VecDeque::new();

        while !bytes.is_empty() {
            let type_id = BlockTypeId::from_u8(read_u8(&mut bytes)?)
                .ok_or(DeserializationError::InvalidData)?;

            if type_id == BlockTypeId::NotABlock {
                break;
            }

            let block_type =
                BlockType::try_from(type_id).map_err(|_| DeserializationError::InvalidData)?;

            let block = Block::deserialize_block_type(block_type, &mut bytes)?;
            blocks.push_back(block);

            if blocks.len() > Self::MAX_BLOCKS as usize {
                return Err(DeserializationError::TooMuchData);
            }
        }

        Ok(Self::new(blocks))
    }
}

#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct BlocksRandomEvidencePayload {
    pub blocks: VecDeque<Block>,
    pub evidence_records: Vec<Vec<u8>>,
}

impl BlocksRandomEvidencePayload {
    pub const EVIDENCE_TAG: u8 = 0x08;
    pub const MAX_EVIDENCE_RECORDS: usize = 128;
    pub const MAX_EVIDENCE_RECORD_SIZE: usize = 60 * 1024;

    pub fn serialize<T>(&self, writer: &mut T) -> std::io::Result<()>
    where
        T: std::io::Write,
    {
        if self.blocks.len() > BlocksAckPayload::MAX_BLOCKS as usize
            || self.evidence_records.len() > Self::MAX_EVIDENCE_RECORDS
        {
            return Err(std::io::Error::other("too many random evidence items"));
        }
        let mut size = 1usize;
        for block in &self.blocks {
            let mut encoded = Vec::new();
            block.serialize(&mut encoded)?;
            size = size.saturating_add(encoded.len());
            if size > u16::MAX as usize {
                return Err(std::io::Error::other("random evidence response too large"));
            }
            writer.write_all(&encoded)?;
        }
        for record in &self.evidence_records {
            if record.is_empty() || record.len() > Self::MAX_EVIDENCE_RECORD_SIZE {
                return Err(std::io::Error::other("invalid evidence record size"));
            }
            size = size.saturating_add(5 + record.len());
            if size > u16::MAX as usize {
                return Err(std::io::Error::other("random evidence response too large"));
            }
            writer.write_all(&[Self::EVIDENCE_TAG])?;
            writer.write_all(&(record.len() as u32).to_be_bytes())?;
            writer.write_all(record)?;
        }
        writer.write_all(&[BlockTypeId::NotABlock as u8])
    }

    fn deserialize<T>(reader: &mut T) -> Result<Self, DeserializationError>
    where
        T: Read,
    {
        let mut blocks = VecDeque::new();
        let mut evidence_records = Vec::new();
        loop {
            let type_id = read_u8(reader)?;
            if type_id == BlockTypeId::NotABlock as u8 {
                break;
            }
            if type_id == Self::EVIDENCE_TAG {
                let length = read_u32_be(reader)? as usize;
                if length == 0
                    || length > Self::MAX_EVIDENCE_RECORD_SIZE
                    || evidence_records.len() >= Self::MAX_EVIDENCE_RECORDS
                {
                    return Err(DeserializationError::TooMuchData);
                }
                let mut record = vec![0; length];
                reader.read_exact(&mut record)?;
                evidence_records.push(record);
                continue;
            }
            if blocks.len() >= BlocksAckPayload::MAX_BLOCKS as usize {
                return Err(DeserializationError::TooMuchData);
            }
            let block_type_id =
                BlockTypeId::from_u8(type_id).ok_or(DeserializationError::InvalidData)?;
            let block_type = BlockType::try_from(block_type_id)
                .map_err(|_| DeserializationError::InvalidData)?;
            blocks.push_back(Block::deserialize_block_type(block_type, reader)?);
        }
        Ok(Self {
            blocks,
            evidence_records,
        })
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BitcoinHeadersAckPayload {
    pub bitcoin_genesis: [u8; 32],
    pub start_height: u32,
    pub base_hash: [u8; 32],
    pub tip_height: u32,
    pub tip_hash: [u8; 32],
    pub headers: Vec<[u8; 80]>,
}

impl BitcoinHeadersAckPayload {
    pub const MAX_HEADERS: usize = 700;

    pub fn serialize<T>(&self, writer: &mut T) -> std::io::Result<()>
    where
        T: std::io::Write,
    {
        self.validate()
            .map_err(|_| std::io::Error::other("invalid Bitcoin header response"))?;
        writer.write_all(&self.bitcoin_genesis)?;
        writer.write_all(&self.start_height.to_be_bytes())?;
        writer.write_all(&self.base_hash)?;
        writer.write_all(&self.tip_height.to_be_bytes())?;
        writer.write_all(&self.tip_hash)?;
        writer.write_all(&(self.headers.len() as u16).to_be_bytes())?;
        for header in &self.headers {
            writer.write_all(header)?;
        }
        Ok(())
    }

    fn deserialize<T>(reader: &mut T) -> Result<Self, DeserializationError>
    where
        T: Read,
    {
        let mut bitcoin_genesis = [0; 32];
        reader.read_exact(&mut bitcoin_genesis)?;
        let start_height = read_u32_be(reader)?;
        let mut base_hash = [0; 32];
        reader.read_exact(&mut base_hash)?;
        let tip_height = read_u32_be(reader)?;
        let mut tip_hash = [0; 32];
        reader.read_exact(&mut tip_hash)?;
        let mut count_bytes = [0; 2];
        reader.read_exact(&mut count_bytes)?;
        let count = u16::from_be_bytes(count_bytes) as usize;
        if count > Self::MAX_HEADERS {
            return Err(DeserializationError::TooMuchData);
        }
        let mut headers = Vec::with_capacity(count);
        for _ in 0..count {
            let mut header = [0; 80];
            reader.read_exact(&mut header)?;
            headers.push(header);
        }
        let response = Self {
            bitcoin_genesis,
            start_height,
            base_hash,
            tip_height,
            tip_hash,
            headers,
        };
        response.validate()?;
        Ok(response)
    }

    fn validate(&self) -> Result<(), DeserializationError> {
        let end = self.start_height as u64 + self.headers.len() as u64;
        if self.headers.len() > Self::MAX_HEADERS
            || end > self.tip_height as u64 + 1
            || (self.start_height == 0 && self.base_hash != [0; 32])
        {
            return Err(DeserializationError::InvalidData);
        }
        Ok(())
    }
}

impl serde::Serialize for BlocksAckPayload {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let mut state = serializer.serialize_struct("Block", 6)?;
        state.serialize_field("blocks", &self.0)?;
        state.end()
    }
}

#[derive(Clone, Default, PartialEq, Eq, Debug, Serialize)]
pub struct AccountInfoAckPayload {
    pub account: Account,
    pub account_open: BlockHash,
    pub account_head: BlockHash,
    pub account_block_count: u64,
    pub account_conf_frontier: BlockHash,
    pub account_conf_height: u64,
}

impl AccountInfoAckPayload {
    pub fn new_test_instance() -> AccountInfoAckPayload {
        Self {
            account: Account::from(1),
            account_open: BlockHash::from(2),
            account_head: BlockHash::from(3),
            account_block_count: 4,
            account_conf_frontier: BlockHash::from(5),
            account_conf_height: 3,
        }
    }

    pub fn deserialize<T>(reader: &mut T) -> Result<Self, DeserializationError>
    where
        T: Read,
    {
        let account = Account::deserialize(reader)?;
        let account_open = BlockHash::deserialize(reader)?;
        let account_head = BlockHash::deserialize(reader)?;
        let account_block_count = read_u64_be(reader)?;
        let account_conf_frontier = BlockHash::deserialize(reader)?;
        let account_conf_height = read_u64_be(reader)?;

        Ok(Self {
            account,
            account_open,
            account_head,
            account_block_count,
            account_conf_frontier,
            account_conf_height,
        })
    }

    pub fn serialize<T>(&self, writer: &mut T) -> std::io::Result<()>
    where
        T: std::io::Write,
    {
        self.account.serialize(writer)?;
        self.account_open.serialize(writer)?;
        self.account_head.serialize(writer)?;
        writer.write_all(&self.account_block_count.to_be_bytes())?;
        self.account_conf_frontier.serialize(writer)?;
        writer.write_all(&self.account_conf_height.to_be_bytes())
    }
}

impl From<&AscPullAckType> for DetailType {
    fn from(value: &AscPullAckType) -> Self {
        match value {
            AscPullAckType::Blocks(_) => DetailType::Blocks,
            AscPullAckType::BlocksRandom(_) | AscPullAckType::BlocksRandomEvidence(_) => {
                DetailType::Blocks
            }
            AscPullAckType::BitcoinHeaders(_) | AscPullAckType::BitcoinHeaderRange(_) => {
                DetailType::BitcoinHeadersAck
            }
            AscPullAckType::BitcoinGossip(_) => DetailType::BitcoinEvidenceAck,
            AscPullAckType::BitcoinEvidencePage(_) => DetailType::BitcoinEvidenceAck,
            AscPullAckType::AccountInfo(_) => DetailType::AccountInfo,
            AscPullAckType::Frontiers(_) => DetailType::Frontiers,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Message, assert_deserializable};
    use rsnano_types::TestBlockBuilder;

    #[test]
    fn serialize_blocks() {
        let original = Message::AscPullAck(AscPullAck {
            id: 7,
            pull_type: AscPullAckType::Blocks(BlocksAckPayload::new(VecDeque::from([
                TestBlockBuilder::state().build(),
                TestBlockBuilder::state().build(),
            ]))),
        });

        assert_deserializable(&original);
    }

    #[test]
    fn serialize_account_info() {
        let original = Message::AscPullAck(AscPullAck {
            id: 7,
            pull_type: AscPullAckType::AccountInfo(AccountInfoAckPayload {
                account: Account::from(1),
                account_open: BlockHash::from(2),
                account_head: BlockHash::from(3),
                account_block_count: 4,
                account_conf_frontier: BlockHash::from(5),
                account_conf_height: 6,
            }),
        });

        assert_deserializable(&original);
    }

    #[test]
    fn serialize_frontiers() {
        let original = Message::AscPullAck(AscPullAck {
            id: 7,
            pull_type: AscPullAckType::Frontiers(vec![Frontier::new(
                Account::from(1),
                BlockHash::from(2),
            )]),
        });

        assert_deserializable(&original);
    }

    #[test]
    fn bitcoin_gossip_ack_uses_the_evidence_record_payload_framing() {
        let original = AscPullAck {
            id: 0,
            pull_type: AscPullAckType::BitcoinGossip(BlocksRandomEvidencePayload {
                blocks: VecDeque::new(),
                evidence_records: vec![vec![1, 2, 3]],
            }),
        };
        let mut encoded = Vec::new();
        original.serialize(&mut encoded).unwrap();

        assert_eq!(encoded[0], AscPullPayloadId::BitcoinGossip as u8);
        assert_eq!(AscPullAck::deserialize(&encoded).unwrap(), original);
    }

    #[test]
    fn bitcoin_headers_starting_at_genesis_uses_zero_base_hash() {
        let payload = BitcoinHeadersAckPayload {
            bitcoin_genesis: [1; 32],
            start_height: 0,
            base_hash: [0; 32],
            tip_height: 0,
            tip_hash: [2; 32],
            headers: Vec::new(),
        };
        let mut encoded = Vec::new();
        payload.serialize(&mut encoded).unwrap();

        let mut expected = vec![1; 32];
        expected.extend_from_slice(&0u32.to_be_bytes());
        expected.extend_from_slice(&[0; 32]);
        expected.extend_from_slice(&0u32.to_be_bytes());
        expected.extend_from_slice(&[2; 32]);
        expected.extend_from_slice(&0u16.to_be_bytes());
        assert_eq!(encoded, expected);

        let invalid = BitcoinHeadersAckPayload {
            base_hash: [3; 32],
            ..payload
        };
        assert!(invalid.serialize(&mut Vec::new()).is_err());
    }
}
