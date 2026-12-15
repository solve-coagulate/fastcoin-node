use std::io::Write;

use bitvec::prelude::BitArray;
use rsnano_types::DeserializationError;

use super::MessageVariant;

pub const MAX_BITCOIN_EVIDENCE_TX_BYTES: usize = 4_000_000;
pub const MAX_BITCOIN_EVIDENCE_CHUNK_BYTES: usize = 48 * 1024;
pub const MAX_BITCOIN_EVIDENCE_BRANCH_HASHES: usize = 32;

const REQUEST_SIZE: usize = 8 + 32 + 32;
const RESPONSE_PREFIX_SIZE: usize = 8 + 32 + 32 + 4 + 32 + 4 + 4 + 4 + 1;

/// Request transaction data and an inclusion proof from a Fastcoin peer.
///
/// Hashes are encoded in Bitcoin's internal/consensus byte order (the reverse
/// of their conventional displayed hexadecimal strings).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BitcoinEvidenceReq {
    request_id: u64,
    bitcoin_genesis: [u8; 32],
    txid: [u8; 32],
}

impl BitcoinEvidenceReq {
    pub const SERIALIZED_SIZE: usize = REQUEST_SIZE;

    pub fn new(request_id: u64, bitcoin_genesis: [u8; 32], txid: [u8; 32]) -> Self {
        Self {
            request_id,
            bitcoin_genesis,
            txid,
        }
    }

    pub fn request_id(&self) -> u64 {
        self.request_id
    }

    pub fn bitcoin_genesis(&self) -> &[u8; 32] {
        &self.bitcoin_genesis
    }

    pub fn txid(&self) -> &[u8; 32] {
        &self.txid
    }

    pub fn serialize<T: Write>(&self, writer: &mut T) -> std::io::Result<()> {
        writer.write_all(&self.request_id.to_be_bytes())?;
        writer.write_all(&self.bitcoin_genesis)?;
        writer.write_all(&self.txid)
    }

    pub fn deserialize(payload: &[u8]) -> Result<Self, DeserializationError> {
        if payload.len() != REQUEST_SIZE {
            return Err(DeserializationError::InvalidData);
        }
        Ok(Self {
            request_id: u64::from_be_bytes(payload[..8].try_into().unwrap()),
            bitcoin_genesis: payload[8..40].try_into().unwrap(),
            txid: payload[40..72].try_into().unwrap(),
        })
    }
}

impl MessageVariant for BitcoinEvidenceReq {
    fn header_extensions(&self, _payload_len: u16) -> BitArray<u16> {
        BitArray::ZERO
    }
}

/// One bounded chunk of a Bitcoin transaction and its Merkle inclusion proof.
///
/// Transaction bytes are reassembled by request ID and offset before local
/// verification. All hash arrays use Bitcoin internal/consensus byte order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BitcoinEvidenceAck {
    request_id: u64,
    bitcoin_genesis: [u8; 32],
    txid: [u8; 32],
    block_height: u32,
    block_hash: [u8; 32],
    merkle_position: u32,
    total_tx_length: u32,
    offset: u32,
    merkle_branch: Vec<[u8; 32]>,
    chunk: Vec<u8>,
}

impl BitcoinEvidenceAck {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        request_id: u64,
        bitcoin_genesis: [u8; 32],
        txid: [u8; 32],
        block_height: u32,
        block_hash: [u8; 32],
        merkle_position: u32,
        total_tx_length: u32,
        offset: u32,
        merkle_branch: Vec<[u8; 32]>,
        chunk: Vec<u8>,
    ) -> Result<Self, DeserializationError> {
        if total_tx_length == 0 || total_tx_length as usize > MAX_BITCOIN_EVIDENCE_TX_BYTES {
            return Err(DeserializationError::InvalidData);
        }
        if chunk.is_empty() || chunk.len() > MAX_BITCOIN_EVIDENCE_CHUNK_BYTES {
            return Err(DeserializationError::InvalidData);
        }
        if merkle_branch.len() > MAX_BITCOIN_EVIDENCE_BRANCH_HASHES {
            return Err(DeserializationError::InvalidData);
        }
        if offset != 0 && !merkle_branch.is_empty() {
            return Err(DeserializationError::InvalidData);
        }
        let chunk_len =
            u32::try_from(chunk.len()).map_err(|_| DeserializationError::InvalidData)?;
        let chunk_end = offset
            .checked_add(chunk_len)
            .ok_or(DeserializationError::InvalidData)?;
        if chunk_end > total_tx_length {
            return Err(DeserializationError::InvalidData);
        }
        // Only the first chunk has the branch, so only it can check that the
        // transaction position is representable by the supplied sibling path.
        if offset == 0 && (merkle_position as u64) >> merkle_branch.len() != 0 {
            return Err(DeserializationError::InvalidData);
        }

        Ok(Self {
            request_id,
            bitcoin_genesis,
            txid,
            block_height,
            block_hash,
            merkle_position,
            total_tx_length,
            offset,
            merkle_branch,
            chunk,
        })
    }

    pub fn request_id(&self) -> u64 {
        self.request_id
    }

    pub fn bitcoin_genesis(&self) -> &[u8; 32] {
        &self.bitcoin_genesis
    }

    pub fn txid(&self) -> &[u8; 32] {
        &self.txid
    }

    pub fn block_height(&self) -> u32 {
        self.block_height
    }

    pub fn block_hash(&self) -> &[u8; 32] {
        &self.block_hash
    }

    pub fn merkle_position(&self) -> u32 {
        self.merkle_position
    }

    pub fn total_tx_length(&self) -> u32 {
        self.total_tx_length
    }

    pub fn offset(&self) -> u32 {
        self.offset
    }

    pub fn merkle_branch(&self) -> &[[u8; 32]] {
        &self.merkle_branch
    }

    pub fn chunk(&self) -> &[u8] {
        &self.chunk
    }

    pub fn serialize<T: Write>(&self, writer: &mut T) -> std::io::Result<()> {
        // The fields are private and constructors enforce every wire bound.
        writer.write_all(&self.request_id.to_be_bytes())?;
        writer.write_all(&self.bitcoin_genesis)?;
        writer.write_all(&self.txid)?;
        writer.write_all(&self.block_height.to_be_bytes())?;
        writer.write_all(&self.block_hash)?;
        writer.write_all(&self.merkle_position.to_be_bytes())?;
        writer.write_all(&self.total_tx_length.to_be_bytes())?;
        writer.write_all(&self.offset.to_be_bytes())?;
        writer.write_all(&[self.merkle_branch.len() as u8])?;
        for sibling in &self.merkle_branch {
            writer.write_all(sibling)?;
        }
        writer.write_all(&self.chunk)
    }

    pub fn deserialize(payload: &[u8]) -> Result<Self, DeserializationError> {
        if payload.len() <= RESPONSE_PREFIX_SIZE {
            return Err(DeserializationError::InvalidData);
        }
        let mut cursor = 0;
        let request_id = take_u64(payload, &mut cursor)?;
        let bitcoin_genesis = take_array::<32>(payload, &mut cursor)?;
        let txid = take_array::<32>(payload, &mut cursor)?;
        let block_height = take_u32(payload, &mut cursor)?;
        let block_hash = take_array::<32>(payload, &mut cursor)?;
        let merkle_position = take_u32(payload, &mut cursor)?;
        let total_tx_length = take_u32(payload, &mut cursor)?;
        let offset = take_u32(payload, &mut cursor)?;
        let branch_count = *payload
            .get(cursor)
            .ok_or(DeserializationError::InvalidData)? as usize;
        cursor += 1;
        if branch_count > MAX_BITCOIN_EVIDENCE_BRANCH_HASHES {
            return Err(DeserializationError::InvalidData);
        }
        let branch_bytes = branch_count
            .checked_mul(32)
            .ok_or(DeserializationError::InvalidData)?;
        let branch_end = cursor
            .checked_add(branch_bytes)
            .ok_or(DeserializationError::InvalidData)?;
        if branch_end >= payload.len() {
            return Err(DeserializationError::InvalidData);
        }
        let mut merkle_branch = Vec::with_capacity(branch_count);
        for sibling in payload[cursor..branch_end].chunks_exact(32) {
            merkle_branch.push(sibling.try_into().unwrap());
        }

        Self::new(
            request_id,
            bitcoin_genesis,
            txid,
            block_height,
            block_hash,
            merkle_position,
            total_tx_length,
            offset,
            merkle_branch,
            payload[branch_end..].to_vec(),
        )
    }
}

impl MessageVariant for BitcoinEvidenceAck {
    fn header_extensions(&self, payload_len: u16) -> BitArray<u16> {
        BitArray::new(payload_len)
    }
}

fn take_array<const N: usize>(
    payload: &[u8],
    cursor: &mut usize,
) -> Result<[u8; N], DeserializationError> {
    let end = cursor
        .checked_add(N)
        .ok_or(DeserializationError::InvalidData)?;
    let result = payload
        .get(*cursor..end)
        .ok_or(DeserializationError::InvalidData)?
        .try_into()
        .unwrap();
    *cursor = end;
    Ok(result)
}

fn take_u32(payload: &[u8], cursor: &mut usize) -> Result<u32, DeserializationError> {
    Ok(u32::from_be_bytes(take_array(payload, cursor)?))
}

fn take_u64(payload: &[u8], cursor: &mut usize) -> Result<u64, DeserializationError> {
    Ok(u64::from_be_bytes(take_array(payload, cursor)?))
}
