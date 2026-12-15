use std::io::Write;

use rsnano_types::{BlockType, DeserializationError, serialized_block_size};

/// Maximum encoded Bitcoin gossip chunk, matching C++ Fastcoin's evidence-record limit.
pub const MAX_BITCOIN_GOSSIP_RECORD_SIZE: usize = 60 * 1024;
/// Maximum reassembled record body accepted by C++ Fastcoin.
pub const MAX_BITCOIN_GOSSIP_BODY_SIZE: usize = 4_000_000 + 16 * 1024;

const LEGACY_VERSION: u8 = 1;
const CURRENT_VERSION: u8 = 2;
const LEGACY_HEADER_SIZE: usize = 1 + 1 + 32 + 32 + 32 + 4 + 4;
const CURRENT_HEADER_SIZE: usize = LEGACY_HEADER_SIZE + 32 + 32;
const CHUNK_DATA_SIZE: usize = MAX_BITCOIN_GOSSIP_RECORD_SIZE - CURRENT_HEADER_SIZE;

/// Maximum candidate txids in a C++ Fastcoin account-inventory request.
pub const MAX_ACCOUNT_INVENTORY_CANDIDATES: usize = 1_000;
/// Maximum `(txid, inclusion hash)` pairs in a C++ Fastcoin account-inventory request.
pub const MAX_ACCOUNT_INVENTORY_PROOFS: usize = 50_000;

const ACCOUNT_INVENTORY_SUMMARY_SIZE: usize = 32 + 8 + 4 + 32 + 4 + 32;
const ACCOUNT_INVENTORY_REQUEST_PREFIX_SIZE: usize = 32 + 1 + 4;

/// A Bitcoin gossip record kind used by Fastcoin's ASC_PULL subtype 0x08.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum BitcoinGossipKind {
    Candidate = 1,
    Proof = 2,
    SpendAlert = 3,
    AccountAnnouncement = 4,
    AccountResult = 5,
    AccountEvidence = 6,
    AccountInventory = 7,
    AccountInventoryRequest = 8,
    AccountInventoryCandidate = 9,
    AccountInventoryRaw = 10,
    AccountInventoryProof = 11,
}

impl BitcoinGossipKind {
    fn from_u8(value: u8) -> Option<Self> {
        Some(match value {
            1 => Self::Candidate,
            2 => Self::Proof,
            3 => Self::SpendAlert,
            4 => Self::AccountAnnouncement,
            5 => Self::AccountResult,
            6 => Self::AccountEvidence,
            7 => Self::AccountInventory,
            8 => Self::AccountInventoryRequest,
            9 => Self::AccountInventoryCandidate,
            10 => Self::AccountInventoryRaw,
            11 => Self::AccountInventoryProof,
            _ => return None,
        })
    }

    fn is_legacy(self) -> bool {
        matches!(self, Self::Candidate | Self::Proof | Self::SpendAlert)
    }

    fn has_account_prefix(self) -> bool {
        matches!(
            self,
            Self::AccountResult
                | Self::AccountEvidence
                | Self::AccountInventory
                | Self::AccountInventoryRequest
                | Self::AccountInventoryCandidate
                | Self::AccountInventoryRaw
                | Self::AccountInventoryProof
        )
    }
}

/// One decoded, bounded chunk from a C++ Fastcoin Bitcoin gossip record.
///
/// Hash fields are copied as they appear on the wire. `data` is an untrusted
/// fragment; callers must reassemble and validate the contained record before
/// using it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BitcoinGossipChunk {
    pub version: u8,
    pub kind: BitcoinGossipKind,
    pub bitcoin_genesis: [u8; 32],
    pub txid: [u8; 32],
    pub block_hash: [u8; 32],
    pub account: [u8; 32],
    pub inclusion_hash: [u8; 32],
    pub total_size: u32,
    pub offset: u32,
    pub data: Vec<u8>,
}

impl BitcoinGossipChunk {
    /// Decode one record chunk from the `blocks_random_evidence` payload.
    pub fn decode(record: &[u8]) -> Result<Self, DeserializationError> {
        if record.len() <= LEGACY_HEADER_SIZE || record.len() > MAX_BITCOIN_GOSSIP_RECORD_SIZE {
            return Err(DeserializationError::InvalidData);
        }

        let version = record[0];
        let kind =
            BitcoinGossipKind::from_u8(record[1]).ok_or(DeserializationError::InvalidData)?;
        let mut cursor = 2;
        let bitcoin_genesis = take_array::<32>(record, &mut cursor)?;
        let txid = take_array::<32>(record, &mut cursor)?;
        let block_hash = take_array::<32>(record, &mut cursor)?;

        let (account, inclusion_hash, header_size) = match version {
            LEGACY_VERSION if kind.is_legacy() => ([0; 32], [0; 32], LEGACY_HEADER_SIZE),
            CURRENT_VERSION => {
                let account = take_array::<32>(record, &mut cursor)?;
                let inclusion_hash = take_array::<32>(record, &mut cursor)?;
                (account, inclusion_hash, CURRENT_HEADER_SIZE)
            }
            _ => return Err(DeserializationError::InvalidData),
        };

        let total_size = take_u32(record, &mut cursor)?;
        let offset = take_u32(record, &mut cursor)?;
        let total_size_usize = total_size as usize;
        let offset_usize = offset as usize;
        let data_size = record.len() - header_size;
        if total_size_usize == 0
            || total_size_usize > MAX_BITCOIN_GOSSIP_BODY_SIZE
            || (kind == BitcoinGossipKind::AccountAnnouncement
                && total_size_usize != serialized_block_size(BlockType::State) + 1)
            || offset_usize > total_size_usize
            || data_size > total_size_usize - offset_usize
        {
            return Err(DeserializationError::InvalidData);
        }

        if version == CURRENT_VERSION
            && (offset_usize % CHUNK_DATA_SIZE != 0
                || data_size != CHUNK_DATA_SIZE.min(total_size_usize - offset_usize))
        {
            return Err(DeserializationError::InvalidData);
        }

        Ok(Self {
            version,
            kind,
            bitcoin_genesis,
            txid,
            block_hash,
            account,
            inclusion_hash,
            total_size,
            offset,
            data: record[header_size..].to_vec(),
        })
    }
}

/// C++ Fastcoin kind-7 account inventory summary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BitcoinAccountInventorySummary {
    pub account: [u8; 32],
    pub fastcoin_height: u64,
    pub candidate_count: u32,
    pub candidate_digest: [u8; 32],
    pub proof_count: u32,
    pub proof_digest: [u8; 32],
}

impl BitcoinAccountInventorySummary {
    pub const SERIALIZED_SIZE: usize = ACCOUNT_INVENTORY_SUMMARY_SIZE;

    pub fn encode(&self) -> Result<Vec<u8>, DeserializationError> {
        let mut output = Vec::with_capacity(Self::SERIALIZED_SIZE);
        output.write_all(&self.account)?;
        output.write_all(&self.fastcoin_height.to_be_bytes())?;
        output.write_all(&self.candidate_count.to_be_bytes())?;
        output.write_all(&self.candidate_digest)?;
        output.write_all(&self.proof_count.to_be_bytes())?;
        output.write_all(&self.proof_digest)?;
        Ok(output)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DeserializationError> {
        if bytes.len() != Self::SERIALIZED_SIZE {
            return Err(DeserializationError::InvalidData);
        }
        let mut cursor = 0;
        Ok(Self {
            account: take_array(bytes, &mut cursor)?,
            fastcoin_height: take_u64(bytes, &mut cursor)?,
            candidate_count: take_u32(bytes, &mut cursor)?,
            candidate_digest: take_array(bytes, &mut cursor)?,
            proof_count: take_u32(bytes, &mut cursor)?,
            proof_digest: take_array(bytes, &mut cursor)?,
        })
    }
}

/// A transaction and the inclusion block that identifies one retained proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct BitcoinAccountInventoryProofId {
    pub txid: [u8; 32],
    pub inclusion_hash: [u8; 32],
}

/// C++ Fastcoin kind-8 account inventory request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BitcoinAccountInventoryRequest {
    pub account: [u8; 32],
    pub requester_open: bool,
    pub candidate_txids: Vec<[u8; 32]>,
    pub proofs: Vec<BitcoinAccountInventoryProofId>,
}

impl BitcoinAccountInventoryRequest {
    pub fn encode(&self) -> Result<Vec<u8>, DeserializationError> {
        if self.candidate_txids.len() > MAX_ACCOUNT_INVENTORY_CANDIDATES
            || self.proofs.len() > MAX_ACCOUNT_INVENTORY_PROOFS
        {
            return Err(DeserializationError::TooMuchData);
        }

        let candidate_bytes = self
            .candidate_txids
            .len()
            .checked_mul(32)
            .ok_or(DeserializationError::TooMuchData)?;
        let proof_bytes = self
            .proofs
            .len()
            .checked_mul(64)
            .ok_or(DeserializationError::TooMuchData)?;
        let capacity = ACCOUNT_INVENTORY_REQUEST_PREFIX_SIZE
            .checked_add(candidate_bytes)
            .and_then(|size| size.checked_add(4))
            .and_then(|size| size.checked_add(proof_bytes))
            .ok_or(DeserializationError::TooMuchData)?;
        let mut output = Vec::with_capacity(capacity);
        output.write_all(&self.account)?;
        output.write_all(&[u8::from(self.requester_open)])?;
        output.write_all(&(self.candidate_txids.len() as u32).to_be_bytes())?;
        for txid in &self.candidate_txids {
            output.write_all(txid)?;
        }
        output.write_all(&(self.proofs.len() as u32).to_be_bytes())?;
        for proof in &self.proofs {
            output.write_all(&proof.txid)?;
            output.write_all(&proof.inclusion_hash)?;
        }
        Ok(output)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DeserializationError> {
        if bytes.len() < ACCOUNT_INVENTORY_REQUEST_PREFIX_SIZE + 4 {
            return Err(DeserializationError::InvalidData);
        }

        let mut cursor = 0;
        let account = take_array(bytes, &mut cursor)?;
        let requester_open = take_array::<1>(bytes, &mut cursor)?[0] != 0;
        let candidate_count = take_u32(bytes, &mut cursor)? as usize;
        if candidate_count > MAX_ACCOUNT_INVENTORY_CANDIDATES {
            return Err(DeserializationError::TooMuchData);
        }
        let candidate_bytes = candidate_count
            .checked_mul(32)
            .ok_or(DeserializationError::TooMuchData)?;
        let candidate_end = cursor
            .checked_add(candidate_bytes)
            .filter(|end| end.checked_add(4).is_some_and(|end| end <= bytes.len()))
            .ok_or(DeserializationError::InvalidData)?;
        let candidate_txids = bytes[cursor..candidate_end]
            .chunks_exact(32)
            .map(|chunk| chunk.try_into().unwrap())
            .collect();
        cursor = candidate_end;

        let proof_count = take_u32(bytes, &mut cursor)? as usize;
        if proof_count > MAX_ACCOUNT_INVENTORY_PROOFS {
            return Err(DeserializationError::TooMuchData);
        }
        let proof_bytes = proof_count
            .checked_mul(64)
            .ok_or(DeserializationError::TooMuchData)?;
        if cursor.checked_add(proof_bytes) != Some(bytes.len()) {
            return Err(DeserializationError::InvalidData);
        }
        let mut proofs = Vec::with_capacity(proof_count);
        for _ in 0..proof_count {
            proofs.push(BitcoinAccountInventoryProofId {
                txid: take_array(bytes, &mut cursor)?,
                inclusion_hash: take_array(bytes, &mut cursor)?,
            });
        }
        Ok(Self {
            account,
            requester_open,
            candidate_txids,
            proofs,
        })
    }
}

/// Encode a body into the exact bounded record chunks used by C++ Fastcoin.
///
/// Account records use the first 32 body bytes as their account identifier,
/// except `AccountAnnouncement`, whose txid field carries the account key.
pub fn encode_bitcoin_gossip_chunks(
    kind: BitcoinGossipKind,
    bitcoin_genesis: [u8; 32],
    txid: [u8; 32],
    block_hash: [u8; 32],
    inclusion_hash: [u8; 32],
    body: &[u8],
) -> Result<Vec<Vec<u8>>, DeserializationError> {
    if body.is_empty()
        || body.len() > MAX_BITCOIN_GOSSIP_BODY_SIZE
        || (kind == BitcoinGossipKind::AccountAnnouncement
            && body.len() != serialized_block_size(BlockType::State) + 1)
        || (kind.has_account_prefix() && body.len() < 32)
    {
        return Err(DeserializationError::InvalidData);
    }

    let version = if kind.is_legacy() {
        LEGACY_VERSION
    } else {
        CURRENT_VERSION
    };
    let account = if kind == BitcoinGossipKind::AccountAnnouncement {
        txid
    } else if kind.has_account_prefix() {
        body[..32].try_into().unwrap()
    } else {
        [0; 32]
    };
    let header_size = if version == LEGACY_VERSION {
        LEGACY_HEADER_SIZE
    } else {
        CURRENT_HEADER_SIZE
    };
    let mut records = Vec::with_capacity(body.len().div_ceil(CHUNK_DATA_SIZE));
    for offset in (0..body.len()).step_by(CHUNK_DATA_SIZE) {
        let end = (offset + CHUNK_DATA_SIZE).min(body.len());
        let mut record = Vec::with_capacity(header_size + end - offset);
        record.write_all(&[version, kind as u8])?;
        record.write_all(&bitcoin_genesis)?;
        record.write_all(&txid)?;
        record.write_all(&block_hash)?;
        if version == CURRENT_VERSION {
            record.write_all(&account)?;
            record.write_all(&inclusion_hash)?;
        }
        record.write_all(&(body.len() as u32).to_be_bytes())?;
        record.write_all(&(offset as u32).to_be_bytes())?;
        record.write_all(&body[offset..end])?;
        records.push(record);
    }
    Ok(records)
}

fn take_array<const N: usize>(
    bytes: &[u8],
    cursor: &mut usize,
) -> Result<[u8; N], DeserializationError> {
    let end = cursor
        .checked_add(N)
        .filter(|end| *end <= bytes.len())
        .ok_or(DeserializationError::InvalidData)?;
    let value = bytes[*cursor..end]
        .try_into()
        .map_err(|_| DeserializationError::InvalidData)?;
    *cursor = end;
    Ok(value)
}

fn take_u32(bytes: &[u8], cursor: &mut usize) -> Result<u32, DeserializationError> {
    Ok(u32::from_be_bytes(take_array(bytes, cursor)?))
}

fn take_u64(bytes: &[u8], cursor: &mut usize) -> Result<u64, DeserializationError> {
    Ok(u64::from_be_bytes(take_array(bytes, cursor)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids() -> ([u8; 32], [u8; 32], [u8; 32], [u8; 32]) {
        ([1; 32], [2; 32], [3; 32], [4; 32])
    }

    #[test]
    fn legacy_record_roundtrips() {
        let (genesis, txid, block_hash, inclusion_hash) = ids();
        let body = b"candidate transaction";
        let records = encode_bitcoin_gossip_chunks(
            BitcoinGossipKind::Candidate,
            genesis,
            txid,
            block_hash,
            inclusion_hash,
            body,
        )
        .unwrap();

        assert_eq!(records.len(), 1);
        let decoded = BitcoinGossipChunk::decode(&records[0]).unwrap();
        assert_eq!(decoded.version, LEGACY_VERSION);
        assert_eq!(decoded.kind, BitcoinGossipKind::Candidate);
        assert_eq!(decoded.bitcoin_genesis, genesis);
        assert_eq!(decoded.txid, txid);
        assert_eq!(decoded.block_hash, block_hash);
        assert_eq!(decoded.account, [0; 32]);
        assert_eq!(decoded.inclusion_hash, [0; 32]);
        assert_eq!(decoded.total_size as usize, body.len());
        assert_eq!(decoded.offset, 0);
        assert_eq!(decoded.data, body);
    }

    #[test]
    fn current_account_inventory_record_derives_account_from_body() {
        let (genesis, txid, block_hash, inclusion_hash) = ids();
        let mut body = vec![5; 32];
        body.extend_from_slice(&[9, 10, 11]);
        let record = encode_bitcoin_gossip_chunks(
            BitcoinGossipKind::AccountInventory,
            genesis,
            txid,
            block_hash,
            inclusion_hash,
            &body,
        )
        .unwrap()
        .pop()
        .unwrap();

        let decoded = BitcoinGossipChunk::decode(&record).unwrap();
        assert_eq!(decoded.version, CURRENT_VERSION);
        assert_eq!(decoded.kind, BitcoinGossipKind::AccountInventory);
        assert_eq!(decoded.account, [5; 32]);
        assert_eq!(decoded.inclusion_hash, inclusion_hash);
        assert_eq!(decoded.data, body);
    }

    #[test]
    fn announcement_account_comes_from_txid_and_requires_state_block_size() {
        let (genesis, account, block_hash, inclusion_hash) = ids();
        let body = vec![0; serialized_block_size(BlockType::State) + 1];
        let record = encode_bitcoin_gossip_chunks(
            BitcoinGossipKind::AccountAnnouncement,
            genesis,
            account,
            block_hash,
            inclusion_hash,
            &body,
        )
        .unwrap()
        .pop()
        .unwrap();
        let decoded = BitcoinGossipChunk::decode(&record).unwrap();
        assert_eq!(decoded.account, account);

        assert!(
            encode_bitcoin_gossip_chunks(
                BitcoinGossipKind::AccountAnnouncement,
                genesis,
                account,
                block_hash,
                inclusion_hash,
                &[0; 8],
            )
            .is_err()
        );
    }

    #[test]
    fn fragmented_record_roundtrips_in_order() {
        let (genesis, txid, block_hash, inclusion_hash) = ids();
        let mut body = vec![7; CHUNK_DATA_SIZE + 33];
        body[CHUNK_DATA_SIZE..].copy_from_slice(&[8; 33]);
        let records = encode_bitcoin_gossip_chunks(
            BitcoinGossipKind::AccountInventoryRaw,
            genesis,
            txid,
            block_hash,
            inclusion_hash,
            &body,
        )
        .unwrap();

        assert_eq!(records.len(), 2);
        let first = BitcoinGossipChunk::decode(&records[0]).unwrap();
        let second = BitcoinGossipChunk::decode(&records[1]).unwrap();
        assert_eq!(first.offset, 0);
        assert_eq!(first.data.len(), CHUNK_DATA_SIZE);
        assert_eq!(second.offset as usize, CHUNK_DATA_SIZE);
        assert_eq!(second.data.len(), 33);
        assert_eq!([first.data, second.data].concat(), body);
    }

    #[test]
    fn decoder_rejects_unknown_versions_and_kinds() {
        let (genesis, txid, block_hash, inclusion_hash) = ids();
        let mut record = encode_bitcoin_gossip_chunks(
            BitcoinGossipKind::Candidate,
            genesis,
            txid,
            block_hash,
            inclusion_hash,
            b"candidate",
        )
        .unwrap()
        .pop()
        .unwrap();
        record[0] = 3;
        assert!(BitcoinGossipChunk::decode(&record).is_err());

        record[0] = LEGACY_VERSION;
        record[1] = BitcoinGossipKind::AccountAnnouncement as u8;
        assert!(BitcoinGossipChunk::decode(&record).is_err());

        let mut current = encode_bitcoin_gossip_chunks(
            BitcoinGossipKind::AccountInventory,
            genesis,
            txid,
            block_hash,
            inclusion_hash,
            &[1; 33],
        )
        .unwrap()
        .pop()
        .unwrap();
        current[1] = 12;
        assert!(BitcoinGossipChunk::decode(&current).is_err());
    }

    #[test]
    fn decoder_rejects_invalid_lengths_and_offsets() {
        let (genesis, txid, block_hash, inclusion_hash) = ids();
        let mut record = encode_bitcoin_gossip_chunks(
            BitcoinGossipKind::AccountInventory,
            genesis,
            txid,
            block_hash,
            inclusion_hash,
            &[1; 33],
        )
        .unwrap()
        .pop()
        .unwrap();
        // v2 total_size and offset are the last eight header bytes.
        record[162..166].copy_from_slice(&0u32.to_be_bytes());
        assert!(BitcoinGossipChunk::decode(&record).is_err());

        let mut record = encode_bitcoin_gossip_chunks(
            BitcoinGossipKind::AccountInventory,
            genesis,
            txid,
            block_hash,
            inclusion_hash,
            &[1; 33],
        )
        .unwrap()
        .pop()
        .unwrap();
        record[166..170].copy_from_slice(&1u32.to_be_bytes());
        assert!(BitcoinGossipChunk::decode(&record).is_err());

        let mut oversized = encode_bitcoin_gossip_chunks(
            BitcoinGossipKind::Candidate,
            genesis,
            txid,
            block_hash,
            inclusion_hash,
            b"x",
        )
        .unwrap()
        .pop()
        .unwrap();
        oversized[98..102]
            .copy_from_slice(&((MAX_BITCOIN_GOSSIP_BODY_SIZE + 1) as u32).to_be_bytes());
        assert!(BitcoinGossipChunk::decode(&oversized).is_err());
    }

    #[test]
    fn account_discovery_records_preserve_cpp_request_routing_fields() {
        let genesis = [1; 32];
        let account = [2; 32];
        let txid = [3; 32];
        let request_id = [4; 32];
        let announcement = encode_bitcoin_gossip_chunks(
            BitcoinGossipKind::AccountAnnouncement,
            genesis,
            account,
            request_id,
            [0; 32],
            &[5; 217],
        )
        .unwrap();
        let decoded_announcement = BitcoinGossipChunk::decode(&announcement[0]).unwrap();
        assert_eq!(
            decoded_announcement.kind,
            BitcoinGossipKind::AccountAnnouncement
        );
        assert_eq!(decoded_announcement.txid, account);
        assert_eq!(decoded_announcement.block_hash, request_id);
        assert_eq!(decoded_announcement.account, account);

        let mut result_body = account.to_vec();
        result_body.extend_from_slice(&[6; 80]);
        let result = encode_bitcoin_gossip_chunks(
            BitcoinGossipKind::AccountResult,
            genesis,
            txid,
            request_id,
            [0; 32],
            &result_body,
        )
        .unwrap();
        let decoded_result = BitcoinGossipChunk::decode(&result[0]).unwrap();
        assert_eq!(decoded_result.kind, BitcoinGossipKind::AccountResult);
        assert_eq!(decoded_result.txid, txid);
        assert_eq!(decoded_result.account, account);
        assert_eq!(decoded_result.block_hash, request_id);

        let mut evidence_body = account.to_vec();
        evidence_body.extend_from_slice(&[7; 80]);
        let evidence = encode_bitcoin_gossip_chunks(
            BitcoinGossipKind::AccountEvidence,
            genesis,
            txid,
            request_id,
            [8; 32],
            &evidence_body,
        )
        .unwrap();
        let decoded_evidence = BitcoinGossipChunk::decode(&evidence[0]).unwrap();
        assert_eq!(decoded_evidence.kind, BitcoinGossipKind::AccountEvidence);
        assert_eq!(decoded_evidence.txid, txid);
        assert_eq!(decoded_evidence.account, account);
        assert_eq!(decoded_evidence.block_hash, request_id);
        assert_eq!(decoded_evidence.inclusion_hash, [8; 32]);
    }

    #[test]
    fn account_inventory_summary_matches_cpp_big_endian_layout() {
        let summary = BitcoinAccountInventorySummary {
            account: [1; 32],
            fastcoin_height: 0x0102_0304_0506_0708,
            candidate_count: 0x1112_1314,
            candidate_digest: [2; 32],
            proof_count: 0x2122_2324,
            proof_digest: [3; 32],
        };
        let encoded = summary.encode().unwrap();

        assert_eq!(encoded.len(), 112);
        assert_eq!(&encoded[..32], &[1; 32]);
        assert_eq!(&encoded[32..40], &0x0102_0304_0506_0708u64.to_be_bytes());
        assert_eq!(&encoded[40..44], &0x1112_1314u32.to_be_bytes());
        assert_eq!(&encoded[44..76], &[2; 32]);
        assert_eq!(&encoded[76..80], &0x2122_2324u32.to_be_bytes());
        assert_eq!(&encoded[80..112], &[3; 32]);
        assert_eq!(
            BitcoinAccountInventorySummary::decode(&encoded).unwrap(),
            summary
        );
        assert!(BitcoinAccountInventorySummary::decode(&encoded[..111]).is_err());
        assert!(BitcoinAccountInventorySummary::decode(&[encoded, vec![0]].concat()).is_err());
    }

    #[test]
    fn account_inventory_request_roundtrips_cpp_layout() {
        let request = BitcoinAccountInventoryRequest {
            account: [1; 32],
            requester_open: true,
            candidate_txids: vec![[2; 32], [3; 32]],
            proofs: vec![BitcoinAccountInventoryProofId {
                txid: [4; 32],
                inclusion_hash: [5; 32],
            }],
        };
        let encoded = request.encode().unwrap();

        assert_eq!(&encoded[..32], &[1; 32]);
        assert_eq!(encoded[32], 1);
        assert_eq!(&encoded[33..37], &2u32.to_be_bytes());
        assert_eq!(&encoded[37..69], &[2; 32]);
        assert_eq!(&encoded[69..101], &[3; 32]);
        assert_eq!(&encoded[101..105], &1u32.to_be_bytes());
        assert_eq!(&encoded[105..137], &[4; 32]);
        assert_eq!(&encoded[137..169], &[5; 32]);
        assert_eq!(
            BitcoinAccountInventoryRequest::decode(&encoded).unwrap(),
            request
        );

        let closed = BitcoinAccountInventoryRequest {
            requester_open: false,
            ..request
        };
        assert_eq!(closed.encode().unwrap()[32], 0);
    }

    #[test]
    fn account_inventory_request_rejects_bad_lengths_and_excessive_counts() {
        let empty = BitcoinAccountInventoryRequest {
            account: [1; 32],
            requester_open: false,
            candidate_txids: Vec::new(),
            proofs: Vec::new(),
        };
        let mut encoded = empty.encode().unwrap();
        assert!(BitcoinAccountInventoryRequest::decode(&encoded[..encoded.len() - 1]).is_err());
        assert!(
            BitcoinAccountInventoryRequest::decode(&[encoded.clone(), vec![0]].concat()).is_err()
        );

        encoded[33..37]
            .copy_from_slice(&((MAX_ACCOUNT_INVENTORY_CANDIDATES as u32) + 1).to_be_bytes());
        assert!(matches!(
            BitcoinAccountInventoryRequest::decode(&encoded),
            Err(DeserializationError::TooMuchData)
        ));

        let mut encoded = empty.encode().unwrap();
        encoded[37..41].copy_from_slice(&((MAX_ACCOUNT_INVENTORY_PROOFS as u32) + 1).to_be_bytes());
        assert!(matches!(
            BitcoinAccountInventoryRequest::decode(&encoded),
            Err(DeserializationError::TooMuchData)
        ));

        let too_many_candidates = BitcoinAccountInventoryRequest {
            candidate_txids: vec![[0; 32]; MAX_ACCOUNT_INVENTORY_CANDIDATES + 1],
            ..empty.clone()
        };
        assert!(matches!(
            too_many_candidates.encode(),
            Err(DeserializationError::TooMuchData)
        ));
        let too_many_proofs = BitcoinAccountInventoryRequest {
            proofs: vec![
                BitcoinAccountInventoryProofId {
                    txid: [0; 32],
                    inclusion_hash: [0; 32],
                };
                MAX_ACCOUNT_INVENTORY_PROOFS + 1
            ],
            ..empty
        };
        assert!(matches!(
            too_many_proofs.encode(),
            Err(DeserializationError::TooMuchData)
        ));
    }
}
