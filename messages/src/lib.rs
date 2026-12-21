#[macro_use]
extern crate num_derive;

#[macro_use]
extern crate anyhow;

#[macro_use]
extern crate static_assertions;

#[macro_use]
extern crate strum_macros;

mod message;
mod message_deserializer;
mod network_filter;

pub use message::*;
pub use message_deserializer::*;
pub use network_filter::*;

mod message_serializer;
pub use message_serializer::*;

mod message_header;
pub use message_header::*;

mod bitcoin_headers;
pub use bitcoin_headers::*;

mod bitcoin_gossip;
pub use bitcoin_gossip::*;

mod bitcoin_evidence;
pub use bitcoin_evidence::*;

mod handshake;
pub use handshake::{
    CAPABILITY_BITCOIN_ACCOUNT_DISCOVERY, CAPABILITY_BITCOIN_ACCOUNT_INVENTORY,
    CAPABILITY_BITCOIN_ACCOUNT_SEARCH, CAPABILITY_BITCOIN_CANDIDATE_GOSSIP,
    CAPABILITY_BITCOIN_EVIDENCE, CAPABILITY_BITCOIN_EVIDENCE_PAGES, CAPABILITY_BITCOIN_HEADERS,
    FASTCOIN_BITCOIN_CAPABILITIES, Handshake, HandshakeQuery, HandshakeResponse,
};

mod keepalive;
pub use keepalive::*;

mod publish;
pub use publish::*;

mod confirm_req;
pub use confirm_req::*;

mod confirm_ack;
pub use confirm_ack::*;

mod frontier_req;
pub use frontier_req::*;

mod bulk_pull;
pub use bulk_pull::*;

mod bulk_pull_account;
pub use bulk_pull_account::*;

mod telemetry_ack;
use rsnano_types::{Blake2Hash, PublicKey};
pub use telemetry_ack::*;

mod asc_pull_req;
pub use asc_pull_req::*;

mod asc_pull_ack;
pub use asc_pull_ack::*;

#[cfg(feature = "ledger_snapshots")]
mod preproposal;
#[cfg(feature = "ledger_snapshots")]
pub use preproposal::*;

#[cfg(feature = "ledger_snapshots")]
mod proposal;
#[cfg(feature = "ledger_snapshots")]
pub use proposal::*;

#[cfg(feature = "ledger_snapshots")]
mod proposal_vote;
#[cfg(feature = "ledger_snapshots")]
pub use proposal_vote::*;

pub trait MessageVisitor {
    fn received(&mut self, message: &Message);
}

pub trait Aggregatable {
    fn signer(&self) -> PublicKey;

    fn hash(&self) -> Blake2Hash;
}

pub type Cookie = [u8; 32];

pub fn deserialize_message(buffer: &[u8]) -> anyhow::Result<(MessageHeader, Message)> {
    let (mut header_bytes, payload_bytes) = buffer.split_at(MessageHeader::SERIALIZED_SIZE);
    let header = MessageHeader::deserialize(&mut header_bytes)?;
    let message = Message::deserialize(payload_bytes, &header, 0)?;
    Ok((header, message))
}

#[cfg(test)]
pub(crate) fn assert_deserializable(original: &Message) {
    let mut serializer = MessageSerializer::default();
    let mut serialized = serializer.serialize(original);
    let header = MessageHeader::deserialize(&mut serialized).unwrap();
    assert_eq!(
        header.payload_length(),
        serialized.len(),
        "Serialized message has incorrect payload length. Len in header: {}, actual len: {}",
        header.payload_length(),
        serialized.len()
    );
    let message_out = Message::deserialize(serialized, &header, 0).unwrap();
    assert_eq!(message_out, *original);
}
