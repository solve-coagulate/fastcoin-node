use std::{
    fmt::{Display, Write},
    io::Read,
};

use bitvec::prelude::BitArray;
use rand::RngExt;
use serde::ser::SerializeStruct;

use rsnano_types::{
    Account, BlockHash, DeserializationError, NodeId, PrivateKey, PublicKey, Signature,
    write_hex_bytes,
};

use super::MessageVariant;
use crate::Cookie;

/// Fastcoin's v3 handshake capability bits, kept wire-compatible with C++ Fastcoin.
pub const CAPABILITY_BITCOIN_EVIDENCE: u64 = 1 << 16;
pub const CAPABILITY_BITCOIN_HEADERS: u64 = 1 << 17;
pub const CAPABILITY_BITCOIN_CANDIDATE_GOSSIP: u64 = 1 << 18;
pub const CAPABILITY_BITCOIN_ACCOUNT_DISCOVERY: u64 = 1 << 19;
pub const CAPABILITY_BITCOIN_ACCOUNT_SEARCH: u64 = 1 << 20;
pub const CAPABILITY_BITCOIN_ACCOUNT_INVENTORY: u64 = 1 << 21;
pub const CAPABILITY_BITCOIN_EVIDENCE_PAGES: u64 = 1 << 22;
pub const FASTCOIN_BITCOIN_CAPABILITIES: u64 = CAPABILITY_BITCOIN_HEADERS
    | CAPABILITY_BITCOIN_CANDIDATE_GOSSIP
    | CAPABILITY_BITCOIN_ACCOUNT_DISCOVERY
    | CAPABILITY_BITCOIN_ACCOUNT_INVENTORY
    | CAPABILITY_BITCOIN_EVIDENCE_PAGES;

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct HandshakeQuery {
    pub cookie: [u8; 32],
}

impl serde::Serialize for HandshakeQuery {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let mut state = serializer.serialize_struct("HandshakeQuery", 1)?;

        let mut short_cookie = String::with_capacity(32 * 2);
        for b in &self.cookie {
            write!(short_cookie, "{:02X}", b).unwrap();
        }
        state.serialize_field("cookie", &short_cookie)?;
        state.end()
    }
}

#[derive(Clone, PartialEq, Eq, Debug, serde::Serialize)]
pub struct HandshakeResponse {
    pub node_id: NodeId,
    pub signature: Signature,
    pub v2: Option<V2Payload>,
    pub v3: Option<V3Payload>,
}

impl HandshakeResponse {
    pub fn new_v1(cookie: &Cookie, node_id: &PrivateKey) -> Self {
        let mut response = Self {
            node_id: node_id.public_key().into(),
            signature: Signature::default(),
            v2: None,
            v3: None,
        };
        response.sign(cookie, node_id);
        response
    }

    pub fn new_v2(cookie: &Cookie, node_id: &PrivateKey, genesis: BlockHash) -> Self {
        let mut salt = [0; 32];
        rand::rng().fill(&mut salt);

        let mut response = Self {
            node_id: node_id.public_key().into(),
            signature: Signature::default(),
            v2: Some(V2Payload { salt, genesis }),
            v3: None,
        };
        response.sign(cookie, node_id);
        response
    }

    pub fn new_v3(
        cookie: &Cookie,
        node_id: &PrivateKey,
        genesis: BlockHash,
        capabilities: u64,
    ) -> Self {
        let mut salt = [0; 32];
        rand::rng().fill(&mut salt);
        let mut response = Self {
            node_id: node_id.public_key().into(),
            signature: Signature::default(),
            v2: None,
            v3: Some(V3Payload {
                salt,
                genesis,
                capabilities,
                reserved: 0,
            }),
        };
        response.sign(cookie, node_id);
        response
    }

    pub fn sign(&mut self, cookie: &Cookie, key: &PrivateKey) {
        debug_assert!(NodeId::from(key.public_key()) == self.node_id);
        let data = self.data_to_sign(cookie);
        self.signature = key.sign(&data);
        debug_assert!(self.validate(cookie).is_ok());
    }

    pub fn validate(&self, cookie: &Cookie) -> anyhow::Result<()> {
        let data = self.data_to_sign(cookie);
        let pub_key: PublicKey = self.node_id.into();
        pub_key
            .verify(&data, &self.signature)
            .map_err(|_| anyhow!("Invalid signature"))
    }

    fn data_to_sign(&self, cookie: &Cookie) -> Vec<u8> {
        let mut buffer = Vec::new();
        match (&self.v2, &self.v3) {
            (_, Some(v3)) => {
                buffer.extend_from_slice(cookie);
                buffer.extend_from_slice(&v3.salt);
                v3.genesis
                    .serialize(&mut buffer)
                    .expect("Should serialize genesis block");
                buffer.extend_from_slice(&v3.capabilities.to_be_bytes());
                buffer.extend_from_slice(&v3.reserved.to_be_bytes());
            }
            (Some(v2), None) => {
                buffer.extend_from_slice(cookie);
                buffer.extend_from_slice(&v2.salt);
                v2.genesis
                    .serialize(&mut buffer)
                    .expect("Should serialize genesis block");
            }
            (None, None) => buffer.extend_from_slice(cookie),
        }
        buffer
    }

    pub fn serialized_size(extensions: BitArray<u16>) -> usize {
        if Handshake::has_v3_flag(extensions) {
            Account::SERIALIZED_SIZE
                + 32
                + BlockHash::SERIALIZED_SIZE
                + 8
                + 8
                + Signature::SERIALIZED_SIZE
        } else if Handshake::has_v2_flag(extensions) {
            Account::SERIALIZED_SIZE
                + 32 // salt
                + BlockHash::SERIALIZED_SIZE
                + Signature::SERIALIZED_SIZE
        } else {
            Account::SERIALIZED_SIZE + Signature::SERIALIZED_SIZE
        }
    }

    pub fn serialize<T>(&self, writer: &mut T) -> std::io::Result<()>
    where
        T: std::io::Write,
    {
        match (&self.v2, &self.v3) {
            (_, Some(v3)) => {
                writer.write_all(self.node_id.as_bytes())?;
                writer.write_all(&v3.salt)?;
                v3.genesis.serialize(writer)?;
                writer.write_all(&v3.capabilities.to_be_bytes())?;
                writer.write_all(&v3.reserved.to_be_bytes())?;
                self.signature.serialize(writer)
            }
            (Some(v2), None) => {
                writer.write_all(self.node_id.as_bytes())?;
                writer.write_all(&v2.salt)?;
                v2.genesis.serialize(writer)?;
                self.signature.serialize(writer)
            }
            (None, None) => {
                writer.write_all(self.node_id.as_bytes())?;
                self.signature.serialize(writer)
            }
        }
    }

    pub fn deserialize(
        mut bytes: &[u8],
        extensions: BitArray<u16>,
    ) -> Result<Self, DeserializationError> {
        if Handshake::has_v3_flag(extensions) {
            let node_id = NodeId::deserialize(&mut bytes)?;
            let mut salt = [0u8; 32];
            bytes.read_exact(&mut salt)?;
            let genesis = BlockHash::deserialize(&mut bytes)?;
            let mut b = [0; 8];
            bytes.read_exact(&mut b)?;
            let capabilities = u64::from_be_bytes(b);
            bytes.read_exact(&mut b)?;
            let reserved = u64::from_be_bytes(b);
            let signature = Signature::deserialize(&mut bytes)?;
            Ok(Self {
                node_id,
                signature,
                v2: None,
                v3: Some(V3Payload {
                    salt,
                    genesis,
                    capabilities,
                    reserved,
                }),
            })
        } else if Handshake::has_v2_flag(extensions) {
            let node_id = NodeId::deserialize(&mut bytes)?;
            let mut salt = [0u8; 32];
            bytes.read_exact(&mut salt)?;
            let genesis = BlockHash::deserialize(&mut bytes)?;
            let signature = Signature::deserialize(&mut bytes)?;
            Ok(Self {
                node_id,
                signature,
                v2: Some(V2Payload { salt, genesis }),
                v3: None,
            })
        } else {
            let node_id = NodeId::deserialize(&mut bytes)?;
            let signature = Signature::deserialize(&mut bytes)?;
            Ok(Self {
                node_id,
                signature,
                v2: None,
                v3: None,
            })
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug, serde::Serialize)]
pub struct V3Payload {
    pub salt: [u8; 32],
    pub genesis: BlockHash,
    pub capabilities: u64,
    pub reserved: u64,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct V2Payload {
    pub salt: [u8; 32],
    pub genesis: BlockHash,
}

impl serde::Serialize for V2Payload {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let mut state = serializer.serialize_struct("V2Payload", 2)?;

        let mut short_salt = String::with_capacity(32 * 2);
        for b in &self.salt {
            write!(short_salt, "{:02X}", b).unwrap();
        }
        state.serialize_field("salt", &short_salt)?;
        state.serialize_field("genesis", &self.genesis)?;
        state.end()
    }
}

#[derive(Clone, PartialEq, Eq, Debug, serde::Serialize)]
pub struct Handshake {
    pub query: Option<HandshakeQuery>,
    pub response: Option<HandshakeResponse>,
    pub is_v2: bool,
    pub is_v3: bool,
}

impl Handshake {
    pub const QUERY_FLAG: usize = 0;
    pub const RESPONSE_FLAG: usize = 1;
    pub const V2_FLAG: usize = 2;
    pub const V3_FLAG: usize = 3;

    pub fn is_query(extensions: BitArray<u16>) -> bool {
        extensions[Handshake::QUERY_FLAG]
    }

    pub fn is_response(extensions: BitArray<u16>) -> bool {
        extensions[Handshake::RESPONSE_FLAG]
    }

    pub fn has_v2_flag(extensions: BitArray<u16>) -> bool {
        extensions[Handshake::V2_FLAG]
    }
    pub fn has_v3_flag(extensions: BitArray<u16>) -> bool {
        extensions[Self::V3_FLAG]
    }

    pub fn new_test_query() -> Self {
        let query = HandshakeQuery { cookie: [42; 32] };
        Self {
            query: Some(query),
            response: None,
            is_v2: true,
            is_v3: true,
        }
    }

    pub fn new_test_response_v1() -> Self {
        let response = HandshakeResponse {
            node_id: NodeId::from(1),
            signature: Signature::from_bytes([42; 64]),
            v2: None,
            v3: None,
        };
        Self {
            query: None,
            response: Some(response),
            is_v2: false,
            is_v3: false,
        }
    }

    pub fn new_test_response_v2() -> Self {
        let response = HandshakeResponse {
            node_id: NodeId::from(1),
            signature: Signature::from_bytes([42; 64]),
            v2: Some(V2Payload {
                salt: [7; 32],
                genesis: BlockHash::from(3),
            }),
            v3: None,
        };
        Self {
            query: None,
            response: Some(response),
            is_v2: true,
            is_v3: false,
        }
    }

    pub fn serialized_size(extensions: BitArray<u16>) -> usize {
        let mut size = 0;
        if Self::is_query(extensions) {
            size += 32
        }
        if Self::is_response(extensions) {
            size += HandshakeResponse::serialized_size(extensions);
        }
        size
    }

    pub fn serialize<T>(&self, writer: &mut T) -> std::io::Result<()>
    where
        T: std::io::Write,
    {
        if let Some(query) = &self.query {
            writer.write_all(&query.cookie)?;
        }
        if let Some(response) = &self.response {
            response.serialize(writer)?;
        }
        Ok(())
    }

    pub fn deserialize(
        mut bytes: &[u8],
        extensions: BitArray<u16>,
    ) -> Result<Self, DeserializationError> {
        let query = if Handshake::is_query(extensions) {
            let mut cookie = [0u8; 32];
            bytes.read_exact(&mut cookie)?;
            Some(HandshakeQuery { cookie })
        } else {
            None
        };
        let response = if Handshake::is_response(extensions) {
            Some(HandshakeResponse::deserialize(bytes, extensions)?)
        } else {
            None
        };
        Ok(Self {
            query,
            response,
            is_v2: Self::has_v2_flag(extensions),
            is_v3: Self::has_v3_flag(extensions),
        })
    }
}

impl MessageVariant for Handshake {
    fn header_extensions(&self, _payload_len: u16) -> BitArray<u16> {
        let mut extensions = BitArray::default();
        extensions.set(Handshake::QUERY_FLAG, self.query.is_some());
        extensions.set(Handshake::RESPONSE_FLAG, self.response.is_some());
        extensions.set(Self::V2_FLAG, self.is_v2);
        extensions.set(Self::V3_FLAG, self.is_v3);
        extensions
    }
}

impl Display for Handshake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(query) = &self.query {
            write!(f, "\ncookie=")?;
            write_hex_bytes(&query.cookie, f)?;
        }

        if let Some(response) = &self.response {
            write!(
                f,
                "\nresp_node_id={}\nresp_sig={}",
                response.node_id,
                response.signature.encode_hex()
            )?;
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Message, assert_deserializable};

    #[test]
    fn fastcoin_advertises_only_cpp_bitcoin_capability_bits() {
        assert_eq!(
            FASTCOIN_BITCOIN_CAPABILITIES,
            (1 << 17) | (1 << 18) | (1 << 19) | (1 << 21) | (1 << 22)
        );
    }

    #[test]
    fn serialize_query() {
        let message = Message::Handshake(Handshake::new_test_query());
        assert_deserializable(&message);
    }

    #[test]
    fn serialize_response_v1() {
        let message = Message::Handshake(Handshake::new_test_response_v1());
        assert_deserializable(&message);
    }

    #[test]
    fn serialize_response_v2() {
        let message = Message::Handshake(Handshake::new_test_response_v2());
        assert_deserializable(&message);
    }

    #[test]
    fn valid_v1_signature() {
        let key = PrivateKey::new();
        let mut response = HandshakeResponse {
            node_id: key.public_key().into(),
            signature: Signature::default(),
            v2: None,
            v3: None,
        };
        let cookie = [42; 32];

        response.sign(&cookie, &key);

        assert_ne!(response.signature, Signature::default());
        assert!(response.validate(&cookie).is_ok());

        // invalid cookie
        assert!(response.validate(&[1; 32]).is_err());

        // invalid node_id
        response.node_id = NodeId::from(1);
        assert!(response.validate(&cookie).is_err());
    }

    #[test]
    fn valid_v2_signature() {
        let key = PrivateKey::new();
        let mut response = HandshakeResponse {
            node_id: key.public_key().into(),
            signature: Signature::default(),
            v2: Some(V2Payload {
                salt: [1; 32],
                genesis: BlockHash::from(3),
            }),
            v3: None,
        };
        let cookie = [42; 32];

        response.sign(&cookie, &key);

        assert_ne!(response.signature, Signature::default());
        assert!(response.validate(&cookie).is_ok());

        // invalid cookie
        assert!(response.validate(&[1; 32]).is_err());

        // invalid node_id
        let mut copy = response.clone();
        copy.node_id = NodeId::from(1);
        assert!(copy.validate(&cookie).is_err());

        // invalid salt
        let mut copy = response.clone();
        copy.v2.as_mut().unwrap().salt = [100; 32];
        assert!(copy.validate(&cookie).is_err());

        // invalid genesis
        let mut copy = response.clone();
        copy.v2.as_mut().unwrap().genesis = BlockHash::from(123);
        assert!(copy.validate(&cookie).is_err());
    }
}
