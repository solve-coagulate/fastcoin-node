use crate::{RpcU8, RpcU32};
use rsnano_types::BlockHash;
use serde::{Deserialize, Serialize};

#[derive(PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct VersionResponse {
    pub rpc_version: RpcU8,
    pub store_version: RpcU32,
    pub protocol_version: RpcU8,
    pub node_vendor: String,
    pub store_vendor: String,
    pub network: String,
    pub network_identifier: BlockHash,
    pub build_info: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bitcoin_network: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maturity_confirmations: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bitcoin_spv_source_ready: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bitcoin_header_height: Option<String>,
}
