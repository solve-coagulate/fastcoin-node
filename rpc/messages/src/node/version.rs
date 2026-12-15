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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn deserializes_version_responses_without_bitcoin_fields() {
        let response: VersionResponse = serde_json::from_value(json!({
            "rpc_version": 1,
            "store_version": 1,
            "protocol_version": 1,
            "node_vendor": "rsfast",
            "store_vendor": "lmdb",
            "network": "nano_dev",
            "network_identifier": BlockHash::ZERO,
            "build_info": "test"
        }))
        .unwrap();

        assert_eq!(response.bitcoin_network, None);
        assert_eq!(response.maturity_confirmations, None);
        assert_eq!(response.bitcoin_spv_source_ready, None);
        assert_eq!(response.bitcoin_header_height, None);
    }
}
