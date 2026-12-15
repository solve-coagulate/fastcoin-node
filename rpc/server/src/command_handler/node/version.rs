use crate::command_handler::RpcCommandHandler;
use rsnano_node::telemetry::{rsnano_build_info, rsnano_version_string};
use rsnano_rpc_messages::VersionResponse;

impl RpcCommandHandler {
    pub(crate) fn version(&self) -> VersionResponse {
        let bitcoin_status = self.node.bitcoin_spv_config.as_ref().map(|config| {
            (
                config.network.name().to_owned(),
                config.minimum_confirmations.to_string(),
                if self.node.bitcoin_spv_source_ready() {
                    "1".to_owned()
                } else {
                    "0".to_owned()
                },
                self.node
                    .bitcoin_header_height()
                    .map_or_else(|| "unknown".to_owned(), |height| height.to_string()),
            )
        });
        VersionResponse {
            rpc_version: 1.into(),
            store_version: self.node.ledger.version().into(),
            protocol_version: self.node.network_params.network.protocol_version.into(),
            node_vendor: rsnano_version_string(),
            store_vendor: self.node.ledger.store_vendor(),
            network: self
                .node
                .network_params
                .network
                .current_network
                .as_str()
                .to_owned(),
            network_identifier: self.node.network_params.network_identifier(),
            build_info: rsnano_build_info(),
            bitcoin_network: bitcoin_status.as_ref().map(|status| status.0.clone()),
            maturity_confirmations: bitcoin_status.as_ref().map(|status| status.1.clone()),
            bitcoin_spv_source_ready: bitcoin_status.as_ref().map(|status| status.2.clone()),
            bitcoin_header_height: bitcoin_status.map(|status| status.3),
        }
    }
}
