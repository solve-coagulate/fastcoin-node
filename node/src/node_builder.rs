use std::{
    path::PathBuf,
    sync::{Arc, mpsc::SyncSender},
};

use fastcoin_bitcoin_spv::BitcoinSpvConfig;
use rsnano_messages::Message;
use rsnano_network::ChannelId;
use rsnano_network_protocol::MessageCallback;
use rsnano_types::NetworkType;
use rsnano_utils::get_cpu_count;

use crate::{
    Node, NodeArgs, NodeEvent,
    config::{
        DaemonConfig, DaemonToml, NetworkParams, NodeConfig, NodeFlags, get_node_toml_config_path,
    },
    working_path_for,
};

fn effective_bitcoin_spv_config(
    network: NetworkType,
    config: Option<BitcoinSpvConfig>,
) -> Option<BitcoinSpvConfig> {
    config.filter(|_| network.is_fastcoin())
}

#[derive(Default)]
pub struct NodeCallbacks {
    pub on_publish: Option<MessageCallback>,
    pub on_inbound: Option<MessageCallback>,
    pub on_inbound_dropped: Option<MessageCallback>,
}

impl NodeCallbacks {
    pub fn builder() -> NodeCallbacksBuilder {
        NodeCallbacksBuilder::new()
    }
}

pub struct NodeCallbacksBuilder(NodeCallbacks);

impl NodeCallbacksBuilder {
    fn new() -> Self {
        Self(NodeCallbacks::default())
    }

    pub fn on_publish(
        mut self,
        callback: impl Fn(ChannelId, &Message) + Send + Sync + 'static,
    ) -> Self {
        self.0.on_publish = Some(Arc::new(callback));
        self
    }

    pub fn on_inbound(
        mut self,
        callback: impl Fn(ChannelId, &Message) + Send + Sync + 'static,
    ) -> Self {
        self.0.on_inbound = Some(Arc::new(callback));
        self
    }

    pub fn on_inbound_dropped(
        mut self,
        callback: impl Fn(ChannelId, &Message) + Send + Sync + 'static,
    ) -> Self {
        self.0.on_inbound_dropped = Some(Arc::new(callback));
        self
    }

    pub fn finish(self) -> NodeCallbacks {
        self.0
    }
}

pub struct NodeBuilder {
    network: NetworkType,
    data_path: Option<PathBuf>,
    config: Option<NodeConfig>,
    network_params: Option<NetworkParams>,
    flags: Option<NodeFlags>,
    callbacks: Option<NodeCallbacks>,
    event_sink: Option<SyncSender<NodeEvent>>,
}

impl NodeBuilder {
    pub fn new(network: NetworkType) -> Self {
        Self {
            network,
            data_path: None,
            config: None,
            network_params: None,
            flags: None,
            callbacks: None,
            event_sink: None,
        }
    }

    pub fn data_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.data_path = Some(path.into());
        self
    }

    pub fn config(mut self, config: NodeConfig) -> Self {
        self.config = Some(config);
        self
    }

    pub fn network_params(mut self, network_params: NetworkParams) -> Self {
        self.network_params = Some(network_params);
        self
    }

    pub fn flags(mut self, flags: NodeFlags) -> Self {
        self.flags = Some(flags);
        self
    }

    pub fn callbacks(mut self, callbacks: NodeCallbacks) -> Self {
        self.callbacks = Some(callbacks);
        self
    }

    pub fn event_sink(mut self, sender: SyncSender<NodeEvent>) -> Self {
        self.event_sink = Some(sender);
        self
    }

    pub fn get_data_path(&self) -> anyhow::Result<PathBuf> {
        match &self.data_path {
            Some(path) => Ok(path.clone()),
            None => working_path_for(self.network).ok_or_else(|| anyhow!("working path not found")),
        }
    }

    pub fn finish(self) -> anyhow::Result<Node> {
        let data_path = self.get_data_path()?;

        let network_params = self
            .network_params
            .unwrap_or_else(|| NetworkParams::new(self.network));

        let (config, bitcoin_spv_config) = match self.config {
            Some(c) => {
                let bitcoin_config =
                    DaemonConfig::new(&network_params, get_cpu_count()).bitcoin_spv;
                (c, bitcoin_config)
            }
            None => {
                let cpu_count = get_cpu_count();
                let mut daemon_config = DaemonConfig::new(&network_params, cpu_count);
                let config_path = get_node_toml_config_path(&data_path);
                if config_path.exists() {
                    let toml_str = std::fs::read_to_string(config_path)?;
                    let daemon_toml: DaemonToml = toml::de::from_str(&toml_str)?;
                    daemon_config.merge_toml(&daemon_toml);
                }
                (daemon_config.node, daemon_config.bitcoin_spv)
            }
        };

        let bitcoin_spv_config = effective_bitcoin_spv_config(
            network_params.network.current_network,
            bitcoin_spv_config,
        );

        if let Some(spv_config) = &bitcoin_spv_config {
            spv_config.validate()?;
        }

        let flags = self.flags.unwrap_or_default();
        let callbacks = self.callbacks.unwrap_or_default();

        let args = NodeArgs {
            data_path,
            config,
            bitcoin_spv_config,
            network_params,
            flags,
            callbacks,
            event_sender: self.event_sink,
        };

        Ok(Node::new_with_args(args))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nano_toml_bitcoin_section_is_ignored_before_validation() {
        let toml: DaemonToml =
            toml::from_str("[node.bitcoin_spv]\nminimum_confirmations = 0\n").unwrap();
        let mut config = DaemonConfig::new2(NetworkType::NanoTestNetwork, 2);
        config.merge_toml(&toml);
        let bitcoin_spv = config.bitcoin_spv.unwrap();

        assert!(bitcoin_spv.validate().is_err());
        assert!(
            effective_bitcoin_spv_config(NetworkType::NanoTestNetwork, Some(bitcoin_spv)).is_none()
        );
    }
}
