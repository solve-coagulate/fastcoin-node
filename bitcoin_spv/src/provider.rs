use async_trait::async_trait;
use bitcoin::{BlockHash, ScriptBuf, Txid, consensus::serialize, hashes::Hash, hex::FromHex};
use electrum_client::{
    Batch, Client, ConfigBuilder, ElectrumApi, Error as ElectrumError, GetMerkleRes, Param,
    raw_client::{ElectrumSslStream, RawClient, ToSocketAddrsDomain},
};
use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr, ToSocketAddrs},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use thiserror::Error;

use crate::{BitcoinEvidence, BitcoinNetwork, BitcoinTransaction, MerkleProof, genesis_hash};

const ELECTRUM_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_DISCOVERED_PROVIDERS: usize = 16;
const MAX_DISCOVERED_HEADER_PROBE: u32 = 2_000;
const HEADER_CONNECTION_LANES: usize = 4;
const PROVIDER_COOLDOWN_MAX: Duration = Duration::from_secs(5 * 60);
const PROVIDER_BAD_DATA_COOLDOWN: Duration = Duration::from_secs(30 * 60);
const MAX_ACCOUNT_HISTORY_TRANSACTIONS: usize = 128;
const MAX_ACCOUNT_HISTORY_BATCH_SIZE: usize = 16;
const MAX_ACCOUNT_HISTORY_RAW_BYTES: usize = 16 * 1024 * 1024;
const MAX_ACCOUNT_HISTORY_TRANSACTION_BYTES: usize = 4_000_000;

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum BitcoinProviderError {
    #[error("Bitcoin evidence provider is unavailable: {0}")]
    Unavailable(String),
    #[error("Bitcoin evidence provider returned malformed data: {0}")]
    Malformed(String),
    #[error("Bitcoin evidence provider has no evidence for this request: {0}")]
    NoData(String),
    #[error("Bitcoin evidence provider does not have the requested header range: {0}")]
    OutOfRange(String),
    #[error("Bitcoin evidence provider has no configured endpoints")]
    NoEndpoints,
}

#[derive(Clone, Debug)]
pub struct ProviderHeaderBatch {
    pub headers: Vec<[u8; 80]>,
    pub source_endpoint: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ProviderHealthSnapshot {
    pub endpoint: Option<String>,
    pub discovered: bool,
    pub height_latency_ms: Option<f64>,
    pub header_latency_ms: Option<f64>,
    pub evidence_latency_ms: Option<f64>,
    pub account_history_latency_ms: Option<f64>,
    pub consecutive_failures: u32,
    pub cooldown_remaining_seconds: Option<u64>,
}

/// One transaction reported by an Electrum history query for an account burn script.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BitcoinAccountHistoryEntry {
    pub txid: Txid,
    /// Electrum reports zero for mempool transactions and positive heights for
    /// confirmed transactions. Negative heights are retained as unconfirmed.
    pub height: i32,
    /// Raw transactions are fetched in a bounded batch. Missing bytes leave the
    /// txid visible but make the account scan incomplete.
    pub raw_transaction: Option<Vec<u8>>,
}

/// Provider account-history results. Each supported burn script has its own
/// completeness bit because some Electrum servers do not index OP_RETURN.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BitcoinAccountHistory {
    pub transactions: Vec<BitcoinAccountHistoryEntry>,
    pub p2wsh_history_complete: bool,
    pub op_return_history_complete: bool,
    pub raw_transactions_complete: bool,
    pub truncated: bool,
}

impl BitcoinAccountHistory {
    pub fn is_complete(&self) -> bool {
        self.p2wsh_history_complete
            && self.op_return_history_complete
            && self.raw_transactions_complete
            && !self.truncated
    }
}

/// Supplies candidate Bitcoin evidence. Returned data is never trusted directly.
#[async_trait]
pub trait BitcoinEvidenceProvider: Send + Sync {
    /// Return the provider's advertised best height. This is only a download
    /// bound; it is not evidence that any header or chain is valid.
    async fn best_height(&self, _network: BitcoinNetwork) -> Result<u32, BitcoinProviderError> {
        Err(BitcoinProviderError::Unavailable(
            "provider does not expose a best height".to_owned(),
        ))
    }

    async fn fetch_evidence(
        &self,
        network: BitcoinNetwork,
        txid: Txid,
        account_public_key: [u8; 32],
    ) -> Result<BitcoinEvidence, BitcoinProviderError>;

    /// Find Bitcoin transactions paying to either supported burn script for an
    /// account. Providers without address-history support return an error.
    async fn fetch_account_history(
        &self,
        _network: BitcoinNetwork,
        _account_public_key: [u8; 32],
    ) -> Result<BitcoinAccountHistory, BitcoinProviderError> {
        Err(BitcoinProviderError::NoData(
            "provider does not support account history".to_owned(),
        ))
    }

    /// Return advertised SSL Electrum endpoints for bounded peer discovery.
    async fn discover_peers(
        &self,
        _network: BitcoinNetwork,
    ) -> Result<Vec<String>, BitcoinProviderError> {
        Ok(Vec::new())
    }

    async fn fetch_header(
        &self,
        network: BitcoinNetwork,
        height: u32,
    ) -> Result<[u8; 80], BitcoinProviderError> {
        let mut headers = self.fetch_headers(network, height, 1).await?;
        if headers.len() != 1 {
            return Err(BitcoinProviderError::Malformed(
                "provider returned the wrong number of Bitcoin headers".to_owned(),
            ));
        }
        Ok(headers.remove(0))
    }

    async fn fetch_headers(
        &self,
        network: BitcoinNetwork,
        start_height: u32,
        count: u32,
    ) -> Result<Vec<[u8; 80]>, BitcoinProviderError>;

    async fn fetch_headers_with_source(
        &self,
        network: BitcoinNetwork,
        start_height: u32,
        count: u32,
    ) -> Result<ProviderHeaderBatch, BitcoinProviderError> {
        Ok(ProviderHeaderBatch {
            headers: self.fetch_headers(network, start_height, count).await?,
            source_endpoint: None,
        })
    }
}

/// Direct connection to an Electrum-compatible Bitcoin SPV server.
///
/// The server is used only to retrieve candidate transactions, Merkle proofs,
/// and headers. Its chain and maturity opinions are not used as verification.
#[derive(Clone)]
pub struct ElectrumProvider {
    endpoint: String,
    discovered_host: Option<(String, u16)>,
    client: Arc<Mutex<Option<(Arc<ElectrumClient>, BlockHash)>>>,
}

enum ElectrumClient {
    Standard(Client),
    Pinned(RawClient<ElectrumSslStream>),
}

impl ElectrumClient {
    fn server_features(&self) -> Result<electrum_client::ServerFeaturesRes, ElectrumError> {
        match self {
            Self::Standard(client) => client.server_features(),
            Self::Pinned(client) => client.server_features(),
        }
    }

    fn raw_call(
        &self,
        method: &str,
        params: impl IntoIterator<Item = Param>,
    ) -> Result<serde_json::Value, ElectrumError> {
        match self {
            Self::Standard(client) => client.raw_call(method, params),
            Self::Pinned(client) => client.raw_call(method, params),
        }
    }

    fn batch_call(&self, batch: &Batch) -> Result<Vec<serde_json::Value>, ElectrumError> {
        match self {
            Self::Standard(client) => client.batch_call(batch),
            Self::Pinned(client) => client.batch_call(batch),
        }
    }

    fn block_headers_subscribe(
        &self,
    ) -> Result<electrum_client::HeaderNotification, ElectrumError> {
        match self {
            Self::Standard(client) => client.block_headers_subscribe(),
            Self::Pinned(client) => client.block_headers_subscribe(),
        }
    }

    fn script_get_history(
        &self,
        script: &ScriptBuf,
    ) -> Result<Vec<electrum_client::GetHistoryRes>, ElectrumError> {
        match self {
            Self::Standard(client) => client.script_get_history(script),
            Self::Pinned(client) => client.script_get_history(script),
        }
    }

    fn transaction_get_merkle(
        &self,
        txid: &Txid,
        height: usize,
    ) -> Result<GetMerkleRes, ElectrumError> {
        match self {
            Self::Standard(client) => client.transaction_get_merkle(txid, height),
            Self::Pinned(client) => client.transaction_get_merkle(txid, height),
        }
    }

    fn block_header(&self, height: usize) -> Result<bitcoin::block::Header, ElectrumError> {
        match self {
            Self::Standard(client) => client.block_header(height),
            Self::Pinned(client) => client.block_header(height),
        }
    }

    fn block_headers(
        &self,
        start: usize,
        count: usize,
    ) -> Result<electrum_client::GetHeadersRes, ElectrumError> {
        match self {
            Self::Standard(client) => client.block_headers(start, count),
            Self::Pinned(client) => client.block_headers(start, count),
        }
    }
}

#[derive(Clone)]
struct ResolvedElectrumEndpoint {
    hostname: String,
    addresses: Vec<SocketAddr>,
}

impl ToSocketAddrs for ResolvedElectrumEndpoint {
    type Iter = std::vec::IntoIter<SocketAddr>;

    fn to_socket_addrs(&self) -> std::io::Result<Self::Iter> {
        Ok(self.addresses.clone().into_iter())
    }
}

impl ToSocketAddrsDomain for ResolvedElectrumEndpoint {
    fn domain(&self) -> Option<&str> {
        Some(&self.hostname)
    }
}

impl std::fmt::Debug for ElectrumProvider {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ElectrumProvider")
            .field("endpoint", &self.endpoint)
            .field(
                "connected",
                &self.client.lock().is_ok_and(|client| client.is_some()),
            )
            .finish()
    }
}

impl ElectrumProvider {
    pub fn new(endpoint: impl Into<String>) -> Result<Self, BitcoinProviderError> {
        let endpoint = normalize_configured_electrum_endpoint(endpoint.into());
        if !(endpoint.starts_with("ssl://") || endpoint.starts_with("tcp://"))
            || endpoint.len() > 512
        {
            return Err(BitcoinProviderError::Malformed(
                "Electrum endpoint must use ssl:// or tcp:// and be at most 512 bytes"
                    .to_owned(),
            ));
        }
        Ok(Self {
            endpoint,
            discovered_host: None,
            client: Arc::new(Mutex::new(None)),
        })
    }

    fn new_discovered(endpoint: String) -> Result<Self, BitcoinProviderError> {
        let address = endpoint.strip_prefix("ssl://").ok_or_else(|| {
            BitcoinProviderError::Malformed("discovered Electrum peers must use TLS".to_owned())
        })?;
        let (hostname, port) = address.rsplit_once(':').ok_or_else(|| {
            BitcoinProviderError::Malformed("discovered Electrum endpoint has no port".to_owned())
        })?;
        let port = port
            .parse::<u16>()
            .ok()
            .filter(|port| *port != 0)
            .ok_or_else(|| {
                BitcoinProviderError::Malformed(
                    "discovered Electrum endpoint has an invalid port".to_owned(),
                )
            })?;
        if hostname.is_empty() || hostname.chars().any(|c| matches!(c, '/' | '@' | ':')) {
            return Err(BitcoinProviderError::Malformed(
                "discovered Electrum endpoint has an invalid hostname".to_owned(),
            ));
        }
        let hostname = hostname.to_owned();
        Ok(Self {
            endpoint,
            discovered_host: Some((hostname, port)),
            client: Arc::new(Mutex::new(None)),
        })
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    async fn with_client<T, F>(
        &self,
        network: BitcoinNetwork,
        operation: F,
    ) -> Result<T, BitcoinProviderError>
    where
        T: Send + 'static,
        F: FnOnce(Arc<ElectrumClient>) -> Result<T, BitcoinProviderError> + Send + 'static,
    {
        let endpoint = self.endpoint.clone();
        let discovered_host = self.discovered_host.clone();
        let shared_client = self.client.clone();
        tokio::task::spawn_blocking(move || {
            let mut cached = shared_client
                .lock()
                .map_err(|error| BitcoinProviderError::Unavailable(error.to_string()))?;
            if cached.is_none() {
                let client = if let Some((hostname, port)) = discovered_host {
                    let target = resolve_public_electrum_endpoint(&hostname, port)?;
                    Arc::new(ElectrumClient::Pinned(
                        RawClient::<ElectrumSslStream>::new_ssl(
                            target,
                            true,
                            Some(ELECTRUM_REQUEST_TIMEOUT),
                            None,
                        )
                        .map_err(|error| BitcoinProviderError::Unavailable(error.to_string()))?,
                    ))
                } else {
                    Arc::new(ElectrumClient::Standard(
                        Client::from_config(
                            &endpoint,
                            ConfigBuilder::new()
                                .timeout(Some(ELECTRUM_REQUEST_TIMEOUT))
                                .retry(0)
                                .build(),
                        )
                        .map_err(|error| BitcoinProviderError::Unavailable(error.to_string()))?,
                    ))
                };
                let features = client
                    .server_features()
                    .map_err(|error| BitcoinProviderError::Unavailable(error.to_string()))?;
                // Electrum sends hashes in display byte order; Bitcoin's hash
                // newtypes store their consensus/internal byte order.
                let mut genesis_bytes = features.genesis_hash;
                genesis_bytes.reverse();
                *cached = Some((client, BlockHash::from_byte_array(genesis_bytes)));
            }
            let (client, claimed_genesis) = cached.as_ref().unwrap();
            if *claimed_genesis != genesis_hash(network) {
                return Err(BitcoinProviderError::Malformed(format!(
                    "Electrum endpoint reports Bitcoin genesis {claimed_genesis}, expected {}",
                    genesis_hash(network)
                )));
            }
            let client = client.clone();
            drop(cached);
            let result = operation(client.clone());
            if matches!(&result, Err(BitcoinProviderError::Unavailable(_)))
                && let Ok(mut cached) = shared_client.lock()
                && cached
                    .as_ref()
                    .is_some_and(|(current, _)| Arc::ptr_eq(current, &client))
            {
                *cached = None;
            }
            result
        })
        .await
        .map_err(|error| BitcoinProviderError::Unavailable(error.to_string()))?
    }
}

fn normalize_configured_electrum_endpoint(endpoint: String) -> String {
    let Some((scheme, address)) = endpoint.split_once("://") else {
        return endpoint;
    };
    let Some((host, port)) = address.rsplit_once(':') else {
        return endpoint;
    };
    if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("{scheme}://[{host}]:{port}")
    } else if let Some(host) = host.strip_suffix('.') {
        format!("{scheme}://{host}:{port}")
    } else {
        endpoint
    }
}

fn electrum_error_is_transport(error: &ElectrumError) -> bool {
    match error {
        ElectrumError::Protocol(_) | ElectrumError::InvalidResponse(_) => false,
        ElectrumError::AllAttemptsErrored(errors) => {
            errors.is_empty() || errors.iter().any(electrum_error_is_transport)
        }
        ElectrumError::JSON(_)
        | ElectrumError::Hex(_)
        | ElectrumError::Bitcoin(_)
        | ElectrumError::Message(_)
        | ElectrumError::InvalidDNSNameError(_)
        | ElectrumError::MissingDomain => false,
        ElectrumError::IOError(_)
        | ElectrumError::SharedIOError(_)
        | ElectrumError::CouldntLockReader
        | ElectrumError::Mpsc
        | ElectrumError::NotSubscribed(_)
        | ElectrumError::AlreadySubscribed(_) => true,
        ElectrumError::CouldNotCreateConnection(_) => true,
    }
}

fn evidence_request_error(error: ElectrumError) -> BitcoinProviderError {
    if electrum_error_is_transport(&error) {
        BitcoinProviderError::Unavailable(error.to_string())
    } else {
        BitcoinProviderError::NoData(error.to_string())
    }
}

fn missing_evidence_error(
    txid: Txid,
    successful_history_lookups: usize,
    transport_error: Option<String>,
) -> BitcoinProviderError {
    if successful_history_lookups == 0 {
        if let Some(error) = transport_error {
            return BitcoinProviderError::Unavailable(error);
        }
    }
    BitcoinProviderError::NoData(format!(
        "Electrum did not report transaction {txid} as confirmed"
    ))
}

fn resolve_public_electrum_endpoint(
    hostname: &str,
    port: u16,
) -> Result<ResolvedElectrumEndpoint, BitcoinProviderError> {
    let addresses = (hostname, port)
        .to_socket_addrs()
        .map_err(|error| BitcoinProviderError::Unavailable(error.to_string()))?
        .collect::<Vec<_>>();
    if addresses.is_empty() || addresses.iter().any(|address| !is_public_ip(address.ip())) {
        return Err(BitcoinProviderError::Malformed(format!(
            "discovered Electrum hostname {hostname} resolves to a non-public address"
        )));
    }
    Ok(ResolvedElectrumEndpoint {
        hostname: hostname.to_owned(),
        addresses,
    })
}

fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let octets = ip.octets();
            !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_unspecified()
                && !ip.is_multicast()
                && !ip.is_broadcast()
                && !matches!(octets[0], 0 | 10 | 127 | 224..=255)
                && !(octets[0] == 100 && (64..=127).contains(&octets[1]))
                && !(octets[0] == 169 && octets[1] == 254)
                && !(octets[0] == 192 && octets[1] == 0)
                && !(octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
                && !(octets[0] == 192 && octets[1] == 88 && octets[2] == 99)
                && !(octets[0] == 198 && (octets[1] == 18 || octets[1] == 19))
                && !(octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
                && !(octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
        }
        IpAddr::V6(ip) => {
            let segments = ip.segments();
            !ip.is_loopback()
                && !ip.is_unspecified()
                && !ip.is_multicast()
                && !ip.is_unicast_link_local()
                && !(segments[0] & 0xfe00 == 0xfc00)
                && !(segments[0] & 0xe000 != 0x2000)
                && !(segments[0] == 0x2001 && segments[1] < 0x0200)
                && !(segments[0] == 0x2001 && segments[1] == 0x0db8)
                && segments[0] != 0x2002
                && !ip
                    .to_ipv4_mapped()
                    .is_some_and(|mapped| !is_public_ip(IpAddr::V4(mapped)))
        }
    }
}

#[async_trait]
impl BitcoinEvidenceProvider for ElectrumProvider {
    async fn best_height(&self, network: BitcoinNetwork) -> Result<u32, BitcoinProviderError> {
        self.with_client(network, |client| {
            let notification = client
                .block_headers_subscribe()
                .map_err(|error| BitcoinProviderError::Unavailable(error.to_string()))?;
            u32::try_from(notification.height)
                .map_err(|_| BitcoinProviderError::Malformed("best height exceeds u32".to_owned()))
        })
        .await
    }

    async fn fetch_account_history(
        &self,
        network: BitcoinNetwork,
        account_public_key: [u8; 32],
    ) -> Result<BitcoinAccountHistory, BitcoinProviderError> {
        self.with_client(network, move |client| {
            let p2wsh_script = burn_script(0x00, &account_public_key);
            let op_return_script = burn_script(0x6a, &account_public_key);
            let mut history = BitcoinAccountHistory::default();
            let mut transactions = BTreeMap::<Txid, i32>::new();

            for (script, complete) in [
                (&p2wsh_script, &mut history.p2wsh_history_complete),
                (&op_return_script, &mut history.op_return_history_complete),
            ] {
                match client.script_get_history(script) {
                    Ok(entries) => {
                        *complete = true;
                        for entry in entries {
                            if !transactions.contains_key(&entry.tx_hash)
                                && transactions.len() >= MAX_ACCOUNT_HISTORY_TRANSACTIONS
                            {
                                history.truncated = true;
                                continue;
                            }
                            transactions
                                .entry(entry.tx_hash)
                                .and_modify(|height| *height = (*height).max(entry.height))
                                .or_insert(entry.height);
                        }
                    }
                    Err(error) => tracing::debug!(
                        %error,
                        network = network.name(),
                        "Electrum account burn-script history lookup failed"
                    ),
                }
            }

            if !history.p2wsh_history_complete && !history.op_return_history_complete {
                return Err(BitcoinProviderError::Unavailable(
                    "Electrum could not query either supported burn script".to_owned(),
                ));
            }

            let ordered: Vec<_> = transactions.into_iter().collect();
            if ordered.is_empty() {
                history.raw_transactions_complete = true;
                return Ok(history);
            }

            history.raw_transactions_complete = true;
            let mut total_raw_bytes = 0usize;
            let mut stop_fetching = false;
            for batch_entries in ordered.chunks(MAX_ACCOUNT_HISTORY_BATCH_SIZE) {
                if stop_fetching {
                    history.raw_transactions_complete = false;
                    history.transactions.extend(
                        batch_entries.iter().map(|(txid, height)| {
                            BitcoinAccountHistoryEntry {
                                txid: *txid,
                                height: *height,
                                raw_transaction: None,
                            }
                        }),
                    );
                    continue;
                }
                let mut batch = Batch::default();
                for (txid, _) in batch_entries {
                    batch.raw(
                        "blockchain.transaction.get".to_owned(),
                        vec![Param::String(txid.to_string()), Param::Bool(false)],
                    );
                }
                let responses = match client.batch_call(&batch) {
                    Ok(mut responses) => {
                        if responses.len() != batch_entries.len() {
                            history.raw_transactions_complete = false;
                            tracing::debug!(
                                expected = batch_entries.len(),
                                received = responses.len(),
                                "Electrum returned the wrong number of transaction results for account history"
                            );
                        }
                        responses.truncate(batch_entries.len());
                        let mut padded = vec![None; batch_entries.len()];
                        for (slot, response) in padded.iter_mut().zip(responses) {
                            *slot = Some(response);
                        }
                        padded
                    }
                    Err(error) => {
                        history.raw_transactions_complete = false;
                        tracing::debug!(%error, "Electrum account history transaction batch failed");
                        vec![None; batch_entries.len()]
                    }
                };

                if responses.iter().all(Option::is_none) {
                    stop_fetching = true;
                }
                for (index, (txid, height)) in batch_entries.iter().enumerate() {
                    let mut raw_transaction = if !stop_fetching {
                        responses
                            .get(index)
                            .and_then(Option::as_ref)
                            .and_then(serde_json::Value::as_str)
                            .and_then(|hex| {
                                if hex.len() > MAX_ACCOUNT_HISTORY_TRANSACTION_BYTES * 2 {
                                    None
                                } else {
                                    Vec::<u8>::from_hex(hex).ok()
                                }
                            })
                    } else {
                        None
                    };
                    if let Some(raw) = &raw_transaction {
                        if raw.len() > MAX_ACCOUNT_HISTORY_TRANSACTION_BYTES
                            || total_raw_bytes.saturating_add(raw.len())
                                > MAX_ACCOUNT_HISTORY_RAW_BYTES
                        {
                            raw_transaction = None;
                            history.raw_transactions_complete = false;
                            history.truncated = true;
                            stop_fetching = true;
                        } else {
                            total_raw_bytes += raw.len();
                        }
                    }
                    if raw_transaction.is_none() {
                        history.raw_transactions_complete = false;
                    }
                    history.transactions.push(BitcoinAccountHistoryEntry {
                        txid: *txid,
                        height: *height,
                        raw_transaction,
                    });
                }
            }
            history.transactions.sort_by(|a, b| {
                let order_height = |height: i32| {
                    if height <= 0 {
                        u32::MAX
                    } else {
                        height as u32
                    }
                };
                order_height(b.height)
                    .cmp(&order_height(a.height))
                    .then_with(|| a.txid.cmp(&b.txid))
            });
            Ok(history)
        })
        .await
    }

    async fn fetch_evidence(
        &self,
        network: BitcoinNetwork,
        txid: Txid,
        account_public_key: [u8; 32],
    ) -> Result<BitcoinEvidence, BitcoinProviderError> {
        self.with_client(network, move |client| {
            // Fastcoin links identify Bitcoin transactions directly. Ask the
            // provider for the transaction's inclusion height first; the
            // account-script history is only a fallback for Electrum servers
            // that do not implement verbose transaction.get.
            let verbose = client.raw_call(
                "blockchain.transaction.get",
                [Param::String(txid.to_string()), Param::Bool(true)],
            );
            let mut lookup_transport_error = None;
            let mut inclusion_height = verbose.as_ref().ok().and_then(|response| {
                response
                    .get("height")
                    .and_then(|value| value.as_u64())
                    .filter(|height| *height > 0)
                    .and_then(|height| usize::try_from(height).ok())
                    .or_else(|| {
                        let confirmations: usize =
                            response.get("confirmations")?.as_u64()?.try_into().ok()?;
                        if confirmations == 0 {
                            return None;
                        }
                        match client.block_headers_subscribe() {
                            Ok(tip) => tip
                                .height
                                .checked_add(1)?
                                .checked_sub(confirmations)
                                .filter(|height| *height > 0),
                            Err(error) => {
                                if electrum_error_is_transport(&error) {
                                    lookup_transport_error = Some(error.to_string());
                                }
                                None
                            }
                        }
                    })
            });
            if let Err(error) = &verbose {
                if electrum_error_is_transport(error) {
                    lookup_transport_error = Some(error.to_string());
                }
            }
            let mut successful_history_lookups = 0;
            if inclusion_height.is_none() {
                let p2wsh_script = burn_script(0x00, &account_public_key);
                let op_return_script = burn_script(0x6a, &account_public_key);
                for script in [&p2wsh_script, &op_return_script] {
                    match client.script_get_history(script) {
                        Ok(history) => {
                            successful_history_lookups += 1;
                            inclusion_height = history
                                .into_iter()
                                .find(|item| item.tx_hash == txid && item.height > 0)
                                .and_then(|item| usize::try_from(item.height).ok());
                            if inclusion_height.is_some() {
                                break;
                            }
                        }
                        Err(error) if electrum_error_is_transport(&error) => {
                            lookup_transport_error = Some(error.to_string());
                        }
                        Err(_) => {}
                    }
                }
            }
            let inclusion_height = inclusion_height.ok_or_else(|| {
                missing_evidence_error(txid, successful_history_lookups, lookup_transport_error)
            })?;
            let verbose_transaction = verbose
                .as_ref()
                .ok()
                .and_then(|result| result.get("hex").and_then(|value| value.as_str()))
                .map(Vec::<u8>::from_hex)
                .transpose()
                .map_err(|error| {
                    BitcoinProviderError::Malformed(format!(
                        "Electrum returned invalid transaction hex: {error}"
                    ))
                })?;
            let (raw_transaction, merkle) = if let Some(raw_transaction) = verbose_transaction {
                let merkle = client
                    .transaction_get_merkle(&txid, inclusion_height)
                    .map_err(evidence_request_error)?;
                (raw_transaction, merkle)
            } else {
                // The raw transaction and its Merkle proof are independent once
                // the inclusion height is known. Pipeline them on one persistent
                // Electrum connection to avoid an extra network round trip.
                let mut batch = Batch::default();
                batch.raw(
                    "blockchain.transaction.get".to_owned(),
                    vec![Param::String(txid.to_string()), Param::Bool(false)],
                );
                batch.transaction_get_merkle(&(txid, inclusion_height));
                let mut responses = client.batch_call(&batch).map_err(evidence_request_error)?;
                if responses.len() != 2 {
                    return Err(BitcoinProviderError::Malformed(format!(
                        "Electrum returned {} results for a two-request evidence batch",
                        responses.len()
                    )));
                }
                let raw_transaction_hex = responses
                    .remove(0)
                    .as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| {
                        BitcoinProviderError::Malformed(
                            "Electrum returned a non-string raw transaction".to_owned(),
                        )
                    })?;
                let raw_transaction =
                    Vec::<u8>::from_hex(&raw_transaction_hex).map_err(|error| {
                        BitcoinProviderError::Malformed(format!(
                            "Electrum returned invalid raw transaction hex: {error}"
                        ))
                    })?;
                let merkle = serde_json::from_value::<GetMerkleRes>(responses.remove(0)).map_err(
                    |error| {
                        BitcoinProviderError::Malformed(format!(
                            "Electrum returned a malformed Merkle proof: {error}"
                        ))
                    },
                )?;
                (raw_transaction, merkle)
            };
            let block_height = u32::try_from(merkle.block_height).map_err(|_| {
                BitcoinProviderError::Malformed("block height exceeds u32".to_owned())
            })?;
            let position = u32::try_from(merkle.pos).map_err(|_| {
                BitcoinProviderError::Malformed("transaction position exceeds u32".to_owned())
            })?;
            if merkle.block_height != inclusion_height {
                return Err(BitcoinProviderError::Malformed(
                    "Electrum Merkle proof height differs from account history".to_owned(),
                ));
            }
            let header = client
                .block_header(merkle.block_height)
                .map_err(|error| BitcoinProviderError::Unavailable(error.to_string()))?;

            Ok(BitcoinEvidence {
                network,
                transaction: BitcoinTransaction {
                    claimed_txid: txid,
                    raw_transaction,
                },
                merkle_proof: MerkleProof {
                    block_height,
                    block_hash: header.block_hash(),
                    position,
                    branch: merkle
                        .merkle
                        .into_iter()
                        .map(|hash| {
                            let mut internal_order = hash;
                            internal_order.reverse();
                            internal_order
                        })
                        .collect(),
                },
            })
        })
        .await
    }

    async fn discover_peers(
        &self,
        network: BitcoinNetwork,
    ) -> Result<Vec<String>, BitcoinProviderError> {
        self.with_client(network, |client| {
            let response = client
                .raw_call("server.peers.subscribe", [])
                .map_err(|error| BitcoinProviderError::Unavailable(error.to_string()))?;
            parse_discovered_peers(response)
        })
        .await
    }

    async fn fetch_header(
        &self,
        network: BitcoinNetwork,
        height: u32,
    ) -> Result<[u8; 80], BitcoinProviderError> {
        let mut headers = self.fetch_headers(network, height, 1).await?;
        if headers.len() != 1 {
            return Err(BitcoinProviderError::Malformed(
                "Electrum server returned the wrong number of Bitcoin headers".to_owned(),
            ));
        }
        Ok(headers.remove(0))
    }

    async fn fetch_headers(
        &self,
        network: BitcoinNetwork,
        start_height: u32,
        count: u32,
    ) -> Result<Vec<[u8; 80]>, BitcoinProviderError> {
        if count == 0 || count > 2_000 {
            return Err(BitcoinProviderError::Malformed(
                "Electrum header batch count must be in [1..2000]".to_owned(),
            ));
        }
        let end_height = start_height.checked_add(count - 1).ok_or_else(|| {
            BitcoinProviderError::Malformed("header batch height overflow".to_owned())
        })?;
        self.with_client(network, move |client| {
            let response = client
                .block_headers(start_height as usize, count as usize)
                .map_err(|error| BitcoinProviderError::Unavailable(error.to_string()))?;
            if response.count != response.headers.len() || response.count > count as usize {
                return Err(BitcoinProviderError::Malformed(format!(
                    "Electrum server returned {} headers for requested range {start_height}..={end_height}",
                    response.headers.len()
                )));
            }
            if response.count < count as usize {
                return Err(BitcoinProviderError::OutOfRange(format!(
                    "Electrum server is behind the requested header range {start_height}..={end_height}"
                )));
            }
            response
                .headers
                .into_iter()
                .map(|header| {
                    let raw = serialize(&header);
                    raw.try_into().map_err(|_| {
                        BitcoinProviderError::Malformed(
                            "Bitcoin header is not 80 bytes".to_owned(),
                        )
                    })
                })
                .collect()
        })
        .await
    }
}

fn parse_discovered_peers(
    response: serde_json::Value,
) -> Result<Vec<String>, BitcoinProviderError> {
    let peers = response.as_array().ok_or_else(|| {
        BitcoinProviderError::Malformed("Electrum peer list is not an array".to_owned())
    })?;
    let mut endpoints = Vec::new();
    for peer in peers.iter().take(MAX_DISCOVERED_PROVIDERS * 4) {
        let Some(fields) = peer.as_array() else {
            continue;
        };
        if fields.len() != 3 {
            continue;
        }
        let Some(host) = fields[1].as_str() else {
            continue;
        };
        let Some(features) = fields[2].as_array() else {
            continue;
        };
        // Use TLS only; require an explicit port because Testnet4's default is ambiguous.
        let port = features.iter().filter_map(|v| v.as_str()).find_map(|v| {
            v.strip_prefix('s')?
                .parse::<u16>()
                .ok()
                .filter(|port| *port != 0)
        });
        let Some(port) = port else {
            continue;
        };
        if host.is_empty() || host.len() > 253 || host.chars().any(|c| matches!(c, '/' | '@' | ':'))
        {
            continue;
        }
        if host.parse::<std::net::IpAddr>().is_ok() {
            continue;
        }
        let endpoint = format!("ssl://{host}:{port}");
        if !endpoints.contains(&endpoint) {
            endpoints.push(endpoint);
            if endpoints.len() == MAX_DISCOVERED_PROVIDERS {
                break;
            }
        }
    }
    Ok(endpoints)
}

fn evict_stale_discovered_providers(records: &mut Vec<Arc<ProviderRecord>>) {
    records.retain(|record| {
        record.configured || {
            let health = record.health.lock().unwrap();
            health.quarantined() || (health.failures < 3 && health.quarantined_until.is_none())
        }
    });
}

fn select_new_discovery_candidates(
    candidates: Vec<String>,
    existing: &[Arc<ProviderRecord>],
    excluded: &[String],
    cursor: &AtomicUsize,
) -> Vec<String> {
    let capacity = MAX_DISCOVERED_PROVIDERS
        .saturating_sub(existing.iter().filter(|record| !record.configured).count());
    let mut new_candidates = Vec::new();
    for candidate in candidates {
        if existing
            .iter()
            .any(|record| record.endpoint.as_deref() == Some(candidate.as_str()))
            || excluded.iter().any(|endpoint| endpoint == &candidate)
            || new_candidates.contains(&candidate)
        {
            continue;
        }
        new_candidates.push(candidate);
    }
    if !new_candidates.is_empty() && capacity > 0 {
        let start = cursor.fetch_add(capacity, Ordering::Relaxed) % new_candidates.len();
        new_candidates.rotate_left(start);
    }
    new_candidates.into_iter().take(capacity).collect()
}

#[derive(Clone)]
pub struct FailoverBitcoinProvider {
    pool: Arc<ProviderPool>,
}

struct ProviderPool {
    providers: RwLock<Vec<Arc<ProviderRecord>>>,
    cursor: AtomicUsize,
    header_lane: AtomicUsize,
    discovery_cursor: AtomicUsize,
    use_discovered_for_evidence: bool,
}
struct ProviderRecord {
    endpoint: Option<String>,
    configured: bool,
    // Header lanes use independent persistent sockets; health is shared by endpoint.
    providers: Vec<Arc<dyn BitcoinEvidenceProvider>>,
    health: Mutex<ProviderHealth>,
}
#[derive(Clone, Copy, Debug)]
enum ProviderOperation {
    Height,
    HeaderProbe,
    HeaderBatch,
    Evidence,
    AccountHistory,
}
#[derive(Default)]
struct ProviderHealth {
    height_latency_ms: Option<f64>,
    header_latency_ms: Option<f64>,
    evidence_latency_ms: Option<f64>,
    account_history_latency_ms: Option<f64>,
    failures: u32,
    cooldown_until: Option<Instant>,
    quarantined_until: Option<Instant>,
}

impl ProviderHealth {
    fn record(
        &mut self,
        operation: ProviderOperation,
        result: &Result<(), BitcoinProviderError>,
        elapsed: Duration,
    ) {
        match result {
            Ok(()) | Err(BitcoinProviderError::NoData(_) | BitcoinProviderError::OutOfRange(_)) => {
                let latency = match operation {
                    ProviderOperation::Height => Some(&mut self.height_latency_ms),
                    ProviderOperation::HeaderProbe => None,
                    ProviderOperation::HeaderBatch => Some(&mut self.header_latency_ms),
                    ProviderOperation::Evidence => Some(&mut self.evidence_latency_ms),
                    ProviderOperation::AccountHistory => Some(&mut self.account_history_latency_ms),
                };
                if let Some(latency) = latency {
                    let sample = elapsed.as_secs_f64() * 1000.0;
                    *latency = Some(latency.map_or(sample, |old| old * 0.8 + sample * 0.2));
                }
                self.failures = 0;
                self.cooldown_until = None;
            }
            Err(BitcoinProviderError::Unavailable(_)) => {
                self.failures = self.failures.saturating_add(1);
                let seconds = 1u64 << self.failures.saturating_sub(1).min(8);
                self.cooldown_until =
                    Some(Instant::now() + Duration::from_secs(seconds).min(PROVIDER_COOLDOWN_MAX));
            }
            Err(BitcoinProviderError::Malformed(_)) => {
                self.failures = self.failures.saturating_add(1);
                self.quarantined_until = Some(Instant::now() + PROVIDER_BAD_DATA_COOLDOWN);
            }
            Err(BitcoinProviderError::NoEndpoints) => {}
        }
    }
    fn cooling(&self) -> bool {
        self.quarantined() || self.cooldown_until.is_some_and(|t| t > Instant::now())
    }

    fn quarantined(&self) -> bool {
        self.quarantined_until.is_some_and(|t| t > Instant::now())
    }

    fn latency(&self, operation: ProviderOperation) -> Option<f64> {
        match operation {
            ProviderOperation::Height => self.height_latency_ms,
            ProviderOperation::HeaderProbe => None,
            ProviderOperation::HeaderBatch => self.header_latency_ms,
            ProviderOperation::Evidence => self.evidence_latency_ms,
            ProviderOperation::AccountHistory => self.account_history_latency_ms,
        }
    }
}

impl FailoverBitcoinProvider {
    pub fn new(providers: Vec<Arc<dyn BitcoinEvidenceProvider>>) -> Self {
        let records = providers
            .into_iter()
            .enumerate()
            .map(|(index, provider)| {
                Arc::new(ProviderRecord {
                    endpoint: Some(format!("provider-{index}")),
                    configured: true,
                    providers: vec![provider],
                    health: Mutex::new(ProviderHealth::default()),
                })
            })
            .collect();
        Self::from_records(records, false)
    }

    pub fn from_electrum_endpoints(
        endpoints: &[String],
        use_discovered_for_evidence: bool,
    ) -> Result<Self, BitcoinProviderError> {
        let records = endpoints
            .iter()
            .map(|endpoint| {
                let providers = (0..HEADER_CONNECTION_LANES)
                    .map(|_| {
                        let provider = ElectrumProvider::new(endpoint.clone())?;
                        Ok(Arc::new(provider) as Arc<dyn BitcoinEvidenceProvider>)
                    })
                    .collect::<Result<Vec<_>, BitcoinProviderError>>()?;
                Ok(Arc::new(ProviderRecord {
                    endpoint: Some(endpoint.clone()),
                    configured: true,
                    providers,
                    health: Mutex::new(ProviderHealth::default()),
                }))
            })
            .collect::<Result<Vec<_>, BitcoinProviderError>>()?;
        Ok(Self::from_records(records, use_discovered_for_evidence))
    }

    fn from_records(records: Vec<Arc<ProviderRecord>>, use_discovered_for_evidence: bool) -> Self {
        Self {
            pool: Arc::new(ProviderPool {
                providers: RwLock::new(records),
                cursor: AtomicUsize::new(0),
                header_lane: AtomicUsize::new(0),
                discovery_cursor: AtomicUsize::new(0),
                use_discovered_for_evidence,
            }),
        }
    }

    fn ordered(
        &self,
        include_discovered: bool,
        operation: ProviderOperation,
    ) -> Vec<Arc<ProviderRecord>> {
        let Ok(records) = self.pool.providers.read() else {
            return Vec::new();
        };
        let mut ranked: Vec<_> = records
            .iter()
            .filter(|p| include_discovered || p.configured)
            .map(|record| {
                let health = record.health.lock().unwrap();
                (health.cooling(), health.latency(operation), record.clone())
            })
            .collect();
        ranked.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.unwrap_or(0.0).total_cmp(&b.1.unwrap_or(0.0)))
        });
        let mut records: Vec<_> = ranked.into_iter().map(|(_, _, record)| record).collect();
        let ready: Vec<_> = records
            .iter()
            .filter(|record| !record.health.lock().unwrap().cooling())
            .cloned()
            .collect();
        if ready.is_empty() {
            return Vec::new();
        }
        records = ready;
        if !records.is_empty() {
            let fastest = records[0].health.lock().unwrap().latency(operation);
            let preferred_count = fastest.map_or(records.len(), |fastest| {
                let cutoff = (fastest * 1.5).max(fastest + 250.0);
                records
                    .iter()
                    .take_while(|record| {
                        record
                            .health
                            .lock()
                            .unwrap()
                            .latency(operation)
                            .is_none_or(|latency| latency <= cutoff)
                    })
                    .count()
                    .max(1)
            });
            let rotate = self.pool.cursor.fetch_add(1, Ordering::Relaxed) % preferred_count;
            records[..preferred_count].rotate_left(rotate);
        }
        records
    }

    fn configured_header_providers_ready(&self) -> bool {
        // Give configured peers one real header sample before selecting new peers.
        self.pool
            .providers
            .read()
            .map(|records| {
                records
                    .iter()
                    .filter(|record| record.configured)
                    .all(|record| {
                        let health = record.health.lock().unwrap();
                        health.header_latency_ms.is_some() || health.failures > 0
                    })
            })
            .unwrap_or(false)
    }

    async fn call<T, F, Fut>(
        record: Arc<ProviderRecord>,
        provider: Arc<dyn BitcoinEvidenceProvider>,
        operation: ProviderOperation,
        f: F,
    ) -> Result<T, BitcoinProviderError>
    where
        F: FnOnce(Arc<dyn BitcoinEvidenceProvider>) -> Fut,
        Fut: std::future::Future<Output = Result<T, BitcoinProviderError>>,
    {
        let started = Instant::now();
        let result = f(provider).await;
        let health = result.as_ref().map(|_| ()).map_err(Clone::clone);
        record
            .health
            .lock()
            .unwrap()
            .record(operation, &health, started.elapsed());
        if let Err(error) = &result {
            if !matches!(
                error,
                BitcoinProviderError::NoData(_) | BitcoinProviderError::NoEndpoints
            ) {
                tracing::debug!(provider = record.endpoint.as_deref().unwrap_or("configured"), elapsed_ms = started.elapsed().as_secs_f64() * 1000.0, %error, "Electrum provider request failed");
            }
        } else {
            tracing::trace!(
                provider = record.endpoint.as_deref().unwrap_or("configured"),
                operation = ?operation,
                elapsed_ms = started.elapsed().as_secs_f64() * 1000.0,
                "Electrum provider request completed"
            );
        }
        result
    }

    pub async fn discover_peers(
        &self,
        network: BitcoinNetwork,
    ) -> Result<usize, BitcoinProviderError> {
        let seeds: Vec<_> = {
            let providers = self
                .pool
                .providers
                .read()
                .map_err(|e| BitcoinProviderError::Unavailable(e.to_string()))?;
            providers.iter().filter(|p| p.configured).cloned().collect()
        };
        let mut requests = tokio::task::JoinSet::new();
        for seed in seeds {
            let provider = seed.providers[0].clone();
            requests.spawn(async move { provider.discover_peers(network).await });
        }
        let mut candidates = Vec::new();
        while let Some(result) = requests.join_next().await {
            if let Ok(Ok(endpoints)) = result {
                for endpoint in endpoints {
                    if !candidates.contains(&endpoint) {
                        candidates.push(endpoint);
                    }
                }
            }
        }
        let candidates: Vec<_> = {
            let mut existing = self
                .pool
                .providers
                .write()
                .map_err(|e| BitcoinProviderError::Unavailable(e.to_string()))?;
            let excluded: Vec<_> = existing
                .iter()
                .filter(|record| !record.configured)
                .filter(|record| record.health.lock().unwrap().quarantined())
                .filter_map(|record| record.endpoint.clone())
                .collect();
            evict_stale_discovered_providers(&mut existing);
            select_new_discovery_candidates(
                candidates,
                &existing,
                &excluded,
                &self.pool.discovery_cursor,
            )
        };

        let mut checks = tokio::task::JoinSet::new();
        for endpoint in candidates {
            checks.spawn(async move {
                let providers = (0..HEADER_CONNECTION_LANES)
                    .map(|_| {
                        let provider = ElectrumProvider::new_discovered(endpoint.clone())?;
                        Ok(Arc::new(provider) as Arc<dyn BitcoinEvidenceProvider>)
                    })
                    .collect::<Result<Vec<_>, BitcoinProviderError>>()?;
                let provider = providers[0].clone();
                let height_started = Instant::now();
                let height = provider.best_height(network).await?;
                let height_elapsed = height_started.elapsed();
                let header_started = Instant::now();
                // A one-header probe hides slow or unsupported bulk responses.
                let count = height.saturating_add(1).min(MAX_DISCOVERED_HEADER_PROBE);
                let start = height.saturating_sub(count - 1);
                provider.fetch_headers(network, start, count).await?;
                let header_elapsed = header_started.elapsed();
                Ok::<_, BitcoinProviderError>((endpoint, providers, height_elapsed, header_elapsed))
            });
        }
        let mut added = 0;
        while let Some(result) = checks.join_next().await {
            if let Ok(Ok((endpoint, providers, height_elapsed, header_elapsed))) = result {
                let mut health = ProviderHealth::default();
                health.record(ProviderOperation::Height, &Ok(()), height_elapsed);
                health.record(ProviderOperation::HeaderBatch, &Ok(()), header_elapsed);
                let record = Arc::new(ProviderRecord {
                    endpoint: Some(endpoint),
                    configured: false,
                    providers,
                    health: Mutex::new(health),
                });
                self.pool
                    .providers
                    .write()
                    .map_err(|e| BitcoinProviderError::Unavailable(e.to_string()))?
                    .push(record);
                added += 1;
            }
        }
        if added > 0 {
            tracing::info!(discovered = added, "Added validated Electrum SPV peers");
        }
        Ok(added)
    }

    pub fn quarantine_provider(&self, endpoint: &str, reason: &str) {
        if let Ok(providers) = self.pool.providers.read() {
            if let Some(provider) = providers
                .iter()
                .find(|p| p.endpoint.as_deref() == Some(endpoint))
            {
                let mut health = provider.health.lock().unwrap();
                health.failures = health.failures.saturating_add(1);
                health.quarantined_until = Some(Instant::now() + PROVIDER_BAD_DATA_COOLDOWN);
                tracing::warn!(%endpoint, %reason, "Cooling down Electrum provider after invalid Bitcoin header data");
            }
        }
    }

    pub fn health_snapshot(&self) -> Vec<ProviderHealthSnapshot> {
        let Ok(providers) = self.pool.providers.read() else {
            return Vec::new();
        };
        providers
            .iter()
            .map(|provider| {
                let health = provider.health.lock().unwrap();
                ProviderHealthSnapshot {
                    endpoint: provider.endpoint.clone(),
                    discovered: !provider.configured,
                    height_latency_ms: health.height_latency_ms,
                    header_latency_ms: health.header_latency_ms,
                    evidence_latency_ms: health.evidence_latency_ms,
                    account_history_latency_ms: health.account_history_latency_ms,
                    consecutive_failures: health.failures,
                    cooldown_remaining_seconds: [health.quarantined_until, health.cooldown_until]
                        .into_iter()
                        .flatten()
                        .filter(|deadline| *deadline > Instant::now())
                        .max()
                        .map(|deadline| {
                            deadline.saturating_duration_since(Instant::now()).as_secs()
                        }),
                }
            })
            .collect()
    }

    pub async fn fetch_headers_with_source_excluding(
        &self,
        network: BitcoinNetwork,
        start: u32,
        count: u32,
        excluded_endpoints: &[String],
    ) -> Result<ProviderHeaderBatch, BitcoinProviderError> {
        let mut error = None;
        let lane = self.pool.header_lane.fetch_add(1, Ordering::Relaxed) % HEADER_CONNECTION_LANES;
        for record in self.ordered(
            self.configured_header_providers_ready(),
            ProviderOperation::HeaderBatch,
        ) {
            if record.health.lock().unwrap().cooling()
                || record.endpoint.as_ref().is_some_and(|endpoint| {
                    excluded_endpoints
                        .iter()
                        .any(|excluded| excluded == endpoint)
                })
            {
                continue;
            }
            let source_endpoint = record.endpoint.clone();
            let provider = record.providers[lane % record.providers.len()].clone();
            match Self::call(
                record,
                provider,
                ProviderOperation::HeaderBatch,
                |p| async move { p.fetch_headers(network, start, count).await },
            )
            .await
            {
                Ok(headers) => {
                    return Ok(ProviderHeaderBatch {
                        headers,
                        source_endpoint,
                    });
                }
                Err(next_error) => error = Some(next_error),
            }
        }
        Err(error.unwrap_or(BitcoinProviderError::NoEndpoints))
    }
}

#[async_trait]
impl BitcoinEvidenceProvider for FailoverBitcoinProvider {
    async fn best_height(&self, network: BitcoinNetwork) -> Result<u32, BitcoinProviderError> {
        // Discovered servers may supply batch data, but their self-reported
        // heights must not choose the sync target or fork-probe chain.
        let records = self.ordered(false, ProviderOperation::Height);
        if records.is_empty() {
            return Err(BitcoinProviderError::NoEndpoints);
        }
        let mut requests = tokio::task::JoinSet::new();
        for r in records {
            if r.health.lock().unwrap().cooling() {
                continue;
            }
            let provider = r.providers[0].clone();
            requests.spawn(Self::call(
                r,
                provider,
                ProviderOperation::Height,
                move |p| async move { p.best_height(network).await },
            ));
        }
        let mut best = None;
        let mut error = None;
        while let Some(result) = requests.join_next().await {
            match result {
                Ok(Ok(h)) => best = Some(best.map_or(h, |n: u32| n.max(h))),
                Ok(Err(e)) => error = Some(e),
                Err(e) => error = Some(BitcoinProviderError::Unavailable(e.to_string())),
            }
        }
        best.ok_or_else(|| error.unwrap_or(BitcoinProviderError::NoEndpoints))
    }

    async fn fetch_evidence(
        &self,
        network: BitcoinNetwork,
        txid: Txid,
        key: [u8; 32],
    ) -> Result<BitcoinEvidence, BitcoinProviderError> {
        let mut error = None;
        for r in self.ordered(
            self.pool.use_discovered_for_evidence,
            ProviderOperation::Evidence,
        ) {
            if r.health.lock().unwrap().cooling() {
                continue;
            }
            let provider = r.providers[0].clone();
            match Self::call(r, provider, ProviderOperation::Evidence, |p| async move {
                p.fetch_evidence(network, txid, key).await
            })
            .await
            {
                Ok(value) => return Ok(value),
                Err(e) => error = Some(e),
            }
        }
        Err(error.unwrap_or(BitcoinProviderError::NoEndpoints))
    }

    async fn fetch_account_history(
        &self,
        network: BitcoinNetwork,
        account_public_key: [u8; 32],
    ) -> Result<BitcoinAccountHistory, BitcoinProviderError> {
        let records = self.ordered(false, ProviderOperation::AccountHistory);
        if records.is_empty() {
            return Err(BitcoinProviderError::NoEndpoints);
        }

        let mut merged = BitcoinAccountHistory::default();
        let mut transactions = BTreeMap::<Txid, BitcoinAccountHistoryEntry>::new();
        let mut successful_providers = 0;
        let mut last_error = None;
        for record in records {
            let provider = record.providers[0].clone();
            match Self::call(
                record,
                provider,
                ProviderOperation::AccountHistory,
                |provider| async move {
                    provider
                        .fetch_account_history(network, account_public_key)
                        .await
                },
            )
            .await
            {
                Ok(history) => {
                    successful_providers += 1;
                    merged.p2wsh_history_complete |= history.p2wsh_history_complete;
                    merged.op_return_history_complete |= history.op_return_history_complete;
                    merged.truncated |= history.truncated;
                    for entry in history.transactions {
                        if let Some(existing) = transactions.get_mut(&entry.txid) {
                            existing.height = existing.height.max(entry.height);
                            if existing.raw_transaction.is_none() {
                                existing.raw_transaction = entry.raw_transaction;
                            }
                        } else if transactions.len() < MAX_ACCOUNT_HISTORY_TRANSACTIONS {
                            transactions.insert(entry.txid, entry);
                        } else {
                            merged.truncated = true;
                        }
                    }
                    if merged.p2wsh_history_complete
                        && merged.op_return_history_complete
                        && !merged.truncated
                        && transactions
                            .values()
                            .all(|item| item.raw_transaction.is_some())
                    {
                        break;
                    }
                }
                Err(error) => last_error = Some(error),
            }
        }

        if successful_providers == 0 {
            return Err(last_error.unwrap_or(BitcoinProviderError::NoEndpoints));
        }
        merged.raw_transactions_complete = transactions
            .values()
            .all(|item| item.raw_transaction.is_some());
        merged.transactions = transactions.into_values().collect();
        merged.transactions.sort_by(|a, b| {
            let order_height = |height: i32| {
                if height <= 0 { u32::MAX } else { height as u32 }
            };
            order_height(b.height)
                .cmp(&order_height(a.height))
                .then_with(|| a.txid.cmp(&b.txid))
        });
        Ok(merged)
    }
    async fn fetch_header(
        &self,
        network: BitcoinNetwork,
        height: u32,
    ) -> Result<[u8; 80], BitcoinProviderError> {
        let mut error = None;
        let lane = self.pool.header_lane.fetch_add(1, Ordering::Relaxed) % HEADER_CONNECTION_LANES;
        for r in self.ordered(false, ProviderOperation::HeaderProbe) {
            if r.health.lock().unwrap().cooling() {
                continue;
            }
            let provider = r.providers[lane % r.providers.len()].clone();
            match Self::call(
                r,
                provider,
                ProviderOperation::HeaderProbe,
                |p| async move { p.fetch_header(network, height).await },
            )
            .await
            {
                Ok(value) => return Ok(value),
                Err(e) => error = Some(e),
            }
        }
        Err(error.unwrap_or(BitcoinProviderError::NoEndpoints))
    }
    async fn fetch_headers(
        &self,
        network: BitcoinNetwork,
        start: u32,
        count: u32,
    ) -> Result<Vec<[u8; 80]>, BitcoinProviderError> {
        self.fetch_headers_with_source(network, start, count)
            .await
            .map(|batch| batch.headers)
    }

    async fn fetch_headers_with_source(
        &self,
        network: BitcoinNetwork,
        start: u32,
        count: u32,
    ) -> Result<ProviderHeaderBatch, BitcoinProviderError> {
        self.fetch_headers_with_source_excluding(network, start, count, &[])
            .await
    }
}

fn burn_script(opcode: u8, account_public_key: &[u8; 32]) -> ScriptBuf {
    let mut bytes = Vec::with_capacity(34);
    bytes.extend_from_slice(&[opcode, 0x20]);
    bytes.extend_from_slice(account_public_key);
    ScriptBuf::from_bytes(bytes)
}

#[cfg(test)]
mod electrum_mock_tests {
    use std::{
        io::{BufRead, BufReader, Write},
        net::TcpListener,
        sync::{
            Arc, Mutex,
            atomic::{AtomicUsize, Ordering},
        },
        thread::{self, JoinHandle},
        time::{Duration, Instant},
    };

    use async_trait::async_trait;
    use bitcoin::{
        Amount, BlockHash, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxMerkleNode, TxOut,
        Txid, Witness, absolute, block, consensus::encode::serialize, hashes::Hash,
        pow::CompactTarget, transaction,
    };
    use serde_json::{Value, json};

    use super::{
        BitcoinAccountHistory, BitcoinAccountHistoryEntry, BitcoinEvidence,
        BitcoinEvidenceProvider, BitcoinNetwork, BitcoinProviderError, ElectrumProvider,
        FailoverBitcoinProvider, ProviderHealth, ProviderOperation, ProviderRecord,
        evict_stale_discovered_providers, is_public_ip, missing_evidence_error,
        parse_discovered_peers, resolve_public_electrum_endpoint, select_new_discovery_candidates,
    };
    use crate::genesis_hash;

    struct CountingHeaderProvider {
        calls: AtomicUsize,
        fail: bool,
    }

    struct TipProvider {
        height: Result<u32, BitcoinProviderError>,
    }

    struct AccountHistoryProvider {
        history: BitcoinAccountHistory,
    }

    #[async_trait]
    impl BitcoinEvidenceProvider for TipProvider {
        async fn best_height(&self, _network: BitcoinNetwork) -> Result<u32, BitcoinProviderError> {
            self.height.clone()
        }

        async fn fetch_evidence(
            &self,
            _network: BitcoinNetwork,
            _txid: bitcoin::Txid,
            _account_public_key: [u8; 32],
        ) -> Result<BitcoinEvidence, BitcoinProviderError> {
            Err(BitcoinProviderError::Unavailable(
                "unused in tip test".to_owned(),
            ))
        }

        async fn fetch_headers(
            &self,
            _network: BitcoinNetwork,
            _start_height: u32,
            _count: u32,
        ) -> Result<Vec<[u8; 80]>, BitcoinProviderError> {
            Err(BitcoinProviderError::Unavailable(
                "unused in tip test".to_owned(),
            ))
        }
    }

    #[async_trait]
    impl BitcoinEvidenceProvider for AccountHistoryProvider {
        async fn fetch_evidence(
            &self,
            _network: BitcoinNetwork,
            _txid: bitcoin::Txid,
            _account_public_key: [u8; 32],
        ) -> Result<BitcoinEvidence, BitcoinProviderError> {
            Err(BitcoinProviderError::Unavailable(
                "unused in account history test".to_owned(),
            ))
        }

        async fn fetch_account_history(
            &self,
            _network: BitcoinNetwork,
            _account_public_key: [u8; 32],
        ) -> Result<BitcoinAccountHistory, BitcoinProviderError> {
            Ok(self.history.clone())
        }

        async fn fetch_headers(
            &self,
            _network: BitcoinNetwork,
            _start_height: u32,
            _count: u32,
        ) -> Result<Vec<[u8; 80]>, BitcoinProviderError> {
            Err(BitcoinProviderError::Unavailable(
                "unused in account history test".to_owned(),
            ))
        }
    }

    #[async_trait]
    impl BitcoinEvidenceProvider for CountingHeaderProvider {
        async fn fetch_evidence(
            &self,
            _network: BitcoinNetwork,
            _txid: bitcoin::Txid,
            _account_public_key: [u8; 32],
        ) -> Result<BitcoinEvidence, BitcoinProviderError> {
            Err(BitcoinProviderError::Unavailable(
                "evidence is unused by failover preference test".to_owned(),
            ))
        }

        async fn fetch_headers(
            &self,
            _network: BitcoinNetwork,
            _start_height: u32,
            _count: u32,
        ) -> Result<Vec<[u8; 80]>, BitcoinProviderError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.fail {
                Err(BitcoinProviderError::Unavailable(
                    "header endpoint is unavailable".to_owned(),
                ))
            } else {
                Ok(vec![[0; 80]])
            }
        }
    }

    #[test]
    fn header_failover_remembers_the_last_successful_endpoint() {
        let unavailable = Arc::new(CountingHeaderProvider {
            calls: AtomicUsize::new(0),
            fail: true,
        });
        let available = Arc::new(CountingHeaderProvider {
            calls: AtomicUsize::new(0),
            fail: false,
        });
        let providers: Vec<Arc<dyn BitcoinEvidenceProvider>> =
            vec![unavailable.clone(), available.clone()];
        let failover = FailoverBitcoinProvider::new(providers);

        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            failover
                .fetch_headers(BitcoinNetwork::Regtest, 1, 1)
                .await
                .unwrap();
            failover
                .fetch_headers(BitcoinNetwork::Regtest, 2, 1)
                .await
                .unwrap();
        });

        assert_eq!(unavailable.calls.load(Ordering::SeqCst), 1);
        assert_eq!(available.calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn best_height_uses_the_highest_successful_provider_tip() {
        let providers: Vec<Arc<dyn BitcoinEvidenceProvider>> = vec![
            Arc::new(TipProvider { height: Ok(100) }),
            Arc::new(TipProvider { height: Ok(120) }),
            Arc::new(TipProvider {
                height: Err(BitcoinProviderError::Unavailable(
                    "temporarily unavailable".to_owned(),
                )),
            }),
        ];
        let failover = FailoverBitcoinProvider::new(providers);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();

        assert_eq!(
            runtime.block_on(failover.best_height(BitcoinNetwork::Regtest)),
            Ok(120)
        );
    }

    #[test]
    fn best_height_ignores_discovered_provider_tips() {
        let configured: Arc<dyn BitcoinEvidenceProvider> =
            Arc::new(TipProvider { height: Ok(100) });
        let discovered: Arc<dyn BitcoinEvidenceProvider> =
            Arc::new(TipProvider { height: Ok(200) });
        let failover = FailoverBitcoinProvider::from_records(
            vec![
                Arc::new(ProviderRecord {
                    endpoint: Some("ssl://configured.example:50002".to_owned()),
                    configured: true,
                    providers: vec![configured],
                    health: Mutex::new(ProviderHealth::default()),
                }),
                Arc::new(ProviderRecord {
                    endpoint: Some("ssl://discovered.example:50002".to_owned()),
                    configured: false,
                    providers: vec![discovered],
                    health: Mutex::new(ProviderHealth::default()),
                }),
            ],
            false,
        );
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();

        assert_eq!(
            runtime.block_on(failover.best_height(BitcoinNetwork::Regtest)),
            Ok(100)
        );
    }

    #[test]
    fn account_history_reports_partial_script_coverage() {
        let txid = Txid::from_byte_array([9; 32]);
        let provider: Arc<dyn BitcoinEvidenceProvider> = Arc::new(AccountHistoryProvider {
            history: BitcoinAccountHistory {
                transactions: vec![BitcoinAccountHistoryEntry {
                    txid,
                    height: 0,
                    raw_transaction: Some(vec![1, 2, 3]),
                }],
                p2wsh_history_complete: true,
                op_return_history_complete: false,
                raw_transactions_complete: true,
                truncated: false,
            },
        });
        let failover = FailoverBitcoinProvider::new(vec![provider]);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();

        let history = runtime
            .block_on(failover.fetch_account_history(BitcoinNetwork::Regtest, [7; 32]))
            .unwrap();

        assert!(history.p2wsh_history_complete);
        assert!(!history.op_return_history_complete);
        assert!(!history.is_complete());
        assert_eq!(history.transactions.len(), 1);
        assert_eq!(history.transactions[0].txid, txid);
        assert_eq!(history.transactions[0].raw_transaction, Some(vec![1, 2, 3]));
    }

    #[test]
    fn discovered_header_peers_wait_for_configured_provider_samples() {
        let configured_record = Arc::new(ProviderRecord {
            endpoint: Some("ssl://configured.example:50002".to_owned()),
            configured: true,
            providers: vec![Arc::new(CountingHeaderProvider {
                calls: AtomicUsize::new(0),
                fail: false,
            })],
            health: Mutex::new(ProviderHealth::default()),
        });
        let discovered_record = Arc::new(ProviderRecord {
            endpoint: Some("ssl://discovered.example:50002".to_owned()),
            configured: false,
            providers: vec![Arc::new(CountingHeaderProvider {
                calls: AtomicUsize::new(0),
                fail: false,
            })],
            health: Mutex::new(ProviderHealth::default()),
        });
        let provider = FailoverBitcoinProvider::from_records(
            vec![configured_record.clone(), discovered_record],
            false,
        );

        assert!(!provider.configured_header_providers_ready());
        assert_eq!(
            provider
                .ordered(false, ProviderOperation::HeaderBatch)
                .len(),
            1
        );

        configured_record.health.lock().unwrap().record(
            ProviderOperation::HeaderProbe,
            &Ok(()),
            Duration::from_millis(1),
        );
        assert!(!provider.configured_header_providers_ready());

        configured_record.health.lock().unwrap().record(
            ProviderOperation::HeaderBatch,
            &Ok(()),
            Duration::from_millis(100),
        );

        assert!(provider.configured_header_providers_ready());
        assert_eq!(
            provider.ordered(true, ProviderOperation::HeaderBatch).len(),
            2
        );
    }

    #[test]
    fn provider_health_tracks_latency_and_cools_down_failures() {
        let mut health = ProviderHealth::default();
        health.record(
            ProviderOperation::Height,
            &Err(BitcoinProviderError::Unavailable("offline".to_owned())),
            Duration::from_millis(20),
        );
        assert!(health.cooling());
        assert_eq!(health.failures, 1);

        health.record(
            ProviderOperation::Height,
            &Ok(()),
            Duration::from_millis(100),
        );
        health.record(
            ProviderOperation::Height,
            &Ok(()),
            Duration::from_millis(200),
        );
        assert!(!health.cooling());
        assert_eq!(health.height_latency_ms, Some(120.0));
    }

    #[test]
    fn successful_requests_do_not_clear_invalid_data_quarantine() {
        let mut health = ProviderHealth::default();
        health.quarantined_until = Some(Instant::now() + Duration::from_secs(60));

        health.record(
            ProviderOperation::Height,
            &Ok(()),
            Duration::from_millis(10),
        );

        assert!(health.cooling());
        assert!(health.quarantined());
    }

    #[test]
    fn malformed_provider_responses_keep_the_peer_quarantined_across_other_successes() {
        let mut health = ProviderHealth::default();
        health.record(
            ProviderOperation::HeaderBatch,
            &Err(BitcoinProviderError::Malformed(
                "bad header bytes".to_owned(),
            )),
            Duration::from_millis(10),
        );

        health.record(
            ProviderOperation::Height,
            &Ok(()),
            Duration::from_millis(10),
        );

        assert!(health.quarantined());
    }

    #[test]
    fn provider_selection_rotates_only_the_fast_peer_prefix() {
        let make_record = |host: &str, latency_ms| {
            let mut health = ProviderHealth::default();
            health.header_latency_ms = Some(latency_ms);
            Arc::new(ProviderRecord {
                endpoint: Some(format!("ssl://{host}:50002")),
                configured: true,
                providers: vec![Arc::new(CountingHeaderProvider {
                    calls: AtomicUsize::new(0),
                    fail: false,
                })],
                health: Mutex::new(health),
            })
        };
        let provider = FailoverBitcoinProvider::from_records(
            vec![
                make_record("fast-a", 100.0),
                make_record("fast-b", 120.0),
                make_record("slow", 1_000.0),
            ],
            false,
        );

        let firsts: Vec<_> = (0..3)
            .map(|_| {
                provider.ordered(true, ProviderOperation::HeaderBatch)[0]
                    .endpoint
                    .clone()
                    .unwrap()
            })
            .collect();
        let ordered = provider.ordered(true, ProviderOperation::HeaderBatch);

        assert_eq!(firsts[0], "ssl://fast-a:50002");
        assert_eq!(firsts[1], "ssl://fast-b:50002");
        assert_eq!(firsts[2], "ssl://fast-a:50002");
        assert_eq!(
            ordered.last().unwrap().endpoint.as_deref(),
            Some("ssl://slow:50002")
        );
    }

    #[test]
    fn discovered_endpoints_must_resolve_only_to_public_addresses() {
        assert!(!is_public_ip("127.0.0.1".parse().unwrap()));
        assert!(!is_public_ip("10.1.2.3".parse().unwrap()));
        assert!(!is_public_ip("::1".parse().unwrap()));
        assert!(!is_public_ip("fc00::1".parse().unwrap()));
        assert!(is_public_ip("8.8.8.8".parse().unwrap()));

        assert!(matches!(
            resolve_public_electrum_endpoint("127.0.0.1", 50_002),
            Err(BitcoinProviderError::Malformed(_))
        ));
    }

    #[test]
    fn discovery_refresh_filters_known_peers_before_rotating_the_probe_budget() {
        let existing = (0..8)
            .map(|index| {
                Arc::new(ProviderRecord {
                    endpoint: Some(format!("ssl://peer-{index}:50002")),
                    configured: false,
                    providers: Vec::new(),
                    health: Mutex::new(ProviderHealth::default()),
                })
            })
            .collect::<Vec<_>>();
        let candidates = (0..32)
            .map(|index| format!("ssl://peer-{index}:50002"))
            .collect::<Vec<_>>();
        let cursor = AtomicUsize::new(0);

        let first = select_new_discovery_candidates(candidates.clone(), &existing, &[], &cursor);
        let second = select_new_discovery_candidates(candidates, &existing, &[], &cursor);

        assert_eq!(first.len(), 8);
        assert_eq!(second.len(), 8);
        assert_eq!(first[0], "ssl://peer-8:50002");
        assert_eq!(second[0], "ssl://peer-16:50002");
    }

    #[test]
    fn discovery_evicts_repeatedly_failing_or_quarantined_peers() {
        let mut stale = ProviderHealth::default();
        stale.failures = 3;
        let mut quarantined = ProviderHealth::default();
        quarantined.quarantined_until = Some(Instant::now() - Duration::from_secs(60));
        let mut healthy = ProviderHealth::default();
        healthy.failures = 2;
        let mut records = vec![
            Arc::new(ProviderRecord {
                endpoint: Some("ssl://stale:50002".to_owned()),
                configured: false,
                providers: Vec::new(),
                health: Mutex::new(stale),
            }),
            Arc::new(ProviderRecord {
                endpoint: Some("ssl://quarantined:50002".to_owned()),
                configured: false,
                providers: Vec::new(),
                health: Mutex::new(quarantined),
            }),
            Arc::new(ProviderRecord {
                endpoint: Some("ssl://healthy:50002".to_owned()),
                configured: false,
                providers: Vec::new(),
                health: Mutex::new(healthy),
            }),
        ];

        evict_stale_discovered_providers(&mut records);

        assert_eq!(records.len(), 1);
        assert_eq!(records[0].endpoint.as_deref(), Some("ssl://healthy:50002"));
    }

    #[test]
    fn discovery_does_not_readmit_a_still_quarantined_endpoint() {
        let mut health = ProviderHealth::default();
        health.quarantined_until = Some(Instant::now() + Duration::from_secs(60));
        let mut records = vec![Arc::new(ProviderRecord {
            endpoint: Some("ssl://quarantined:50002".to_owned()),
            configured: false,
            providers: Vec::new(),
            health: Mutex::new(health),
        })];
        let excluded = records
            .iter()
            .filter(|record| record.health.lock().unwrap().quarantined())
            .filter_map(|record| record.endpoint.clone())
            .collect::<Vec<_>>();
        evict_stale_discovered_providers(&mut records);

        let candidates = select_new_discovery_candidates(
            vec!["ssl://quarantined:50002".to_owned()],
            &records,
            &excluded,
            &AtomicUsize::new(0),
        );
        let next_round_candidates = select_new_discovery_candidates(
            vec!["ssl://quarantined:50002".to_owned()],
            &records,
            &[],
            &AtomicUsize::new(0),
        );

        assert!(candidates.is_empty());
        assert!(next_round_candidates.is_empty());
        assert_eq!(records.len(), 1);
    }

    #[test]
    fn a_missing_transaction_does_not_cool_down_the_provider() {
        let mut health = ProviderHealth::default();
        health.record(
            ProviderOperation::Evidence,
            &Err(BitcoinProviderError::NoData("not indexed".to_owned())),
            Duration::from_millis(40),
        );
        assert!(!health.cooling());
        assert_eq!(health.failures, 0);
        assert_eq!(health.evidence_latency_ms, Some(40.0));
    }

    #[test]
    fn failed_evidence_transport_is_not_reported_as_a_healthy_miss() {
        let txid = Txid::all_zeros();
        assert!(matches!(
            missing_evidence_error(txid, 0, Some("connection reset".to_owned())),
            BitcoinProviderError::Unavailable(_)
        ));
        assert!(matches!(
            missing_evidence_error(txid, 2, Some("one lookup timed out".to_owned())),
            BitcoinProviderError::NoData(_)
        ));
    }

    #[test]
    fn peer_discovery_accepts_only_explicit_tls_dns_endpoints() {
        let result = parse_discovered_peers(json!([
            ["203.0.113.2", "good.example", ["v1.4", "s51002"]],
            ["203.0.113.3", "tcp-only.example", ["v1.4", "t50001"]],
            ["203.0.113.4", "default-port.example", ["v1.4", "s"]],
            ["203.0.113.5", "203.0.113.5", ["v1.4", "s50002"]],
            ["203.0.113.2", "good.example", ["v1.4", "s51002"]]
        ]))
        .unwrap();

        assert_eq!(result, ["ssl://good.example:51002"]);
    }

    #[test]
    fn configured_unbracketed_ipv6_endpoint_is_normalized_for_electrum_client() {
        let provider = ElectrumProvider::new("tcp://2001:db8::1:50001").unwrap();
        assert_eq!(provider.endpoint(), "tcp://[2001:db8::1]:50001");
        let provider = ElectrumProvider::new("ssl://electrum.example.:50002").unwrap();
        assert_eq!(provider.endpoint(), "ssl://electrum.example:50002");
    }

    #[test]
    fn electrum_provider_requests_and_parses_its_peer_list() {
        let (endpoint, server) = mock_server(
            genesis_hash(BitcoinNetwork::Regtest).to_string(),
            Some(MockData::Peers(vec![
                json!(["203.0.113.2", "peer.example", ["v1.4", "s51002"]]),
                json!(["203.0.113.3", "tcp.example", ["v1.4", "t50001"]]),
            ])),
        );
        let provider = ElectrumProvider::new(endpoint).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();

        let peers = runtime
            .block_on(provider.discover_peers(BitcoinNetwork::Regtest))
            .unwrap();

        assert_eq!(peers, ["ssl://peer.example:51002"]);
        assert_eq!(
            server.join().unwrap(),
            [
                "server.version",
                "server.features",
                "server.peers.subscribe"
            ]
        );
    }

    #[test]
    fn discovered_providers_are_excluded_from_evidence_by_default() {
        let configured: Arc<dyn BitcoinEvidenceProvider> = Arc::new(TipProvider { height: Ok(1) });
        let discovered: Arc<dyn BitcoinEvidenceProvider> = Arc::new(TipProvider { height: Ok(2) });
        let provider = FailoverBitcoinProvider::from_records(
            vec![
                Arc::new(ProviderRecord {
                    endpoint: Some("ssl://configured.example:50002".to_owned()),
                    configured: true,
                    providers: vec![configured],
                    health: Mutex::new(ProviderHealth::default()),
                }),
                Arc::new(ProviderRecord {
                    endpoint: Some("ssl://discovered.example:50002".to_owned()),
                    configured: false,
                    providers: vec![discovered],
                    health: Mutex::new(ProviderHealth::default()),
                }),
            ],
            false,
        );

        assert_eq!(
            provider.ordered(false, ProviderOperation::Evidence).len(),
            1
        );
        assert_eq!(provider.ordered(true, ProviderOperation::Evidence).len(), 2);
    }

    #[test]
    fn fetched_header_batch_reports_its_provider_endpoint() {
        let header_provider = Arc::new(CountingHeaderProvider {
            calls: AtomicUsize::new(0),
            fail: false,
        });
        let provider = FailoverBitcoinProvider::from_records(
            vec![Arc::new(ProviderRecord {
                endpoint: Some("ssl://source.example:50002".to_owned()),
                configured: true,
                providers: vec![header_provider],
                health: Mutex::new(ProviderHealth::default()),
            })],
            false,
        );
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();

        let batch = runtime
            .block_on(provider.fetch_headers_with_source(BitcoinNetwork::Regtest, 1, 1))
            .unwrap();

        assert_eq!(
            batch.source_endpoint.as_deref(),
            Some("ssl://source.example:50002")
        );
        assert_eq!(batch.headers, vec![[0; 80]]);
    }

    enum MockData {
        Headers(Vec<u8>),
        Peers(Vec<Value>),
        Evidence {
            transaction: Vec<u8>,
            header: Vec<u8>,
            verbose_hex: bool,
        },
    }

    fn mock_server(genesis: String, data: Option<MockData>) -> (String, JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("tcp://{}", listener.local_addr().unwrap());
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let reader_stream = stream.try_clone().unwrap();
            let mut reader = BufReader::new(reader_stream);
            let mut writer = stream;
            let mut methods = Vec::new();

            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap() == 0 {
                    break;
                }
                let request: Value = serde_json::from_str(&line).unwrap();
                let method = request["method"].as_str().unwrap().to_owned();
                let id = request["id"].clone();
                methods.push(method.clone());
                let result = match method.as_str() {
                    "server.version" => json!(["fastcoin-test-mock", "1.6"]),
                    "server.features" => json!({
                        "server_version": "fastcoin-test-mock",
                        "genesis_hash": genesis,
                        "protocol_min": "1.4",
                        "protocol_max": "1.6",
                        "hash_function": "sha256",
                        "pruning": null
                    }),
                    "server.peers.subscribe" => {
                        let Some(MockData::Peers(peers)) = data.as_ref() else {
                            panic!("unexpected Electrum peer-list request")
                        };
                        json!(peers)
                    }
                    "blockchain.block.headers" => {
                        let Some(MockData::Headers(raw)) = data.as_ref() else {
                            panic!("unexpected bulk header request for mock scenario")
                        };
                        json!({
                            "max": 2016,
                            "count": 1,
                            "headers": [hex(raw)]
                        })
                    }
                    "blockchain.transaction.get" => {
                        let Some(MockData::Evidence {
                            transaction,
                            verbose_hex,
                            ..
                        }) = data.as_ref()
                        else {
                            panic!("unexpected transaction request for mock scenario")
                        };
                        if request["params"].as_array().is_some_and(|params| {
                            params.get(1).and_then(Value::as_bool) == Some(true)
                        }) {
                            let mut response = json!({ "height": 1, "txid": request["params"][0] });
                            if *verbose_hex {
                                response["hex"] = json!(hex(transaction));
                            }
                            response
                        } else {
                            json!(hex(transaction))
                        }
                    }
                    "blockchain.transaction.get_merkle" => {
                        json!({ "block_height": 1, "pos": 0, "merkle": [] })
                    }
                    "blockchain.block.header" => {
                        let Some(MockData::Evidence { header, .. }) = data.as_ref() else {
                            panic!("unexpected block header request for mock scenario")
                        };
                        json!(hex(header))
                    }
                    other => panic!("unexpected Electrum method {other}"),
                };
                let response = json!({ "jsonrpc": "2.0", "id": id, "result": result });
                writeln!(writer, "{response}").unwrap();
                writer.flush().unwrap();
                let done = match data.as_ref() {
                    Some(MockData::Headers(_)) => method == "blockchain.block.headers",
                    Some(MockData::Peers(_)) => method == "server.peers.subscribe",
                    Some(MockData::Evidence { .. }) => method == "blockchain.block.header",
                    None => method == "server.features",
                };
                if done {
                    break;
                }
            }

            methods
        });
        (endpoint, server)
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn test_header() -> Vec<u8> {
        serialize(&block::Header {
            version: block::Version::from_consensus(1),
            prev_blockhash: BlockHash::all_zeros(),
            merkle_root: TxMerkleNode::all_zeros(),
            time: 1,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce: 0,
        })
    }

    fn evidence_fixture() -> (Txid, Vec<u8>, block::Header, [u8; 32]) {
        let account = [0x42; 32];
        let mut script = vec![0x00, 0x20];
        script.extend_from_slice(&account);
        let transaction = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(1234),
                script_pubkey: ScriptBuf::from_bytes(script),
            }],
        };
        let txid = transaction.compute_txid();
        let header = block::Header {
            version: block::Version::from_consensus(1),
            prev_blockhash: BlockHash::all_zeros(),
            merkle_root: TxMerkleNode::from_byte_array(txid.to_byte_array()),
            time: 1,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce: 0,
        };
        (txid, serialize(&transaction), header, account)
    }

    #[test]
    fn fetch_headers_uses_electrum_json_rpc_and_parses_v1_6_headers() {
        let raw_header = test_header();
        let (endpoint, server) = mock_server(
            genesis_hash(BitcoinNetwork::Regtest).to_string(),
            Some(MockData::Headers(raw_header.clone())),
        );
        let provider = ElectrumProvider::new(endpoint).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();

        let headers = runtime
            .block_on(provider.fetch_headers(BitcoinNetwork::Regtest, 10, 1))
            .unwrap();

        let expected_header: [u8; 80] = raw_header.try_into().unwrap();
        assert_eq!(headers, vec![expected_header]);
        assert_eq!(
            server.join().unwrap(),
            [
                "server.version",
                "server.features",
                "blockchain.block.headers"
            ]
        );
    }

    #[test]
    fn reconnects_after_a_cached_electrum_socket_closes() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("tcp://{}", listener.local_addr().unwrap());
        let raw_header = hex(&test_header());
        let genesis = genesis_hash(BitcoinNetwork::Regtest).to_string();
        let server = thread::spawn(move || {
            for connection_index in 0..2 {
                let (stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut writer = stream;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap() == 0 {
                        break;
                    }
                    let request: Value = serde_json::from_str(&line).unwrap();
                    let method = request["method"].as_str().unwrap();
                    if connection_index == 0 && method == "blockchain.block.headers" {
                        break;
                    }
                    let result = match method {
                        "server.version" => json!(["fastcoin-reconnect-test", "1.6"]),
                        "server.features" => json!({
                            "server_version": "fastcoin-reconnect-test",
                            "genesis_hash": genesis,
                            "protocol_min": "1.4",
                            "protocol_max": "1.6",
                            "hash_function": "sha256",
                            "pruning": null
                        }),
                        "blockchain.block.headers" => json!({
                            "max": 2016,
                            "count": 1,
                            "headers": [raw_header]
                        }),
                        other => panic!("unexpected Electrum method {other}"),
                    };
                    writeln!(
                        writer,
                        "{}",
                        json!({"jsonrpc": "2.0", "id": request["id"], "result": result})
                    )
                    .unwrap();
                    writer.flush().unwrap();
                    if method == "blockchain.block.headers" {
                        break;
                    }
                }
            }
        });

        let provider = ElectrumProvider::new(endpoint).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();

        let first = runtime.block_on(provider.fetch_headers(BitcoinNetwork::Regtest, 1, 1));
        assert!(matches!(first, Err(BitcoinProviderError::Unavailable(_))));
        assert_eq!(
            runtime
                .block_on(provider.fetch_headers(BitcoinNetwork::Regtest, 1, 1))
                .unwrap()
                .len(),
            1
        );
        server.join().unwrap();
    }

    #[test]
    fn evidence_lookup_reports_transport_failure_and_reconnects() {
        let (txid, raw_transaction, header, account) = evidence_fixture();
        let expected_raw_transaction = raw_transaction.clone();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("tcp://{}", listener.local_addr().unwrap());
        let genesis = genesis_hash(BitcoinNetwork::Regtest).to_string();
        let raw_header = hex(&serialize(&header));
        let raw_transaction = hex(&raw_transaction);
        let expected_txid = txid.to_string();
        let server = thread::spawn(move || {
            for connection_index in 0..2 {
                let (stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut writer = stream;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap() == 0 {
                        break;
                    }
                    let request: Value = serde_json::from_str(&line).unwrap();
                    let method = request["method"].as_str().unwrap();
                    if connection_index == 0 && method == "blockchain.transaction.get" {
                        break;
                    }
                    let result = match method {
                        "server.version" => json!(["fastcoin-evidence-reconnect", "1.6"]),
                        "server.features" => json!({
                            "server_version": "fastcoin-evidence-reconnect",
                            "genesis_hash": genesis,
                            "protocol_min": "1.4",
                            "protocol_max": "1.6",
                            "hash_function": "sha256",
                            "pruning": null
                        }),
                        "blockchain.transaction.get" => json!({
                            "height": 1,
                            "txid": expected_txid,
                            "hex": raw_transaction
                        }),
                        "blockchain.transaction.get_merkle" => json!({
                            "block_height": 1,
                            "pos": 0,
                            "merkle": []
                        }),
                        "blockchain.block.header" => json!(raw_header),
                        other => panic!("unexpected Electrum method {other}"),
                    };
                    writeln!(
                        writer,
                        "{}",
                        json!({"jsonrpc": "2.0", "id": request["id"], "result": result})
                    )
                    .unwrap();
                    writer.flush().unwrap();
                    if connection_index == 1 && method == "blockchain.block.header" {
                        break;
                    }
                }
            }
        });

        let provider = ElectrumProvider::new(endpoint).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();

        assert!(matches!(
            runtime.block_on(provider.fetch_evidence(BitcoinNetwork::Regtest, txid, account)),
            Err(BitcoinProviderError::Unavailable(_))
        ));
        assert_eq!(
            runtime
                .block_on(provider.fetch_evidence(BitcoinNetwork::Regtest, txid, account))
                .unwrap()
                .transaction
                .raw_transaction,
            expected_raw_transaction
        );
        server.join().unwrap();
    }

    #[test]
    fn reuses_electrum_connection_and_validates_genesis_once() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("tcp://{}", listener.local_addr().unwrap());
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            let mut methods = Vec::new();
            while methods.len() < 4 {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap() == 0 {
                    break;
                }
                let request: Value = serde_json::from_str(&line).unwrap();
                let method = request["method"].as_str().unwrap().to_owned();
                let result = match method.as_str() {
                    "server.version" => json!(["fastcoin-test-mock", "1.6"]),
                    "server.features" => json!({
                        "server_version": "fastcoin-test-mock",
                        "genesis_hash": genesis_hash(BitcoinNetwork::Regtest).to_string(),
                        "protocol_min": "1.4",
                        "protocol_max": "1.6",
                        "hash_function": "sha256",
                        "pruning": null
                    }),
                    "blockchain.headers.subscribe" => json!({
                        "height": 123,
                        "hex": hex(&test_header())
                    }),
                    other => panic!("unexpected Electrum method {other}"),
                };
                methods.push(method);
                writeln!(
                    writer,
                    "{}",
                    json!({
                        "jsonrpc": "2.0",
                        "id": request["id"],
                        "result": result
                    })
                )
                .unwrap();
                writer.flush().unwrap();
            }
            methods
        });

        let provider = ElectrumProvider::new(endpoint).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        assert_eq!(
            runtime
                .block_on(provider.best_height(BitcoinNetwork::Regtest))
                .unwrap(),
            123
        );
        assert_eq!(
            runtime
                .block_on(provider.best_height(BitcoinNetwork::Regtest))
                .unwrap(),
            123
        );
        assert_eq!(
            server.join().unwrap(),
            [
                "server.version",
                "server.features",
                "blockchain.headers.subscribe",
                "blockchain.headers.subscribe"
            ]
        );
    }

    #[test]
    fn rejects_electrum_endpoint_with_wrong_network_genesis() {
        let (endpoint, server) =
            mock_server(genesis_hash(BitcoinNetwork::Mainnet).to_string(), None);
        let provider = ElectrumProvider::new(endpoint).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();

        let error = runtime
            .block_on(provider.best_height(BitcoinNetwork::Regtest))
            .unwrap_err();

        assert!(matches!(error, BitcoinProviderError::Malformed(_)));
        assert_eq!(
            server.join().unwrap(),
            ["server.version", "server.features"]
        );
    }

    #[test]
    fn fetch_evidence_parses_txid_raw_transaction_merkle_and_block_header() {
        let (txid, raw_transaction, header, account) = evidence_fixture();
        let raw_header = serialize(&header);
        let (endpoint, server) = mock_server(
            genesis_hash(BitcoinNetwork::Regtest).to_string(),
            Some(MockData::Evidence {
                transaction: raw_transaction.clone(),
                header: raw_header,
                verbose_hex: false,
            }),
        );
        let provider = ElectrumProvider::new(endpoint).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();

        let evidence = runtime
            .block_on(provider.fetch_evidence(BitcoinNetwork::Regtest, txid, account))
            .unwrap();

        assert_eq!(evidence.network, BitcoinNetwork::Regtest);
        assert_eq!(evidence.transaction.claimed_txid, txid);
        assert_eq!(evidence.transaction.raw_transaction, raw_transaction);
        assert_eq!(evidence.merkle_proof.block_height, 1);
        assert_eq!(evidence.merkle_proof.block_hash, header.block_hash());
        assert_eq!(evidence.merkle_proof.position, 0);
        assert!(evidence.merkle_proof.branch.is_empty());
        assert_eq!(
            server.join().unwrap(),
            [
                "server.version",
                "server.features",
                "blockchain.transaction.get",
                "blockchain.transaction.get",
                "blockchain.transaction.get_merkle",
                "blockchain.block.header"
            ]
        );
    }

    #[test]
    fn fetch_evidence_reuses_verbose_transaction_hex_when_available() {
        let (txid, raw_transaction, header, account) = evidence_fixture();
        let (endpoint, server) = mock_server(
            genesis_hash(BitcoinNetwork::Regtest).to_string(),
            Some(MockData::Evidence {
                transaction: raw_transaction.clone(),
                header: serialize(&header),
                verbose_hex: true,
            }),
        );
        let provider = ElectrumProvider::new(endpoint).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();

        let evidence = runtime
            .block_on(provider.fetch_evidence(BitcoinNetwork::Regtest, txid, account))
            .unwrap();

        assert_eq!(evidence.transaction.raw_transaction, raw_transaction);
        assert_eq!(evidence.merkle_proof.block_hash, header.block_hash());
        assert_eq!(
            server.join().unwrap(),
            [
                "server.version",
                "server.features",
                "blockchain.transaction.get",
                "blockchain.transaction.get_merkle",
                "blockchain.block.header"
            ]
        );
    }
}
