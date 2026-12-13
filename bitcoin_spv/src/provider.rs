use async_trait::async_trait;
use bitcoin::{BlockHash, ScriptBuf, Txid, consensus::serialize, hashes::Hash, hex::FromHex};
use electrum_client::{Batch, Client, ConfigBuilder, ElectrumApi, GetMerkleRes, Param};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;
use thiserror::Error;

use crate::{BitcoinEvidence, BitcoinNetwork, BitcoinTransaction, MerkleProof, genesis_hash};

const ELECTRUM_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum BitcoinProviderError {
    #[error("Bitcoin evidence provider is unavailable: {0}")]
    Unavailable(String),
    #[error("Bitcoin evidence provider returned malformed data: {0}")]
    Malformed(String),
    #[error("Bitcoin evidence provider has no configured endpoints")]
    NoEndpoints,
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
}

/// Direct connection to an Electrum-compatible Bitcoin SPV server.
///
/// The server is used only to retrieve candidate transactions, Merkle proofs,
/// and headers. Its chain and maturity opinions are not used as verification.
#[derive(Clone)]
pub struct ElectrumProvider {
    endpoint: String,
    client: Arc<Mutex<Option<(Arc<Client>, BlockHash)>>>,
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
        let endpoint = endpoint.into();
        if !(endpoint.starts_with("ssl://")
            || endpoint.starts_with("tcp://")
            || endpoint.starts_with("socks5://"))
            || endpoint.len() > 512
        {
            return Err(BitcoinProviderError::Malformed(
                "Electrum endpoint must use ssl://, tcp://, or socks5:// and be at most 512 bytes"
                    .to_owned(),
            ));
        }
        Ok(Self {
            endpoint,
            client: Arc::new(Mutex::new(None)),
        })
    }

    async fn with_client<T, F>(
        &self,
        network: BitcoinNetwork,
        operation: F,
    ) -> Result<T, BitcoinProviderError>
    where
        T: Send + 'static,
        F: FnOnce(Arc<Client>) -> Result<T, BitcoinProviderError> + Send + 'static,
    {
        let endpoint = self.endpoint.clone();
        let shared_client = self.client.clone();
        tokio::task::spawn_blocking(move || {
            let mut cached = shared_client
                .lock()
                .map_err(|error| BitcoinProviderError::Unavailable(error.to_string()))?;
            if cached.is_none() {
                let client = Arc::new(
                    Client::from_config(
                        &endpoint,
                        ConfigBuilder::new()
                            .timeout(Some(ELECTRUM_REQUEST_TIMEOUT))
                            .retry(0)
                            .build(),
                    )
                    .map_err(|error| BitcoinProviderError::Unavailable(error.to_string()))?,
                );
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
            operation(client)
        })
        .await
        .map_err(|error| BitcoinProviderError::Unavailable(error.to_string()))?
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
            let inclusion_height = verbose
                .as_ref()
                .ok()
                .and_then(|result| result.get("height").and_then(|value| value.as_u64()))
                .filter(|height| *height > 0)
                .and_then(|height| usize::try_from(height).ok())
                .or_else(|| {
                    let confirmations: usize = verbose
                        .as_ref()
                        .ok()?
                        .get("confirmations")?
                        .as_u64()?
                        .try_into()
                        .ok()?;
                    if confirmations == 0 {
                        return None;
                    }
                    let tip = client.block_headers_subscribe().ok()?.height;
                    tip.checked_add(1)?
                        .checked_sub(confirmations)
                        .filter(|height| *height > 0)
                })
                .or_else(|| {
                    let p2wsh_script = burn_script(0x00, &account_public_key);
                    let op_return_script = burn_script(0x6a, &account_public_key);
                    [&p2wsh_script, &op_return_script]
                        .into_iter()
                        .filter_map(|script| client.script_get_history(script).ok())
                        .flatten()
                        .find(|item| item.tx_hash == txid && item.height > 0)
                        .and_then(|item| usize::try_from(item.height).ok())
                })
                .ok_or_else(|| {
                    BitcoinProviderError::Malformed(
                        format!(
                            "Electrum did not report the transaction as confirmed (verbose response: {})",
                            match &verbose {
                                Ok(response) => response.to_string(),
                                Err(error) => format!("request error: {error}"),
                            }
                        ),
                    )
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
                    .map_err(|error| BitcoinProviderError::Unavailable(error.to_string()))?;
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
                let mut responses = client
                    .batch_call(&batch)
                    .map_err(|error| BitcoinProviderError::Unavailable(error.to_string()))?;
                if responses.len() != 2 {
                    return Err(BitcoinProviderError::Malformed(format!(
                        "Electrum returned {} results for a two-request evidence batch",
                        responses.len()
                    )));
                }
                let raw_transaction_hex = responses.remove(0).as_str().map(str::to_owned).ok_or_else(|| {
                    BitcoinProviderError::Malformed(
                        "Electrum returned a non-string raw transaction".to_owned(),
                    )
                })?;
                let raw_transaction = Vec::<u8>::from_hex(&raw_transaction_hex).map_err(|error| {
                    BitcoinProviderError::Malformed(format!(
                        "Electrum returned invalid raw transaction hex: {error}"
                    ))
                })?;
                let merkle = serde_json::from_value::<GetMerkleRes>(responses.remove(0))
                    .map_err(|error| {
                        BitcoinProviderError::Malformed(format!(
                            "Electrum returned a malformed Merkle proof: {error}"
                        ))
                    })?;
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
            if response.count != count as usize || response.headers.len() != count as usize {
                return Err(BitcoinProviderError::Malformed(format!(
                    "Electrum server returned {} headers for requested range {start_height}..={end_height}",
                    response.headers.len()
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

/// Sequential failover across configured providers. A successful response is
/// still untrusted and must pass the local header and claim verifiers.
pub struct FailoverBitcoinProvider {
    providers: Vec<Arc<dyn BitcoinEvidenceProvider>>,
    preferred_provider: AtomicUsize,
}

impl FailoverBitcoinProvider {
    pub fn new(providers: Vec<Arc<dyn BitcoinEvidenceProvider>>) -> Self {
        Self {
            providers,
            preferred_provider: AtomicUsize::new(0),
        }
    }
}

#[async_trait]
impl BitcoinEvidenceProvider for FailoverBitcoinProvider {
    async fn best_height(&self, network: BitcoinNetwork) -> Result<u32, BitcoinProviderError> {
        if self.providers.is_empty() {
            return Err(BitcoinProviderError::NoEndpoints);
        }

        // Probe each endpoint rather than accepting the first response. The
        // first configured server can be stale while another has a newer tip.
        // Heights are only download bounds; every returned header is still
        // validated against the local best-work chain.
        let mut requests = tokio::task::JoinSet::new();
        for provider in self.providers.clone() {
            requests.spawn(async move { provider.best_height(network).await });
        }

        let mut best_height = None;
        let mut last_error = None;
        while let Some(result) = requests.join_next().await {
            match result {
                Ok(Ok(height)) => {
                    best_height = Some(best_height.map_or(height, |best: u32| best.max(height)));
                }
                Ok(Err(error)) => last_error = Some(error),
                Err(error) => {
                    last_error = Some(BitcoinProviderError::Unavailable(error.to_string()))
                }
            }
        }
        best_height.ok_or_else(|| last_error.unwrap_or(BitcoinProviderError::NoEndpoints))
    }

    async fn fetch_evidence(
        &self,
        network: BitcoinNetwork,
        txid: Txid,
        account_public_key: [u8; 32],
    ) -> Result<BitcoinEvidence, BitcoinProviderError> {
        let mut last_error = None;
        for provider in &self.providers {
            match provider
                .fetch_evidence(network, txid, account_public_key)
                .await
            {
                Ok(evidence) => return Ok(evidence),
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap_or(BitcoinProviderError::NoEndpoints))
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
    ) -> Result<Vec<[u8; 80]>, BitcoinProviderError> {
        if self.providers.is_empty() {
            return Err(BitcoinProviderError::NoEndpoints);
        }
        let preferred = self.preferred_provider.load(Ordering::Relaxed) % self.providers.len();
        let mut last_error = None;
        for offset in 0..self.providers.len() {
            let index = (preferred + offset) % self.providers.len();
            let provider = &self.providers[index];
            match provider.fetch_headers(network, start_height, count).await {
                Ok(header) => {
                    self.preferred_provider.store(index, Ordering::Relaxed);
                    return Ok(header);
                }
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap_or(BitcoinProviderError::NoEndpoints))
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
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        thread::{self, JoinHandle},
        time::Duration,
    };

    use async_trait::async_trait;
    use bitcoin::{
        Amount, BlockHash, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxMerkleNode, TxOut,
        Txid, Witness, absolute, block, consensus::encode::serialize, hashes::Hash,
        pow::CompactTarget, transaction,
    };
    use serde_json::{Value, json};

    use super::{
        BitcoinEvidence, BitcoinEvidenceProvider, BitcoinNetwork, BitcoinProviderError,
        ElectrumProvider, FailoverBitcoinProvider,
    };
    use crate::genesis_hash;

    struct CountingHeaderProvider {
        calls: AtomicUsize,
        fail: bool,
    }

    struct TipProvider {
        height: Result<u32, BitcoinProviderError>,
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

    enum MockData {
        Headers(Vec<u8>),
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
