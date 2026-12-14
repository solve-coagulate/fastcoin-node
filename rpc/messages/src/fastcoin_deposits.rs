use crate::{RpcCommand, RpcU32};
use rsnano_types::Account;
use serde::{Deserialize, Serialize};

impl RpcCommand {
    pub fn fastcoin_deposits(args: FastcoinDepositsArgs) -> Self {
        Self::FastcoinDeposits(args)
    }
}

#[derive(PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct FastcoinDepositsArgs {
    pub account: Account,
}

#[derive(PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct FastcoinDepositsResponse {
    /// True when at least one provider is configured on this node.
    pub providers_configured: bool,
    /// True only when both burn-script histories and transaction bytes were
    /// queried successfully without reaching the bounded scan limit.
    pub history_complete: bool,
    pub p2wsh_history_complete: bool,
    pub op_return_history_complete: bool,
    pub transaction_data_complete: bool,
    pub truncated: bool,
    pub bitcoin_tip_height: Option<RpcU32>,
    pub required_confirmations: Option<RpcU32>,
    pub deposits: Vec<FastcoinDeposit>,
}

#[derive(PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct FastcoinDeposit {
    pub txid: String,
    pub height: Option<RpcU32>,
    pub confirmations: Option<RpcU32>,
    /// One of: unconfirmed, evidence_unavailable, headers_not_synced,
    /// immature, verified, or invalid_evidence.
    pub status: String,
    /// True only when this node verified the proof, considers it mature under
    /// its local policy, and none of the transaction's matching outputs are
    /// already claimed on this Fastcoin ledger.
    pub claimable: bool,
    pub outputs: Vec<FastcoinDepositOutput>,
}

#[derive(PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct FastcoinDepositOutput {
    pub vout: RpcU32,
    /// Bitcoin satoshis and Fastcoin raw units are strings to avoid JSON
    /// integer precision loss in browser clients.
    pub satoshis: String,
    pub fastcoin_raw: String,
    pub claimed_by: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RpcCommand;
    use rsnano_types::Account;
    use serde_json::json;

    #[test]
    fn serializes_fastcoin_deposits_command() {
        let command = RpcCommand::fastcoin_deposits(FastcoinDepositsArgs {
            account: Account::from(42),
        });

        assert_eq!(
            serde_json::to_value(command).unwrap(),
            json!({"action": "fastcoin_deposits", "account": Account::from(42).encode_account()})
        );
    }

    #[test]
    fn parses_fastcoin_deposits_command() {
        let command: RpcCommand = serde_json::from_value(json!({
            "action": "fastcoin_deposits",
            "account": Account::from(42).encode_account()
        }))
        .unwrap();

        assert_eq!(
            command,
            RpcCommand::fastcoin_deposits(FastcoinDepositsArgs {
                account: Account::from(42)
            })
        );
    }
}
