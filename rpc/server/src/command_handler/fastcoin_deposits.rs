use rsnano_node::{BitcoinDepositLookup, BitcoinDepositStatus};
use rsnano_rpc_messages::{
    FastcoinDeposit, FastcoinDepositOutput, FastcoinDepositsArgs, FastcoinDepositsResponse, RpcU32,
};

use super::RpcCommandHandler;

impl RpcCommandHandler {
    pub fn fastcoin_deposits(
        &self,
        args: FastcoinDepositsArgs,
    ) -> anyhow::Result<FastcoinDepositsResponse> {
        let lookup = self.node.discover_bitcoin_deposits(args.account)?;
        Ok(response_from_lookup(lookup))
    }
}

fn response_from_lookup(lookup: BitcoinDepositLookup) -> FastcoinDepositsResponse {
    let history_complete = lookup.p2wsh_history_complete
        && lookup.op_return_history_complete
        && lookup.transaction_data_complete
        && !lookup.truncated;
    FastcoinDepositsResponse {
        providers_configured: lookup.providers_configured,
        history_complete,
        p2wsh_history_complete: lookup.p2wsh_history_complete,
        op_return_history_complete: lookup.op_return_history_complete,
        transaction_data_complete: lookup.transaction_data_complete,
        truncated: lookup.truncated,
        bitcoin_tip_height: lookup.bitcoin_tip_height.map(Into::into),
        required_confirmations: lookup.required_confirmations.map(Into::into),
        deposits: lookup
            .deposits
            .into_iter()
            .map(|deposit| FastcoinDeposit {
                txid: deposit.txid.to_string(),
                height: deposit.height.map(Into::into),
                confirmations: deposit.confirmations.map(Into::into),
                status: match deposit.status {
                    BitcoinDepositStatus::Unconfirmed => "unconfirmed",
                    BitcoinDepositStatus::EvidenceUnavailable => "evidence_unavailable",
                    BitcoinDepositStatus::HeadersNotSynced => "headers_not_synced",
                    BitcoinDepositStatus::Immature => "immature",
                    BitcoinDepositStatus::Verified => "verified",
                    BitcoinDepositStatus::InvalidEvidence => "invalid_evidence",
                }
                .to_owned(),
                claimable: deposit.claimable,
                outputs: deposit
                    .outputs
                    .into_iter()
                    .map(|output| FastcoinDepositOutput {
                        vout: RpcU32::from(output.vout),
                        satoshis: output.satoshis.to_string(),
                        fastcoin_raw: output.fastcoin_raw.to_string(),
                        claimed_by: output.claimed_by.map(|hash| hash.to_string()),
                    })
                    .collect(),
            })
            .collect(),
    }
}
