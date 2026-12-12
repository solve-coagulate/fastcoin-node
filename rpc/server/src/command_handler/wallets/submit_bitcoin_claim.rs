use anyhow::anyhow;
use bitcoin::Txid;
use rsnano_rpc_messages::{BlockDto, SubmitBitcoinClaimArgs};
use std::str::FromStr;

use crate::command_handler::RpcCommandHandler;

impl RpcCommandHandler {
    pub fn submit_bitcoin_claim(&self, args: SubmitBitcoinClaimArgs) -> anyhow::Result<BlockDto> {
        let txid = Txid::from_str(&args.txid)
            .map_err(|e| anyhow!("invalid Bitcoin transaction ID '{}': {e}", args.txid))?;
        let block = self
            .node
            .submit_bitcoin_claim(args.wallet, args.account, txid, args.generate_work)?
            .wait()
            .map_err(|e| anyhow!("wallet could not submit Bitcoin claim: {e}"))?;
        Ok(BlockDto::new(block.hash()))
    }
}
