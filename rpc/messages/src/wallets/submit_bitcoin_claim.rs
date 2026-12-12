use rsnano_types::{Account, WalletId};
use serde::{Deserialize, Serialize};

#[derive(PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct SubmitBitcoinClaimArgs {
    pub wallet: WalletId,
    pub account: Account,
    /// Bitcoin transaction ID in conventional display hex format.
    pub txid: String,
    #[serde(default = "default_generate_work")]
    pub generate_work: bool,
}

fn default_generate_work() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn omitted_work_generation_defaults_to_true() {
        let args: SubmitBitcoinClaimArgs = serde_json::from_value(json!({
            "wallet": "0000000000000000000000000000000000000000000000000000000000000000",
            "account": "nano_1111111111111111111111111111111111111111111111111111hifc8npp",
            "txid": "0000000000000000000000000000000000000000000000000000000000000000"
        }))
        .unwrap();

        assert!(args.generate_work);
    }
}
