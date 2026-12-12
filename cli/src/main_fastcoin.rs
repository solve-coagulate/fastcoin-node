mod cli;

use anyhow::Result;
use cli::run_cli;

#[cfg(not(feature = "fastcoin"))]
compile_error!("The \"fastcoin\" feature must be enabled to build fastcoin_node.");

#[cfg(feature = "banano")]
compile_error!("The \"banano\" feature must not be enabled to build fastcoin_node.");

fn main() -> Result<()> {
    run_cli()
}
