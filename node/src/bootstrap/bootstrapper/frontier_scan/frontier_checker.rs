use rsnano_ledger::{LedgerSet, OwningAnySet};
use rsnano_types::{Account, Frontier};

use super::{
    database_crawler::{AccountCrawlSource, DatabaseCrawler, PendingCrawlSource},
    logic::OutdatedAccounts,
};

pub(crate) enum FrontierCheckResult {
    /// Account doesn't exist in the ledger and has no pending blocks, can't be prioritized right now
    UnknownAccount,
    /// Account is unknown locally but should be bootstrapped from an empty ledger
    NewAccount,
    /// Account exists and frontier is up-to-date
    UpToDate,
    /// Account exists but is outdated
    Outdated,
    /// Account doesn't exist but has pending blocks in the ledger
    Pending,
}

/// Checks if given frontiers are up to date or outdated
pub(crate) struct FrontierChecker<'a> {
    any: &'a OwningAnySet<'a>,
    account_crawler: DatabaseCrawler<'a, AccountCrawlSource<'a>>,
    pending_crawler: DatabaseCrawler<'a, PendingCrawlSource<'a>>,
    allow_unknown_accounts: bool,
}

impl<'a> FrontierChecker<'a> {
    pub(crate) fn new(any: &'a OwningAnySet<'a>) -> Self {
        Self {
            any,
            account_crawler: DatabaseCrawler::new(AccountCrawlSource::new(any)),
            pending_crawler: DatabaseCrawler::new(PendingCrawlSource::new(any)),
            allow_unknown_accounts: false,
        }
    }

    pub(crate) fn set_allow_unknown_accounts(&mut self, allow: bool) {
        self.allow_unknown_accounts = allow;
    }

    pub fn get_outdated_accounts(&mut self, frontiers: &[Frontier]) -> OutdatedAccounts {
        if frontiers.is_empty() {
            return Default::default();
        }

        let mut outdated = 0;
        let mut pending = 0;
        let mut new_accounts = 0;
        let mut accounts = Vec::new();
        self.initialize(frontiers[0].account);

        for frontier in frontiers {
            match self.check_frontier(frontier) {
                FrontierCheckResult::Outdated => {
                    outdated += 1;
                    accounts.push(frontier.account);
                }
                FrontierCheckResult::Pending => {
                    pending += 1;
                    accounts.push(frontier.account);
                }
                FrontierCheckResult::NewAccount => {
                    new_accounts += 1;
                    accounts.push(frontier.account);
                }
                FrontierCheckResult::UnknownAccount | FrontierCheckResult::UpToDate => {}
            }
        }

        OutdatedAccounts {
            accounts,
            outdated,
            pending,
            new_accounts,
            frontiers_received: frontiers.len(),
        }
    }

    fn check_frontier(&mut self, frontier: &Frontier) -> FrontierCheckResult {
        self.advance_to(frontier.account);

        // Check if account exists in our ledger
        if let Some((account, info)) = &self.account_crawler.current
            && *account == frontier.account
        {
            // Check for frontier mismatch
            if info.head != frontier.hash && !self.any.block_exists(&frontier.hash) {
                return FrontierCheckResult::Outdated; // Frontier is outdated
            }
            return FrontierCheckResult::UpToDate;
        }

        // Check if account has pending blocks in our ledger
        if let Some((account, _)) = &self.pending_crawler.current
            && *account == frontier.account
        {
            return FrontierCheckResult::Pending;
        }

        if self.allow_unknown_accounts {
            FrontierCheckResult::NewAccount
        } else {
            FrontierCheckResult::UnknownAccount
        }
    }

    fn initialize(&mut self, start: Account) {
        self.account_crawler.seek(start);
        self.pending_crawler.seek(start);
    }

    fn advance_to(&mut self, account: Account) {
        self.account_crawler.advance_to(account);
        self.pending_crawler.advance_to(account);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsnano_ledger::Ledger;
    use rsnano_types::{AccountInfo, BlockHash, PendingInfo, PendingKey, SavedBlock};

    #[test]
    fn no_frontiers_and_empty_ledger() {
        assert_frontier_check(LedgerSpec::default(), &[], OutdatedAccounts::default());
    }

    #[test]
    fn empty_ledger() {
        let frontiers = [Frontier::new_test_instance()];
        assert_frontier_check(
            LedgerSpec::default(),
            &frontiers,
            OutdatedAccounts {
                accounts: Vec::new(),
                outdated: 0,
                pending: 0,
                new_accounts: 0,
                frontiers_received: 1,
            },
        );
    }

    #[test]
    fn unknown_account_is_selected_for_empty_fastcoin_bootstrap() {
        let ledger = build_ledger(LedgerSpec::default());
        let any = ledger.any();
        let mut checker = FrontierChecker::new(&any);
        checker.set_allow_unknown_accounts(true);
        let account = Account::from(7);

        let result = checker.get_outdated_accounts(&[Frontier::new(account, BlockHash::from(9))]);

        assert_eq!(result.accounts, [account]);
        assert_eq!(result.new_accounts, 1);
        assert_eq!(result.outdated, 0);
    }

    #[test]
    fn one_outdated() {
        let account = Account::from(1);
        let ledger = LedgerSpec {
            frontiers: vec![Frontier::new(account, BlockHash::from(2))],
            ..Default::default()
        };
        let frontiers = [Frontier::new(account, BlockHash::from(3))];
        let expected = OutdatedAccounts {
            accounts: vec![account],
            outdated: 1,
            pending: 0,
            new_accounts: 0,
            frontiers_received: 1,
        };
        assert_frontier_check(ledger, &frontiers, expected);
    }

    #[test]
    fn one_up_to_date() {
        let frontier = Frontier::new(Account::from(1), BlockHash::from(2));
        let ledger = LedgerSpec {
            frontiers: vec![frontier.clone()],
            ..Default::default()
        };
        let expected = OutdatedAccounts {
            accounts: Vec::new(),
            outdated: 0,
            pending: 0,
            new_accounts: 0,
            frontiers_received: 1,
        };
        assert_frontier_check(ledger, &[frontier], expected);
    }

    #[test]
    fn one_pending() {
        let account = Account::from(1);
        let ledger = LedgerSpec {
            pending: vec![account],
            ..Default::default()
        };
        let frontiers = [Frontier::new(account, BlockHash::from(2))];
        let expected = OutdatedAccounts {
            accounts: vec![account],
            outdated: 0,
            pending: 1,
            new_accounts: 0,
            frontiers_received: 1,
        };
        assert_frontier_check(ledger, &frontiers, expected);
    }

    #[test]
    fn frontier_is_obsolete() {
        let account = Account::from(1);
        let frontier_block = SavedBlock::new_test_instance();
        let frontier = frontier_block.hash();

        let ledger = LedgerSpec {
            frontiers: vec![Frontier::new(account, BlockHash::from(2))],
            blocks: vec![frontier_block],
            ..Default::default()
        };
        let frontiers = [Frontier::new(account, frontier)];
        let expected = OutdatedAccounts {
            accounts: Vec::new(),
            outdated: 0,
            pending: 0,
            new_accounts: 0,
            frontiers_received: 1,
        };
        assert_frontier_check(ledger, &frontiers, expected);
    }

    #[test]
    fn unknown_frontier_with_unrelated_account_info() {
        let ledger = LedgerSpec {
            frontiers: vec![Frontier::new(Account::from(999), BlockHash::from(3))],
            ..Default::default()
        };
        let frontiers = [Frontier::new(Account::from(1), BlockHash::from(2))];
        let expected = OutdatedAccounts {
            accounts: Vec::new(),
            outdated: 0,
            pending: 0,
            new_accounts: 0,
            frontiers_received: 1,
        };
        assert_frontier_check(ledger, &frontiers, expected);
    }

    #[test]
    fn unrelated_pending_info() {
        let ledger = LedgerSpec {
            pending: vec![Account::from(999)],
            ..Default::default()
        };
        let frontiers = [Frontier::new(Account::from(1), BlockHash::from(2))];
        let expected = OutdatedAccounts {
            accounts: Vec::new(),
            outdated: 0,
            pending: 0,
            new_accounts: 0,
            frontiers_received: 1,
        };
        assert_frontier_check(ledger, &frontiers, expected);
    }

    fn assert_frontier_check(
        ledger_spec: LedgerSpec,
        frontiers: &[Frontier],
        expected: OutdatedAccounts,
    ) {
        let ledger = build_ledger(ledger_spec);
        let result = get_outdated_accounts(&ledger, &frontiers);
        assert_eq!(result, expected);
    }

    fn get_outdated_accounts(ledger: &Ledger, frontiers: &[Frontier]) -> OutdatedAccounts {
        let any = ledger.any();
        let mut checker = FrontierChecker::new(&any);
        checker.get_outdated_accounts(frontiers)
    }

    fn build_ledger(spec: LedgerSpec) -> Ledger {
        let mut ledger_builder = Ledger::new_null_builder();

        for frontier in spec.frontiers {
            ledger_builder = ledger_builder.account_info(
                &frontier.account,
                &AccountInfo {
                    head: frontier.hash,
                    ..Default::default()
                },
            );
        }

        for pending_acc in spec.pending {
            ledger_builder = ledger_builder.pending(
                &PendingKey::new(pending_acc, BlockHash::from(2)),
                &PendingInfo::new_test_instance(),
            )
        }

        for block in spec.blocks {
            ledger_builder = ledger_builder.block(&block)
        }

        ledger_builder.finish()
    }

    #[derive(Default)]
    struct LedgerSpec {
        frontiers: Vec<Frontier>,
        pending: Vec<Account>,
        blocks: Vec<SavedBlock>,
    }
}
