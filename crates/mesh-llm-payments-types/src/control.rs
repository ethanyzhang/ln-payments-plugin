//! Local operator commands and approval policy: plain data shared by the
//! host (which validates the request shape) and the engine (which runs it).

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

use crate::{metering::PAYMENT_FLOOR_MSAT, pricing::Pricing};

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalMode {
    #[default]
    FreeOnly,
    Automatic,
}

/// The seller rates, in msat per million input and output tokens, that
/// `automatic` mode pays when the payer sets no ceiling of its own.
/// `None` would pay any rate, bounded only by the daily budget. These are
/// the numbers of the capsules admission pack's `DEFAULT_RATE_CAPS`
/// (Mesh-LLM/capsules-plugin `crates/evidence-plugin/src/admission/price.rs`),
/// one ceiling by ruling; change both together (capsules-plugin#396 tracks
/// sharing it).
pub const DEFAULT_RATE_CEILING: Option<(u64, u64)> = Some((100_000_000, 250_000_000));

/// The most principal one request may cost (deposit plus final), when the payer
/// sets no `max_request_msat`: 15,000 sat (ln-payments-plugin#33). The daily
/// budget bounds it further, so the limit in effect is the lower of the two.
pub const DEFAULT_REQUEST_CAP_MSAT: u64 = 15_000_000;

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Policy {
    pub mode: ApprovalMode,
    pub daily_budget_msat: Option<u64>,
    /// The highest seller input rate `automatic` mode pays, in msat per
    /// million tokens; unset means [`DEFAULT_RATE_CEILING`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_input_msat_per_million: Option<u64>,
    /// The highest seller output rate `automatic` mode pays, in msat per
    /// million tokens; unset means [`DEFAULT_RATE_CEILING`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_msat_per_million: Option<u64>,
    /// The most one request may cost in principal; unset means
    /// [`DEFAULT_REQUEST_CAP_MSAT`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_request_msat: Option<u64>,
}

impl Policy {
    pub fn validate(&self) -> Result<()> {
        if self.mode == ApprovalMode::Automatic {
            ensure!(
                self.daily_budget_msat
                    .is_some_and(|n| n > 0 && n <= i64::MAX as u64),
                "automatic payments require a positive daily budget"
            );
        }
        ensure!(
            self.max_input_msat_per_million != Some(0)
                && self.max_output_msat_per_million != Some(0),
            "a rate ceiling must be positive"
        );
        ensure!(
            self.max_request_msat
                .is_none_or(|cap| cap >= PAYMENT_FLOOR_MSAT),
            "a per-request cap must be at least {PAYMENT_FLOOR_MSAT} msat, the smallest payment"
        );
        Ok(())
    }

    /// The per-request cap in effect.
    pub fn request_cap_msat(&self) -> u64 {
        self.max_request_msat.unwrap_or(DEFAULT_REQUEST_CAP_MSAT)
    }

    /// The input and output rate ceilings in effect: the payer's own, else
    /// [`DEFAULT_RATE_CEILING`], else no ceiling.
    pub fn rate_ceiling(&self) -> (u64, u64) {
        let (input, output) = DEFAULT_RATE_CEILING.unwrap_or((u64::MAX, u64::MAX));
        (
            self.max_input_msat_per_million.unwrap_or(input),
            self.max_output_msat_per_million.unwrap_or(output),
        )
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
pub enum ControlCommand {
    Balance,
    InspectInvoice {
        invoice: String,
    },
    Transactions {
        limit: usize,
    },
    Fund {
        #[serde(default)]
        amount_msat: Option<u64>,
    },
    Send {
        invoice: String,
        amount_msat: Option<u64>,
        max_fee_msat: u64,
    },
    Pending,
    /// Peers refused paid inference for recorded debt. Ledger-only.
    Blocked,
    /// Forgive a blocked peer's recorded debt. `peer` is the full endpoint ID
    /// or a unique prefix of at least eight characters. Ledger-only.
    Unblock {
        peer: String,
    },
    /// Forget which wallet backs this ledger so a different wallet plugin can
    /// be used. Refused while any payment could still settle in the pinned
    /// wallet, or while this process has the wallet open. Ledger-only.
    Unpin,
    Policy {
        value: Option<Policy>,
    },
    Pricing,
    /// Show, or set, the minimum Lightning payment in msat (default 1 sat):
    /// the amount a smaller positive final is raised to, and the largest
    /// seller minimum this node pays. Ledger-only.
    MinPayment {
        #[serde(default)]
        value_msat: Option<u64>,
    },
    /// Show, or set, the node-wide admission deposit in msat (default: the
    /// minimum payment, and never below it): what this seller asks peers
    /// outside its trust cache for a model without its own deposit, and the
    /// largest seller deposit this node pays. Shows per-model deposits too.
    /// Ledger-only.
    AdmissionDeposit {
        #[serde(default)]
        value_msat: Option<u64>,
        /// Forget the set deposit so it follows the minimum payment again.
        #[serde(default)]
        reset: bool,
    },
    /// Set the admission deposit of one priced model, or with `None` return
    /// it to the node-wide deposit. Ledger-only.
    SetModelAdmissionDeposit {
        model: String,
        value_msat: Option<u64>,
    },
    /// Patch only the cached-input discount of an already priced model.
    SetCacheDiscount {
        model: String,
        percent: u8,
    },
    SetPricing {
        model: String,
        value: Option<Pricing>,
    },
}
