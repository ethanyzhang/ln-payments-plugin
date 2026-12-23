//! SQLite owns admissions and durable payment records across processes and restarts.

pub mod metered;
pub mod metered_invoices;
mod migrations;
pub mod wallet_switch;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use crate::invoice::Invoice;
use crate::pricing::Pricing;
use crate::wallet::{PaymentStatus, Transaction};

const DAY_MS: u64 = 86_400_000;

pub use mesh_llm_payments_types::RequestTerms;
pub use mesh_llm_payments_types::control::{ApprovalMode, Policy};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RequestRecord {
    pub terms: RequestTerms,
    pub state: String,
    pub spent_msat: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Charge {
    pub request_id: String,
    pub segment: u32,
    pub invoice: Invoice,
    pub amount_msat: u64,
    pub max_total_msat: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditGate {
    /// Selected attempt required a receipt audit (`receipt_audit: "pending"`).
    /// Final usage payment waits for a matching `passed`/`not_drawn` verdict
    /// and fails closed across restarts if no pending verdict remains in memory.
    Pending,
    /// Matching host verdict (`passed` or `not_drawn`) authorized final payment.
    Allowed,
    /// Audit failed, was not audited/unverified, absent, unknown, mismatched,
    /// or arrived after settlement expiry; final usage payment is withheld.
    Withheld,
}

impl AuditGate {
    fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Allowed => "allowed",
            Self::Withheld => "withheld",
        }
    }

    fn parse(value: &str) -> Result<Self> {
        match value {
            "pending" => Ok(Self::Pending),
            "allowed" => Ok(Self::Allowed),
            "withheld" => Ok(Self::Withheld),
            other => anyhow::bail!("unknown audit gate state {other}"),
        }
    }
}

pub struct Ledger {
    connection: Mutex<Connection>,
}

impl Ledger {
    pub fn open(directory: &Path) -> Result<Self> {
        std::fs::create_dir_all(directory)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700))?;
        }
        let mut connection = Connection::open(directory.join("payments.sqlite3"))?;
        connection.busy_timeout(std::time::Duration::from_secs(10))?;
        migrations::initialize(&mut connection)?;
        Ok(Self {
            connection: Mutex::new(connection),
        })
    }

    fn lock(&self) -> Result<MutexGuard<'_, Connection>> {
        self.connection
            .lock()
            .map_err(|_| anyhow::anyhow!("payment ledger lock poisoned"))
    }

    pub fn policy(&self) -> Result<Policy> {
        self.get_setting("policy")?
            .map_or_else(|| Ok(Policy::default()), |v| Ok(serde_json::from_str(&v)?))
    }

    pub fn set_policy(&self, policy: &Policy) -> Result<()> {
        policy.validate()?;
        self.set_setting("policy", &serde_json::to_string(policy)?)
    }

    /// Store `policy` only when no policy is stored yet; returns whether it
    /// was written. A policy an operator set at runtime survives restarts, so
    /// the configured one is a first-run default, not an override.
    pub fn seed_policy(&self, policy: &Policy) -> Result<bool> {
        policy.validate()?;
        let written = self.lock()?.execute(
            "INSERT INTO settings VALUES ('policy', ?1) ON CONFLICT(key) DO NOTHING",
            params![serde_json::to_string(policy)?],
        )?;
        Ok(written == 1)
    }

    /// The operator's minimum payment in msat (default 1 sat): the seller's
    /// sub-minimum final round-up, and the largest seller minimum this node
    /// will pay as a buyer.
    pub fn min_payment_msat(&self) -> Result<u64> {
        Ok(match self.get_setting("min_payment_msat")? {
            Some(value) => value.parse()?,
            None => mesh_llm_payments_types::metering::PAYMENT_FLOOR_MSAT,
        })
    }

    pub fn set_min_payment_msat(&self, floor_msat: u64) -> Result<()> {
        mesh_llm_payments_types::metering::validate_payment_floor(floor_msat)?;
        self.set_setting("min_payment_msat", &floor_msat.to_string())
    }

    /// The operator's node-wide admission deposit in msat: what this node
    /// asks, as a seller, of peers outside its trust cache for a model with no
    /// deposit of its own, and the largest seller deposit it will pay as a
    /// buyer. Unset, it follows the minimum payment; it is never below it,
    /// because the deposit is itself a Lightning payment.
    pub fn admission_deposit_msat(&self) -> Result<u64> {
        let floor_msat = self.min_payment_msat()?;
        let Some(value) = self.get_setting("admission_deposit_msat")? else {
            return Ok(floor_msat);
        };
        // Checked on read too: a hand-edited value above the cap would be
        // quoted to every buyer, and every buyer would refuse it.
        let deposit_msat = value.parse::<u64>()?;
        mesh_llm_payments_types::metering::validate_deposit(deposit_msat).context(
            "stored admission deposit is invalid; set it with `mesh-llm wallet admission-deposit`",
        )?;
        Ok(deposit_msat.max(floor_msat))
    }

    pub fn set_admission_deposit_msat(&self, deposit_msat: u64) -> Result<()> {
        self.validate_admission_deposit(deposit_msat)?;
        self.set_setting("admission_deposit_msat", &deposit_msat.to_string())
    }

    /// Forget the node-wide admission deposit so it follows the minimum
    /// payment again.
    pub fn reset_admission_deposit(&self) -> Result<()> {
        self.lock()?.execute(
            "DELETE FROM settings WHERE key='admission_deposit_msat'",
            [],
        )?;
        Ok(())
    }

    /// The deposit this seller asks for `model`: the model's own deposit when
    /// one is set, otherwise the node-wide one, never below the minimum payment.
    pub fn model_admission_deposit_msat(&self, model: &str) -> Result<u64> {
        let stored: Option<u64> = self
            .lock()?
            .query_row(
                "SELECT deposit_msat FROM model_deposits WHERE model=?",
                [model],
                |r| read_amount(r, 0),
            )
            .optional()?;
        let Some(deposit_msat) = stored else {
            return self.admission_deposit_msat();
        };
        mesh_llm_payments_types::metering::validate_deposit(deposit_msat).with_context(|| {
            format!(
                "stored deposit for {model} is invalid; set it with `mesh-llm wallet pricing {model} --deposit-sats`"
            )
        })?;
        Ok(deposit_msat.max(self.min_payment_msat()?))
    }

    /// Per-model admission deposits, as configured (before the minimum
    /// payment raises any of them).
    pub fn model_admission_deposits(&self) -> Result<BTreeMap<String, u64>> {
        let connection = self.lock()?;
        let mut statement =
            connection.prepare("SELECT model,deposit_msat FROM model_deposits ORDER BY model")?;
        let rows = statement.query_map([], |r| Ok((r.get(0)?, read_amount(r, 1)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Set, or with `None` clear, the deposit for one priced model. Each is
    /// one statement, so concurrent changes cannot lose an update, and the
    /// row is deleted with the model's price (`ON DELETE CASCADE`).
    pub fn set_model_admission_deposit_msat(
        &self,
        model: &str,
        deposit_msat: Option<u64>,
    ) -> Result<()> {
        let Some(deposit_msat) = deposit_msat else {
            self.lock()?
                .execute("DELETE FROM model_deposits WHERE model=?", [model])?;
            return Ok(());
        };
        self.validate_admission_deposit(deposit_msat)?;
        // Only a priced model gets a row; the price check and the write are
        // the same statement.
        let written = self.lock()?.execute(
            "INSERT INTO model_deposits(model,deposit_msat) SELECT model,?2 FROM pricing WHERE model=?1 ON CONFLICT(model) DO UPDATE SET deposit_msat=excluded.deposit_msat",
            params![model, sql_amount(deposit_msat)?],
        )?;
        ensure!(
            written == 1,
            "set model input/output rates before a deposit"
        );
        Ok(())
    }

    fn validate_admission_deposit(&self, deposit_msat: u64) -> Result<()> {
        mesh_llm_payments_types::metering::validate_deposit(deposit_msat)?;
        let floor_msat = self.min_payment_msat()?;
        ensure!(
            deposit_msat >= floor_msat,
            "deposit must be at least the minimum payment ({floor_msat} msat)"
        );
        Ok(())
    }

    pub(crate) fn get_setting(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .lock()?
            .query_row("SELECT value FROM settings WHERE key=?", [key], |r| {
                r.get(0)
            })
            .optional()?)
    }

    pub(crate) fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        self.lock()?.execute("INSERT INTO settings VALUES (?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value", params![key, value])?;
        Ok(())
    }

    /// The cap request `id` was admitted under.
    pub fn request_cap(&self, id: &str) -> Result<Option<u64>> {
        Ok(self
            .lock()?
            .query_row("SELECT cap FROM requests WHERE id=?", [id], |r| {
                read_amount(r, 0)
            })
            .optional()?)
    }

    /// The most request `id` may still be billed; `None` once its settlement
    /// is pinned, since a committed one is finished as it was. A request
    /// admitted before the limit existed has no frozen one, so the limit in
    /// effect now bounds it.
    pub fn unpinned_request_limit(&self, id: &str) -> Result<Option<u64>> {
        if self
            .get_setting(&format!("metered-settlement/{id}"))?
            .is_some()
        {
            return Ok(None);
        }
        let stored = self.request_cap(id)?.context("unknown metered admission")?;
        if self.get_setting(&format!("metered-limit/{id}"))?.is_some() {
            return Ok(Some(stored));
        }
        let policy = self.policy()?;
        Ok(Some(
            stored
                .min(policy.request_cap_msat())
                .min(policy.daily_budget_msat.unwrap_or(u64::MAX)),
        ))
    }

    /// The most a request starting now may be billed: the payer's
    /// per-request cap or daily budget, whichever is lower.
    pub fn current_request_limit(&self) -> Result<u64> {
        let policy = self.policy()?;
        Ok(policy
            .request_cap_msat()
            .min(policy.daily_budget_msat.unwrap_or(u64::MAX)))
    }

    /// Request `id` is about to start. It was admitted ahead of time, so a
    /// limit the payer has raised since then applies to it; a lowered one
    /// does not move the limit it was admitted under.
    pub fn raise_request_limit(&self, id: &str) -> Result<()> {
        let (Some(terms), Some(frozen)) = (self.request_terms(id)?, self.request_cap(id)?) else {
            return Ok(());
        };
        let limit = terms.max_total_msat.min(self.current_request_limit()?);
        if limit <= frozen || self.get_setting(&format!("metered-limit/{id}"))?.is_none() {
            return Ok(());
        }
        self.lock()?.execute(
            "UPDATE requests SET cap=?1 WHERE id=?2",
            params![sql_amount(limit)?, id],
        )?;
        self.set_setting(&format!("metered-limit/{id}"), &limit.to_string())
    }

    /// Make request `id` look admitted before the limit existed.
    #[cfg(test)]
    pub(crate) fn forget_frozen_limit(&self, id: &str) -> Result<()> {
        self.lock()?.execute(
            "DELETE FROM settings WHERE key=?",
            [format!("metered-limit/{id}")],
        )?;
        Ok(())
    }

    /// Why request `id`'s final was refused as over its cap, if it was.
    pub fn over_cap_refusal(&self, id: &str) -> Result<Option<String>> {
        self.get_setting(&format!("metered-over-cap/{id}"))
    }

    /// Durably refuse request `id`'s final as over its cap. A settlement
    /// already pinned stands: a later, different bill does not replace it.
    pub(crate) fn refuse_over_cap(&self, id: &str, sentence: &str) -> Result<()> {
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let pinned: bool = transaction.query_row(
            "SELECT EXISTS(SELECT 1 FROM settings WHERE key=?)",
            [format!("metered-settlement/{id}")],
            |r| r.get(0),
        )?;
        ensure!(!pinned, "seller changed the final settlement");
        transaction.execute(
            "INSERT INTO settings(key,value) VALUES (?1,?2) ON CONFLICT(key) DO NOTHING",
            params![format!("metered-over-cap/{id}"), sentence],
        )?;
        transaction.commit()?;
        Ok(())
    }

    /// Atomically retain the first validated buyer outcome, including zero-charge outcomes.
    pub(crate) fn pin_buyer_settlement(
        &self,
        request: &mesh_llm_payments_types::contract::SettleFinalRequest,
    ) -> Result<()> {
        let key = format!("metered-settlement/{}", request.request_id);
        let value = serde_json::to_string(request)?;
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // A refused request takes no outcome: refusing and pinning exclude
        // each other inside their transactions.
        let refused: Option<String> = transaction
            .query_row(
                "SELECT value FROM settings WHERE key=?",
                [format!("metered-over-cap/{}", request.request_id)],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(sentence) = refused {
            anyhow::bail!(sentence);
        }
        transaction.execute(
            "INSERT INTO settings(key,value) VALUES (?1,?2) ON CONFLICT(key) DO NOTHING",
            params![key, value],
        )?;
        let saved: String =
            transaction.query_row("SELECT value FROM settings WHERE key=?", [&key], |row| {
                row.get(0)
            })?;
        ensure!(saved == value, "seller changed the final settlement");
        transaction.commit()?;
        Ok(())
    }

    pub fn set_pricing(&self, model: &str, pricing: Option<&Pricing>) -> Result<()> {
        ensure!(
            !model.is_empty() && model.len() <= 1024,
            "model must be 1..1024 bytes"
        );
        if let Some(pricing) = pricing {
            pricing.validate()?;
            let existing = self.pricing()?;
            ensure!(
                existing.contains_key(model) || existing.len() < 128,
                "maximum 128 paid model offers"
            );
            self.lock()?.execute("INSERT INTO pricing VALUES (?1,?2) ON CONFLICT(model) DO UPDATE SET value=excluded.value", params![model, serde_json::to_string(pricing)?])?;
        } else {
            // A free model asks no deposit: its deposit row goes with the price
            // in the same statement, so repricing it starts from the node-wide one.
            self.lock()?
                .execute("DELETE FROM pricing WHERE model=?", [model])?;
        }
        Ok(())
    }

    pub fn pricing(&self) -> Result<BTreeMap<String, Pricing>> {
        let connection = self.lock()?;
        let mut statement = connection.prepare("SELECT model,value FROM pricing ORDER BY model")?;
        let rows =
            statement.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        rows.map(|row| {
            let (model, value) = row?;
            Ok((model, serde_json::from_str(&value)?))
        })
        .collect()
    }

    /// Only the local-ingress owner may call this. Remote requests must never be
    /// translated into payer requests through a caller-supplied identity field.
    pub fn propose(&self, terms: &RequestTerms) -> Result<()> {
        terms.pricing.validate()?;
        ensure!(
            terms.max_total_msat > 0 && terms.max_total_msat <= i64::MAX as u64,
            "invalid spending limit"
        );
        ensure!(
            terms.max_output_tokens > 0,
            "finite positive output allowance required"
        );
        let value = serde_json::to_string(terms)?;
        let connection = self.lock()?;
        connection.execute("INSERT OR IGNORE INTO requests(id,terms,state,cap,spent) VALUES (?1,?2,'pending',?3,0)", params![terms.id, value, sql_amount(terms.max_total_msat)?])?;
        let existing: String =
            connection.query_row("SELECT terms FROM requests WHERE id=?", [&terms.id], |r| {
                r.get(0)
            })?;
        ensure!(
            existing == value,
            "request identity reused with different payment terms"
        );
        Ok(())
    }

    /// Report policy and accounting without provisioning or querying a wallet.
    pub fn policy_status(&self, now_ms: u64) -> Result<serde_json::Value> {
        let policy = self.policy()?;
        let connection = self.lock()?;
        let spent = settled_today(&connection, now_ms)?;
        let reserved = pending_metered_deposits(&connection, "", now_ms)?;
        let remaining = if policy.mode == ApprovalMode::Automatic {
            policy
                .daily_budget_msat
                .unwrap_or(0)
                .saturating_sub(spent.saturating_add(reserved))
        } else {
            0
        };
        // The ceiling `automatic` mode enforces, after the default; `null`
        // when it pays any rate.
        let (input, output) = policy.rate_ceiling();
        let rate_ceiling = (input != u64::MAX || output != u64::MAX)
            .then(|| serde_json::json!({"input": input, "output": output}));
        let refused = connection
            .prepare(
                "SELECT substr(key, length('metered-over-cap/') + 1), value FROM settings
                 WHERE key LIKE 'metered-over-cap/%' ORDER BY rowid DESC LIMIT 5",
            )?
            .query_map([], |r| {
                Ok(serde_json::json!({
                    "request_id": r.get::<_, String>(0)?, "reason": r.get::<_, String>(1)?,
                }))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(serde_json::json!({
            "mode": policy.mode, "daily_budget_msat": policy.daily_budget_msat,
            "max_input_msat_per_million": policy.max_input_msat_per_million,
            "max_output_msat_per_million": policy.max_output_msat_per_million,
            "rate_ceiling_msat_per_million": rate_ceiling,
            "max_request_msat": policy.max_request_msat,
            // What a request admitted now would be capped at.
            "request_cap_msat": policy
                .request_cap_msat()
                .min(policy.daily_budget_msat.unwrap_or(u64::MAX)),
            "spent_today_msat": spent,
            "remaining_daily_budget_msat": remaining,
            // The latest bills this node refused to pay as over the cap.
            "refused_payments": refused,
        }))
    }

    /// Daily admission allowance left after recorded settled payments. The wallet balance is not consulted: a
    /// payment the wallet cannot make simply fails at payment time.
    pub fn available_budget(&self, now_ms: u64) -> Result<u64> {
        let policy = self.policy()?;
        if policy.mode == ApprovalMode::FreeOnly {
            return Ok(0);
        }
        let connection = self.lock()?;
        let committed = settled_today(&connection, now_ms)?
            .saturating_add(pending_metered_deposits(&connection, "", now_ms)?);
        Ok(policy
            .daily_budget_msat
            .unwrap_or(0)
            .saturating_sub(committed))
    }

    /// Atomically propose, pin admission terms, and approve a metered buyer
    /// request while reserving in-flight unpaid deposits against the daily
    /// budget so concurrent admissions cannot bypass it.
    pub fn accept_metered_admission(
        &self,
        terms: &RequestTerms,
        admission: &mesh_llm_payments_types::metered_wire::AdmissionTerms,
        now_ms: u64,
    ) -> Result<()> {
        terms.pricing.validate()?;
        ensure!(
            terms.max_total_msat > 0 && terms.max_total_msat <= i64::MAX as u64,
            "invalid spending limit"
        );
        ensure!(
            terms.max_output_tokens > 0,
            "finite positive output allowance required"
        );
        let terms_json = serde_json::to_string(terms)?;
        let admission_key = format!("metered-payer/{}", admission.id);
        let admission_json = serde_json::to_string(admission)?;
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute(
            "INSERT OR IGNORE INTO requests(id,terms,state,cap,spent) VALUES (?1,?2,'pending',?3,0)",
            params![terms.id, terms_json, sql_amount(terms.max_total_msat)?],
        )?;
        let existing_terms: String =
            transaction.query_row("SELECT terms FROM requests WHERE id=?", [&terms.id], |r| {
                r.get(0)
            })?;
        ensure!(
            existing_terms == terms_json,
            "request identity reused with different payment terms"
        );
        let newly_admitted = transaction.execute(
            "INSERT INTO settings(key,value) VALUES (?1,?2) ON CONFLICT(key) DO NOTHING",
            params![admission_key, admission_json],
        )? == 1;
        let existing_admission: String = transaction.query_row(
            "SELECT value FROM settings WHERE key=?",
            [&admission_key],
            |r| r.get(0),
        )?;
        ensure!(existing_admission == admission_json, "admission changed");
        let state: String =
            transaction.query_row("SELECT state FROM requests WHERE id=?", [&terms.id], |r| {
                r.get(0)
            })?;
        if state == "approved" {
            // Only a metered admission's own replay: an approval made another
            // way carries no cap.
            ensure!(
                !newly_admitted,
                "request cannot be approved in state {state}"
            );
            if admission.deposit_msat > 0 && terms.expires_at_ms <= now_ms {
                let has_deposit_charge: bool = transaction.query_row(
                    "SELECT EXISTS(SELECT 1 FROM charges WHERE request_id=?1 AND segment=0)",
                    [&terms.id],
                    |r| r.get(0),
                )?;
                if !has_deposit_charge {
                    transaction.execute(
                        "UPDATE requests SET state='failed' WHERE id=?1 AND state='approved' AND NOT EXISTS(SELECT 1 FROM charges WHERE request_id=?1)",
                        [&terms.id],
                    )?;
                    transaction.commit()?;
                    anyhow::bail!("metered admission expired before deposit started");
                }
            }
            transaction.commit()?;
            return Ok(());
        }
        ensure!(
            state == "pending",
            "request cannot be approved in state {state}"
        );
        ensure!(terms.expires_at_ms > now_ms, "request terms have expired");
        let policy: Policy = transaction
            .query_row("SELECT value FROM settings WHERE key='policy'", [], |r| {
                r.get::<_, String>(0)
            })
            .optional()?
            .map(|j| serde_json::from_str(&j))
            .transpose()?
            .unwrap_or_default();
        ensure!(
            policy.mode == ApprovalMode::Automatic,
            "paid inference is disabled by free-only policy"
        );
        policy.validate()?;
        let budget_msat = policy.daily_budget_msat.unwrap_or(0);
        // The cap this request is admitted under, fixed here: the proposed
        // one, never above the payer's per-request cap or daily budget.
        let cap = terms
            .max_total_msat
            .min(policy.request_cap_msat())
            .min(budget_msat);
        ensure!(
            admission.deposit_msat <= cap,
            "seller deposit of {} msat is above this payer's per-request cap of {cap} msat",
            admission.deposit_msat
        );
        transaction.execute(
            "UPDATE requests SET cap=?1 WHERE id=?2",
            params![sql_amount(cap)?, terms.id],
        )?;
        transaction.execute(
            "INSERT INTO settings(key,value) VALUES (?1,?2) ON CONFLICT(key) DO NOTHING",
            params![format!("metered-limit/{}", terms.id), cap.to_string()],
        )?;
        let settled_today_msat = settled_today(&transaction, now_ms)?;
        let pending_deposits_msat = pending_metered_deposits(&transaction, &terms.id, now_ms)?;
        let committed_msat = settled_today_msat.saturating_add(pending_deposits_msat);
        ensure!(
            budget_msat > committed_msat
                && budget_msat.saturating_sub(committed_msat) >= admission.deposit_msat,
            "daily payment budget exhausted: budget_msat={budget_msat}, settled_today_msat={settled_today_msat}, pending_deposits_msat={pending_deposits_msat}, deposit_msat={}",
            admission.deposit_msat
        );
        transaction.execute(
            "UPDATE requests SET state='approved' WHERE id=?",
            [&terms.id],
        )?;
        transaction.commit()?;
        Ok(())
    }

    /// Durably record that an inference request was dispatched against buyer
    /// admission `id`, so `receive_settlement` only pays for dispatched work
    /// (including after a restart).
    pub fn mark_metered_dispatched(&self, id: &str) -> Result<()> {
        self.mark_metered_dispatched_with_audit(id, false)
    }

    /// Atomically mark admission `id` dispatched and, when `audit_required` is
    /// true, record a durable `pending` receipt-audit gate so a crash or
    /// restart before the verdict arrives fails closed instead of paying.
    pub fn mark_metered_dispatched_with_audit(&self, id: &str, audit_required: bool) -> Result<()> {
        let mut connection = self.lock()?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO settings(key,value) VALUES (?1,'1')
             ON CONFLICT(key) DO UPDATE SET value='1'",
            [format!("metered-dispatched/{id}")],
        )?;
        if audit_required {
            tx.execute(
                "INSERT INTO settings(key,value) VALUES (?1,?2)
                 ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                params![format!("metered-audit/{id}"), AuditGate::Pending.as_str()],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Clear the dispatched marker (and any pending audit gate) for an open
    /// buyer admission that the host proved was never sent to the seller, so
    /// the ticket can be reused instead of stranding future requests. Never
    /// clears a closed request or one that already has a pinned settlement.
    pub fn unmark_metered_dispatched(&self, id: &str) -> Result<bool> {
        let mut connection = self.lock()?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let key = format!("metered-dispatched/{id}");
        let audit_key = format!("metered-audit/{id}");
        let settlement_key = format!("metered-settlement/{id}");
        let changed = tx.execute(
            "DELETE FROM settings
             WHERE key = ?1
               AND EXISTS (SELECT 1 FROM requests WHERE id = ?2 AND state = 'approved')
               AND NOT EXISTS (SELECT 1 FROM settings WHERE key = ?3)
               AND NOT EXISTS (SELECT 1 FROM settings WHERE key = ?4 AND value != 'pending')",
            params![key, id, settlement_key, audit_key],
        )?;
        if changed == 1 {
            tx.execute("DELETE FROM settings WHERE key = ?1", [audit_key])?;
        }
        tx.commit()?;
        Ok(changed == 1)
    }

    /// Current receipt-audit gate state for buyer admission `id`, if the
    /// selected attempt required an audit.
    pub fn metered_audit_gate(&self, id: &str) -> Result<Option<AuditGate>> {
        self.get_setting(&format!("metered-audit/{id}"))?
            .map(|value| AuditGate::parse(&value))
            .transpose()
    }

    /// Resolve a pending receipt-audit gate to a terminal verdict (`Allowed`
    /// or `Withheld`). Returns `true` when the gate is now in `target`, or
    /// `false` if it was already resolved to a different terminal verdict.
    /// Once `Withheld`, a gate never transitions to `Allowed`.
    pub fn resolve_metered_audit_gate(&self, id: &str, target: AuditGate) -> Result<bool> {
        ensure!(
            matches!(target, AuditGate::Allowed | AuditGate::Withheld),
            "audit gate resolution must be terminal"
        );
        let mut connection = self.lock()?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let key = format!("metered-audit/{id}");
        let current: Option<String> = tx
            .query_row("SELECT value FROM settings WHERE key = ?1", [&key], |r| {
                r.get(0)
            })
            .optional()?;
        let result = match current.as_deref().map(AuditGate::parse).transpose()? {
            Some(AuditGate::Pending) => {
                tx.execute(
                    "UPDATE settings SET value = ?1 WHERE key = ?2",
                    params![target.as_str(), key],
                )?;
                true
            }
            Some(existing) => existing == target,
            None => false,
        };
        tx.commit()?;
        Ok(result)
    }

    /// Whether an inference request was durably dispatched for admission `id`.
    pub fn is_metered_dispatched(&self, id: &str) -> Result<bool> {
        Ok(self
            .get_setting(&format!("metered-dispatched/{id}"))?
            .is_some())
    }

    /// Whether the ledger holds an approved, undispatched metered buyer
    /// admission for `(peer, model)` that the seller may still honor (either a
    /// zero-deposit warm admission or one whose deposit was started or paid).
    pub fn has_open_metered_admission(&self, peer: &str, model: &str) -> Result<bool> {
        Ok(self.lock()?.query_row(
            "SELECT EXISTS(
                 SELECT 1
                 FROM requests r
                 JOIN settings s ON s.key = 'metered-payer/' || r.id
                 WHERE r.state = 'approved'
                   AND json_extract(r.terms, '$.peer') = ?1
                   AND json_extract(r.terms, '$.model') = ?2
                   AND NOT EXISTS (
                       SELECT 1 FROM settings d
                       WHERE d.key = 'metered-dispatched/' || r.id
                   )
                   AND (
                       CAST(json_extract(s.value, '$.deposit_msat') AS INTEGER) = 0
                       OR EXISTS (
                           SELECT 1 FROM charges c
                           WHERE c.request_id = r.id
                             AND c.segment = 0
                             AND c.state IN ('pending', 'succeeded')
                       )
                   )
             )",
            params![peer, model],
            |r| r.get(0),
        )?)
    }

    pub fn approve(&self, id: &str, now_ms: u64) -> Result<()> {
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (state, json): (String, String) =
            transaction.query_row("SELECT state,terms FROM requests WHERE id=?", [id], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?;
        if state == "approved" {
            return Ok(());
        }
        ensure!(
            state == "pending",
            "request cannot be approved in state {state}"
        );
        let terms: RequestTerms = serde_json::from_str(&json)?;
        ensure!(terms.expires_at_ms > now_ms, "request terms have expired");
        let policy_json: Option<String> = transaction
            .query_row("SELECT value FROM settings WHERE key='policy'", [], |r| {
                r.get(0)
            })
            .optional()?;
        let policy: Policy = policy_json
            .map(|j| serde_json::from_str(&j))
            .transpose()?
            .unwrap_or_default();
        let manual_send = terms.model == "wallet-send" && terms.peer == "wallet-send";
        ensure!(
            policy.mode == ApprovalMode::Automatic || manual_send,
            "paid inference is disabled by free-only policy"
        );
        if policy.mode == ApprovalMode::Automatic && !manual_send {
            policy.validate()?;
            // No reservation: approval only needs recorded budget left today.
            // Already-approved work settles even if concurrent work overshoots.
            let budget_msat = policy.daily_budget_msat.unwrap_or(0);
            let settled_today_msat = settled_today(&transaction, now_ms)?;
            ensure!(
                budget_msat > settled_today_msat,
                "daily payment budget exhausted: budget_msat={budget_msat}, settled_today_msat={settled_today_msat}"
            );
        }
        transaction.execute("UPDATE requests SET state='approved' WHERE id=?", [id])?;
        transaction.commit()?;
        Ok(())
    }

    /// Metered buyer only: on the seller's authoritative Complete, retire a
    /// deposit charge that was never submitted (`prepared`) without the
    /// failed-request cascade. A `pending` (possibly
    /// submitted) deposit is untouched until wallet facts resolve it. Returns
    /// whether a charge was retired; replays return `false`.
    pub fn retire_unsubmitted_metered_deposit(&self, id: &str) -> Result<bool> {
        let mut connection = self.lock()?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let metered: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM settings WHERE key='metered-payer/'||?1)",
            [id],
            |r| r.get(0),
        )?;
        ensure!(metered, "not a metered buyer request");
        // `retired` is terminal and outside ('prepared','pending'), so
        // reconcile ignores it and `finish` can complete the request.
        let changed = tx.execute(
            "UPDATE charges SET state='retired' WHERE request_id=?1 AND segment=0 AND state='prepared'",
            [id],
        )?;
        tx.commit()?;
        Ok(changed == 1)
    }

    /// Fail legacy input charges never submitted: paying now buys nothing.
    /// Leave segment 1 and wallet-send alone. Metered requests are excluded:
    /// their recovery observes existing charges without submitting prepared ones.
    /// Run only while opening the exclusively locked service.
    pub fn fail_unsubmitted_legacy_input_charges(&self) -> Result<()> {
        let mut connection = self.lock()?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE charges SET state='failed' WHERE segment=0 AND state='prepared' AND request_id IN (SELECT id FROM requests WHERE json_extract(terms,'$.peer')!='wallet-send') AND NOT EXISTS(SELECT 1 FROM settings WHERE key='metered-payer/' || charges.request_id)",
            [],
        )?;
        finalize_terminal_requests(&tx)?;
        tx.commit()?;
        Ok(())
    }

    /// Close no-charge approvals only at startup, before live approvals.
    /// Exclude metered requests: trusted requests can owe a final invoice
    /// without ever having a deposit charge.
    pub fn close_abandoned_approvals(&self) -> Result<()> {
        self.lock()?.execute("UPDATE requests SET state='failed' WHERE state='approved' AND NOT EXISTS(SELECT 1 FROM charges WHERE request_id=requests.id) AND NOT EXISTS(SELECT 1 FROM settings WHERE key='metered-payer/'||requests.id)", [])?;
        Ok(())
    }

    /// The terms of one request, if proposed.
    pub fn request_terms(&self, id: &str) -> Result<Option<RequestTerms>> {
        let connection = self.lock()?;
        let terms: Option<String> = connection
            .query_row("SELECT terms FROM requests WHERE id=?1", [id], |r| r.get(0))
            .optional()?;
        terms
            .map(|terms| serde_json::from_str(&terms).map_err(Into::into))
            .transpose()
    }

    /// Serialize cancellation with approval and charge preparation in SQLite.
    /// Any recorded charge retains ownership of settlement.
    pub fn cancel_unstarted(&self, id: &str) -> Result<()> {
        self.lock()?.execute("UPDATE requests SET state='rejected' WHERE id=?1 AND state IN ('pending','approved') AND NOT EXISTS(SELECT 1 FROM charges WHERE request_id=?1)", [id])?;
        Ok(())
    }

    pub fn reject(&self, id: &str) -> Result<()> {
        let changed = self.lock()?.execute(
            "UPDATE requests SET state='rejected' WHERE id=? AND state='pending'",
            [id],
        )?;
        ensure!(changed == 1, "only pending requests may be rejected");
        Ok(())
    }

    pub fn requests(&self) -> Result<Vec<RequestRecord>> {
        let connection = self.lock()?;
        let mut statement =
            connection.prepare("SELECT terms,state,spent FROM requests ORDER BY rowid DESC")?;
        let rows = statement.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get(1)?, read_amount(r, 2)?))
        })?;
        rows.map(|row| {
            let (terms, state, spent_msat) = row?;
            Ok(RequestRecord {
                terms: serde_json::from_str(&terms)?,
                state,
                spent_msat,
            })
        })
        .collect()
    }

    /// Open buyer requests (excluding manual `wallet-send` rows), filtered in
    /// SQL so periodic recovery never scans or parses completed history.
    pub fn approved_buyer_requests(&self) -> Result<Vec<RequestTerms>> {
        let connection = self.lock()?;
        let mut statement = connection.prepare(
            "SELECT terms FROM requests
             WHERE state = 'approved'
               AND json_extract(terms, '$.peer') != 'wallet-send'
             ORDER BY rowid DESC",
        )?;
        let rows = statement.query_map([], |r| r.get::<_, String>(0))?;
        rows.map(|row| Ok(serde_json::from_str(&row?)?)).collect()
    }

    pub fn request_state(&self, id: &str) -> Result<Option<String>> {
        Ok(self
            .lock()?
            .query_row("SELECT state FROM requests WHERE id=?", [id], |r| r.get(0))
            .optional()?)
    }

    pub fn charge_state(&self, hash: &str) -> Result<Option<String>> {
        Ok(self
            .lock()?
            .query_row("SELECT state FROM charges WHERE hash=?", [hash], |r| {
                r.get(0)
            })
            .optional()?)
    }

    /// Persist the uncertainty boundary before making any submission call.
    /// The payment service serializes this with wallet I/O.
    pub fn begin_submission(&self, hash: &str) -> Result<()> {
        let changed = self.lock()?.execute(
            "UPDATE charges SET state='pending' WHERE hash=? AND state='prepared'",
            [hash],
        )?;
        ensure!(changed == 1, "payment submission already started");
        Ok(())
    }

    pub fn fail_authorization_if_idle(&self, id: &str) -> Result<()> {
        self.lock()?.execute("UPDATE requests SET state='failed' WHERE id=?1 AND state='approved' AND NOT EXISTS(SELECT 1 FROM charges WHERE request_id=?1 AND state IN ('prepared','pending'))", [id])?;
        Ok(())
    }

    pub fn fail_uncharged_authorization(&self, id: &str) -> Result<()> {
        self.lock()?.execute(
            "UPDATE requests SET state='failed' WHERE id=?1 AND state='approved' AND NOT EXISTS(SELECT 1 FROM charges WHERE request_id=?1)",
            [id],
        )?;
        Ok(())
    }

    pub fn has_segment_charge(&self, id: &str, segment: u32) -> Result<bool> {
        Ok(self.lock()?.query_row(
            "SELECT EXISTS(SELECT 1 FROM charges WHERE request_id=?1 AND segment=?2)",
            params![id, segment],
            |r| r.get(0),
        )?)
    }

    /// Only call after the provider guarantees that this attempt did not submit.
    pub fn fail_unsubmitted(&self, hash: &str) -> Result<()> {
        let mut connection = self.lock()?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE charges SET state='failed' WHERE hash=? AND state IN ('prepared','pending')",
            [hash],
        )?;
        finalize_terminal_requests(&tx)?;
        tx.commit()?;
        Ok(())
    }

    /// Repair terminal requests left behind by an older process or a crash.
    pub fn finalize_terminal_requests(&self) -> Result<()> {
        let connection = self.lock()?;
        finalize_terminal_requests(&connection)
    }

    /// Commit intent before contacting the wallet. A segment/hash can never be
    /// repurposed; errors retain the payment intent until reconciliation.
    pub fn prepare_charge(&self, charge: &Charge) -> Result<bool> {
        ensure!(
            charge.max_total_msat >= charge.amount_msat,
            "charge cap below amount"
        );
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<(String, String, u64, u64)> = transaction
            .query_row(
                "SELECT hash,invoice,amount,max_total FROM charges WHERE request_id=?1 AND segment=?2",
                params![charge.request_id, charge.segment],
                |r| Ok((r.get(0)?, r.get(1)?, read_amount(r, 2)?, read_amount(r, 3)?)),
            )
            .optional()?;
        if let Some((hash, invoice, amount, cap)) = existing {
            ensure!(
                hash == charge.invoice.payment_hash
                    && invoice == charge.invoice.bolt11
                    && amount == charge.amount_msat
                    && cap == charge.max_total_msat,
                "segment already has different payment terms"
            );
            return Ok(false);
        }
        charge
            .invoice
            .validate_payment(charge.amount_msat, crate::now_ms())?;
        let state: String = transaction.query_row(
            "SELECT state FROM requests WHERE id=?",
            [&charge.request_id],
            |r| r.get(0),
        )?;
        ensure!(state == "approved", "request is not approved");
        let failed: bool = transaction.query_row(
            "SELECT EXISTS(SELECT 1 FROM charges WHERE request_id=? AND state='failed')",
            [&charge.request_id],
            |r| r.get(0),
        )?;
        ensure!(!failed, "request has a failed payment");
        // Admission checks today's recorded spending. Approved work must
        // settle even when other requests have since exhausted that allowance.
        transaction.execute("INSERT INTO charges(hash,request_id,segment,invoice,amount,max_total,state,total) VALUES (?1,?2,?3,?4,?5,?6,'prepared',0)", params![charge.invoice.payment_hash,charge.request_id,charge.segment,charge.invoice.bolt11,sql_amount(charge.amount_msat)?,sql_amount(charge.max_total_msat)?])?;
        transaction.commit()?;
        Ok(true)
    }

    pub fn reconcile(&self, payment: &Transaction, now_ms: u64) -> Result<()> {
        ensure!(
            !payment.inbound,
            "cannot reconcile outgoing charge with incoming payment"
        );
        let hash = payment
            .payment_hash
            .as_ref()
            .context("missing payment hash")?;
        if payment.status == PaymentStatus::Pending {
            return Ok(());
        }
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (state, request_id, amount): (String, String, u64) = transaction.query_row(
            "SELECT state,request_id,amount FROM charges WHERE hash=?",
            [hash],
            |r| Ok((r.get(0)?, r.get(1)?, read_amount(r, 2)?)),
        )?;
        if !matches!(state.as_str(), "prepared" | "pending") {
            return Ok(());
        }
        let (state, total) = if payment.status == PaymentStatus::Succeeded {
            ensure!(
                payment.amount_msat >= amount,
                "wallet settled less than the requested amount"
            );
            (
                "succeeded",
                payment
                    .amount_msat
                    .checked_add(payment.fee_msat)
                    .context("payment total overflow")?,
            )
        } else {
            ("failed", 0)
        };
        // Record the actual debit even if a provider violates its fee guarantee.
        // Keeping real spend prevents an erroneous provider from resetting budget.
        // Bucket by local `now_ms`, never the wallet's `settled_at_ms`: a wallet
        // reporting 0 or Unix seconds would otherwise place spend in 1970 and
        // silently disable the daily budget.
        transaction.execute(
            "UPDATE charges SET state=?1,total=?2,settled_day=?3 WHERE hash=?4",
            params![
                state,
                sql_amount(total)?,
                sql_amount(now_ms / DAY_MS)?,
                hash
            ],
        )?;
        transaction.execute(
            "UPDATE requests SET spent=spent+?1 WHERE id=?2",
            params![sql_amount(total)?, request_id],
        )?;
        finalize_terminal_requests(&transaction)?;
        transaction.commit()?;
        Ok(())
    }

    pub fn pending_charges(&self) -> Result<Vec<Charge>> {
        let connection = self.lock()?;
        let mut statement = connection.prepare("SELECT request_id,segment,invoice,amount,max_total FROM charges WHERE state IN ('prepared','pending')")?;
        let rows = statement.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get(1)?,
                r.get::<_, String>(2)?,
                read_amount(r, 3)?,
                read_amount(r, 4)?,
            ))
        })?;
        rows.map(|row| {
            let (request_id, segment, invoice, amount_msat, max_total_msat) = row?;
            Ok(Charge {
                request_id,
                segment,
                invoice: Invoice::parse(&invoice)?,
                amount_msat,
                max_total_msat,
            })
        })
        .collect()
    }

    pub fn finish(&self, id: &str) -> Result<()> {
        let connection = self.lock()?;
        let changed = connection.execute("UPDATE requests SET state='completed' WHERE id=?1 AND state='approved' AND NOT EXISTS(SELECT 1 FROM charges WHERE request_id=?1 AND state IN ('prepared','pending'))", [id])?;
        let completed: bool = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM requests WHERE id=? AND state='completed')",
            [id],
            |r| r.get(0),
        )?;
        ensure!(
            changed == 1 || completed,
            "request has uncertain payments or is not approved"
        );
        Ok(())
    }
}

fn finalize_terminal_requests(connection: &Connection) -> Result<()> {
    let has_approved: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM requests WHERE state='approved')",
        [],
        |r| r.get(0),
    )?;
    if !has_approved {
        return Ok(());
    }
    connection.execute("UPDATE charges SET state='failed' WHERE state='prepared' AND EXISTS(SELECT 1 FROM charges sibling WHERE sibling.request_id=charges.request_id AND sibling.state='failed')", [])?;
    // Failure revokes unused authorization, but cannot release any uncertain
    // sibling charge. A send has only one charge and can close on success.
    connection.execute("UPDATE requests SET state=CASE WHEN EXISTS(SELECT 1 FROM charges WHERE request_id=requests.id AND state='failed') THEN 'failed' ELSE 'completed' END WHERE state='approved' AND NOT EXISTS(SELECT 1 FROM charges WHERE request_id=requests.id AND state IN ('prepared','pending')) AND (EXISTS(SELECT 1 FROM charges WHERE request_id=requests.id AND state='failed') OR (json_extract(terms,'$.peer')='wallet-send' AND EXISTS(SELECT 1 FROM charges WHERE request_id=requests.id AND state='succeeded')))", [])?;
    Ok(())
}

fn sql_amount(value: u64) -> Result<i64> {
    value
        .try_into()
        .context("payment amount exceeds ledger range")
}

fn read_amount(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<u64> {
    let value: i64 = row.get(index)?;
    value
        .try_into()
        .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(index, value))
}

/// Recorded successful payments settled today, including actual wallet fees.
fn settled_today(connection: &rusqlite::Connection, now_ms: u64) -> Result<u64> {
    Ok(connection.query_row(
        "SELECT COALESCE(SUM(total),0) FROM charges WHERE state='succeeded' AND settled_day=?",
        [sql_amount(now_ms / DAY_MS)?],
        |r| read_amount(r, 0),
    )?)
}

/// Deposits committed by currently open metered buyer admissions whose deposit
/// charge is still active or whose uncharged approval has not yet expired.
fn pending_metered_deposits(
    connection: &rusqlite::Connection,
    exclude_id: &str,
    now_ms: u64,
) -> Result<u64> {
    let mut statement = connection.prepare(
        "SELECT CAST(json_extract(s.value, '$.deposit_msat') AS INTEGER),
                CAST(json_extract(r.terms, '$.expires_at_ms') AS INTEGER),
                c.state,
                c.invoice
         FROM requests r
         JOIN settings s ON s.key = 'metered-payer/' || r.id
         LEFT JOIN charges c ON c.request_id = r.id AND c.segment = 0
         WHERE r.state = 'approved'
           AND r.id != ?1
           AND (c.state IS NULL OR c.state NOT IN ('succeeded', 'failed', 'retired'))",
    )?;
    let rows = statement.query_map([exclude_id], |r| {
        Ok((
            read_amount(r, 0)?,
            read_amount(r, 1)?,
            r.get::<_, Option<String>>(2)?,
            r.get::<_, Option<String>>(3)?,
        ))
    })?;
    let mut total = 0u64;
    for row in rows {
        let (deposit_msat, terms_expires_at_ms, charge_state, bolt11) = row?;
        let active = match charge_state.as_deref() {
            Some("pending") => true,
            Some("prepared") => bolt11
                .as_deref()
                .and_then(|raw| Invoice::parse(raw).ok())
                .is_some_and(|invoice| invoice.expires_at_ms > now_ms),
            None => terms_expires_at_ms > now_ms,
            _ => false,
        };
        if active {
            total = total.saturating_add(deposit_msat);
        }
    }
    Ok(total)
}
