//! Seller-side coarse operations behind `payments.v1`: token-metered billing.
//! The host keeps the transport, the backend and delivery; these own every
//! ledger and wallet step of admitting, depositing, settling and recovering a
//! paid request. No inference or delivery gate lives here.

use std::time::Duration;

use anyhow::{Context, Result, ensure};
use mesh_llm_payments_types::contract::{
    FinalBill, ServeAdmitRequest, ServeAdmitResponse, ServeRecoverResponse, ServeSettleRequest,
    SettledReceived,
};

use crate::invoice::Invoice;
use crate::ledger::metered::{MeteredOutcome, MeteredRequest, MeteredSettlement, MeteredStatus};
use crate::ledger::metered_invoices::{MeteredInvoice, MeteredInvoiceKind};
use crate::lifetimes::{DEPOSIT_INVOICE_EXPIRY_SECS, FINAL_INVOICE_EXPIRY_SECS};
use crate::service::{Arrival, PaymentService};
use crate::wallet::{PaymentStatus, Transaction};

/// Bound on the in-memory good-standing cache. Trust is an optimization, not
/// a durable registry; money and debt stay in the ledger.
const STANDING_CACHE: usize = 1024;

/// Bound on cached receiving-wallet records for settled final invoices.
const FINAL_SETTLEMENT_CACHE: usize = 1024;

/// How long admission waits for a buyer's in-flight final payments to land
/// before counting them as strikes. Well inside the buyer's admission timeout.
#[cfg(not(test))]
const STRIKE_SETTLEMENT_WAIT: std::time::Duration = std::time::Duration::from_secs(10);
#[cfg(test)]
const STRIKE_SETTLEMENT_WAIT: std::time::Duration = std::time::Duration::from_millis(300);
const STRIKE_SETTLEMENT_POLL: std::time::Duration = std::time::Duration::from_millis(100);

/// Grace period past an unpaid deposit invoice's local expiry before retiring
/// it from periodic sweeps, guarding against clock skew between local and
/// remote wallets.
pub(crate) const EXPIRED_DEPOSIT_RETIRE_GRACE_MS: u64 = 5 * 60 * 1_000;

/// Upper bound on the wallet lookup when checking whether an expired deposit
/// can be retired during re-quoting; a slow wallet fails closed.
const DEPOSIT_RETIRE_LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);

fn deposit_past_retire_grace(expires_at_ms: u64, now_ms: u64) -> bool {
    expires_at_ms.saturating_add(EXPIRED_DEPOSIT_RETIRE_GRACE_MS) <= now_ms
}

impl PaymentService {
    /// Unpaid final invoices for `buyer`, after giving ones still in flight a
    /// short chance to settle. A buyer sending requests back to back pays each
    /// final a second or two after its response, so the newest finals are
    /// normally unpaid only because Lightning has not finished yet. Refusing
    /// at that moment would turn ordinary sequential traffic into spurious
    /// refusals. A buyer that really stopped paying is still refused once the
    /// wait ends.
    pub async fn settled_strikes(&self, buyer: &str) -> Result<u64> {
        let deadline = tokio::time::Instant::now() + STRIKE_SETTLEMENT_WAIT;
        loop {
            let strikes = self.ledger.metered_unpaid_finals(buyer)?;
            if strikes < crate::ledger::metered::STRIKE_LIMIT
                || tokio::time::Instant::now() >= deadline
            {
                return Ok(strikes);
            }
            tokio::time::sleep(STRIKE_SETTLEMENT_POLL).await;
        }
    }

    /// Admit one request at the seller's current prices. Buyers at the strike
    /// limit are refused; buyers in good standing are admitted without a
    /// deposit and dispatch is claimed here; everyone else is quoted the
    /// operator's flat deposit. Replaying the same terms before
    /// dispatch returns the same answer; a request already dispatched or
    /// finalized is reported as replayed: never a second dispatch.
    pub async fn serve_admit(&self, request: ServeAdmitRequest) -> Result<ServeAdmitResponse> {
        let ServeAdmitRequest {
            billing_revision: _,
            request_id,
            buyer,
            model,
            pricing,
        } = request;
        if let Some(owner) = self.ledger.metered_owner(&request_id)? {
            ensure!(owner == buyer, "request belongs to another buyer");
            if self.ledger.metered_past_admission(&request_id)? {
                return Ok(ServeAdmitResponse::Replayed { request_id });
            }
        }
        ensure!(
            self.ledger.pricing()?.get(&model) == Some(&pricing),
            "seller prices changed"
        );
        let strikes = self.settled_strikes(&buyer).await?;
        if strikes >= crate::ledger::metered::STRIKE_LIMIT {
            return Ok(ServeAdmitResponse::Blocked {
                reason: format!("buyer has {strikes} unpaid final invoices"),
            });
        }
        let require_deposit = !self.metered_trusted(&buyer).await?;
        let deposit = self.ledger.metered_admit(&MeteredRequest {
            id: &request_id,
            peer: &buyer,
            model: &model,
            pricing: &pricing,
            require_deposit,
        })?;
        // The minimum recorded at admission, so a replay restates the same
        // terms the buyer saved even if the operator has changed it since.
        let min_payment_msat = self.ledger.metered_min_payment_msat(&request_id)?;
        if deposit == 0 {
            ensure!(
                self.ledger.metered_claim_dispatch(&request_id, &buyer)?,
                "request already dispatched"
            );
            return Ok(ServeAdmitResponse::Admitted {
                request_id,
                min_payment_msat,
            });
        }
        let invoice = self
            .metered_invoice(&request_id, &buyer, MeteredInvoiceKind::Deposit, deposit)
            .await?
            .context("deposit invoice missing")?;
        Ok(ServeAdmitResponse::Deposit {
            request_id,
            invoice,
            min_payment_msat,
        })
    }

    /// Wait for the admitted deposit to settle in the receiving wallet, record
    /// it paid and claim the once-only dispatch. Bounded by the deposit
    /// invoice's lifetime.
    pub async fn serve_deposit_confirmed(&self, request_id: &str) -> Result<SettledReceived> {
        let receipt = self
            .ledger
            .metered_invoice(request_id, MeteredInvoiceKind::Deposit)?
            .context("no deposit was requested for this request")?;
        let payment = self.settle_received(&receipt.invoice).await?;
        ensure!(
            self.ledger
                .metered_claim_dispatch(request_id, &receipt.peer)?,
            "request already dispatched"
        );
        Ok(settled(&payment))
    }

    /// Bill the backend-reported usage at the admitted rates, apply the paid
    /// deposit and issue the final invoice for any remainder. Idempotent:
    /// a retry returns the stored bill and the same invoice.
    pub async fn serve_settle(&self, request: ServeSettleRequest) -> Result<FinalBill> {
        let ServeSettleRequest { request_id, usage } = request;
        let settlement = self
            .ledger
            .metered_finalize(&request_id, MeteredOutcome::Usage(usage))?;
        self.final_bill(&request_id, settlement).await
    }

    /// Close a request without usage: the deposit stays received, no bill, no
    /// invoice, no debt, no strike. Terminal and idempotent.
    pub fn serve_abandon(&self, request_id: &str) -> Result<()> {
        self.ledger
            .metered_finalize(request_id, MeteredOutcome::Abandoned)?;
        Ok(())
    }

    /// A buyer refetches the outcome of a request after a disconnect or
    /// restart. Refreshes payment facts from the wallet; never dispatches.
    pub async fn serve_recover(&self, request_id: &str) -> Result<ServeRecoverResponse> {
        self.ledger
            .metered_owner(request_id)?
            .context("unknown metered request")?;
        self.metered_refresh(request_id).await?;
        self.serve_recover_cached(request_id).await
    }

    /// Return the stored outcome of `request_id` without querying the wallet,
    /// used when a peer repeats `Recover` within its pacing cooldown.
    pub async fn serve_recover_cached(&self, request_id: &str) -> Result<ServeRecoverResponse> {
        self.ledger
            .metered_owner(request_id)?
            .context("unknown metered request")?;
        let settlement = self.ledger.metered_settlement(request_id)?;
        Ok(match settlement.status {
            MeteredStatus::Admitted => ServeRecoverResponse::Pending,
            MeteredStatus::Abandoned => ServeRecoverResponse::Abandoned,
            MeteredStatus::Billed | MeteredStatus::Settled => ServeRecoverResponse::Billed {
                bill: self.final_bill(request_id, settlement).await?,
            },
        })
    }

    /// Wait for `invoice` to settle and record it received; returns the
    /// receiving wallet's record of the payment.
    pub async fn settle_received(&self, invoice: &Invoice) -> Result<Transaction> {
        let payment = self.wait_received(invoice).await?;
        self.record_received(&invoice.payment_hash).await?;
        Ok(payment)
    }

    /// [`Self::settle_received`] that gives up after `deadline`. Giving up
    /// records nothing: the invoice stays `unpaid` (a strike for a final) and
    /// periodic reconciliation still records a payment that lands later.
    pub async fn settle_received_within(
        &self,
        invoice: &Invoice,
        deadline: Duration,
    ) -> Result<Transaction> {
        let payment = self.wait_received_within(invoice, deadline).await?;
        self.record_received(&invoice.payment_hash).await?;
        Ok(payment)
    }

    /// The receiving wallet's record of `invoice`, for an observer that wants
    /// the wallet's numbers without waiting: takes the cached transaction
    /// observed by `refresh_invoice` when present, otherwise queries the wallet
    /// within `deadline`. Returns `None` unless a succeeded inbound payment of
    /// this invoice covers it. Never mutates the ledger and never errors.
    pub async fn received_settlement(
        &self,
        invoice: &Invoice,
        deadline: Duration,
    ) -> Option<SettledReceived> {
        {
            let mut cache = self
                .received_settlements
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(index) = cache
                .iter()
                .rposition(|(hash, _)| hash == &invoice.payment_hash)
            {
                return cache.remove(index).map(|(_, settled)| settled);
            }
        }
        let amount = invoice.amount_msat?;
        let payment = tokio::time::timeout(deadline, async {
            self.wallet().await?.lookup(&invoice.payment_hash).await
        })
        .await
        .ok()?
        .ok()??;
        crate::service::validate_payment_update(&payment, &invoice.payment_hash, true).ok()?;
        (payment.status == PaymentStatus::Succeeded
            && crate::service::incoming_covers(&payment, amount))
        .then(|| settled(&payment))
    }

    /// A confirmed cold deposit establishes standing immediately. Subsequent
    /// work overlaps final settlement, bounded separately by unpaid finals.
    async fn record_received(&self, hash: &str) -> Result<()> {
        if let Some(receipt) = self.ledger.mark_metered_received(hash)?
            && (receipt.kind == MeteredInvoiceKind::Deposit
                || self.ledger.metered_settlement(&receipt.request_id)?.status
                    == MeteredStatus::Settled)
        {
            self.note_settled(&receipt.peer).await;
        }
        Ok(())
    }

    pub async fn arrival(&self, invoice: &Invoice, deadline: Duration) -> Result<bool> {
        Ok(self.wait_arrival(invoice, deadline).await? == Arrival::Claiming)
    }

    async fn final_bill(
        &self,
        request_id: &str,
        settlement: MeteredSettlement,
    ) -> Result<FinalBill> {
        let usage = settlement.usage.context("request was abandoned")?;
        let bill_msat = settlement.bill_msat.context("request was abandoned")?;
        let peer = self
            .ledger
            .metered_owner(request_id)?
            .context("unknown metered request")?;
        let invoice = if settlement.remaining_msat > 0 {
            self.metered_invoice(
                request_id,
                &peer,
                MeteredInvoiceKind::Final,
                settlement.remaining_msat,
            )
            .await?
        } else {
            None
        };
        let settled = self.ledger.metered_settlement(request_id)?.status == MeteredStatus::Settled;
        if settled {
            self.note_settled(&peer).await;
        }
        Ok(FinalBill {
            usage,
            bill_msat,
            deposit_msat: settlement.deposit_paid_msat,
            remaining_msat: settlement.remaining_msat,
            settled,
            invoice,
        })
    }

    /// Serialize invoice creation and reuse the exact persisted invoice on
    /// retry, so a request never carries two invoices of one kind.
    async fn metered_invoice(
        &self,
        request_id: &str,
        peer: &str,
        kind: MeteredInvoiceKind,
        amount: u64,
    ) -> Result<Option<Invoice>> {
        if amount == 0 {
            return Ok(None);
        }
        let _guard = self.invoice_lock.lock().await;
        if let Some(receipt) = self.ledger.metered_invoice(request_id, kind)? {
            ensure!(
                receipt.peer == peer && receipt.invoice.amount_msat == Some(amount),
                "invoice terms changed"
            );
            return Ok(Some(receipt.invoice));
        }
        let expiry = match kind {
            MeteredInvoiceKind::Deposit => DEPOSIT_INVOICE_EXPIRY_SECS,
            MeteredInvoiceKind::Final => FINAL_INVOICE_EXPIRY_SECS,
        };
        let invoice = self
            .wallet()
            .await?
            .create_invoice(Some(amount), expiry)
            .await?;
        ensure!(
            invoice.amount_msat == Some(amount),
            "wallet changed invoice amount"
        );
        self.ledger.record_metered_invoice(&MeteredInvoice {
            request_id: request_id.into(),
            peer: peer.into(),
            kind,
            invoice: invoice.clone(),
            paid: false,
        })?;
        Ok(Some(invoice))
    }

    /// Refresh incoming facts for one request from the wallet. Observes unpaid
    /// finals without retiring debt on expiry; retires expired unpaid deposits
    /// only after the post-expiry grace period confirms no payment arrived.
    pub async fn metered_refresh(&self, request_id: &str) -> Result<()> {
        for receipt in self.ledger.metered_invoices(Some(request_id))? {
            if !receipt.paid {
                self.refresh_invoice(&receipt).await?;
            }
        }
        Ok(())
    }

    /// Refresh every unpaid metered invoice. Used by periodic reconciliation
    /// so a payment observed late still clears a strike.
    pub async fn metered_refresh_all(&self) -> Result<()> {
        let mut first_error = None;
        for receipt in self.ledger.unpaid_metered_invoices()? {
            if let Err(error) = self.refresh_invoice(&receipt).await {
                first_error.get_or_insert(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    /// Whether `request_id`'s deposit invoice (if any) has been safely retired
    /// after expiry and wallet confirmation so an unpaid admission can be
    /// replaced without risking a late deposit payment landing on it.
    ///
    /// Returns `true` immediately for zero-deposit (warm) admissions or
    /// already-retired deposits, and `false` while a deposit invoice is paid,
    /// still active, or within the post-expiry grace window. Once past grace,
    /// invokes `allow_lookup` before running one bounded wallet lookup, failing
    /// closed (`Ok(false)`) when rate-limited, timed out, or errored.
    pub async fn deposit_safely_retired(
        &self,
        request_id: &str,
        allow_lookup: impl FnOnce() -> bool,
    ) -> Result<bool> {
        let Some(receipt) = self
            .ledger
            .metered_invoice(request_id, MeteredInvoiceKind::Deposit)?
        else {
            return Ok(true);
        };
        if receipt.paid {
            return Ok(false);
        }
        if self.ledger.metered_deposit_retired(request_id)? {
            return Ok(true);
        }
        if !deposit_past_retire_grace(receipt.invoice.expires_at_ms, crate::now_ms()) {
            return Ok(false);
        }
        if !allow_lookup() {
            return Ok(false);
        }
        if !matches!(
            tokio::time::timeout(
                DEPOSIT_RETIRE_LOOKUP_TIMEOUT,
                self.refresh_invoice(&receipt),
            )
            .await,
            Ok(Ok(_))
        ) {
            return Ok(false);
        }
        self.ledger.metered_deposit_retired(request_id)
    }

    /// Observe one issued invoice without altering an unpaid final debt on
    /// expiry. Returns receiving wallet numbers when the invoice is observed
    /// paid; retires an expired deposit once wallet lookup confirms it went
    /// unpaid so sweeps stop polling it.
    pub async fn refresh_invoice(
        &self,
        receipt: &MeteredInvoice,
    ) -> Result<Option<SettledReceived>> {
        let payment = self
            .wallet()
            .await?
            .lookup(&receipt.invoice.payment_hash)
            .await?;
        let Some(payment) = payment else {
            if receipt.kind == MeteredInvoiceKind::Deposit
                && deposit_past_retire_grace(receipt.invoice.expires_at_ms, crate::now_ms())
            {
                self.ledger
                    .retire_expired_metered_deposit(&receipt.invoice.payment_hash)?;
            }
            return Ok(None);
        };
        crate::service::validate_payment_update(&payment, &receipt.invoice.payment_hash, true)?;
        if payment.status == PaymentStatus::Succeeded {
            ensure!(
                crate::service::incoming_covers(
                    &payment,
                    receipt.invoice.amount_msat.context("amountless invoice")?,
                ),
                "incoming underpayment"
            );
            let numbers = settled(&payment);
            if receipt.kind == MeteredInvoiceKind::Final {
                let mut cache = self
                    .received_settlements
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(index) = cache
                    .iter()
                    .rposition(|(hash, _)| hash == &receipt.invoice.payment_hash)
                {
                    cache.remove(index);
                } else if cache.len() >= FINAL_SETTLEMENT_CACHE {
                    cache.pop_front();
                }
                cache.push_back((receipt.invoice.payment_hash.clone(), numbers.clone()));
            }
            self.record_received(&receipt.invoice.payment_hash).await?;
            return Ok(Some(numbers));
        }
        if payment.status == PaymentStatus::Failed
            && receipt.kind == MeteredInvoiceKind::Deposit
            && deposit_past_retire_grace(receipt.invoice.expires_at_ms, crate::now_ms())
        {
            self.ledger
                .retire_expired_metered_deposit(&receipt.invoice.payment_hash)?;
        }
        Ok(None)
    }

    /// Whether `peer` may be admitted without a deposit: it has settled a
    /// request in this process's lifetime. Outstanding finals are enforced
    /// separately by the admission strike limit, not by making a peer cold.
    /// Seller-owned and disposable; debt itself is durable.
    pub async fn metered_trusted(&self, peer: &str) -> Result<bool> {
        Ok(self.metered_standing.lock().await.contains(peer))
    }

    async fn note_settled(&self, peer: &str) {
        let mut standing = self.metered_standing.lock().await;
        if standing.len() >= STANDING_CACHE {
            standing.clear();
        }
        standing.insert(peer.to_owned());
    }
}

pub(crate) fn settled(payment: &Transaction) -> SettledReceived {
    // A wallet that reports no amount reports 0; never claim a 0 credit.
    SettledReceived {
        credited_msat: (payment.amount_msat > 0).then_some(payment.amount_msat),
        fee_msat: Some(payment.fee_msat),
        preimage: payment.preimage.clone(),
    }
}
