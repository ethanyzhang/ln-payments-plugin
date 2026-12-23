//! Buyer-side metered operations: an admission checks recorded daily
//! spending and is pinned, the deposit and final are paid only at the admitted
//! amounts, settlements are checked against the admission, and recovery only
//! observes charges.
use super::*;
use mesh_llm_payments_types::contract::{
    AcceptAdmissionRequest, PayDepositRequest, SettleFinalRequest,
};
use mesh_llm_payments_types::control::DEFAULT_REQUEST_CAP_MSAT;
use mesh_llm_payments_types::metered_wire::AdmissionTerms;
use mesh_llm_payments_types::metering::MeteredUsage;

// 10 msat per token both ways; the default deposit is the flat 1000 msat.
fn rates() -> Pricing {
    Pricing {
        input_msat_per_million: 10_000_000,
        output_msat_per_million: 10_000_000,
        cache_discount_percent: 0,
    }
}

fn local(id: &str, cap: u64) -> RequestTerms {
    RequestTerms {
        pricing: rates(),
        max_output_tokens: 100,
        ..terms(id, cap)
    }
}

fn admission(id: &str, deposit_msat: u64) -> AdmissionTerms {
    AdmissionTerms {
        id: id.into(),
        model: "test".into(),
        pricing: rates(),
        deposit_msat,
        min_payment_msat: mesh_llm_payments_types::metering::PAYMENT_FLOOR_MSAT,
    }
}

fn open(dir: &std::path::Path) -> (Arc<MockWallet>, PaymentService) {
    let wallet = Arc::new(MockWallet::default());
    let service = PaymentService::with_provider(dir, wallet.clone()).unwrap();
    service
        .ledger
        .set_policy(&Policy {
            mode: ApprovalMode::Automatic,
            daily_budget_msat: Some(100_000),
            ..Default::default()
        })
        .unwrap();
    (wallet, service)
}

fn settlement(
    id: &str,
    usage: Option<(u64, u64)>,
    bill: Option<u64>,
    applied: u64,
    invoice: Option<Invoice>,
) -> SettleFinalRequest {
    SettleFinalRequest {
        request_id: id.into(),
        usage: usage.map(|(prompt_tokens, completion_tokens)| MeteredUsage {
            prompt_tokens,
            completion_tokens,
            cached_tokens: 0,
        }),
        bill_msat: bill,
        deposit_applied_msat: applied,
        invoice,
    }
}

#[tokio::test]
async fn an_admission_must_restate_the_terms_within_this_nodes_deposit() {
    let dir = tempfile::tempdir().unwrap();
    let (_, service) = open(dir.path());
    for (admission, reason) in [
        (admission("other", 1000), "id mismatch"),
        (admission("r", 1001), "deposit above this node's"),
    ] {
        assert!(
            service
                .accept_admission(AcceptAdmissionRequest {
                    billing_revision: mesh_llm_payments_types::contract::BillingRevision::V3,
                    terms: local("r", 50_000),
                    admission,
                })
                .await
                .is_err(),
            "{reason} must be refused"
        );
    }
    assert!(service.ledger.requests().unwrap().is_empty());
    service
        .accept_admission(AcceptAdmissionRequest {
            billing_revision: mesh_llm_payments_types::contract::BillingRevision::V3,
            terms: local("r", 50_000),
            admission: admission("r", 1000),
        })
        .await
        .unwrap();
    assert_eq!(service.ledger.requests().unwrap()[0].state, "approved");
    // A changed admission under the same id is refused; the same one replays.
    assert!(
        service
            .accept_admission(AcceptAdmissionRequest {
                billing_revision: mesh_llm_payments_types::contract::BillingRevision::V3,
                terms: local("r", 50_000),
                admission: admission("r", 0),
            })
            .await
            .is_err()
    );
}

#[tokio::test]
async fn deposit_and_final_are_paid_only_at_the_admitted_amounts_to_one_payee() {
    let dir = tempfile::tempdir().unwrap();
    let (wallet, service) = open(dir.path());
    service
        .accept_admission(AcceptAdmissionRequest {
            billing_revision: mesh_llm_payments_types::contract::BillingRevision::V3,
            terms: local("r", 50_000),
            admission: admission("r", 1000),
        })
        .await
        .unwrap();
    assert!(
        service
            .pay_deposit(PayDepositRequest {
                request_id: "r".into(),
                invoice: invoice(1, 1001),
            })
            .await
            .is_err(),
        "a deposit invoice for another amount is refused"
    );
    assert!(
        service
            .pay_deposit(PayDepositRequest {
                request_id: "unknown".into(),
                invoice: invoice(1, 1000),
            })
            .await
            .is_err()
    );
    let deposit = service
        .pay_deposit(PayDepositRequest {
            request_id: "r".into(),
            invoice: invoice(1, 1000),
        })
        .await
        .unwrap();
    assert_eq!(deposit.amount_msat, 1000);
    assert_eq!(wallet.calls.load(Ordering::SeqCst), 1);
    // Bill 11000 at the admitted rates, 1000 applied: final invoice for 10000.
    for (request, reason) in [
        (
            settlement(
                "r",
                Some((900, 200)),
                Some(10_000),
                1000,
                Some(invoice(2, 9_000)),
            ),
            "bill not at the admitted rates",
        ),
        (
            settlement(
                "r",
                Some((900, 200)),
                Some(11_000),
                0,
                Some(invoice(2, 11_000)),
            ),
            "paid deposit omitted",
        ),
        (
            settlement(
                "r",
                Some((900, 200)),
                Some(11_000),
                500,
                Some(invoice(2, 10_500)),
            ),
            "paid deposit only partly applied",
        ),
        (
            settlement(
                "r",
                Some((900, 200)),
                Some(11_000),
                2000,
                Some(invoice(2, 9_000)),
            ),
            "more deposit applied than paid",
        ),
        (
            settlement(
                "r",
                Some((900, 200)),
                Some(11_000),
                1000,
                Some(invoice(2, 10_001)),
            ),
            "final invoice not for the remainder",
        ),
        (
            settlement("r", Some((900, 200)), Some(11_000), 300, None),
            "final invoice missing",
        ),
    ] {
        assert!(service.settle_final(request).await.is_err(), "{reason}");
    }
    assert_eq!(wallet.calls.load(Ordering::SeqCst), 1, "nothing was paid");
    let settled = service
        .settle_final(settlement(
            "r",
            Some((900, 200)),
            Some(11_000),
            1000,
            Some(invoice(2, 10_000)),
        ))
        .await
        .unwrap();
    assert_eq!(settled.bill_msat, 11_000);
    assert_eq!(settled.payment.unwrap().amount_msat, 10_000);
    service.finish_metered("r").await.unwrap();
    let request = &service.ledger.requests().unwrap()[0];
    assert_eq!(request.state, "completed");
    assert_eq!(request.spent_msat, 1000 + 10_000 + 20);
}

#[tokio::test]
async fn an_abandoned_settlement_creates_no_charge_and_a_covered_bill_needs_no_invoice() {
    let dir = tempfile::tempdir().unwrap();
    let (wallet, service) = open(dir.path());
    service
        .accept_admission(AcceptAdmissionRequest {
            billing_revision: mesh_llm_payments_types::contract::BillingRevision::V3,
            terms: local("a", 50_000),
            admission: admission("a", 1000),
        })
        .await
        .unwrap();
    assert!(
        service
            .settle_final(settlement("a", None, Some(1), 0, None))
            .await
            .is_err(),
        "an abandoned request cannot carry a bill"
    );
    let settled = service
        .settle_final(settlement("a", None, None, 0, None))
        .await
        .unwrap();
    assert_eq!((settled.bill_msat, settled.payment), (0, None));
    // No deposit was ever submitted: finishing retires it, no payment moves.
    service.finish_metered("a").await.unwrap();
    assert_eq!(wallet.calls.load(Ordering::SeqCst), 0);
    assert_eq!(service.ledger.requests().unwrap()[0].state, "completed");

    service
        .accept_admission(AcceptAdmissionRequest {
            billing_revision: mesh_llm_payments_types::contract::BillingRevision::V3,
            terms: local("c", 50_000),
            admission: admission("c", 1000),
        })
        .await
        .unwrap();
    service
        .pay_deposit(PayDepositRequest {
            request_id: "c".into(),
            invoice: invoice(3, 1000),
        })
        .await
        .unwrap();
    let settled = service
        .settle_final(settlement("c", Some((50, 50)), Some(1000), 1000, None))
        .await
        .unwrap();
    assert_eq!((settled.bill_msat, settled.payment), (1000, None));
    service.finish_metered("c").await.unwrap();
    assert_eq!(wallet.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_restart_keeps_an_accepted_admission_open_for_recovery() {
    let dir = tempfile::tempdir().unwrap();
    {
        let (_, service) = open(dir.path());
        service
            .accept_admission(AcceptAdmissionRequest {
                billing_revision: mesh_llm_payments_types::contract::BillingRevision::V3,
                terms: local("r", 50_000),
                admission: admission("r", 0),
            })
            .await
            .unwrap();
    }
    // A trusted (no-deposit) admission has no charge; a restart must not
    // close it as abandoned, since its final invoice may still be owed.
    let (_, service) = open(dir.path());
    let reconciled = service.reconcile().await.unwrap();
    assert_eq!(reconciled.approved.len(), 1);
    assert_eq!(reconciled.approved[0].id, "r");
    assert_eq!(service.ledger.requests().unwrap()[0].state, "approved");
}

// Seed historical payment intent with an already-expired signed invoice rather
// than sleeping for expiry. The mock wallet represents authoritative history.
async fn expired_final_history(
    dir: &std::path::Path,
    wallet: &Arc<MockWallet>,
    service: &PaymentService,
    recorded_success: bool,
) -> Invoice {
    let invoice = invoice_with_expiry(7, 11_000, 0);
    let cap = crate::pricing::payment_cap_msat(11_000).unwrap();
    rusqlite::Connection::open(dir.join("payments.sqlite3"))
        .unwrap()
        .execute(
            "INSERT INTO charges(hash,request_id,segment,invoice,amount,max_total,state,total) \
             VALUES (?1,'r',1,?2,11000,?3,'pending',0)",
            rusqlite::params![
                invoice.payment_hash,
                invoice.bolt11,
                i64::try_from(cap).unwrap()
            ],
        )
        .unwrap();
    let paid = wallet.pay(&invoice, 11_000, cap).await.unwrap();
    if recorded_success {
        service.ledger.reconcile(&paid, crate::now_ms()).unwrap();
    }
    invoice
}

#[tokio::test]
async fn expired_paid_final_recovers_after_restart_without_another_submission() {
    for recorded_success in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (wallet, service) = open(dir.path());
        service
            .accept_admission(AcceptAdmissionRequest {
                billing_revision: mesh_llm_payments_types::contract::BillingRevision::V3,
                terms: local("r", 50_000),
                admission: admission("r", 0),
            })
            .await
            .unwrap();
        let invoice = expired_final_history(dir.path(), &wallet, &service, recorded_success).await;
        assert!(invoice.expires_at_ms <= crate::now_ms());
        drop(service);
        let service = PaymentService::with_provider(dir.path(), wallet.clone()).unwrap();
        let settled = service
            .settle_final(settlement(
                "r",
                Some((900, 200)),
                Some(11_000),
                0,
                Some(invoice),
            ))
            .await
            .unwrap();
        assert_eq!(settled.payment.unwrap().status, PaymentStatus::Succeeded);
        service.finish_metered("r").await.unwrap();
        assert_eq!(service.ledger.requests().unwrap()[0].state, "completed");
        assert_eq!(wallet.calls.load(Ordering::SeqCst), 1);
        assert_eq!(service.ledger.requests().unwrap()[0].spent_msat, 11_010);
    }
}

#[tokio::test]
async fn final_invoice_still_requires_authentic_metadata_and_unexpired_new_intent() {
    for tampered in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (wallet, service) = open(dir.path());
        service
            .accept_admission(AcceptAdmissionRequest {
                billing_revision: mesh_llm_payments_types::contract::BillingRevision::V3,
                terms: local("r", 50_000),
                admission: admission("r", 0),
            })
            .await
            .unwrap();
        let mut invoice = invoice_with_expiry(8, 11_000, 0);
        if tampered {
            invoice.expires_at_ms = crate::now_ms() + 3_600_000;
        }
        assert!(
            service
                .settle_final(settlement(
                    "r",
                    Some((900, 200)),
                    Some(11_000),
                    0,
                    Some(invoice),
                ))
                .await
                .is_err()
        );
        assert_eq!(wallet.calls.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn full_credit_does_not_require_the_buyers_deposit_observation_to_finish() {
    let dir = tempfile::tempdir().unwrap();
    let (wallet, service) = open(dir.path());
    service
        .accept_admission(AcceptAdmissionRequest {
            billing_revision: mesh_llm_payments_types::contract::BillingRevision::V3,
            terms: local("r", 50_000),
            admission: admission("r", 1000),
        })
        .await
        .unwrap();
    wallet.lose_response.store(true, Ordering::SeqCst);
    assert!(
        service
            .pay_deposit(PayDepositRequest {
                request_id: "r".into(),
                invoice: invoice(9, 1000),
            })
            .await
            .is_err()
    );
    assert_eq!(
        service
            .ledger
            .charge_state(&invoice(9, 1000).payment_hash)
            .unwrap()
            .as_deref(),
        Some("pending")
    );
    // Seller observed the deposit first. A bill smaller than the deposit
    // credits only the bill, with no refund or additional wallet submission.
    service
        .settle_final(settlement("r", Some((20, 30)), Some(500), 500, None))
        .await
        .unwrap();
    assert!(
        service
            .settle_final(settlement(
                "r",
                Some((20, 30)),
                Some(500),
                0,
                Some(invoice(10, 1000))
            ))
            .await
            .is_err()
    );
    assert_eq!(wallet.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn cached_discount_uses_frozen_price_and_same_seller_buyer_bill() -> Result<()> {
    use crate::ledger::metered::{MeteredOutcome, MeteredRequest};
    let dir = tempfile::tempdir()?;
    let (wallet, service) = open(dir.path());
    let mut price = rates();
    price.cache_discount_percent = 75;
    let mut terms = local("cached", 50_000);
    terms.pricing = price.clone();
    let mut accepted = admission("cached", 0);
    accepted.pricing = price.clone();
    service
        .accept_admission(AcceptAdmissionRequest {
            billing_revision: mesh_llm_payments_types::contract::BillingRevision::V3,
            terms,
            admission: accepted,
        })
        .await?;
    service.ledger.metered_admit(&MeteredRequest {
        id: "cached",
        peer: "peer",
        model: "test-model",
        pricing: &price,
        require_deposit: false,
    })?;
    service.ledger.set_pricing("test", Some(&rates()))?;
    let usage = MeteredUsage {
        prompt_tokens: 1000,
        completion_tokens: 100,
        cached_tokens: 800,
    };
    let seller = service
        .ledger
        .metered_finalize("cached", MeteredOutcome::Usage(usage))?;
    assert_eq!(seller.bill_msat, Some(5000));
    service
        .settle_final(SettleFinalRequest {
            request_id: "cached".into(),
            usage: Some(usage),
            bill_msat: seller.bill_msat,
            deposit_applied_msat: 0,
            invoice: Some(invoice(51, 5000)),
        })
        .await?;
    assert_eq!(wallet.calls.load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test]
async fn discounted_subsat_final_survives_both_restarts_and_pays_once() -> Result<()> {
    use crate::ledger::metered::MeteredRequest;
    use mesh_llm_payments_types::contract::{ServeRecoverResponse, ServeSettleRequest};
    let buyer_dir = tempfile::tempdir()?;
    let seller_dir = tempfile::tempdir()?;
    let (wallet, buyer) = open(buyer_dir.path());
    let seller_wallet = Arc::new(MockWallet::default());
    let seller = PaymentService::with_provider(seller_dir.path(), seller_wallet.clone())?;
    let mut price = rates();
    price.cache_discount_percent = 75;
    let mut terms = local("cached-floor", 5000);
    terms.pricing = price.clone();
    let mut accepted = admission("cached-floor", 0);
    accepted.pricing = price.clone();
    buyer
        .accept_admission(AcceptAdmissionRequest {
            billing_revision: mesh_llm_payments_types::contract::BillingRevision::V3,
            terms,
            admission: accepted,
        })
        .await?;
    seller.ledger.metered_admit(&MeteredRequest {
        id: "cached-floor",
        peer: "peer",
        model: "test-model",
        pricing: &price,
        require_deposit: false,
    })?;
    let usage = MeteredUsage {
        prompt_tokens: 100,
        completion_tokens: 10,
        cached_tokens: 100,
    };
    // 250 discounted input + 100 output = 350 msat; positive final becomes 1000.
    let bill = seller
        .serve_settle(ServeSettleRequest {
            request_id: "cached-floor".into(),
            usage,
        })
        .await?;
    assert_eq!(
        (bill.bill_msat, bill.deposit_msat, bill.remaining_msat),
        (350, 0, 1000)
    );
    let final_invoice = bill.invoice.clone().unwrap();
    assert_eq!(final_invoice.amount_msat, Some(1000));
    drop(buyer);
    drop(seller);
    let seller = PaymentService::with_provider(seller_dir.path(), seller_wallet.clone())?;
    let buyer = PaymentService::with_provider(buyer_dir.path(), wallet.clone())?;
    let ServeRecoverResponse::Billed { bill: recovered } =
        seller.serve_recover("cached-floor").await?
    else {
        panic!("persisted final must be recoverable");
    };
    assert_eq!(recovered, bill);
    assert!(
        seller
            .serve_deposit_confirmed("cached-floor")
            .await
            .is_err(),
        "no redispatch"
    );
    let request = SettleFinalRequest {
        request_id: "cached-floor".into(),
        usage: Some(usage),
        bill_msat: Some(bill.bill_msat),
        deposit_applied_msat: bill.deposit_msat,
        invoice: recovered.invoice,
    };
    buyer.settle_final(request.clone()).await?;
    assert_eq!(buyer.ledger.requests()?[0].spent_msat, 1010);
    drop(buyer);
    drop(seller);
    let buyer = PaymentService::with_provider(buyer_dir.path(), wallet.clone())?;
    let seller = PaymentService::with_provider(seller_dir.path(), seller_wallet.clone())?;
    let ServeRecoverResponse::Billed { bill: recovered } =
        seller.serve_recover("cached-floor").await?
    else {
        panic!("persisted final must remain recoverable");
    };
    assert_eq!(recovered.invoice, Some(final_invoice));
    buyer.settle_final(request).await?;
    assert_eq!(buyer.ledger.requests()?[0].spent_msat, 1010);
    assert_eq!(wallet.calls.load(Ordering::SeqCst), 1);
    assert_eq!(seller_wallet.invoice_expiries.lock().unwrap().len(), 1);
    Ok(())
}

#[tokio::test]
async fn admitted_final_within_its_cap_settles_after_daily_allowance_is_exhausted() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (wallet, service) = open(dir.path());
    service.ledger.set_policy(&Policy {
        mode: ApprovalMode::Automatic,
        daily_budget_msat: Some(11_000),
        ..Default::default()
    })?;
    service
        .accept_admission(AcceptAdmissionRequest {
            billing_revision: mesh_llm_payments_types::contract::BillingRevision::V3,
            terms: local("r", 11_000),
            admission: admission("r", 1000),
        })
        .await?;
    service
        .pay_deposit(PayDepositRequest {
            request_id: "r".into(),
            invoice: invoice(20, 1000),
        })
        .await?;
    // The day's allowance runs out after this admission.
    service.ledger.set_policy(&Policy {
        mode: ApprovalMode::Automatic,
        daily_budget_msat: Some(1000),
        ..Default::default()
    })?;
    assert_eq!(service.ledger.available_budget(crate::now_ms())?, 0);
    assert!(service.authorize_terms(&local("new", 1000)).await.is_err());
    let final_request = settlement(
        "r",
        Some((900, 200)),
        Some(11_000),
        1000,
        Some(invoice(21, 10_000)),
    );
    service.settle_final(final_request.clone()).await?;
    service.settle_final(final_request).await?;
    service.finish_metered("r").await?;
    assert_eq!(wallet.calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        service.ledger.policy_status(crate::now_ms())?["spent_today_msat"],
        11_020
    );
    assert_eq!(
        service.ledger.request_state("r")?.as_deref(),
        Some("completed")
    );
    Ok(())
}

#[tokio::test]
async fn expired_metered_charge_needs_authoritative_absence_before_retirement() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (wallet, service) = open(dir.path());
    service
        .accept_admission(AcceptAdmissionRequest {
            billing_revision: mesh_llm_payments_types::contract::BillingRevision::V3,
            terms: local("r", 50_000),
            admission: admission("r", 0),
        })
        .await?;
    let invoice = expired_final_history(dir.path(), &wallet, &service, false).await;
    // History exists but is not yet observable: an outage is not absence.
    wallet.lookup_unavailable.store(true, Ordering::SeqCst);
    assert!(service.reconcile_pending().await.is_err());
    assert_eq!(service.ledger.pending_charges()?.len(), 1);
    wallet.lookup_unavailable.store(false, Ordering::SeqCst);
    {
        let mut payments = wallet.payments.lock().unwrap();
        payments.get_mut(&invoice.payment_hash).unwrap().status = PaymentStatus::Pending;
    }
    service.reconcile_pending().await?;
    assert_eq!(
        service.ledger.pending_charges()?.len(),
        1,
        "a pending HTLC can outlive invoice expiry"
    );
    wallet.payments.lock().unwrap().clear();
    service.reconcile_pending().await?;
    assert!(service.ledger.pending_charges()?.is_empty());
    assert_eq!(
        service.ledger.request_state("r")?.as_deref(),
        Some("failed")
    );
    assert!(service.reconcile().await?.approved.is_empty());
    assert_eq!(
        wallet.calls.load(Ordering::SeqCst),
        1,
        "observation never resubmits"
    );
    Ok(())
}

/// Opens the wallet only once released, so a payment task can be parked on
/// wallet initialization while the request completes.
struct GatedFactory {
    gate: tokio::sync::Semaphore,
    wallet: Arc<MockWallet>,
}

#[async_trait]
impl crate::provisioning::WalletFactory for GatedFactory {
    fn is_provisioned(&self, _: &std::path::Path) -> bool {
        true
    }
    async fn open(&self, _: &std::path::Path) -> Result<Arc<dyn WalletProvider>> {
        let _permit = self.gate.acquire().await?;
        Ok(self.wallet.clone())
    }
}

#[tokio::test]
async fn a_deposit_retired_while_the_wallet_opens_is_never_submitted() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let wallet = Arc::new(MockWallet::default());
    let factory = Arc::new(GatedFactory {
        gate: tokio::sync::Semaphore::new(0),
        wallet: wallet.clone(),
    });
    let service = Arc::new(PaymentService::with_factory(dir.path(), factory.clone())?);
    service.ledger.set_policy(&Policy {
        mode: ApprovalMode::Automatic,
        daily_budget_msat: Some(100_000),
        ..Default::default()
    })?;
    service
        .accept_admission(AcceptAdmissionRequest {
            billing_revision: mesh_llm_payments_types::contract::BillingRevision::V3,
            terms: local("r", 50_000),
            admission: admission("r", 1000),
        })
        .await?;
    let deposit = tokio::spawn({
        let service = service.clone();
        async move {
            service
                .pay_deposit(PayDepositRequest {
                    request_id: "r".into(),
                    invoice: invoice(1, 1000),
                })
                .await
        }
    });
    // Wait until the deposit is prepared and parked on the wallet gate.
    while service
        .ledger
        .charge_state(&invoice(1, 1000).payment_hash)?
        .as_deref()
        != Some("prepared")
    {
        tokio::task::yield_now().await;
    }
    service.finish_metered("r").await?;
    assert_eq!(
        service
            .ledger
            .charge_state(&invoice(1, 1000).payment_hash)?
            .as_deref(),
        Some("retired")
    );
    factory.gate.add_permits(1);
    assert!(
        deposit.await?.is_err(),
        "a retired deposit must not be paid"
    );
    assert_eq!(
        wallet.calls.load(Ordering::SeqCst),
        0,
        "nothing was submitted"
    );
    Ok(())
}

#[tokio::test]
async fn a_buyer_pays_a_seller_minimum_up_to_its_own_and_refuses_a_higher_one() {
    let dir = tempfile::tempdir().unwrap();
    let (wallet, service) = open(dir.path());
    let raised = |id: &str| AdmissionTerms {
        deposit_msat: 2000,
        min_payment_msat: 2000,
        ..admission(id, 0)
    };
    let request = |id: &str| AcceptAdmissionRequest {
        billing_revision: mesh_llm_payments_types::contract::BillingRevision::V3,
        terms: local(id, 50_000),
        admission: raised(id),
    };
    let refused = service.accept_admission(request("high")).await;
    assert!(
        refused.unwrap_err().to_string().contains("minimum payment"),
        "a default buyer refuses a 2-sat seller minimum"
    );
    service.ledger.set_min_payment_msat(2000).unwrap();
    service.accept_admission(request("r")).await.unwrap();
    service
        .pay_deposit(PayDepositRequest {
            request_id: "r".into(),
            invoice: invoice(1, 2000),
        })
        .await
        .unwrap();
    // A 2,500-msat bill leaves 500 after the deposit: the final is the
    // seller's 2,000 minimum, and an exact-remainder invoice is refused.
    assert!(
        service
            .settle_final(settlement(
                "r",
                Some((150, 100)),
                Some(2500),
                2000,
                Some(invoice(2, 500))
            ))
            .await
            .is_err()
    );
    let settled = service
        .settle_final(settlement(
            "r",
            Some((150, 100)),
            Some(2500),
            2000,
            Some(invoice(3, 2000)),
        ))
        .await
        .unwrap();
    assert_eq!(settled.payment.unwrap().amount_msat, 2000);
    assert_eq!(wallet.calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_buyer_pays_a_seller_deposit_up_to_its_own_and_refuses_a_higher_one() {
    let dir = tempfile::tempdir().unwrap();
    let (wallet, service) = open(dir.path());
    let request = |id: &str| AcceptAdmissionRequest {
        billing_revision: mesh_llm_payments_types::contract::BillingRevision::V3,
        terms: local(id, 50_000),
        admission: admission(id, 5000),
    };
    let refused = service.accept_admission(request("high")).await;
    assert!(
        refused.unwrap_err().to_string().contains("deposit"),
        "a default buyer refuses a 5-sat seller deposit"
    );
    service.ledger.set_admission_deposit_msat(5000).unwrap();
    service.accept_admission(request("r")).await.unwrap();
    service
        .pay_deposit(PayDepositRequest {
            request_id: "r".into(),
            invoice: invoice(1, 5000),
        })
        .await
        .unwrap();
    // A 5,500-msat bill leaves 500 after the deposit: the final is the
    // seller's 1,000 minimum, which the deposit does not change.
    let settled = service
        .settle_final(settlement(
            "r",
            Some((300, 250)),
            Some(5500),
            5000,
            Some(invoice(2, 1000)),
        ))
        .await
        .unwrap();
    assert_eq!(settled.payment.unwrap().amount_msat, 1000);
    assert_eq!(wallet.calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn invoice_free_final_outcomes_survive_restart_and_reject_replacement() -> Result<()> {
    for abandoned in [false, true] {
        let dir = tempfile::tempdir()?;
        let (wallet, service) = open(dir.path());
        service
            .accept_admission(AcceptAdmissionRequest {
                billing_revision: mesh_llm_payments_types::contract::BillingRevision::V3,
                terms: local("pinned", 50_000),
                admission: admission("pinned", 1000),
            })
            .await?;
        service
            .pay_deposit(PayDepositRequest {
                request_id: "pinned".into(),
                invoice: invoice(91, 1000),
            })
            .await?;
        let first = if abandoned {
            settlement("pinned", None, None, 0, None)
        } else {
            settlement("pinned", Some((50, 50)), Some(1000), 1000, None)
        };
        service.settle_final(first.clone()).await?;
        drop(service);
        let service = PaymentService::with_provider(dir.path(), wallet.clone())?;
        service.settle_final(first).await?;
        assert!(
            service
                .settle_final(settlement(
                    "pinned",
                    Some((100, 100)),
                    Some(2000),
                    1000,
                    Some(invoice(92, 1000)),
                ))
                .await
                .is_err()
        );
        assert_eq!(wallet.calls.load(Ordering::SeqCst), 1);
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conflicting_concurrent_outcomes_have_one_durable_winner() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (_, service) = open(dir.path());
    service
        .accept_admission(AcceptAdmissionRequest {
            billing_revision: mesh_llm_payments_types::contract::BillingRevision::V3,
            terms: local("race", 50_000),
            admission: admission("race", 1000),
        })
        .await?;
    let service = Arc::new(service);
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let mut tasks = Vec::new();
    for count in [10, 20] {
        let service = service.clone();
        let barrier = barrier.clone();
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            service
                .settle_final(settlement(
                    "race",
                    Some((count, count)),
                    Some(count * 20),
                    count * 20,
                    None,
                ))
                .await
        }));
    }
    let mut accepted = 0;
    for task in tasks {
        accepted += usize::from(task.await?.is_ok());
    }
    assert_eq!(accepted, 1);
    Ok(())
}

#[tokio::test]
async fn replayed_admission_or_settlement_never_resubmits_uncertain_metered_charge() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (wallet, service) = open(dir.path());
    service
        .accept_admission(AcceptAdmissionRequest {
            billing_revision: mesh_llm_payments_types::contract::BillingRevision::V3,
            terms: local("uncertain-dep", 50_000),
            admission: admission("uncertain-dep", 1000),
        })
        .await?;
    wallet.lose_response.store(true, Ordering::SeqCst);
    let dep_invoice = invoice(93, 1000);
    assert!(
        service
            .pay_deposit(PayDepositRequest {
                request_id: "uncertain-dep".into(),
                invoice: dep_invoice.clone(),
            })
            .await
            .is_err()
    );
    assert_eq!(wallet.calls.load(Ordering::SeqCst), 1);

    // Wallet lookup transiently misses the submitted deposit: a replayed
    // `pay_deposit` must stay observe-only instead of calling `pay` again.
    wallet.hide_payments.store(true, Ordering::SeqCst);
    assert!(
        service
            .pay_deposit(PayDepositRequest {
                request_id: "uncertain-dep".into(),
                invoice: dep_invoice.clone(),
            })
            .await
            .is_err()
    );
    assert_eq!(wallet.calls.load(Ordering::SeqCst), 1);

    // Once the wallet reports the deposit, replay observes and succeeds cleanly.
    wallet.hide_payments.store(false, Ordering::SeqCst);
    service
        .pay_deposit(PayDepositRequest {
            request_id: "uncertain-dep".into(),
            invoice: dep_invoice,
        })
        .await?;
    assert_eq!(wallet.calls.load(Ordering::SeqCst), 1);

    // Same guarantee for the final invoice on replayed `settle_final`.
    wallet.lose_response.store(true, Ordering::SeqCst);
    let final_req = settlement(
        "uncertain-dep",
        Some((100, 100)),
        Some(2000),
        1000,
        Some(invoice(94, 1000)),
    );
    assert!(service.settle_final(final_req.clone()).await.is_err());
    assert_eq!(wallet.calls.load(Ordering::SeqCst), 2);
    wallet.hide_payments.store(true, Ordering::SeqCst);
    assert!(service.settle_final(final_req.clone()).await.is_err());
    assert_eq!(wallet.calls.load(Ordering::SeqCst), 2);
    wallet.hide_payments.store(false, Ordering::SeqCst);
    service.settle_final(final_req).await?;
    assert_eq!(wallet.calls.load(Ordering::SeqCst), 2);
    Ok(())
}

#[tokio::test]
async fn stalled_hold_invoice_does_not_block_other_sellers_and_times_out() -> Result<()> {
    struct HoldWallet {
        stalled_hash: String,
        entered: tokio::sync::Notify,
        inner: Arc<MockWallet>,
    }
    #[async_trait::async_trait]
    impl WalletProvider for HoldWallet {
        async fn balance(&self) -> Result<crate::wallet::Balance> {
            self.inner.balance().await
        }
        async fn create_invoice(
            &self,
            amount_msat: Option<u64>,
            expiry_secs: u32,
        ) -> Result<Invoice> {
            self.inner.create_invoice(amount_msat, expiry_secs).await
        }
        async fn pay(
            &self,
            invoice: &Invoice,
            amount_msat: u64,
            max_total_msat: u64,
        ) -> Result<Transaction, PayError> {
            if invoice.payment_hash == self.stalled_hash {
                self.entered.notify_one();
                std::future::pending::<()>().await;
            }
            self.inner.pay(invoice, amount_msat, max_total_msat).await
        }
        async fn lookup(&self, payment_hash: &str) -> Result<Option<Transaction>> {
            self.inner.lookup(payment_hash).await
        }
        async fn wait_for_payment(&self, payment_hash: &str) -> Result<Transaction> {
            self.inner.wait_for_payment(payment_hash).await
        }
        async fn transactions(&self, limit: usize) -> Result<Vec<Transaction>> {
            self.inner.transactions(limit).await
        }
    }

    let dir = tempfile::tempdir()?;
    let hold_invoice = invoice(95, 1000);
    let honest_invoice = invoice(96, 1000);
    let wallet = Arc::new(HoldWallet {
        stalled_hash: hold_invoice.payment_hash.clone(),
        entered: tokio::sync::Notify::new(),
        inner: Arc::new(MockWallet::default()),
    });
    let mut service = PaymentService::with_provider(dir.path(), wallet.clone())?;
    service.set_payment_submit_timeout(std::time::Duration::from_millis(200));
    service.ledger.set_policy(&Policy {
        mode: ApprovalMode::Automatic,
        daily_budget_msat: Some(100_000),
        ..Default::default()
    })?;
    for id in ["hold-seller", "honest-seller"] {
        service
            .accept_admission(AcceptAdmissionRequest {
                billing_revision: mesh_llm_payments_types::contract::BillingRevision::V3,
                terms: local(id, 50_000),
                admission: admission(id, 1000),
            })
            .await?;
    }
    let service = Arc::new(service);
    let hold_service = service.clone();
    let hold_task = tokio::spawn(async move {
        hold_service
            .pay_deposit(PayDepositRequest {
                request_id: "hold-seller".into(),
                invoice: hold_invoice,
            })
            .await
    });
    wallet.entered.notified().await;

    // While `hold-seller` is stalled inside `wallet.pay`, `honest-seller` must
    // pay immediately without waiting for the HOLD timeout.
    let honest = tokio::time::timeout(
        std::time::Duration::from_millis(100),
        service.pay_deposit(PayDepositRequest {
            request_id: "honest-seller".into(),
            invoice: honest_invoice,
        }),
    )
    .await
    .expect("honest payment was blocked by stalled HOLD invoice")?;
    assert_eq!(honest.status, PaymentStatus::Succeeded);

    // The stalled HOLD invoice times out cleanly and stays pending for later
    // observation instead of hanging forever.
    assert!(hold_task.await?.is_err());
    assert_eq!(service.ledger.pending_charges()?.len(), 1);
    assert_eq!(
        service.ledger.pending_charges()?[0].request_id,
        "hold-seller"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_admissions_reserve_deposits_against_daily_budget() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (_, service) = open(dir.path());
    service.ledger.set_policy(&Policy {
        mode: ApprovalMode::Automatic,
        daily_budget_msat: Some(2_000),
        ..Default::default()
    })?;
    let service = Arc::new(service);
    let barrier = Arc::new(tokio::sync::Barrier::new(6));
    let mut tasks = Vec::new();
    for index in 0..6 {
        let service = service.clone();
        let barrier = barrier.clone();
        tasks.push(tokio::spawn(async move {
            let id = format!("flood-{index}");
            barrier.wait().await;
            service
                .accept_admission(AcceptAdmissionRequest {
                    billing_revision: mesh_llm_payments_types::contract::BillingRevision::V3,
                    terms: local(&id, 50_000),
                    admission: admission(&id, 1_000),
                })
                .await
        }));
    }
    let mut approved = 0;
    for task in tasks {
        approved += usize::from(task.await?.is_ok());
    }
    assert_eq!(
        approved, 2,
        "at most daily_budget / deposit_msat concurrent admissions may be approved"
    );
    assert_eq!(service.ledger.available_budget(crate::now_ms())?, 0);
    assert_eq!(
        service.ledger.policy_status(crate::now_ms())?["remaining_daily_budget_msat"],
        0
    );
    Ok(())
}

#[tokio::test]
async fn expired_uncharged_deposit_reservation_releases_budget_and_cannot_be_paid() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (_, service) = open(dir.path());
    service.ledger.set_policy(&Policy {
        mode: ApprovalMode::Automatic,
        daily_budget_msat: Some(1_000),
        ..Default::default()
    })?;
    let now = crate::now_ms();
    let mut terms = local("expiring", 50_000);
    terms.expires_at_ms = now + 100;
    service
        .accept_admission(AcceptAdmissionRequest {
            billing_revision: mesh_llm_payments_types::contract::BillingRevision::V3,
            terms,
            admission: admission("expiring", 1_000),
        })
        .await?;
    assert_eq!(service.ledger.available_budget(now)?, 0);
    // Past the approval expiry with no deposit charge started, the reservation
    // expires so it cannot pin the daily budget forever.
    assert_eq!(service.ledger.available_budget(now + 200)?, 1_000);

    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    assert!(
        service
            .pay_deposit(PayDepositRequest {
                request_id: "expiring".into(),
                invoice: invoice(1, 1_000),
            })
            .await
            .is_err()
    );
    assert_eq!(
        service.ledger.request_state("expiring")?.as_deref(),
        Some("failed")
    );
    Ok(())
}

/// ln-payments-plugin#33: an admission of request `r` under `request_cap`, its
/// deposit of `deposit` msat paid.
async fn capped(service: &PaymentService, request_cap: u64, deposit: u64) -> Result<()> {
    service.ledger.set_policy(&Policy {
        mode: ApprovalMode::Automatic,
        daily_budget_msat: Some(100_000),
        max_request_msat: Some(request_cap),
        ..Default::default()
    })?;
    service
        .accept_admission(AcceptAdmissionRequest {
            billing_revision: mesh_llm_payments_types::contract::BillingRevision::V3,
            // The proposal asks for more than the payer's per-request cap.
            terms: local("r", 90_000),
            admission: admission("r", deposit),
        })
        .await?;
    if deposit > 0 {
        service
            .pay_deposit(PayDepositRequest {
                request_id: "r".into(),
                invoice: invoice(20, deposit),
            })
            .await?;
    }
    Ok(())
}

#[tokio::test]
async fn a_bill_one_msat_over_the_cap_is_refused_and_stays_refused() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (wallet, service) = open(dir.path());
    // 110 tokens at 10 msat: a bill of 1,100 msat against a cap of 1,099.
    capped(&service, 1_099, 0).await?;
    assert_eq!(service.ledger.request_cap("r")?, Some(1_099));
    let over = settlement(
        "r",
        Some((100, 10)),
        Some(1_100),
        0,
        Some(invoice(21, 1_100)),
    );
    let error = service.settle_final(over.clone()).await.unwrap_err();
    assert_eq!(
        error.to_string(),
        "Not paid: this request costs 1100 msat (the deposit plus the final after the minimum payment), above your per-request cap of 1099 msat"
    );
    assert_eq!(wallet.calls.load(Ordering::SeqCst), 0);
    // A raised cap, a later smaller bill, an abandonment and a restart do not
    // change it.
    service.ledger.set_policy(&Policy {
        mode: ApprovalMode::Automatic,
        daily_budget_msat: Some(100_000),
        max_request_msat: Some(50_000),
        ..Default::default()
    })?;
    drop(service);
    let service = PaymentService::with_provider(dir.path(), wallet.clone())?;
    assert!(service.settle_final(over).await.is_err());
    let smaller = settlement(
        "r",
        Some((100, 0)),
        Some(1_000),
        0,
        Some(invoice(22, 1_000)),
    );
    assert!(service.settle_final(smaller).await.is_err());
    let abandoned = settlement("r", None, None, 0, None);
    assert!(service.settle_final(abandoned).await.is_err());
    assert_eq!(wallet.calls.load(Ordering::SeqCst), 0);
    assert_eq!(service.ledger.request_cap("r")?, Some(1_099));
    // Closed, and recovery asks its seller nothing more.
    assert_eq!(
        service.ledger.request_state("r")?.as_deref(),
        Some("completed")
    );
    assert!(service.reconcile_buyer().await?.approved.is_empty());
    Ok(())
}

#[tokio::test]
async fn a_bill_at_the_cap_is_paid_and_a_later_bill_does_not_replace_it() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (wallet, service) = open(dir.path());
    capped(&service, 1_100, 0).await?;
    let at = settlement(
        "r",
        Some((100, 10)),
        Some(1_100),
        0,
        Some(invoice(21, 1_100)),
    );
    service.settle_final(at).await?;
    assert_eq!(wallet.calls.load(Ordering::SeqCst), 1);
    let over = settlement(
        "r",
        Some((200, 0)),
        Some(2_000),
        0,
        Some(invoice(22, 2_000)),
    );
    let error = service.settle_final(over).await.unwrap_err();
    assert_eq!(error.to_string(), "seller changed the final settlement");
    assert_eq!(service.ledger.over_cap_refusal("r")?, None);
    Ok(())
}

#[tokio::test]
async fn the_cap_counts_the_remainder_after_the_minimum_payment() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (wallet, service) = open(dir.path());
    // A 1,000 msat deposit and a 1,010 msat bill cost 2,000 msat: the 10 msat
    // remainder is raised to the 1,000 msat minimum.
    capped(&service, 1_999, 1_000).await?;
    let final_request = settlement(
        "r",
        Some((100, 1)),
        Some(1_010),
        1_000,
        Some(invoice(21, 1_000)),
    );
    let error = service.settle_final(final_request).await.unwrap_err();
    assert_eq!(
        error.to_string(),
        "Not paid: this request costs 2000 msat (the deposit plus the final after the minimum payment), above your per-request cap of 1999 msat"
    );
    assert_eq!(wallet.calls.load(Ordering::SeqCst), 1, "the deposit alone");
    Ok(())
}

#[tokio::test]
async fn a_deposit_over_the_cap_is_refused_before_it_is_paid() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (wallet, service) = open(dir.path());
    service.ledger.set_admission_deposit_msat(1_001)?;
    let error = capped(&service, 1_000, 1_001).await.unwrap_err();
    assert_eq!(
        error.to_string(),
        "seller deposit of 1001 msat is above this payer's per-request cap of 1000 msat"
    );
    assert_eq!(wallet.calls.load(Ordering::SeqCst), 0);
    // Nothing is reserved, and the same proposal is admitted under a cap that
    // holds it.
    assert_eq!(service.ledger.available_budget(crate::now_ms())?, 100_000);
    assert!(service.ledger.requests()?.is_empty());
    capped(&service, 1_000, 1_000).await?;
    assert_eq!(wallet.calls.load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test]
async fn the_daily_budget_bounds_the_cap_at_admission() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (_wallet, service) = open(dir.path());
    service.ledger.set_policy(&Policy {
        mode: ApprovalMode::Automatic,
        daily_budget_msat: Some(2_000),
        ..Default::default()
    })?;
    service
        .accept_admission(AcceptAdmissionRequest {
            billing_revision: mesh_llm_payments_types::contract::BillingRevision::V3,
            terms: local("r", 90_000),
            admission: admission("r", 0),
        })
        .await?;
    assert_eq!(service.ledger.request_cap("r")?, Some(2_000));
    assert_eq!(
        service.ledger.policy_status(crate::now_ms())?["request_cap_msat"],
        2_000
    );
    Ok(())
}

#[test]
fn a_policy_stored_before_the_cap_reads_with_the_default() -> Result<()> {
    let old: Policy = serde_json::from_str(r#"{"mode":"automatic","daily_budget_msat":500000}"#)?;
    assert_eq!(old.max_request_msat, None);
    assert_eq!(old.request_cap_msat(), DEFAULT_REQUEST_CAP_MSAT);
    Ok(())
}

#[tokio::test]
async fn an_approval_made_without_the_cap_is_not_a_metered_replay() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (_wallet, service) = open(dir.path());
    let terms = local("r", 90_000);
    service.authorize_terms(&terms).await?;
    let admitted = service
        .accept_admission(AcceptAdmissionRequest {
            billing_revision: mesh_llm_payments_types::contract::BillingRevision::V3,
            terms,
            admission: admission("r", 0),
        })
        .await;
    assert!(admitted.is_err());
    Ok(())
}

#[tokio::test]
async fn an_admission_replay_keeps_the_cap_it_was_admitted_under() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (_wallet, service) = open(dir.path());
    let request = AcceptAdmissionRequest {
        billing_revision: mesh_llm_payments_types::contract::BillingRevision::V3,
        terms: local("r", 90_000),
        admission: admission("r", 0),
    };
    let under = |max_request_msat| Policy {
        mode: ApprovalMode::Automatic,
        daily_budget_msat: Some(100_000),
        max_request_msat: Some(max_request_msat),
        ..Default::default()
    };
    service.ledger.set_policy(&under(1_099))?;
    service.accept_admission(request.clone()).await?;
    service.ledger.set_policy(&under(50_000))?;
    service.accept_admission(request).await?;
    assert_eq!(service.ledger.request_cap("r")?, Some(1_099));
    Ok(())
}

/// A refusal whose closure was lost (the deposit still uncertain, or a crash)
/// is closed by either recovery entry point after a restart.
#[tokio::test]
async fn either_recovery_closes_a_refused_request_left_open() -> Result<()> {
    for buyer_only in [false, true] {
        let dir = tempfile::tempdir()?;
        let (wallet, service) = open(dir.path());
        capped(&service, 1_099, 0).await?;
        service
            .ledger
            .refuse_over_cap("r", "Not paid: over the cap")?;
        drop(service);
        let service = PaymentService::with_provider(dir.path(), wallet.clone())?;
        let response = if buyer_only {
            service.reconcile_buyer().await?
        } else {
            service.reconcile().await?
        };
        assert!(response.approved.is_empty());
        assert_eq!(
            service.ledger.request_state("r")?.as_deref(),
            Some("completed")
        );
    }
    Ok(())
}

#[tokio::test]
async fn an_uncertain_deposit_keeps_a_refused_request_open_and_unpaid() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (wallet, service) = open(dir.path());
    wallet.lose_response.store(true, Ordering::SeqCst);
    wallet.lookup_unavailable.store(true, Ordering::SeqCst);
    assert!(
        capped(&service, 1_999, 1_000).await.is_err(),
        "deposit unresolved"
    );
    let over = settlement(
        "r",
        Some((100, 1)),
        Some(1_010),
        1_000,
        Some(invoice(21, 1_000)),
    );
    assert!(service.settle_final(over).await.is_err());
    assert_eq!(
        service.ledger.request_state("r")?.as_deref(),
        Some("approved")
    );
    assert!(service.reconcile_buyer().await?.approved.is_empty());
    assert_eq!(wallet.calls.load(Ordering::SeqCst), 1, "the deposit alone");
    Ok(())
}

/// A payable bill and an over-cap one arriving together on two threads: one
/// wins inside the ledger, so the request is never both refused and pinned.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusal_and_a_payable_settlement_exclude_each_other() -> Result<()> {
    for _ in 0..20 {
        let dir = tempfile::tempdir()?;
        let (wallet, service) = open(dir.path());
        capped(&service, 1_100, 0).await?;
        let service = Arc::new(service);
        let start = Arc::new(tokio::sync::Barrier::new(2));
        let settle = |request: SettleFinalRequest| {
            let (service, start) = (service.clone(), start.clone());
            tokio::spawn(async move {
                start.wait().await;
                service.settle_final(request).await
            })
        };
        let at = settlement(
            "r",
            Some((100, 10)),
            Some(1_100),
            0,
            Some(invoice(21, 1_100)),
        );
        let over = settlement(
            "r",
            Some((200, 0)),
            Some(2_000),
            0,
            Some(invoice(22, 2_000)),
        );
        let (paid, refused) = tokio::join!(settle(at), settle(over));
        assert!(refused?.is_err());
        let pinned = paid?.is_ok();
        assert_eq!(pinned, service.ledger.over_cap_refusal("r")?.is_none());
        assert_eq!(wallet.calls.load(Ordering::SeqCst), usize::from(pinned));
    }
    Ok(())
}

/// Admit `id` with no deposit under a daily budget of 2,000 msat.
async fn admit_under_2000(service: &PaymentService, id: &str) -> Result<()> {
    service.ledger.set_policy(&Policy {
        mode: ApprovalMode::Automatic,
        daily_budget_msat: Some(2_000),
        ..Default::default()
    })?;
    service
        .accept_admission(AcceptAdmissionRequest {
            billing_revision: mesh_llm_payments_types::contract::BillingRevision::V3,
            terms: local(id, 2_000),
            admission: admission(id, 0),
        })
        .await
}

/// The limit is the full daily budget, not what is left of it: a normal bill
/// late in the day is paid.
#[tokio::test]
async fn a_bill_late_in_the_day_is_compared_with_the_full_daily_budget() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (wallet, service) = open(dir.path());
    admit_under_2000(&service, "early").await?;
    let early = settlement(
        "early",
        Some((190, 0)),
        Some(1_900),
        0,
        Some(invoice(21, 1_900)),
    );
    service.settle_final(early).await?;
    // Under 100 msat left of the day (fees count too).
    assert!(service.ledger.available_budget(crate::now_ms())? <= 100);
    admit_under_2000(&service, "late").await?;
    let late = settlement(
        "late",
        Some((150, 0)),
        Some(1_500),
        0,
        Some(invoice(22, 1_500)),
    );
    service.settle_final(late).await?;
    assert_eq!(wallet.calls.load(Ordering::SeqCst), 2);
    Ok(())
}

/// It is a per-request limit, not a daily one: requests admitted side by side
/// are each within it and together pass the daily budget.
#[tokio::test]
async fn parallel_requests_can_pass_the_daily_budget_together() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (wallet, service) = open(dir.path());
    admit_under_2000(&service, "one").await?;
    admit_under_2000(&service, "two").await?;
    for (id, number) in [("one", 21), ("two", 22)] {
        let bill = settlement(
            id,
            Some((150, 0)),
            Some(1_500),
            0,
            Some(invoice(number, 1_500)),
        );
        service.settle_final(bill).await?;
    }
    assert_eq!(wallet.calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        service.ledger.policy_status(crate::now_ms())?["spent_today_msat"]
            .as_u64()
            .map(|spent| spent >= 3_000),
        Some(true)
    );
    Ok(())
}

/// Admit under the shipped per-request limit, settle one bill and say whether
/// it was paid. Rates are 10 msat a token.
async fn pays_under_default(daily_budget_msat: u64, bill_msat: u64) -> Result<bool> {
    let dir = tempfile::tempdir()?;
    let (wallet, service) = open(dir.path());
    service.ledger.set_policy(&Policy {
        mode: ApprovalMode::Automatic,
        daily_budget_msat: Some(daily_budget_msat),
        ..Default::default()
    })?;
    service
        .accept_admission(AcceptAdmissionRequest {
            billing_revision: mesh_llm_payments_types::contract::BillingRevision::V3,
            terms: local("r", 90_000_000),
            admission: admission("r", 0),
        })
        .await?;
    let bill = settlement(
        "r",
        Some((bill_msat / 10, 0)),
        Some(bill_msat),
        0,
        Some(invoice(21, bill_msat)),
    );
    let paid = service.settle_final(bill).await.is_ok();
    assert_eq!(wallet.calls.load(Ordering::SeqCst), usize::from(paid));
    let status = service.ledger.policy_status(crate::now_ms())?;
    let refused = status["refused_payments"].as_array().unwrap();
    assert_eq!(refused.is_empty(), paid);
    if let Some(entry) = refused.first() {
        assert_eq!(entry["request_id"], "r");
        let reason = entry["reason"].as_str().unwrap();
        assert!(
            reason.starts_with("Not paid: this request costs "),
            "{reason}"
        );
    }
    Ok(paid)
}

/// ln-payments-plugin#33: 15,000 sat or the daily budget, whichever is lower.
#[tokio::test]
async fn the_limit_is_15000_sat_or_the_daily_budget_whichever_is_lower() -> Result<()> {
    const SAT: u64 = 1_000;
    for (budget_sat, limit_sat) in [(10_000, 10_000), (20_000, 15_000)] {
        let budget = budget_sat * SAT;
        assert!(
            pays_under_default(budget, limit_sat * SAT).await?,
            "{budget_sat}"
        );
        assert!(
            !pays_under_default(budget, (limit_sat + 1) * SAT).await?,
            "{budget_sat}"
        );
    }
    Ok(())
}

/// A request admitted before the limit existed holds the old, larger cap: the
/// limit in effect now bounds it.
#[tokio::test]
async fn an_admission_from_before_the_limit_is_bounded_at_settlement() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (wallet, service) = open(dir.path());
    capped(&service, 90_000, 0).await?;
    service.ledger.forget_frozen_limit("r")?;
    service.ledger.set_policy(&Policy {
        mode: ApprovalMode::Automatic,
        daily_budget_msat: Some(100_000),
        max_request_msat: Some(1_000),
        ..Default::default()
    })?;
    let over = settlement(
        "r",
        Some((200, 0)),
        Some(2_000),
        0,
        Some(invoice(21, 2_000)),
    );
    assert!(service.settle_final(over).await.is_err());
    assert_eq!(wallet.calls.load(Ordering::SeqCst), 0);
    Ok(())
}

/// A settlement committed before the upgrade is finished as it was, not
/// refused: replaying it does not fail.
#[tokio::test]
async fn a_settlement_pinned_before_the_limit_still_completes() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (wallet, service) = open(dir.path());
    capped(&service, 90_000, 0).await?;
    let bill = settlement(
        "r",
        Some((200, 0)),
        Some(2_000),
        0,
        Some(invoice(21, 2_000)),
    );
    service.settle_final(bill.clone()).await?;
    service.ledger.forget_frozen_limit("r")?;
    service.ledger.set_policy(&Policy {
        mode: ApprovalMode::Automatic,
        daily_budget_msat: Some(100_000),
        max_request_msat: Some(1_000),
        ..Default::default()
    })?;
    service.settle_final(bill).await?;
    assert!(service.ledger.over_cap_refusal("r")?.is_none());
    assert_eq!(wallet.calls.load(Ordering::SeqCst), 1, "paid once");
    Ok(())
}

/// A deposit of an earlier admission that was never submitted is bounded by the
/// limit now, and the limit published for it is that one.
#[tokio::test]
async fn an_unsubmitted_deposit_from_before_the_limit_is_bounded_too() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (wallet, service) = open(dir.path());
    service.ledger.set_policy(&Policy {
        mode: ApprovalMode::Automatic,
        daily_budget_msat: Some(100_000),
        ..Default::default()
    })?;
    service.ledger.set_admission_deposit_msat(2_000)?;
    service
        .accept_admission(AcceptAdmissionRequest {
            billing_revision: mesh_llm_payments_types::contract::BillingRevision::V3,
            terms: local("r", 90_000),
            admission: admission("r", 2_000),
        })
        .await?;
    service.ledger.forget_frozen_limit("r")?;
    service.ledger.set_policy(&Policy {
        mode: ApprovalMode::Automatic,
        daily_budget_msat: Some(100_000),
        max_request_msat: Some(1_000),
        ..Default::default()
    })?;
    assert_eq!(service.ledger.unpinned_request_limit("r")?, Some(1_000));
    let deposit = PayDepositRequest {
        request_id: "r".into(),
        invoice: invoice(20, 2_000),
    };
    assert!(service.pay_deposit(deposit).await.is_err());
    assert_eq!(wallet.calls.load(Ordering::SeqCst), 0);
    assert!(service.ledger.over_cap_refusal("r")?.is_some());
    Ok(())
}

/// A deposit prepared but never submitted before the upgrade: after a restart
/// it is bounded by the limit now, and nothing reaches the wallet.
#[tokio::test]
async fn a_prepared_deposit_from_before_the_limit_is_not_submitted() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (wallet, service) = open(dir.path());
    service.ledger.set_admission_deposit_msat(2_000)?;
    service
        .accept_admission(AcceptAdmissionRequest {
            billing_revision: mesh_llm_payments_types::contract::BillingRevision::V3,
            terms: local("r", 90_000),
            admission: admission("r", 2_000),
        })
        .await?;
    service.ledger.prepare_charge(&crate::ledger::Charge {
        request_id: "r".into(),
        segment: 0,
        invoice: invoice(20, 2_000),
        amount_msat: 2_000,
        max_total_msat: 90_000,
    })?;
    service.ledger.forget_frozen_limit("r")?;
    drop(service);
    let service = PaymentService::with_provider(dir.path(), wallet.clone())?;
    service.ledger.set_policy(&Policy {
        mode: ApprovalMode::Automatic,
        daily_budget_msat: Some(100_000),
        max_request_msat: Some(1_000),
        ..Default::default()
    })?;
    let deposit = PayDepositRequest {
        request_id: "r".into(),
        invoice: invoice(20, 2_000),
    };
    assert!(service.pay_deposit(deposit).await.is_err());
    assert_eq!(wallet.calls.load(Ordering::SeqCst), 0);
    Ok(())
}
