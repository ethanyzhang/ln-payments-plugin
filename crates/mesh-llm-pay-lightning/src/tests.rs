use super::*;
use async_trait::async_trait;
use bitcoin::secp256k1::{Secp256k1, SecretKey};
use lightning_invoice::{Currency, InvoiceBuilder, PaymentHash, PaymentSecret};
use mesh_llm_payments::ledger::{ApprovalMode, Policy};
use mesh_llm_payments_types::control::DEFAULT_RATE_CEILING;
use mesh_llm_wallet::provider::*;
use std::sync::{
    Mutex,
    atomic::{AtomicU8, AtomicUsize, Ordering},
};

#[derive(Default)]
struct Network {
    next: AtomicU8,
    received: Mutex<BTreeMap<String, Transaction>>,
    sends: AtomicUsize,
    balances: AtomicUsize,
    slow_lookup: Mutex<Option<String>>,
    lookups: Mutex<BTreeMap<String, usize>>,
    /// Records returned exactly as stored, direction and hash unadjusted.
    raw: Mutex<BTreeMap<String, Transaction>>,
    fail_next_pay: std::sync::atomic::AtomicBool,
    /// The receive fee the fixture's seller wallet deducts from each payment.
    receive_fee: std::sync::atomic::AtomicU64,
    /// Optional synchronization hooks to hold `Wallet::pay` after crediting
    /// the seller wallet, reproducing the sweep-Ready-before-pay-returns race.
    pay_credited: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    hold_next_pay: Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
    /// When true, the next created invoice uses an old timestamp past expiry+grace.
    expire_next_invoice: std::sync::atomic::AtomicBool,
    /// When true, the next wallet lookup fails.
    fail_next_lookup: std::sync::atomic::AtomicBool,
    /// When true, the next `pay` ends with no answer, as a lost wallet reply.
    lose_next_pay: std::sync::atomic::AtomicBool,
    /// When true, every invoice request fails.
    refuse_invoices: std::sync::atomic::AtomicBool,
}
struct Wallet(Arc<Network>, bool);
/// The fixture's dummy preimage for invoice `number`; never a real secret.
fn fixture_preimage(number: u8) -> [u8; 32] {
    [number; 32]
}
fn fixture_hash(number: u8) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(fixture_preimage(number)).into()
}
pub(crate) fn invoice(number: u8, amount: u64) -> Invoice {
    let secret = SecretKey::from_slice(&[7; 32]).unwrap();
    let raw = InvoiceBuilder::new(Currency::Bitcoin)
        .description("offline fixture".into())
        .payment_hash(PaymentHash(fixture_hash(number)))
        .payment_secret(PaymentSecret([42; 32]))
        .current_timestamp()
        .expiry_time(std::time::Duration::from_secs(3600))
        .min_final_cltv_expiry_delta(144)
        .amount_milli_satoshis(amount)
        .build_signed(|hash| Secp256k1::new().sign_ecdsa_recoverable(hash, &secret))
        .unwrap()
        .to_string();
    Invoice::parse(&raw).unwrap()
}
#[async_trait]
impl WalletProvider for Wallet {
    async fn balance(&self) -> Result<Balance> {
        self.0.balances.fetch_add(1, Ordering::SeqCst);
        Ok(Balance {
            spendable_msat: 1_000_000,
        })
    }
    async fn transactions(&self, _: usize) -> Result<Vec<Transaction>> {
        Ok(vec![])
    }
    async fn create_invoice(&self, amount: Option<u64>, _: u32) -> Result<Invoice> {
        ensure!(
            !self.0.refuse_invoices.load(Ordering::SeqCst),
            "fixture wallet cannot issue invoices"
        );
        let number = self.0.next.fetch_add(1, Ordering::SeqCst) + 1;
        if self.0.expire_next_invoice.swap(false, Ordering::SeqCst) {
            let secret = SecretKey::from_slice(&[7; 32]).unwrap();
            let raw = InvoiceBuilder::new(Currency::Bitcoin)
                .description("expired offline fixture".into())
                .payment_hash(PaymentHash(fixture_hash(number)))
                .payment_secret(PaymentSecret([42; 32]))
                .timestamp(std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1))
                .expiry_time(std::time::Duration::from_secs(60))
                .min_final_cltv_expiry_delta(144)
                .amount_milli_satoshis(amount.unwrap())
                .build_signed(|hash| Secp256k1::new().sign_ecdsa_recoverable(hash, &secret))
                .unwrap()
                .to_string();
            return Invoice::parse(&raw);
        }
        Ok(invoice(number, amount.unwrap()))
    }
    async fn pay(
        &self,
        invoice: &Invoice,
        amount: u64,
        _: u64,
    ) -> std::result::Result<Transaction, PayError> {
        self.0.sends.fetch_add(1, Ordering::SeqCst);
        if self.0.lose_next_pay.swap(false, Ordering::SeqCst) {
            return Err(PayError::Uncertain(anyhow::anyhow!("connection lost")));
        }
        if self.0.fail_next_pay.swap(false, Ordering::SeqCst) {
            // A brand-new seller wallet the buyer cannot route to yet.
            return Ok(Transaction {
                id: invoice.payment_hash.clone(),
                payment_hash: Some(invoice.payment_hash.clone()),
                inbound: false,
                amount_msat: amount,
                fee_msat: 0,
                status: PaymentStatus::Failed,
                claiming: false,
                status_msg: Some("could not find usable route to send payment over".into()),
                created_at_ms: mesh_llm_wallet::now_ms(),
                settled_at_ms: Some(mesh_llm_wallet::now_ms()),
                preimage: None,
            });
        }
        let preimage = (0..=u8::MAX)
            .find(|number| hex::encode(fixture_hash(*number)) == invoice.payment_hash)
            .map(|number| hex::encode(fixture_preimage(number)));
        let payment = Transaction {
            id: invoice.payment_hash.clone(),
            payment_hash: Some(invoice.payment_hash.clone()),
            inbound: false,
            amount_msat: amount,
            fee_msat: 0,
            status: PaymentStatus::Succeeded,
            claiming: false,
            status_msg: None,
            created_at_ms: mesh_llm_wallet::now_ms(),
            settled_at_ms: Some(mesh_llm_wallet::now_ms()),
            preimage,
        };
        let mut incoming = payment.clone();
        incoming.inbound = true;
        let fee = self.0.receive_fee.load(Ordering::SeqCst);
        incoming.amount_msat = incoming.amount_msat.saturating_sub(fee);
        incoming.fee_msat = fee;
        self.0
            .received
            .lock()
            .unwrap()
            .insert(invoice.payment_hash.clone(), incoming);
        if let Some(credited) = self.0.pay_credited.lock().unwrap().take() {
            let _ = credited.send(());
        }
        let hold = self.0.hold_next_pay.lock().unwrap().take();
        if let Some(release) = hold {
            let _ = release.await;
        }
        Ok(payment)
    }
    async fn lookup(&self, hash: &str) -> Result<Option<Transaction>> {
        if self.0.fail_next_lookup.swap(false, Ordering::SeqCst) {
            anyhow::bail!("wallet lookup unavailable");
        }
        let slow = self.0.slow_lookup.lock().unwrap().as_deref() == Some(hash);
        if slow {
            std::future::pending::<()>().await;
        }
        *self
            .0
            .lookups
            .lock()
            .unwrap()
            .entry(hash.to_owned())
            .or_default() += 1;
        if let Some(record) = self.0.raw.lock().unwrap().get(hash) {
            return Ok(Some(record.clone()));
        }
        Ok(self
            .0
            .received
            .lock()
            .unwrap()
            .get(hash)
            .cloned()
            .map(|mut payment| {
                payment.inbound = self.1;
                payment
            }))
    }
    async fn wait_for_payment(&self, hash: &str) -> Result<Transaction> {
        self.lookup(hash)
            .await?
            .context("fixture payment not received")
    }
}
struct Fixture {
    seller: Arc<Engine>,
    buyer: Engine,
    network: Arc<Network>,
    _seller_dir: tempfile::TempDir,
    _buyer_dir: tempfile::TempDir,
}
/// Rates at the shipped default ceiling, or a modest price when none ships.
fn within_default_ceiling() -> Pricing {
    let (input, output) = DEFAULT_RATE_CEILING.unwrap_or((100_000_000, 250_000_000));
    Pricing {
        input_msat_per_million: input,
        output_msat_per_million: output,
        cache_discount_percent: 0,
    }
}
fn price() -> Pricing {
    Pricing {
        input_msat_per_million: 1_000_000,
        output_msat_per_million: 1_000_000,
        cache_discount_percent: 50,
    }
}
impl Fixture {
    fn new() -> Self {
        let network = Arc::new(Network::default());
        let seller_dir = tempfile::tempdir().unwrap();
        let buyer_dir = tempfile::tempdir().unwrap();
        let seller_service = Arc::new(
            PaymentService::with_provider(
                seller_dir.path(),
                Arc::new(Wallet(network.clone(), true)),
            )
            .unwrap(),
        );
        seller_service
            .ledger
            .set_pricing("model", Some(&price()))
            .unwrap();
        let buyer_service = Arc::new(
            PaymentService::with_provider(
                buyer_dir.path(),
                Arc::new(Wallet(network.clone(), false)),
            )
            .unwrap(),
        );
        buyer_service
            .ledger
            .set_policy(&Policy {
                mode: ApprovalMode::Automatic,
                daily_budget_msat: Some(100_000),
                ..Default::default()
            })
            .unwrap();
        let seller = Arc::new(Engine::new(seller_service, "706179", 0, seller_dir.path()).unwrap());
        let mut buyer = Engine::new(buyer_service, "706179", 100_000, buyer_dir.path()).unwrap();
        buyer.buying.insert("model".into(), price());
        buyer.buy_peers.insert("seller".into());
        // The buyer has asked the seller for "model", as a selected request would.
        buyer.ask("seller", "model");
        Self {
            seller,
            buyer,
            network,
            _seller_dir: seller_dir,
            _buyer_dir: buyer_dir,
        }
    }
    async fn prepare(&self) -> String {
        let admission = self
            .seller
            .channel("buyer", Message::Quote)
            .await
            .unwrap()
            .remove(0);
        let Message::Admission { terms, .. } = &admission else {
            panic!("not admission")
        };
        let id = terms.id.clone();
        let paid = self
            .buyer
            .channel("seller", admission)
            .await
            .unwrap()
            .remove(0);
        self.seller.channel("buyer", paid).await.unwrap();
        id
    }
    async fn dispatch(&self) -> String {
        let id = self.prepare().await;
        self.buyer
            .channel("seller", Message::Ready { id: id.clone() })
            .await
            .unwrap();
        assert_eq!(
            self.buyer
                .buyer_wait("seller", "model", None, std::time::Duration::from_secs(1))
                .await
                .unwrap()
                .decision,
            Decision::Abstain
        );
        id
    }
}
fn gate(exchange: &str, peer: &str) -> Value {
    json!({"phase":"request_received","observation_point":"serving_host_ingress","model":"model","requested_by_node_id":peer,"exchange_id":exchange})
}
fn terminal(exchange: &str, usage: Value) -> Value {
    json!({"phase":"exchange_finished","ingress_observation_point":"serving_host_ingress","exchange_id":exchange,"execution_outcome":"success","status":200,"usage":usage})
}

#[tokio::test]
async fn cold_deposit_gate_final_recovery_and_warm_admission() {
    let f = Fixture::new();
    assert_eq!(
        f.seller.gate(&gate("cold", "buyer")).unwrap().status,
        Some(402)
    );
    let id = f.dispatch().await;
    assert_eq!(f.network.sends.load(Ordering::SeqCst), 1);
    assert_eq!(
        f.seller.gate(&gate("x", "attacker")).unwrap().status,
        Some(402)
    );
    assert_eq!(
        f.seller.gate(&gate("x", "buyer")).unwrap().decision,
        Decision::Allow
    );
    assert_eq!(
        f.seller.gate(&gate("y", "buyer")).unwrap().status,
        Some(402)
    );
    let (_,settlement)=f.seller.terminal(&terminal("x",json!({"prompt_tokens":2000,"completion_tokens":1000,"prompt_tokens_details":{"cached_tokens":1000}}))).await.unwrap().unwrap();
    let Message::Settlement { bill, .. } = &settlement else {
        panic!("not bill")
    };
    assert_eq!(bill.bill_msat, 2500);
    assert_eq!(bill.remaining_msat, 1500);
    assert!(
        f.seller
            .channel("attacker", Message::Recover { id: id.clone() })
            .await
            .is_err()
    );
    let recovered = f
        .seller
        .channel("buyer", Message::Recover { id: id.clone() })
        .await
        .unwrap()
        .remove(0);
    assert_eq!(
        serde_json::to_value(&settlement).unwrap(),
        serde_json::to_value(&recovered).unwrap()
    );
    let paid = f
        .buyer
        .channel("seller", settlement)
        .await
        .unwrap()
        .remove(0);
    let ready = f.seller.channel("buyer", paid).await.unwrap();
    assert_eq!(f.network.sends.load(Ordering::SeqCst), 2);
    assert!(f.seller.service.metered_trusted("buyer").await.unwrap());
    let warm = ready
        .into_iter()
        .find(|m| matches!(m, Message::Admission { .. }))
        .unwrap();
    let Message::Admission { terms, invoice } = &warm else {
        unreachable!()
    };
    assert_eq!(terms.deposit_msat, 0);
    assert!(invoice.is_none());
    let paid = f.buyer.channel("seller", warm).await.unwrap().remove(0);
    f.seller.channel("buyer", paid).await.unwrap();
    assert_eq!(
        f.seller.gate(&gate("warm", "buyer")).unwrap().decision,
        Decision::Allow
    );
    assert_eq!(f.network.sends.load(Ordering::SeqCst), 2);
}
#[tokio::test]
async fn absent_usage_abandons_without_bill_or_strike() {
    let f = Fixture::new();
    let id = f.prepare().await;
    f.seller.gate(&gate("x", "buyer")).unwrap();
    let (_, message) = f
        .seller
        .terminal(&terminal("x", Value::Null))
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(message, Message::Abandoned { .. }));
    assert_eq!(
        f.seller
            .service
            .ledger
            .metered_unpaid_finals("buyer")
            .unwrap(),
        0
    );
    assert!(matches!(
        f.seller
            .channel("buyer", Message::Recover { id })
            .await
            .unwrap()[0],
        Message::Abandoned { .. }
    ));
    assert_eq!(f.network.sends.load(Ordering::SeqCst), 1);
}
#[tokio::test]
async fn unsolicited_seller_or_excess_rates_never_pay() {
    let f = Fixture::new();
    let admission = f
        .seller
        .channel("buyer", Message::Quote)
        .await
        .unwrap()
        .remove(0);
    assert!(f.buyer.channel("attacker", admission).await.is_err());
    assert_eq!(f.network.sends.load(Ordering::SeqCst), 0);
}
#[tokio::test]
async fn forged_final_bill_and_wrong_sender_are_rejected() {
    let f = Fixture::new();
    let id = f.prepare().await;
    f.seller.gate(&gate("x", "buyer")).unwrap();
    let (_, message) = f
        .seller
        .terminal(&terminal(
            "x",
            json!({"prompt_tokens":2000,"completion_tokens":1000}),
        ))
        .await
        .unwrap()
        .unwrap();
    let Message::Settlement { mut bill, .. } = message else {
        unreachable!()
    };
    bill.bill_msat += 1;
    assert!(
        f.buyer
            .channel("seller", Message::Settlement { id, bill })
            .await
            .is_err()
    );
    assert_eq!(f.network.sends.load(Ordering::SeqCst), 1);
}
#[test]
fn local_gateway_and_unpriced_models_are_not_gated() {
    let f = Fixture::new();
    let mut event = gate("x", "buyer");
    event["observation_point"] = json!("gateway_ingress");
    assert_eq!(f.seller.gate(&event).unwrap().decision, Decision::Abstain);
    event = gate("x", "buyer");
    event["model"] = json!("free");
    assert_eq!(f.seller.gate(&event).unwrap().decision, Decision::Abstain);
}

#[test]
fn normalized_cached_usage_and_partial_usage_are_not_confused() {
    let event = terminal(
        "x",
        json!({"prompt_tokens":10,"completion_tokens":5,"cached_prompt_tokens":6}),
    );
    assert_eq!(reported_usage(&event).unwrap().cached_tokens, 6);
    assert!(reported_usage(&terminal("x", json!({"prompt_tokens":10}))).is_none());
    assert!(
        reported_usage(&terminal(
            "x",
            json!({"prompt_tokens":10,"completion_tokens":5,"cached_prompt_tokens":11})
        ))
        .is_none()
    );
}
#[tokio::test]
async fn duplicate_admission_and_paid_replay_do_not_buy_or_dispatch_twice() {
    let f = Fixture::new();
    let admission = f
        .seller
        .channel("buyer", Message::Quote)
        .await
        .unwrap()
        .remove(0);
    let duplicate: Message =
        serde_json::from_value(serde_json::to_value(&admission).unwrap()).unwrap();
    let paid = f
        .buyer
        .channel("seller", admission)
        .await
        .unwrap()
        .remove(0);
    let Message::Paid { id } = &paid else {
        unreachable!()
    };
    let id = id.clone();
    f.seller.channel("buyer", paid).await.unwrap();
    f.buyer.channel("seller", duplicate).await.unwrap();
    assert_eq!(f.network.sends.load(Ordering::SeqCst), 1);
    f.seller.gate(&gate("x", "buyer")).unwrap();
    f.seller
        .channel("buyer", Message::Paid { id })
        .await
        .unwrap();
    assert_eq!(
        f.seller.gate(&gate("y", "buyer")).unwrap().status,
        Some(402)
    );
}
#[tokio::test]
async fn rates_above_local_ceiling_do_not_pay() {
    let f = Fixture::new();
    let Message::Admission { mut terms, invoice } = f
        .seller
        .channel("buyer", Message::Quote)
        .await
        .unwrap()
        .remove(0)
    else {
        unreachable!()
    };
    terms.pricing.output_msat_per_million += 1;
    assert!(
        f.buyer
            .channel("seller", Message::Admission { terms, invoice })
            .await
            .is_err()
    );
    assert_eq!(f.network.sends.load(Ordering::SeqCst), 0);
}

/// Built-in payments paid any seller under `policy automatic` within the
/// daily budget, with no per-seller or per-model configuration. The plugin
/// keeps that: an unconfigured buyer pays a seller it quoted, is capped by the
/// budget, refuses an unsolicited admission from a peer it never quoted, and
/// buys nothing under the default free-only policy.
#[tokio::test]
async fn unconfigured_buyer_pays_under_automatic_policy_only_sellers_it_quoted() {
    let mut f = Fixture::new();
    f.buyer.buying.clear();
    f.buyer.buy_peers.clear();
    f.buyer.cap_msat = 0;
    // Within the shipped default rate ceiling, which an unconfigured buyer keeps.
    f.seller
        .service
        .ledger
        .set_pricing("model", Some(&within_default_ceiling()))
        .unwrap();
    assert!(f.buyer.buyer_enabled("seller").await);
    // No handshake with this seller yet: its admission is refused unpaid.
    let unsolicited = f
        .seller
        .channel("buyer", Message::Quote)
        .await
        .unwrap()
        .remove(0);
    assert!(f.buyer.channel("seller", unsolicited).await.is_err());
    assert_eq!(f.network.sends.load(Ordering::SeqCst), 0);
    // Selecting the seller as a backend starts the handshake; its quote is paid.
    let hello = f.buyer.peer_up_for("seller", Some("model")).await.unwrap();
    assert!(matches!(hello.first(), Some(Message::Hello { .. })));
    let admission = f
        .seller
        .channel("buyer", Message::Quote)
        .await
        .unwrap()
        .remove(0);
    let Message::Admission { terms, .. } = &admission else {
        unreachable!()
    };
    let id = terms.id.clone();
    let paid = f
        .buyer
        .channel("seller", admission)
        .await
        .unwrap()
        .remove(0);
    assert!(matches!(paid, Message::Paid { .. }));
    assert_eq!(f.network.sends.load(Ordering::SeqCst), 1);
    // The admission is capped by the policy budget, not a static cap.
    let terms = f.buyer.service.ledger.request_terms(&id).unwrap().unwrap();
    assert_eq!(terms.max_total_msat, 100_000);
    // Free-only policy buys nothing, from anyone.
    f.buyer
        .service
        .ledger
        .set_policy(&Policy {
            mode: ApprovalMode::FreeOnly,
            daily_budget_msat: None,
            ..Default::default()
        })
        .unwrap();
    assert!(!f.buyer.buyer_enabled("seller").await);
    assert!(f.buyer.peer_up("other").await.unwrap().is_empty());
}

#[tokio::test]
async fn repeated_quote_returns_same_unconsumed_invoice() {
    let f = Fixture::new();
    let first = f.seller.channel("buyer", Message::Quote).await.unwrap();
    let second = f.seller.channel("buyer", Message::Quote).await.unwrap();
    assert_eq!(
        serde_json::to_value(first).unwrap(),
        serde_json::to_value(second).unwrap()
    );
    assert_eq!(f.network.next.load(Ordering::SeqCst), 1);
}
#[tokio::test]
async fn peer_reconnect_recovers_debt_before_new_quote() {
    let f = Fixture::new();
    let id = f.prepare().await;
    let messages = f.buyer.peer_up_for("seller", Some("model")).await.unwrap();
    assert!(matches!(&messages[1],Message::Recover{id:recovered} if recovered==&id));
    assert!(matches!(messages.last().unwrap(), Message::Quote));
    assert!(f.buyer.peer_up("attacker").await.unwrap().is_empty());
}

#[tokio::test]
async fn gateway_terminal_cannot_settle_sellers_ticket() {
    let f = Fixture::new();
    f.prepare().await;
    f.seller.gate(&gate("x", "buyer")).unwrap();
    let mut event = terminal("x", json!({"prompt_tokens":9000,"completion_tokens":9000}));
    event["ingress_observation_point"] = json!("gateway_ingress");
    assert!(f.seller.terminal(&event).await.unwrap().is_none());
}

#[tokio::test]
async fn known_buyer_waits_for_inflight_deposit_unknown_buyer_does_not() {
    let f = Fixture::new();
    f.seller
        .channel(
            "buyer",
            Message::Hello {
                version: 1,
                models: vec!["model".into()],
            },
        )
        .await
        .unwrap();
    let event = gate("cold-wait", "buyer");
    let (decision, _) = tokio::join!(
        f.seller
            .gate_wait(&event, std::time::Duration::from_secs(1)),
        f.prepare()
    );
    assert_eq!(decision.unwrap().decision, Decision::Allow);
    assert_eq!(
        f.seller
            .gate_wait(
                &gate("unknown", "stranger"),
                std::time::Duration::from_secs(1)
            )
            .await
            .unwrap()
            .status,
        Some(402)
    );
}
#[tokio::test]
async fn buyer_vouches_only_once_for_ready_ticket() {
    let f = Fixture::new();
    let id = f.prepare().await;
    assert!(f.buyer.vouch_once("attacker", &id).is_err());
    assert!(f.buyer.vouch_once("seller", &id).unwrap());
    assert!(!f.buyer.vouch_once("seller", &id).unwrap());
}

#[tokio::test]
async fn selected_buyer_waits_for_authenticated_ready_and_consumes_it_once() {
    let f = Fixture::new();
    let wait = f
        .buyer
        .buyer_wait("seller", "model", None, std::time::Duration::from_secs(2));
    let deliver = async {
        tokio::task::yield_now().await;
        let admission = f
            .seller
            .channel("buyer", Message::Quote)
            .await
            .unwrap()
            .remove(0);
        let paid = f
            .buyer
            .channel("seller", admission)
            .await
            .unwrap()
            .remove(0);
        let ready = f.seller.channel("buyer", paid).await.unwrap().remove(0);
        let Message::Ready { id } = &ready else {
            panic!("missing ready")
        };
        let id = id.clone();
        assert!(
            f.buyer
                .channel("impostor", Message::Ready { id: id.clone() })
                .await
                .is_err()
        );
        f.buyer.channel("seller", ready).await.unwrap();
        id
    };
    let (decision, id) = tokio::join!(wait, deliver);
    assert_ne!(decision.unwrap().decision, Decision::Deny);
    f.buyer
        .channel("seller", Message::Ready { id })
        .await
        .unwrap();
    let denied = f
        .buyer
        .buyer_wait(
            "seller",
            "model",
            None,
            std::time::Duration::from_millis(10),
        )
        .await
        .unwrap();
    assert_eq!(denied.decision, Decision::Deny);
    assert_eq!(denied.status, Some(402));
}

struct StartupFactory {
    opens: AtomicUsize,
    fail: bool,
    network: Arc<Network>,
}
#[async_trait]
impl mesh_llm_wallet::provisioning::WalletFactory for StartupFactory {
    fn is_provisioned(&self, _: &std::path::Path) -> bool {
        false
    }
    async fn open(&self, _: &std::path::Path) -> Result<Arc<dyn WalletProvider>> {
        self.opens.fetch_add(1, Ordering::SeqCst);
        ensure!(!self.fail, "offline startup failure");
        Ok(Arc::new(Wallet(self.network.clone(), false)))
    }
}

#[tokio::test]
async fn startup_opens_wallet_once_for_both_roles_without_payment() {
    for cap in [0, 100_000] {
        let directory = tempfile::tempdir().unwrap();
        let factory = Arc::new(StartupFactory {
            opens: AtomicUsize::new(0),
            fail: false,
            network: Arc::new(Network::default()),
        });
        let service =
            Arc::new(PaymentService::with_factory(directory.path(), factory.clone()).unwrap());
        let engine = Engine::new(service, "startup", cap, directory.path()).unwrap();
        assert_eq!(factory.opens.load(Ordering::SeqCst), 0);
        let (first, second) = tokio::join!(engine.start(), engine.start());
        first.unwrap();
        second.unwrap();
        engine.service.wallet().await.unwrap();
        assert_eq!(factory.opens.load(Ordering::SeqCst), 1);
        assert_eq!(factory.network.balances.load(Ordering::SeqCst), 2);
        assert_eq!(factory.network.sends.load(Ordering::SeqCst), 0);
        assert!(engine.service.ledger.requests().unwrap().is_empty());
    }
}

#[tokio::test]
async fn startup_propagates_wallet_failure() {
    let directory = tempfile::tempdir().unwrap();
    let factory = Arc::new(StartupFactory {
        opens: AtomicUsize::new(0),
        fail: true,
        network: Arc::new(Network::default()),
    });
    let service =
        Arc::new(PaymentService::with_factory(directory.path(), factory.clone()).unwrap());
    let engine = Engine::new(service, "startup", 0, directory.path()).unwrap();
    let error = engine.start().await.unwrap_err();
    assert!(format!("{error:#}").contains("offline startup failure"));
    assert_eq!(factory.opens.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn concurrent_quotes_share_one_unconsumed_admission() {
    let f = Fixture::new();
    let (first, second) = tokio::join!(
        f.seller.channel("buyer", Message::Quote),
        f.seller.channel("buyer", Message::Quote)
    );
    assert_eq!(
        serde_json::to_value(first.unwrap()).unwrap(),
        serde_json::to_value(second.unwrap()).unwrap()
    );
    assert_eq!(f.network.next.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn warm_requests_skip_reconciliation_until_disconnect() {
    let f = Fixture::new();
    assert!(
        !f.buyer
            .peer_up_for("seller", Some("model"))
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        f.buyer
            .peer_up_for("seller", Some("model"))
            .await
            .unwrap()
            .is_empty()
    );
    f.buyer.peer_down("seller");
    assert!(
        !f.buyer
            .peer_up_for("seller", Some("model"))
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn warm_refill_precedes_final_settlement_and_still_obeys_strikes() {
    warm_strike_recovery(false).await;
}

#[tokio::test]
async fn seller_receipt_resumes_ingress_without_buyer_paid_notification() {
    warm_strike_recovery(true).await;
}

async fn warm_strike_recovery(withhold_paid: bool) {
    let f = Fixture::new();
    seed_warm_standing(&f).await;
    let mut withheld = issue_unpaid_finals(&f).await;
    assert_eq!(
        f.seller.gate(&gate("over-limit", "buyer")).unwrap().status,
        Some(402)
    );
    assert_eq!(f.network.sends.load(Ordering::SeqCst), 2);
    let event = gate("resumed", "buyer");
    let resume = f
        .seller
        .gate_wait(&event, std::time::Duration::from_secs(1));
    let settle = settle_while_withholding_notification(&f, withheld.remove(0), withhold_paid);
    let (decision, delayed) = tokio::join!(resume, settle);
    assert_eq!(decision.unwrap().decision, Decision::Allow);
    if let Some(paid) = delayed {
        f.seller.channel("buyer", paid).await.unwrap();
        assert_eq!(
            f.seller
                .service
                .ledger
                .metered_unpaid_finals("buyer")
                .unwrap(),
            mesh_llm_payments::ledger::metered::STRIKE_LIMIT - 1
        );
    }
}

async fn seed_warm_standing(f: &Fixture) {
    f.dispatch().await;
    let cold = gate("seed", "buyer");
    assert_eq!(f.seller.gate(&cold).unwrap().decision, Decision::Allow);
    assert!(f.seller.replenish(&cold).await.unwrap().is_some());
    let (_, bill) = f
        .seller
        .terminal(&terminal(
            "seed",
            json!({"prompt_tokens":2000,"completion_tokens":1000}),
        ))
        .await
        .unwrap()
        .unwrap();
    let paid = f.buyer.channel("seller", bill).await.unwrap().remove(0);
    let warm = f
        .seller
        .channel("buyer", paid)
        .await
        .unwrap()
        .into_iter()
        .find(|m| matches!(m, Message::Admission { .. }))
        .unwrap();
    let paid = f.buyer.channel("seller", warm).await.unwrap().remove(0);
    let ready = f.seller.channel("buyer", paid).await.unwrap().remove(0);
    f.buyer.channel("seller", ready).await.unwrap();
}

async fn issue_unpaid_finals(f: &Fixture) -> Vec<Message> {
    // Withhold every final payment: each next admission must arrive before any
    // settlement completes, but the existing three-unpaid-final bound still wins.
    let mut withheld = Vec::new();
    for index in 0..mesh_llm_payments::ledger::metered::STRIKE_LIMIT {
        let event = gate(&format!("warm-{index}"), "buyer");
        assert_eq!(
            f.buyer
                .buyer_wait("seller", "model", None, std::time::Duration::from_secs(1))
                .await
                .unwrap()
                .decision,
            Decision::Abstain
        );
        assert_eq!(f.seller.gate(&event).unwrap().decision, Decision::Allow);
        let (_, mut replies) = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            f.seller.replenish(&event),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        let paid = f
            .buyer
            .channel("seller", replies.remove(0))
            .await
            .unwrap()
            .remove(0);
        let ready = f.seller.channel("buyer", paid).await.unwrap().remove(0);
        f.buyer.channel("seller", ready).await.unwrap();
        // Repeated refills reuse the outstanding ticket, not another admission.
        let before = f
            .seller
            .service
            .ledger
            .unpaid_metered_invoices()
            .unwrap()
            .len();
        f.seller.replenish(&event).await.unwrap();
        assert_eq!(
            f.seller
                .service
                .ledger
                .unpaid_metered_invoices()
                .unwrap()
                .len(),
            before
        );
        let (_, bill) = f
            .seller
            .terminal(&terminal(
                &format!("warm-{index}"),
                json!({"prompt_tokens":2000,"completion_tokens":1000}),
            ))
            .await
            .unwrap()
            .unwrap();
        withheld.push(bill);
    }
    withheld
}

async fn settle_while_withholding_notification(
    f: &Fixture,
    bill: Message,
    withhold_paid: bool,
) -> Option<Message> {
    tokio::task::yield_now().await;
    let paid = f.buyer.channel("seller", bill).await.unwrap().remove(0);
    if !withhold_paid {
        f.seller.channel("buyer", paid).await.unwrap();
        return None;
    }
    // Run the actual background observer; no explicit refresh or Paid wakes ingress.
    crate::runtime::observe_receipts(Arc::downgrade(&f.seller), None);
    Some(paid)
}

#[tokio::test]
async fn seller_restart_observes_receipts_without_a_peer_message() {
    let f = Fixture::new();
    seed_warm_standing(&f).await;
    let mut bills = issue_unpaid_finals(&f).await;
    let paid = f
        .buyer
        .channel("seller", bills.remove(0))
        .await
        .unwrap()
        .remove(0);
    let directory = f._seller_dir.path().to_path_buf();
    let network = f.network.clone();
    drop(f.seller);
    let service = Arc::new(
        PaymentService::with_provider(&directory, Arc::new(Wallet(network, true))).unwrap(),
    );
    let seller = Engine::new(service, "706179", 0, &directory).unwrap();
    assert_eq!(
        seller
            .service
            .ledger
            .metered_unpaid_finals("buyer")
            .unwrap(),
        mesh_llm_payments::ledger::metered::STRIKE_LIMIT
    );
    seller.refresh_receipts().await.unwrap();
    assert_eq!(
        seller
            .service
            .ledger
            .metered_unpaid_finals("buyer")
            .unwrap(),
        mesh_llm_payments::ledger::metered::STRIKE_LIMIT - 1
    );
    seller.channel("buyer", paid).await.unwrap();
    seller.refresh_receipts().await.unwrap();
    assert_eq!(
        seller
            .service
            .ledger
            .metered_unpaid_finals("buyer")
            .unwrap(),
        mesh_llm_payments::ledger::metered::STRIKE_LIMIT - 1
    );
}

#[tokio::test]
async fn slow_receipt_lookup_does_not_delay_another_paid_receipt() {
    let f = Fixture::new();
    seed_warm_standing(&f).await;
    let mut bills = issue_unpaid_finals(&f).await;
    bills.sort_by_key(|message| match message {
        Message::Settlement { bill, .. } => bill.invoice.as_ref().unwrap().payment_hash.clone(),
        _ => panic!("expected settlement invoice"),
    });
    let paid_bill = bills.pop().unwrap();
    let _withheld_paid = f.buyer.channel("seller", paid_bill).await.unwrap();
    let receipts = f.seller.service.ledger.unpaid_metered_invoices().unwrap();
    let paid_hash = f
        .network
        .received
        .lock()
        .unwrap()
        .keys()
        .cloned()
        .collect::<Vec<_>>();
    let slow_hash = receipts
        .iter()
        .map(|receipt| &receipt.invoice.payment_hash)
        .filter(|hash| !paid_hash.contains(hash))
        .min()
        .unwrap()
        .clone();
    *f.network.slow_lookup.lock().unwrap() = Some(slow_hash);
    // A blocked lookup may consume its one-second timeout, but an independent
    // paid receipt must release admission before that timeout expires.
    let refresh = f.seller.refresh_receipts();
    let observe = async {
        tokio::time::timeout(std::time::Duration::from_millis(500), async {
            loop {
                let changed = f.seller.changed.notified();
                if f.seller
                    .service
                    .ledger
                    .metered_unpaid_finals("buyer")
                    .unwrap()
                    == mesh_llm_payments::ledger::metered::STRIKE_LIMIT - 1
                {
                    break;
                }
                changed.await;
            }
        })
        .await
        .expect("paid receipt was blocked behind a slow lookup");
    };
    let (result, ()) = tokio::join!(refresh, observe);
    assert!(result.is_err(), "the deliberately stuck lookup times out");
    assert_eq!(
        f.seller
            .service
            .ledger
            .metered_unpaid_finals("buyer")
            .unwrap(),
        2
    );
}

/// Run12 cold start: the first deposit to a brand-new seller wallet failed
/// with no route, and every later request waited out the deadline because the
/// seller kept quoting the same dead invoice and the connected buyer never
/// quoted again. A definitively failed deposit must lead to a fresh invoice on
/// the next request, with no restart and no second payment of the dead one.
#[tokio::test]
async fn failed_cold_deposit_quotes_a_fresh_invoice_on_the_next_request() {
    let f = Fixture::new();
    f.network.fail_next_pay.store(true, Ordering::SeqCst);
    // First request: connect and quote.
    let opening = f.buyer.peer_up_for("seller", Some("model")).await.unwrap();
    assert!(matches!(opening.last().unwrap(), Message::Quote));
    let admission = f
        .seller
        .channel("buyer", Message::Quote)
        .await
        .unwrap()
        .remove(0);
    let Message::Admission {
        invoice: Some(dead),
        ..
    } = &admission
    else {
        panic!("cold admission carries a deposit invoice")
    };
    let dead = dead.payment_hash.clone();
    let mut failed = f.buyer.channel("seller", admission).await.unwrap();
    assert!(matches!(&failed[..], [Message::DepositFailed { .. }]));
    let failed = failed.remove(0);
    assert_eq!(f.network.sends.load(Ordering::SeqCst), 1);
    assert!(f.seller.channel("buyer", failed).await.unwrap().is_empty());
    assert_eq!(
        f.seller.gate(&gate("x", "buyer")).unwrap().status,
        Some(402),
        "nothing was paid, so nothing is admitted"
    );

    // Next request on the same connection quotes again and gets a new invoice.
    let again = f.buyer.peer_up_for("seller", Some("model")).await.unwrap();
    assert!(matches!(
        &again[..],
        [Message::Hello { .. }, Message::Quote]
    ));
    let admission = f
        .seller
        .channel("buyer", Message::Quote)
        .await
        .unwrap()
        .remove(0);
    let Message::Admission {
        invoice: Some(fresh),
        ..
    } = &admission
    else {
        panic!("fresh admission carries a deposit invoice")
    };
    assert_ne!(fresh.payment_hash, dead);
    let paid = f
        .buyer
        .channel("seller", admission)
        .await
        .unwrap()
        .remove(0);
    assert!(matches!(paid, Message::Paid { .. }));
    f.seller.channel("buyer", paid).await.unwrap();
    assert_eq!(f.network.sends.load(Ordering::SeqCst), 2);
    assert_eq!(
        f.seller.gate(&gate("x", "buyer")).unwrap().decision,
        Decision::Allow
    );
    // The retry is one-shot: a healthy connection does not keep re-quoting.
    assert!(
        f.buyer
            .peer_up_for("seller", Some("model"))
            .await
            .unwrap()
            .is_empty()
    );
}

/// Only a deposit the ledger closed as failed is retried. A forged report
/// from another peer, or for a ticket already paid, discards nothing.
#[tokio::test]
async fn deposit_failed_from_wrong_peer_or_for_paid_ticket_discards_nothing() {
    let f = Fixture::new();
    let id = f.prepare().await;
    assert!(
        f.seller
            .channel("attacker", Message::DepositFailed { id: id.clone() })
            .await
            .is_err()
    );
    f.seller
        .channel("buyer", Message::DepositFailed { id })
        .await
        .unwrap();
    assert_eq!(
        f.seller.gate(&gate("x", "buyer")).unwrap().decision,
        Decision::Allow
    );
}

/// Both sides publish `payment.lifecycle.v1` for one cold, deposited request,
/// each joined on its own host's OpenAI exchange ID, in the host's order.
#[tokio::test]
async fn both_sides_publish_lifecycle_events_joined_on_their_exchange() {
    let f = Fixture::new();
    let mut seller_events = f.seller.lifecycle.capture();
    let mut buyer_events = f.buyer.lifecycle.capture();
    let admission = f
        .seller
        .channel("buyer", Message::Quote)
        .await
        .unwrap()
        .remove(0);
    let paid = f
        .buyer
        .channel("seller", admission)
        .await
        .unwrap()
        .remove(0);
    for reply in f.seller.channel("buyer", paid).await.unwrap() {
        f.buyer.channel("seller", reply).await.unwrap();
    }
    assert!(
        buyer_events.try_recv().is_err(),
        "nothing before the exchange"
    );
    let decision = f
        .buyer
        .buyer_wait(
            "seller",
            "model",
            Some("buyer-exchange"),
            std::time::Duration::from_secs(1),
        )
        .await
        .unwrap();
    assert_ne!(decision.decision, Decision::Deny);
    assert_eq!(
        f.seller
            .gate(&gate("seller-exchange", "buyer"))
            .unwrap()
            .decision,
        Decision::Allow
    );
    let (_, settlement) = f
        .seller
        .terminal(&terminal(
            "seller-exchange",
            json!({"prompt_tokens":2000,"completion_tokens":1000}),
        ))
        .await
        .unwrap()
        .unwrap();
    let paid = f
        .buyer
        .channel("seller", settlement)
        .await
        .unwrap()
        .remove(0);
    f.seller.channel("buyer", paid).await.unwrap();

    let drain = |events: &mut tokio::sync::mpsc::Receiver<crate::lifecycle::Event>| {
        std::iter::from_fn(|| events.try_recv().ok()).collect::<Vec<_>>()
    };
    let buyer = drain(&mut buyer_events);
    let phases: Vec<_> = buyer.iter().map(|e| e.phase).collect();
    assert_eq!(
        phases,
        [
            "terms_accepted",
            "input_invoice_issued",
            "input_settlement_observed",
            "output_invoice_issued",
            "output_settlement_observed",
            "final_accounted",
            "billed_usage"
        ]
    );
    assert!(
        buyer
            .iter()
            .all(|e| e.exchange_id == "buyer-exchange" && e.role == crate::lifecycle::Role::Payer)
    );
    assert_eq!(buyer[5].amount_msat, 3000);
    // The negotiated seller's price rides on terms_accepted, and only there.
    let seller_price = price();
    assert_eq!(buyer[0].model.as_deref(), Some("model"));
    assert_eq!(
        buyer[0].input_msat_per_million,
        Some(seller_price.input_msat_per_million)
    );
    assert_eq!(
        buyer[0].output_msat_per_million,
        Some(seller_price.output_msat_per_million)
    );
    assert!(buyer[1..].iter().all(|e| e.model.is_none()
        && e.input_msat_per_million.is_none()
        && e.output_msat_per_million.is_none()));
    // Payer settlements carry the verified preimage end-to-end.
    for settlement in [&buyer[2], &buyer[4]] {
        let preimage = settlement.preimage.as_deref().expect("payer preimage");
        use sha2::Digest;
        assert_eq!(
            hex::encode(sha2::Sha256::digest(hex::decode(preimage).unwrap())),
            settlement.payment_hash.as_deref().unwrap()
        );
    }
    let seller = drain(&mut seller_events);
    let phases: Vec<_> = seller.iter().map(|e| e.phase).collect();
    assert_eq!(
        phases,
        [
            "input_invoice_issued",
            "input_settlement_observed",
            "delivered",
            "output_invoice_issued",
            "output_settlement_observed"
        ]
    );
    assert!(
        seller
            .iter()
            .all(|e| e.exchange_id == "seller-exchange"
                && e.role == crate::lifecycle::Role::Provider)
    );
    assert_eq!(seller[2].tokens, Some(1000));
}

/// Exhaust today's budget the way the live repro did: cap it at what is spent.
async fn exhaust_budget(f: &Fixture) {
    let available = f
        .buyer
        .service
        .routing_budget(RoutingBudgetRequest {
            request_intent: None,
        })
        .await
        .available_msat;
    f.buyer
        .service
        .ledger
        .set_policy(&Policy {
            mode: ApprovalMode::Automatic,
            daily_budget_msat: Some(100_000 - available),
            ..Default::default()
        })
        .unwrap();
    assert!(!f.buyer.buyer_enabled("seller").await);
}

async fn ready_ticket(f: &Fixture) {
    let id = f.prepare().await;
    f.buyer
        .channel("seller", Message::Ready { id })
        .await
        .unwrap();
}

#[tokio::test]
async fn exhausted_budget_refuses_a_route_with_a_prepared_ticket() {
    let f = Fixture::new();
    assert!(f.buyer.buyer_refusal("seller", "model").await.is_none());
    ready_ticket(&f).await;
    exhaust_budget(&f).await;
    let refused = f.buyer.buyer_refusal("seller", "model").await.unwrap();
    assert_eq!(refused.decision, Decision::Deny);
    assert_eq!(refused.status, Some(402));
    // A free model, or a peer holding no ticket, is left to the seller's gate.
    let free = f.buyer.buyer_refusal("seller", "free").await.unwrap();
    assert_ne!(free.decision, Decision::Deny);
    let other = f.buyer.buyer_refusal("other", "model").await.unwrap();
    assert_ne!(other.decision, Decision::Deny);
    // Restoring the budget dispatches again, through the kept ticket.
    f.buyer
        .service
        .ledger
        .set_policy(&Policy {
            mode: ApprovalMode::Automatic,
            daily_budget_msat: Some(100_000),
            ..Default::default()
        })
        .unwrap();
    assert!(f.buyer.buyer_refusal("seller", "model").await.is_none());
}

#[tokio::test]
async fn ready_ticket_is_not_claimed_once_policy_stops_buying() {
    let f = Fixture::new();
    ready_ticket(&f).await;
    f.buyer
        .service
        .ledger
        .set_policy(&Policy {
            mode: ApprovalMode::FreeOnly,
            daily_budget_msat: None,
            ..Default::default()
        })
        .unwrap();
    // Policy changed after the ticket became ready: it is neither claimed nor
    // dispatched, and the route is refused.
    assert!(
        f.buyer
            .buyer_wait(
                "seller",
                "model",
                None,
                std::time::Duration::from_millis(10)
            )
            .await
            .is_err()
    );
    assert_eq!(
        f.buyer
            .buyer_refusal("seller", "model")
            .await
            .unwrap()
            .status,
        Some(402)
    );
}

#[tokio::test]
async fn reconnect_is_not_held_by_a_wedged_seller_receipt_lookup() {
    let f = Fixture::new();
    f.buyer
        .service
        .ledger
        .set_pricing("model", Some(&price()))
        .unwrap();
    let admitted = f
        .buyer
        .service
        .serve_admit(ServeAdmitRequest {
            billing_revision: BillingRevision::V3,
            request_id: "unpaid".into(),
            buyer: "stranger".into(),
            model: "model".into(),
            pricing: price(),
        })
        .await
        .unwrap();
    let ServeAdmitResponse::Deposit { invoice, .. } = admitted else {
        panic!("not a deposit")
    };
    *f.network.slow_lookup.lock().unwrap() = Some(invoice.payment_hash);
    let opening = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        f.buyer.peer_up_for("seller", Some("model")),
    )
    .await
    .expect("reconnect waited on a seller receipt lookup")
    .unwrap();
    assert!(matches!(opening[0], Message::Hello { .. }));
}

#[tokio::test]
async fn abandonment_cannot_replace_an_accepted_bill() {
    let f = Fixture::new();
    let id = f.dispatch().await;
    f.seller.gate(&gate("x", "buyer")).unwrap();
    let (_, settlement) = f
        .seller
        .terminal(&terminal(
            "x",
            json!({"prompt_tokens":2000,"completion_tokens":1000}),
        ))
        .await
        .unwrap()
        .unwrap();
    f.buyer.channel("seller", settlement).await.unwrap();
    assert!(
        f.buyer
            .channel("seller", Message::Abandoned { id })
            .await
            .is_err()
    );
}

fn admission_models(messages: &[Message]) -> Vec<String> {
    messages
        .iter()
        .filter_map(|message| match message {
            Message::Admission { terms, .. } => Some(terms.model.clone()),
            _ => None,
        })
        .collect()
}

/// The seller prices a model it never serves; a buyer that names the model it
/// requests must be quoted, and pay a deposit for, that model only.
#[tokio::test]
async fn buyer_naming_its_model_is_quoted_only_that_model() {
    let f = Fixture::new();
    f.seller
        .service
        .ledger
        .set_pricing("unserved", Some(&price()))
        .unwrap();
    let opening = f.buyer.peer_up_for("seller", Some("model")).await.unwrap();
    assert!(matches!(
        &opening[..],
        [Message::Hello { models, .. }, Message::Quote] if models == &["model".to_string()]
    ));
    let mut quoted = vec![];
    for message in opening {
        quoted.extend(f.seller.channel("buyer", message).await.unwrap());
    }
    assert_eq!(admission_models(&quoted), ["model"]);
    for admission in quoted {
        f.buyer.channel("seller", admission).await.unwrap();
    }
    assert_eq!(f.network.sends.load(Ordering::SeqCst), 1, "one deposit");
}

/// A seller that quotes every priced model, because its Hello scope was lost or
/// raced, is paid only for the model this buyer asked for.
#[tokio::test]
async fn buyer_pays_only_for_the_model_it_asked_for() {
    let f = Fixture::new();
    f.seller
        .service
        .ledger
        .set_pricing("other", Some(&price()))
        .unwrap();
    f.buyer.peer_up_for("seller", Some("model")).await.unwrap();
    // The seller never saw the Hello: it quotes everything.
    let quoted = f.seller.channel("buyer", Message::Quote).await.unwrap();
    assert_eq!(admission_models(&quoted).len(), 2);
    for admission in quoted {
        f.buyer.channel("seller", admission).await.unwrap();
    }
    assert_eq!(f.network.sends.load(Ordering::SeqCst), 1, "one deposit");
}

/// A configured seller's admission is not paid while this node has asked it for
/// no model at all.
#[tokio::test]
async fn admission_is_not_paid_before_any_model_is_asked() {
    let f = Fixture::new();
    f.buyer.peer_down("seller"); // forget what was asked
    let admission = f
        .seller
        .channel("buyer", Message::Quote)
        .await
        .unwrap()
        .remove(0);
    assert!(
        f.buyer
            .channel("seller", admission)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(f.network.sends.load(Ordering::SeqCst), 0);
}

/// A request left approved for a model the buyer no longer asks for must not
/// widen the Hello on reconnect.
#[tokio::test]
async fn stale_approved_request_does_not_widen_the_hello() {
    let f = Fixture::new();
    f.seller
        .service
        .ledger
        .set_pricing("stale", Some(&within_default_ceiling()))
        .unwrap();
    // A deposit paid for "stale" that the seller never admits stays approved.
    let mut quoted = vec![];
    for message in f.buyer.peer_up_for("seller", Some("stale")).await.unwrap() {
        quoted.extend(f.seller.channel("buyer", message).await.unwrap());
    }
    for admission in quoted {
        f.buyer.channel("seller", admission).await.unwrap();
    }
    assert!(
        f.buyer
            .service
            .ledger
            .requests()
            .unwrap()
            .iter()
            .any(|r| r.state == "approved" && r.terms.model == "stale")
    );
    // Restart: this node forgets what it asked for and reconnects.
    f.buyer.peer_down("seller");
    let opening = f.buyer.peer_up_for("seller", Some("model")).await.unwrap();
    let Some(Message::Hello { models, .. }) = opening.first() else {
        panic!("no hello")
    };
    assert!(!models.contains(&"stale".to_string()), "{models:?}");
    assert!(opening.iter().any(|m| matches!(m, Message::Recover { .. })));
}

/// A first request for a second model on a live connection asks for it.
#[tokio::test]
async fn first_request_for_another_model_on_a_live_connection_asks_for_it() {
    let f = Fixture::new();
    f.seller
        .service
        .ledger
        .set_pricing("other", Some(&price()))
        .unwrap();
    f.buyer.peer_up_for("seller", Some("model")).await.unwrap();
    assert!(
        f.buyer
            .peer_up_for("seller", Some("model"))
            .await
            .unwrap()
            .is_empty()
    );
    let more = f.buyer.peer_up_for("seller", Some("other")).await.unwrap();
    assert!(matches!(
        &more[..],
        [Message::Hello { models, .. }, Message::Quote] if models.contains(&"other".to_string())
    ));
}

/// A peer pre-warm names no model, so it must not ask for every priced model.
#[tokio::test]
async fn model_less_pre_warm_sends_nothing() {
    let f = Fixture::new();
    f.buyer.peer_down("seller"); // forget what was asked
    let opening = f.buyer.peer_up("seller").await.unwrap();
    assert!(opening.is_empty(), "no model named: no Hello, no Quote");
}

/// Older buyers send an empty Hello and still get every priced model quoted
/// (and so still overpay for a model the seller does not serve).
#[tokio::test]
async fn empty_hello_buyer_is_still_quoted_every_priced_model() {
    let f = Fixture::new();
    f.seller
        .service
        .ledger
        .set_pricing("unserved", Some(&price()))
        .unwrap();
    f.seller
        .channel(
            "buyer",
            Message::Hello {
                version: 1,
                models: vec![],
            },
        )
        .await
        .unwrap();
    let quoted = f.seller.channel("buyer", Message::Quote).await.unwrap();
    assert_eq!(admission_models(&quoted), ["model", "unserved"]);
}

/// Refills after use and after a billed settlement re-quote only the model
/// that was consumed, even when the buyer named several.
#[tokio::test]
async fn replenish_requotes_only_the_consumed_model() {
    let f = Fixture::new();
    f.seller
        .service
        .ledger
        .set_pricing("other", Some(&within_default_ceiling()))
        .unwrap();
    f.buyer.peer_up_for("seller", Some("model")).await.unwrap();
    f.buyer.peer_up_for("seller", Some("other")).await.unwrap();
    f.seller
        .channel(
            "buyer",
            Message::Hello {
                version: 1,
                models: vec!["model".into(), "other".into()],
            },
        )
        .await
        .unwrap();
    let quoted = f.seller.channel("buyer", Message::Quote).await.unwrap();
    assert_eq!(admission_models(&quoted), ["model", "other"]);
    let mut paid = vec![];
    for admission in quoted {
        paid.push(
            f.buyer
                .channel("seller", admission)
                .await
                .unwrap()
                .remove(0),
        );
    }
    for paid in paid {
        for ready in f.seller.channel("buyer", paid).await.unwrap() {
            f.buyer.channel("seller", ready).await.unwrap();
        }
    }
    assert_eq!(
        f.buyer
            .buyer_wait("seller", "model", None, std::time::Duration::from_secs(1))
            .await
            .unwrap()
            .decision,
        Decision::Abstain
    );
    let used = gate("seed", "buyer");
    assert_eq!(f.seller.gate(&used).unwrap().decision, Decision::Allow);
    let (_, refill) = f.seller.replenish(&used).await.unwrap().unwrap();
    assert_eq!(admission_models(&refill), ["model"]);
    // The refill is paid, then the first request is billed and settled.
    let (_, bill) = f
        .seller
        .terminal(&terminal(
            "seed",
            json!({"prompt_tokens":2000,"completion_tokens":1000}),
        ))
        .await
        .unwrap()
        .unwrap();
    let paid = f.buyer.channel("seller", bill).await.unwrap().remove(0);
    let after = f.seller.channel("buyer", paid).await.unwrap();
    assert_eq!(admission_models(&after), ["model"]);
}

/// A Hello naming only models the seller does not price is a scoped Hello, not
/// an empty one: nothing is quoted.
#[tokio::test]
async fn hello_naming_only_unpriced_models_gets_no_quote() {
    let f = Fixture::new();
    f.seller
        .channel(
            "buyer",
            Message::Hello {
                version: 1,
                models: vec!["not-priced".into()],
            },
        )
        .await
        .unwrap();
    let replies = f.seller.channel("buyer", Message::Quote).await.unwrap();
    assert!(admission_models(&replies).is_empty());
    assert!(matches!(
        &replies[..],
        [Message::Unpriced { model }] if model == "not-priced"
    ));
}

/// Every buyer Quote follows its Hello, so a seller that lost the peer's scope
/// (restart or eviction) learns it again before quoting.
#[tokio::test]
async fn requote_resends_the_scoped_hello() {
    let f = Fixture::new();
    f.buyer.peer_up_for("seller", Some("model")).await.unwrap();
    f.buyer.requote.lock().unwrap().insert("seller".into());
    let again = f.buyer.peer_up_for("seller", Some("model")).await.unwrap();
    assert!(matches!(
        &again[..],
        [Message::Hello { models, .. }, Message::Quote] if models.contains(&"model".to_string())
    ));
}

/// Eviction drops one peer's scope, not everyone's.
#[tokio::test]
async fn wanted_eviction_keeps_other_peers_scopes() {
    let f = Fixture::new();
    for index in 0..=WANTED_PEERS {
        f.seller
            .channel(
                &format!("peer-{index:05}"),
                Message::Hello {
                    version: 1,
                    models: vec!["model".into()],
                },
            )
            .await
            .unwrap();
    }
    let wanted = f.seller.wanted.lock().unwrap();
    assert_eq!(wanted.map.len(), WANTED_PEERS);
    assert!(wanted.get(&format!("peer-{:05}", WANTED_PEERS)).is_some());
}

/// Eviction drops the least recently used peer, not the one with the smallest id.
#[tokio::test]
async fn wanted_eviction_drops_the_oldest_peer_not_the_smallest_id() {
    let f = Fixture::new();
    let hello = || Message::Hello {
        version: 1,
        models: vec!["model".into()],
    };
    // "00" sorts first but is touched again after "01..", so "01.." is the oldest.
    f.seller.channel("peer-00", hello()).await.unwrap();
    for index in 1..WANTED_PEERS {
        f.seller
            .channel(&format!("peer-{index:05}"), hello())
            .await
            .unwrap();
    }
    f.seller.channel("peer-00", hello()).await.unwrap();
    f.seller.channel("new-peer", hello()).await.unwrap();
    let wanted = f.seller.wanted.lock().unwrap();
    assert!(wanted.get("peer-00").is_some(), "recently used peer kept");
    assert!(wanted.get("peer-00001").is_none(), "oldest peer evicted");
    assert!(wanted.get("new-peer").is_some());
}

/// A disconnect forgets what was asked and wanted, so a reconnect does not pay a
/// fresh deposit for a model that is not requested again.
#[tokio::test]
async fn peer_down_clears_the_asked_and_wanted_scopes() {
    let f = Fixture::new();
    f.seller
        .service
        .ledger
        .set_pricing("other", Some(&price()))
        .unwrap();
    for message in f.buyer.peer_up_for("seller", Some("model")).await.unwrap() {
        f.seller.channel("buyer", message).await.unwrap();
    }
    f.buyer.peer_down("seller");
    f.seller.peer_down("buyer");
    assert!(f.buyer.asked.lock().unwrap().get("seller").is_none());
    assert!(f.seller.wanted.lock().unwrap().get("buyer").is_none());
    let opening = f.buyer.peer_up_for("seller", Some("other")).await.unwrap();
    let Some(Message::Hello { models, .. }) = opening.first() else {
        panic!("no hello")
    };
    assert_eq!(models, &["other".to_string()]);
}

/// A peer's Hello is bounded: only its first WANTED_MODELS names are read, and
/// over-long ones among them are dropped.
#[tokio::test]
async fn hello_from_a_peer_is_bounded() {
    let f = Fixture::new();
    let mut models = vec!["x".repeat(MODEL_NAME_BYTES + 1)];
    models.extend((0..WANTED_MODELS * 4).map(|i| format!("m-{i:04}")));
    f.seller
        .channel("buyer", Message::Hello { version: 1, models })
        .await
        .unwrap();
    let wanted = f.seller.wanted.lock().unwrap();
    let scope = wanted.get("buyer").unwrap();
    // The over-long name used one of the 64 slots read.
    assert_eq!(scope.map.len(), WANTED_MODELS - 1);
    assert!(scope.map.keys().all(|m| m.len() <= MODEL_NAME_BYTES));
    assert!(scope.get("m-0000").is_some());
    assert!(scope.get(&format!("m-{:04}", WANTED_MODELS)).is_none());
}

/// A Hello whose names were all dropped narrows the quote to nothing; it never
/// falls back to quoting every priced model.
#[tokio::test]
async fn hello_with_only_overlong_names_quotes_nothing() {
    let f = Fixture::new();
    f.seller
        .channel(
            "buyer",
            Message::Hello {
                version: 1,
                models: vec!["x".repeat(MODEL_NAME_BYTES + 1)],
            },
        )
        .await
        .unwrap();
    let quoted = f.seller.channel("buyer", Message::Quote).await.unwrap();
    assert!(admission_models(&quoted).is_empty());
}

/// The buyer never asks a seller for a name the seller would drop.
#[tokio::test]
async fn buyer_does_not_ask_for_an_overlong_model_name() {
    let f = Fixture::new();
    f.buyer.peer_down("seller"); // forget what the fixture asked
    let long = "x".repeat(MODEL_NAME_BYTES + 1);
    assert!(
        f.buyer
            .peer_up_for("seller", Some(&long))
            .await
            .unwrap()
            .is_empty()
    );
    assert!(f.buyer.asked.lock().unwrap().get("seller").is_none());
}

/// A handshake that `peer_down` cancels leaves no model behind for the next connection.
#[tokio::test]
async fn unask_forgets_only_the_named_model() {
    let f = Fixture::new();
    assert!(f.buyer.ask("seller", "other"));
    f.buyer.unask("seller", "other");
    let asked = f.buyer.asked.lock().unwrap();
    let models = asked.get("seller").unwrap();
    assert!(models.get("other").is_none());
    assert!(models.get("model").is_some());
}

/// Configured ceilings are not a list of models to ask for: a seller is asked only
/// for what a request named.
#[tokio::test]
async fn buy_price_ceilings_do_not_widen_the_hello() {
    let mut f = Fixture::new();
    f.buyer.buying.insert("ceiling-only".into(), price());
    let opening = f.buyer.peer_up_for("seller", Some("model")).await.unwrap();
    let Some(Message::Hello { models, .. }) = opening.first() else {
        panic!("no hello")
    };
    assert_eq!(models, &["model".to_string()]);
}

/// Hellos can be delivered out of order; a late smaller one never shrinks the scope.
#[tokio::test]
async fn late_smaller_hello_does_not_shrink_the_scope() {
    let f = Fixture::new();
    f.seller
        .service
        .ledger
        .set_pricing("other", Some(&price()))
        .unwrap();
    for models in [vec!["model", "other"], vec!["model"]] {
        f.seller
            .channel(
                "buyer",
                Message::Hello {
                    version: 1,
                    models: models.into_iter().map(String::from).collect(),
                },
            )
            .await
            .unwrap();
    }
    let quoted = f.seller.channel("buyer", Message::Quote).await.unwrap();
    assert_eq!(admission_models(&quoted), ["model", "other"]);
}

/// A full scope of unpriced names does not keep a newly requested model out.
#[tokio::test]
async fn full_scope_still_admits_a_newly_named_model() {
    let f = Fixture::new();
    f.seller
        .channel(
            "buyer",
            Message::Hello {
                version: 1,
                models: (0..WANTED_MODELS)
                    .map(|i| format!("a-unpriced-{i:03}"))
                    .collect(),
            },
        )
        .await
        .unwrap();
    f.seller
        .channel(
            "buyer",
            Message::Hello {
                version: 1,
                models: vec!["model".into()],
            },
        )
        .await
        .unwrap();
    let quoted = f.seller.channel("buyer", Message::Quote).await.unwrap();
    assert_eq!(admission_models(&quoted), ["model"]);
}

/// A warm peer pays no deposit, so its only provider settlement is the final:
/// it must carry the receiving wallet's numbers and a verified preimage.
#[tokio::test]
async fn warm_final_settlement_carries_the_wallet_numbers_and_preimage() {
    use sha2::Digest;
    let f = Fixture::new();
    f.network.receive_fee.store(5, Ordering::SeqCst);
    f.dispatch().await;
    f.seller.gate(&gate("cold", "buyer")).unwrap();
    let (_, settlement) = f
        .seller
        .terminal(&terminal(
            "cold",
            json!({"prompt_tokens":2000,"completion_tokens":1000}),
        ))
        .await
        .unwrap()
        .unwrap();
    let paid = f
        .buyer
        .channel("seller", settlement)
        .await
        .unwrap()
        .remove(0);
    let ready = f.seller.channel("buyer", paid).await.unwrap();
    let warm = ready
        .into_iter()
        .find(|m| matches!(m, Message::Admission { .. }))
        .unwrap();
    let paid = f.buyer.channel("seller", warm).await.unwrap().remove(0);
    let warm_ready = f.seller.channel("buyer", paid).await.unwrap().remove(0);
    f.buyer.channel("seller", warm_ready).await.unwrap();
    assert_eq!(
        f.buyer
            .buyer_wait("seller", "model", None, std::time::Duration::from_secs(1))
            .await
            .unwrap()
            .decision,
        Decision::Abstain
    );

    let mut events = f.seller.lifecycle.capture();
    f.seller.gate(&gate("warm", "buyer")).unwrap();
    let (_, bill) = f
        .seller
        .terminal(&terminal(
            "warm",
            json!({"prompt_tokens":2000,"completion_tokens":1000}),
        ))
        .await
        .unwrap()
        .unwrap();
    let paid = f.buyer.channel("seller", bill).await.unwrap().remove(0);
    let duplicate: Message = serde_json::from_value(serde_json::to_value(&paid).unwrap()).unwrap();
    f.seller.channel("buyer", paid).await.unwrap();
    f.seller.channel("buyer", duplicate).await.unwrap();

    let seller: Vec<_> = std::iter::from_fn(|| events.try_recv().ok()).collect();
    let phases: Vec<_> = seller.iter().map(|e| e.phase).collect();
    assert_eq!(
        phases,
        [
            "delivered",
            "output_invoice_issued",
            "output_settlement_observed"
        ],
        "a warm exchange has no deposit settlement, and a repeated Paid adds none"
    );
    let event = &seller[2];
    assert_eq!(event.amount_msat, 3000);
    assert_eq!(event.credited_msat, Some(2995));
    assert_eq!(event.fee_msat, Some(5));
    let preimage = event.preimage.clone().expect("preimage");
    assert_eq!(
        hex::encode(sha2::Sha256::digest(hex::decode(preimage).unwrap())),
        event.payment_hash.clone().unwrap()
    );
    // `serve_recover` already refreshed the final invoice, so emitting the
    // lifecycle event must not trigger a second wallet lookup.
    assert_eq!(
        f.network
            .lookups
            .lock()
            .unwrap()
            .get(event.payment_hash.as_deref().unwrap()),
        Some(&1)
    );
}

/// The wallet's record is read only when it is a succeeded, inbound payment
/// that covers the invoice, and a wallet that hangs cannot hold the caller.
#[tokio::test]
async fn received_settlement_reads_only_a_covering_succeeded_inbound_record() {
    let f = Fixture::new();
    let service = &f.seller.service;
    let deadline = std::time::Duration::from_millis(200);
    let invoice = invoice(9, 1000);
    // No record.
    assert!(
        service
            .received_settlement(&invoice, deadline)
            .await
            .is_none()
    );
    let record = |amount, fee, status| Transaction {
        id: invoice.payment_hash.clone(),
        payment_hash: Some(invoice.payment_hash.clone()),
        inbound: true,
        amount_msat: amount,
        fee_msat: fee,
        status,
        claiming: false,
        status_msg: None,
        created_at_ms: 0,
        settled_at_ms: None,
        preimage: None,
    };
    let put = |t: Transaction| {
        f.network
            .received
            .lock()
            .unwrap()
            .insert(invoice.payment_hash.clone(), t);
    };
    // A record of another payment, or an outgoing one, is never mapped.
    let mut other = record(995, 5, PaymentStatus::Succeeded);
    other.payment_hash = Some("00".repeat(32));
    f.network
        .raw
        .lock()
        .unwrap()
        .insert(invoice.payment_hash.clone(), other);
    assert!(
        service
            .received_settlement(&invoice, deadline)
            .await
            .is_none()
    );
    let mut outgoing = record(995, 5, PaymentStatus::Succeeded);
    outgoing.inbound = false;
    f.network
        .raw
        .lock()
        .unwrap()
        .insert(invoice.payment_hash.clone(), outgoing);
    assert!(
        service
            .received_settlement(&invoice, deadline)
            .await
            .is_none()
    );
    f.network.raw.lock().unwrap().clear();
    put(record(995, 5, PaymentStatus::Pending));
    assert!(
        service
            .received_settlement(&invoice, deadline)
            .await
            .is_none()
    );
    put(record(900, 5, PaymentStatus::Succeeded));
    assert!(
        service
            .received_settlement(&invoice, deadline)
            .await
            .is_none()
    );
    put(record(995, 5, PaymentStatus::Succeeded));
    let settled = service
        .received_settlement(&invoice, deadline)
        .await
        .expect("covering record");
    assert_eq!(
        (settled.credited_msat, settled.fee_msat),
        (Some(995), Some(5))
    );
    // A wallet that never answers returns at the deadline, not never.
    *f.network.slow_lookup.lock().unwrap() = Some(invoice.payment_hash.clone());
    let started = std::time::Instant::now();
    assert!(
        service
            .received_settlement(&invoice, deadline)
            .await
            .is_none()
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(2));
}

/// When the final invoice is already marked paid in the ledger without an
/// in-memory refresh record and the fallback wallet lookup hangs, Paid still
/// replies within the lookup bound and emits one event without wallet numbers.
#[tokio::test]
async fn final_settlement_event_survives_a_wallet_that_hangs_on_its_lookup() {
    let f = Fixture::new();
    f.dispatch().await;
    f.seller.gate(&gate("x", "buyer")).unwrap();
    let mut events = f.seller.lifecycle.capture();
    let (_, bill) = f
        .seller
        .terminal(&terminal(
            "x",
            json!({"prompt_tokens":2000,"completion_tokens":1000}),
        ))
        .await
        .unwrap()
        .unwrap();
    let paid = f.buyer.channel("seller", bill).await.unwrap().remove(0);
    let duplicate: Message = serde_json::from_value(serde_json::to_value(&paid).unwrap()).unwrap();
    let Message::Paid { id } = &paid else {
        unreachable!()
    };
    let hash = f
        .seller
        .service
        .ledger
        .metered_invoice(
            id,
            mesh_llm_payments::ledger::metered_invoices::MeteredInvoiceKind::Final,
        )
        .unwrap()
        .unwrap()
        .invoice
        .payment_hash;
    // Mark received directly so `serve_recover` skips refreshing and
    // `observe_final_received` exercises the bounded fallback lookup.
    f.seller
        .service
        .ledger
        .mark_metered_received(&hash)
        .unwrap();
    *f.network.slow_lookup.lock().unwrap() = Some(hash);
    let reply = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        f.seller.channel("buyer", paid),
    )
    .await
    .expect("Paid reply is not stalled by the wallet");
    assert!(reply.is_ok());
    f.seller.channel("buyer", duplicate).await.unwrap();
    let seller: Vec<_> = std::iter::from_fn(|| events.try_recv().ok()).collect();
    let settlements: Vec<_> = seller
        .iter()
        .filter(|e| e.phase == "output_settlement_observed")
        .collect();
    assert_eq!(settlements.len(), 1);
    assert_eq!(settlements[0].credited_msat, None);
    assert_eq!(settlements[0].fee_msat, None);
    assert_eq!(settlements[0].preimage, None);
}

/// A buyer with no per-model ceiling, quoting a seller priced at `pricing`.
async fn quoted_unconfigured(pricing: Pricing) -> (Fixture, Message) {
    let mut f = Fixture::new();
    f.buyer.buying.clear();
    f.seller
        .service
        .ledger
        .set_pricing("model", Some(&pricing))
        .unwrap();
    f.buyer.peer_up("seller").await.unwrap();
    let admission = f
        .seller
        .channel("buyer", Message::Quote)
        .await
        .unwrap()
        .remove(0);
    (f, admission)
}

fn set_ceiling(f: &Fixture, input: Option<u64>, output: Option<u64>) {
    f.buyer
        .service
        .ledger
        .set_policy(&Policy {
            mode: ApprovalMode::Automatic,
            daily_budget_msat: Some(100_000),
            max_input_msat_per_million: input,
            max_output_msat_per_million: output,
        })
        .unwrap();
}

fn lab_price() -> Pricing {
    Pricing {
        input_msat_per_million: 500_000_000,
        output_msat_per_million: 500_000_000,
        cache_discount_percent: 0,
    }
}

fn assert_rate_refused(decision: &OpenAiExchangeDecision, header: &str) {
    assert_eq!(decision.decision, Decision::Deny);
    assert_eq!(decision.status, Some(403));
    let reason = decision.reason.as_deref().unwrap();
    assert!(reason.starts_with("Not paid: ") || reason.starts_with("Not sent: "));
    assert_eq!(reason.matches(". ").count(), 0, "one sentence: {reason}");
    let (name, value) = &decision.response_headers[0];
    assert_eq!(name, header);
    assert!(value.len() <= 1024);
    let terms: Value = serde_json::from_str(value).unwrap();
    assert_eq!(terms["refused"], "rate_above_ceiling");
    assert_eq!(terms["model"], "model");
    assert_eq!(terms["message"].as_str(), decision.reason.as_deref());
}

#[tokio::test]
async fn rates_at_the_default_ceiling_pay() {
    let (f, admission) = quoted_unconfigured(within_default_ceiling()).await;
    let paid = f.buyer.channel("seller", admission).await.unwrap();
    assert!(matches!(paid.first(), Some(Message::Paid { .. })));
    assert_eq!(f.network.sends.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn rates_over_the_ceiling_are_refused_at_once_before_any_deposit() {
    let (f, admission) = quoted_unconfigured(lab_price()).await;
    let Some((input, output)) = DEFAULT_RATE_CEILING else {
        // No shipped default: the lab price is paid, as before.
        assert!(f.buyer.channel("seller", admission).await.is_ok());
        return;
    };
    assert!(input < 500_000_000 && output < 500_000_000);
    assert!(f.buyer.channel("seller", admission).await.is_err());
    assert_eq!(f.network.sends.load(Ordering::SeqCst), 0);
    // The waiting request is answered at once, not at its deadline.
    let started = std::time::Instant::now();
    let decision = f
        .buyer
        .buyer_wait("seller", "model", None, std::time::Duration::from_secs(20))
        .await
        .unwrap();
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    assert_rate_refused(&decision, &f.buyer.header);
    let grouped = |n: u64| super::grouped(n);
    assert_eq!(
        decision.reason.as_deref().unwrap(),
        format!(
            "Not paid: seller seller's price for model (500,000,000 msat per million input tokens, 500,000,000 per million output) is above the default ceiling ({} and {} msat per million), which you have not set; raise it, or set a price for this model, to pay it.",
            grouped(input),
            grouped(output)
        )
    );
    // And so is the next request, before any quote.
    let next = f.buyer.rate_refusal("seller", "model").unwrap().unwrap();
    assert_rate_refused(&next, &f.buyer.header);
    // Another model or seller is unaffected.
    assert!(f.buyer.rate_refusal("seller", "other").unwrap().is_none());
    assert!(f.buyer.rate_refusal("other", "model").unwrap().is_none());
}

#[tokio::test]
async fn a_configured_ceiling_refuses_one_msat_over_it() {
    let pricing = Pricing {
        input_msat_per_million: 1_001,
        output_msat_per_million: 3_000,
        cache_discount_percent: 0,
    };
    let (f, admission) = quoted_unconfigured(pricing).await;
    set_ceiling(&f, Some(1_000), Some(3_000));
    assert!(f.buyer.channel("seller", admission).await.is_err());
    assert_eq!(f.network.sends.load(Ordering::SeqCst), 0);
    let decision = f.buyer.rate_refusal("seller", "model").unwrap().unwrap();
    assert_rate_refused(&decision, &f.buyer.header);
    let terms: Value = serde_json::from_str(&decision.response_headers[0].1).unwrap();
    assert_eq!(terms["ceiling"]["input_msat_per_million"], 1_000);
    assert_eq!(terms["pricing"]["input_msat_per_million"], 1_001);
    assert_eq!(terms["ceiling"]["source"], "policy");
    assert!(
        decision
            .reason
            .unwrap()
            .contains("above your ceiling (1,000 and 3,000 msat per million);")
    );
}

#[test]
fn rates_are_grouped_like_the_config_screen() {
    assert_eq!(grouped(0), "0");
    assert_eq!(grouped(999), "999");
    assert_eq!(grouped(1_000), "1,000");
    assert_eq!(grouped(1_500_000), "1,500,000");
    assert_eq!(grouped(u64::MAX), "no limit");
}

#[tokio::test]
async fn raising_the_ceiling_forgets_the_refusal_and_quotes_again() {
    let (f, admission) = quoted_unconfigured(lab_price()).await;
    set_ceiling(&f, Some(1_000), Some(1_000));
    assert!(f.buyer.channel("seller", admission).await.is_err());
    assert!(f.buyer.rate_refusal("seller", "model").unwrap().is_some());
    set_ceiling(&f, Some(500_000_000), Some(500_000_000));
    assert!(f.buyer.rate_refusal("seller", "model").unwrap().is_none());
    // The connected seller is quoted again, and its admission now pays.
    assert!(matches!(
        f.buyer.peer_up("seller").await.unwrap().as_slice(),
        [Message::Hello { .. }, Message::Quote]
    ));
    let admission = f
        .seller
        .channel("buyer", Message::Quote)
        .await
        .unwrap()
        .remove(0);
    let paid = f.buyer.channel("seller", admission).await.unwrap();
    assert!(matches!(paid.first(), Some(Message::Paid { .. })));
    assert_eq!(f.network.sends.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_fresh_connection_clears_the_sellers_refusals() {
    let (f, admission) = quoted_unconfigured(lab_price()).await;
    set_ceiling(&f, Some(1_000), Some(1_000));
    assert!(f.buyer.channel("seller", admission).await.is_err());
    assert!(f.buyer.rate_refusal("seller", "model").unwrap().is_some());
    // Cleared on disconnect, so the next request reaches `peer_up` and quotes.
    f.buyer.peer_down("seller");
    assert!(f.buyer.rate_refusal("seller", "model").unwrap().is_none());
}

#[tokio::test]
async fn a_per_model_price_replaces_the_policy_ceiling() {
    // The fixture's per-model ceiling (1,000,000 each way) is above a policy
    // ceiling of 10: the model's own entry decides, and the seller is paid.
    let f = Fixture::new();
    set_ceiling(&f, Some(10), Some(10));
    f.prepare().await;
    assert_eq!(f.network.sends.load(Ordering::SeqCst), 1);
    // A per-model entry below the policy ceiling still refuses.
    let mut f = Fixture::new();
    set_ceiling(&f, Some(500_000_000), Some(500_000_000));
    f.buyer.buying.insert(
        "model".into(),
        Pricing {
            input_msat_per_million: 999_999,
            ..price()
        },
    );
    let admission = f
        .seller
        .channel("buyer", Message::Quote)
        .await
        .unwrap()
        .remove(0);
    assert!(f.buyer.channel("seller", admission).await.is_err());
    assert!(f.buyer.rate_refusal("seller", "model").unwrap().is_some());
    assert_eq!(f.network.sends.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_ready_ticket_is_not_dispatched_above_a_lowered_ceiling() {
    let mut f = Fixture::new();
    ready_ticket(&f).await;
    // The ticket was readied under the per-model ceiling; the operator then
    // drops it, leaving a policy ceiling below the ticket's rates.
    f.buyer.buying.clear();
    set_ceiling(&f, Some(1_000), Some(1_000));
    let decision = f
        .buyer
        .buyer_wait(
            "seller",
            "model",
            None,
            std::time::Duration::from_millis(10),
        )
        .await
        .unwrap();
    assert_rate_refused(&decision, &f.buyer.header);
    // Its deposit was paid: the request is held unsent, not "not paid".
    assert!(decision.reason.unwrap().starts_with("Not sent: "));
    // The ticket is kept: a raised ceiling dispatches through it.
    set_ceiling(&f, Some(1_000_000), Some(1_000_000));
    let decision = f
        .buyer
        .buyer_wait(
            "seller",
            "model",
            None,
            std::time::Duration::from_millis(10),
        )
        .await
        .unwrap();
    assert_ne!(decision.decision, Decision::Deny);
    assert_eq!(f.network.sends.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn rates_over_the_ceiling_are_refused_at_once_even_with_a_short_discount() {
    let mut f = Fixture::new();
    // The model's entry wants a 50% cache discount; the seller offers none and
    // charges more than the entry allows: the rate refusal still answers at once.
    f.buyer.buying.insert(
        "model".into(),
        Pricing {
            input_msat_per_million: 10,
            ..price()
        },
    );
    f.seller
        .service
        .ledger
        .set_pricing(
            "model",
            Some(&Pricing {
                cache_discount_percent: 0,
                ..price()
            }),
        )
        .unwrap();
    let admission = f
        .seller
        .channel("buyer", Message::Quote)
        .await
        .unwrap()
        .remove(0);
    assert!(f.buyer.channel("seller", admission).await.is_err());
    assert!(f.buyer.rate_refusal("seller", "model").unwrap().is_some());
    assert_eq!(f.network.sends.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn default_is_named_only_for_a_limit_the_payer_never_set() {
    let Some((_, default_output)) = DEFAULT_RATE_CEILING else {
        return;
    };
    let mut f = Fixture::new();
    f.buyer.buying.clear();
    // Input set by the payer, output left at the default; only output exceeded.
    set_ceiling(&f, Some(10), None);
    let over_output = Pricing {
        input_msat_per_million: 5,
        output_msat_per_million: default_output + 1,
        cache_discount_percent: 0,
    };
    let ceiling = f
        .buyer
        .exceeded_ceiling("model", &over_output)
        .unwrap()
        .unwrap();
    assert!(matches!(ceiling.source, CeilingSource::Default));
    // Exceeding the limit the payer set names it as theirs.
    let over_input = Pricing {
        input_msat_per_million: 11,
        ..over_output
    };
    let ceiling = f
        .buyer
        .exceeded_ceiling("model", &over_input)
        .unwrap()
        .unwrap();
    assert!(matches!(ceiling.source, CeilingSource::Policy));
}

#[test]
fn refusal_header_is_printable_ascii_and_keeps_the_sentence() {
    let f = Fixture::new();
    let ceiling = || Ceiling {
        input: 1,
        output: 1,
        source: CeilingSource::Policy,
    };
    // A non-ASCII model name is escaped, not dropped.
    let decision = f
        .buyer
        .rate_refused("seller", "模型", &price(), ceiling(), false);
    let value = &decision.response_headers[0].1;
    assert!(value.bytes().all(|b| (32..127).contains(&b)));
    let terms: Value = serde_json::from_str(value).unwrap();
    assert_eq!(terms["model"], "模型");
    assert_eq!(terms["message"].as_str(), decision.reason.as_deref());
    // A long model name drops the repeated terms before the sentence.
    let long = "m".repeat(500);
    let decision = f
        .buyer
        .rate_refused("seller", &long, &price(), ceiling(), false);
    let value = &decision.response_headers[0].1;
    assert!(value.len() <= 1024);
    let terms: Value = serde_json::from_str(value).unwrap();
    assert_eq!(terms["refused"], "rate_above_ceiling");
    assert!(
        terms["message"]
            .as_str()
            .unwrap()
            .contains(&format!("{}...", &long[..297]))
    );
    assert!(terms.get("pricing").is_none());
    // DEL is escaped too, and identifiers too long for the header are cut so
    // the sentence still fits, whatever characters they hold.
    for model in [
        "a\u{7f}b".to_owned(),
        "m".repeat(5_000),
        "模".repeat(5_000),
        "\"".repeat(5_000),
        "\\".repeat(5_000),
    ] {
        let decision = f
            .buyer
            .rate_refused(&"s".repeat(5_000), &model, &price(), ceiling(), false);
        let value = &decision.response_headers[0].1;
        assert!(value.len() <= 1024, "{} bytes", value.len());
        assert!(value.bytes().all(|b| (32..127).contains(&b)));
        let terms: Value = serde_json::from_str(value).unwrap();
        assert_eq!(terms["message"].as_str(), decision.reason.as_deref());
    }
    assert_eq!(bounded(&"a".repeat(64)), "a".repeat(64));
    assert!(bounded(&"a".repeat(400)).ends_with("..."));
}

#[tokio::test]
async fn refusals_are_bounded_and_ignore_implausible_model_names() {
    let (f, _) = quoted_unconfigured(lab_price()).await;
    set_ceiling(&f, Some(1_000), Some(1_000));
    let pricing = lab_price();
    for s in 0..16 {
        for n in 0..(super::MAX_REFUSED_PER_SELLER + 10) {
            f.buyer
                .record_refusal((format!("s{s}"), format!("model-{n}")), &pricing);
        }
    }
    f.buyer
        .record_refusal(("seller".into(), "m".repeat(257)), &pricing);
    assert_eq!(f.buyer.refused.lock().unwrap().len(), super::MAX_REFUSED);
    assert!(
        f.buyer
            .rate_refusal("seller", &"m".repeat(257))
            .unwrap()
            .is_none()
    );
    // An entry already held is still refreshed once the record is full.
    f.buyer
        .record_refusal(("seller".into(), "model-0".into()), &pricing);
    assert_eq!(f.buyer.refused.lock().unwrap().len(), super::MAX_REFUSED);
}

#[tokio::test]
async fn a_refusal_expires_so_a_price_cut_is_seen_without_a_reconnect() {
    let (f, admission) = quoted_unconfigured(lab_price()).await;
    set_ceiling(&f, Some(1_000), Some(1_000));
    assert!(f.buyer.channel("seller", admission).await.is_err());
    assert!(f.buyer.rate_refusal("seller", "model").unwrap().is_some());
    // Age the record past its lifetime.
    for entry in f.buyer.refused.lock().unwrap().values_mut() {
        entry.1 =
            std::time::Instant::now() - super::REFUSAL_TTL - std::time::Duration::from_secs(1);
    }
    assert!(f.buyer.rate_refusal("seller", "model").unwrap().is_none());
    // The seller is asked for a fresh quote.
    assert!(matches!(
        f.buyer.peer_up("seller").await.unwrap().as_slice(),
        [Message::Hello { .. }, Message::Quote]
    ));
}

#[tokio::test]
async fn one_seller_cannot_crowd_out_others_and_expired_entries_free_room() {
    let (f, _) = quoted_unconfigured(lab_price()).await;
    set_ceiling(&f, Some(1_000), Some(1_000));
    let pricing = lab_price();
    for n in 0..1_000 {
        f.buyer
            .record_refusal(("noisy".into(), format!("bogus-{n}")), &pricing);
    }
    let held = |seller: &str| {
        f.buyer
            .refused
            .lock()
            .unwrap()
            .keys()
            .filter(|(s, _)| s == seller)
            .count()
    };
    assert_eq!(held("noisy"), super::MAX_REFUSED_PER_SELLER);
    // Another seller still gets its fast refusal.
    f.buyer
        .record_refusal(("quiet".into(), "model".into()), &pricing);
    assert!(f.buyer.rate_refusal("quiet", "model").unwrap().is_some());
    // Fill the whole record with many sellers, age it, then record anew.
    for s in 0..40 {
        for n in 0..super::MAX_REFUSED_PER_SELLER {
            f.buyer
                .record_refusal((format!("s{s}"), format!("m{n}")), &pricing);
        }
    }
    assert_eq!(f.buyer.refused.lock().unwrap().len(), super::MAX_REFUSED);
    for entry in f.buyer.refused.lock().unwrap().values_mut() {
        entry.1 =
            std::time::Instant::now() - super::REFUSAL_TTL - std::time::Duration::from_secs(1);
    }
    f.buyer
        .record_refusal(("late".into(), "model".into()), &pricing);
    assert_eq!(f.buyer.refused.lock().unwrap().len(), 1);
    assert!(f.buyer.rate_refusal("late", "model").unwrap().is_some());
}

#[tokio::test]
async fn unsolicited_second_admission_for_same_model_is_rejected_until_dispatched() {
    let f = Fixture::new();
    let first = f
        .seller
        .channel("buyer", Message::Quote)
        .await
        .unwrap()
        .remove(0);
    let paid = f.buyer.channel("seller", first).await.unwrap().remove(0);
    let ready = f.seller.channel("buyer", paid).await.unwrap().remove(0);
    f.buyer.channel("seller", ready).await.unwrap();
    assert_eq!(f.network.sends.load(Ordering::SeqCst), 1);

    // A malicious seller flooding a second admission with a fresh id for the
    // same model before the first ticket is dispatched must be rejected.
    let second_invoice = f
        .seller
        .service
        .wallet()
        .await
        .unwrap()
        .create_invoice(Some(1_000), 600)
        .await
        .unwrap();
    let unsolicited = Message::Admission {
        terms: AdmissionTerms {
            id: "flood-2".into(),
            model: "model".into(),
            pricing: price(),
            deposit_msat: 1_000,
            min_payment_msat: 1_000,
        },
        invoice: Some(second_invoice.clone()),
    };
    assert!(f.buyer.channel("seller", unsolicited).await.is_err());
    assert_eq!(f.network.sends.load(Ordering::SeqCst), 1);

    // Once the buyer dispatches the first ticket, a replenishment admission is
    // accepted again.
    assert_eq!(
        f.buyer
            .buyer_wait("seller", "model", None, std::time::Duration::from_secs(1))
            .await
            .unwrap()
            .decision,
        Decision::Abstain
    );
    let refill = Message::Admission {
        terms: AdmissionTerms {
            id: "refill-2".into(),
            model: "model".into(),
            pricing: price(),
            deposit_msat: 1_000,
            min_payment_msat: 1_000,
        },
        invoice: Some(second_invoice),
    };
    assert!(f.buyer.channel("seller", refill).await.is_ok());
    assert_eq!(f.network.sends.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn settlement_for_undispatched_admission_is_rejected_and_dispatched_survives_restart() {
    let f = Fixture::new();
    let id = f.prepare().await;
    f.seller.gate(&gate("x", "buyer")).unwrap();
    let (_, bill) = f
        .seller
        .terminal(&terminal(
            "x",
            json!({"prompt_tokens":2000,"completion_tokens":1000}),
        ))
        .await
        .unwrap()
        .unwrap();
    // Buyer never dispatched this admission through `buyer_wait`, so an
    // unsolicited Settlement must be rejected without paying a final invoice.
    let bill_copy: Message = serde_json::from_value(serde_json::to_value(&bill).unwrap()).unwrap();
    assert!(f.buyer.channel("seller", bill_copy).await.is_err());
    assert_eq!(f.network.sends.load(Ordering::SeqCst), 1);

    // Now deliver Ready and dispatch the request, then drop and reopen the
    // buyer on the same ledger directory to confirm the dispatch marker is durable.
    f.buyer
        .channel("seller", Message::Ready { id: id.clone() })
        .await
        .unwrap();
    assert_eq!(
        f.buyer
            .buyer_wait("seller", "model", None, std::time::Duration::from_secs(1))
            .await
            .unwrap()
            .decision,
        Decision::Abstain
    );
    let Fixture {
        seller: _seller,
        buyer,
        network,
        _seller_dir,
        _buyer_dir,
    } = f;
    drop(buyer);
    let reopened_service = Arc::new(
        PaymentService::with_provider(_buyer_dir.path(), Arc::new(Wallet(network.clone(), false)))
            .unwrap(),
    );
    let reopened_buyer =
        Engine::new(reopened_service, "706179", 100_000, _buyer_dir.path()).unwrap();
    let paid = reopened_buyer
        .channel("seller", bill)
        .await
        .unwrap()
        .remove(0);
    assert!(matches!(paid, Message::Paid { id: paid_id } if paid_id == id));
    assert_eq!(network.sends.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn poisoned_replay_cannot_free_buyer_inflight_slot() {
    let f = Fixture::new();
    let id = f.prepare().await;
    // Replay the approved id with poisoned pricing (triggering buyer_cap / terms
    // mismatch). It must fail without releasing the slot for a fresh admission.
    let second_invoice = f
        .seller
        .service
        .wallet()
        .await
        .unwrap()
        .create_invoice(Some(1_000), 600)
        .await
        .unwrap();
    let poisoned_rate_replay = Message::Admission {
        terms: AdmissionTerms {
            id: id.clone(),
            model: "model".into(),
            pricing: Pricing {
                input_msat_per_million: 999_999_999,
                output_msat_per_million: 999_999_999,
                cache_discount_percent: 0,
            },
            deposit_msat: 1_000,
            min_payment_msat: 1_000,
        },
        invoice: Some(second_invoice.clone()),
    };
    assert!(
        f.buyer
            .channel("seller", poisoned_rate_replay)
            .await
            .is_err()
    );

    let altered_terms_replay = Message::Admission {
        terms: AdmissionTerms {
            id,
            model: "model".into(),
            pricing: Pricing {
                input_msat_per_million: 999_999,
                output_msat_per_million: 1_000_000,
                cache_discount_percent: 0,
            },
            deposit_msat: 1_000,
            min_payment_msat: 1_000,
        },
        invoice: Some(second_invoice.clone()),
    };
    assert!(
        f.buyer
            .channel("seller", altered_terms_replay)
            .await
            .is_err()
    );

    let fresh = Message::Admission {
        terms: AdmissionTerms {
            id: "flood-after-poison".into(),
            model: "model".into(),
            pricing: price(),
            deposit_msat: 1_000,
            min_payment_msat: 1_000,
        },
        invoice: Some(second_invoice),
    };
    assert!(f.buyer.channel("seller", fresh).await.is_err());
    assert_eq!(f.network.sends.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn deposit_admission_without_invoice_is_rejected_without_reserving_budget() {
    let f = Fixture::new();
    f.buyer
        .service
        .ledger
        .set_policy(&Policy {
            mode: ApprovalMode::Automatic,
            daily_budget_msat: Some(1_000),
            ..Default::default()
        })
        .unwrap();
    let bogus = Message::Admission {
        terms: AdmissionTerms {
            id: "no-invoice".into(),
            model: "model".into(),
            pricing: price(),
            deposit_msat: 1_000,
            min_payment_msat: 1_000,
        },
        invoice: None,
    };
    assert!(f.buyer.channel("seller", bogus).await.is_err());
    assert_eq!(
        f.buyer
            .service
            .ledger
            .available_budget(mesh_llm_wallet::now_ms())
            .unwrap(),
        1_000
    );
}

#[tokio::test]
async fn buyer_wait_fails_closed_when_ready_flag_lacks_admission_id() {
    let f = Fixture::new();
    f.buyer
        .buyer_ready
        .lock()
        .unwrap()
        .insert(("seller".into(), "model".into()));
    let decision = f
        .buyer
        .buyer_wait(
            "seller",
            "model",
            None,
            std::time::Duration::from_millis(20),
        )
        .await
        .unwrap();
    assert_eq!(decision.status, Some(402));
}

#[tokio::test]
async fn peer_down_clears_ready_tickets_and_final_paid_never_sends_ready() {
    let f = Fixture::new();
    let id = f.prepare().await;
    f.buyer
        .channel("seller", Message::Ready { id: id.clone() })
        .await
        .unwrap();
    // Disconnect must drop stale ready tickets so a restarted seller isn't
    // dispatched against a dead ticket.
    f.buyer.peer_down("seller");
    let timed_out = f
        .buyer
        .buyer_wait(
            "seller",
            "model",
            None,
            std::time::Duration::from_millis(10),
        )
        .await
        .unwrap();
    assert_eq!(timed_out.status, Some(402));

    // If the seller did not restart and re-confirms Ready on reconnect, the
    // buyer accepts it again.
    f.buyer
        .channel("seller", Message::Ready { id: id.clone() })
        .await
        .unwrap();
    assert_eq!(
        f.buyer
            .buyer_wait("seller", "model", None, std::time::Duration::from_secs(1))
            .await
            .unwrap()
            .decision,
        Decision::Abstain
    );

    // Complete a final settlement: Paid must NOT emit Ready, and a forged or
    // replayed Ready for a completed admission must be rejected even after restart.
    f.seller.gate(&gate("x", "buyer")).unwrap();
    let (_, bill) = f
        .seller
        .terminal(&terminal(
            "x",
            json!({"prompt_tokens":2000,"completion_tokens":1000}),
        ))
        .await
        .unwrap()
        .unwrap();
    let paid = f.buyer.channel("seller", bill).await.unwrap().remove(0);
    let replies = f.seller.channel("buyer", paid).await.unwrap();
    assert!(
        !replies.iter().any(|m| matches!(m, Message::Ready { .. })),
        "confirming a final bill must not emit Message::Ready"
    );
    assert!(
        f.buyer
            .channel("seller", Message::Ready { id: id.clone() })
            .await
            .unwrap()
            .is_empty(),
        "stale Ready from older seller is ignored silently without creating a phantom ticket"
    );
    assert_eq!(
        f.buyer
            .buyer_wait(
                "seller",
                "model",
                None,
                std::time::Duration::from_millis(10),
            )
            .await
            .unwrap()
            .status,
        Some(402)
    );
    // Even after a buyer restart (empty ready_seen), a stale Ready for the
    // completed id still creates no phantom ticket via ledger state.
    let Fixture {
        buyer,
        network,
        _buyer_dir,
        ..
    } = f;
    drop(buyer);
    let reopened = Engine::new(
        Arc::new(
            PaymentService::with_provider(
                _buyer_dir.path(),
                Arc::new(Wallet(network.clone(), false)),
            )
            .unwrap(),
        ),
        "706179",
        100_000,
        _buyer_dir.path(),
    )
    .unwrap();
    assert!(
        reopened
            .channel("seller", Message::Ready { id })
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        reopened
            .buyer_wait(
                "seller",
                "model",
                None,
                std::time::Duration::from_millis(10),
            )
            .await
            .unwrap()
            .status,
        Some(402)
    );
}

#[tokio::test]
async fn concurrent_ready_tickets_for_same_model_are_queued_without_overwrite() {
    let f = Fixture::new();
    let id1 = f.prepare().await;
    // Simulate a reconnect before dispatch: the seller still has `id1` and also
    // issues a fresh `id2`, then confirms both with `Ready`.
    f.buyer.peer_down("seller");
    let second_invoice = f
        .seller
        .service
        .wallet()
        .await
        .unwrap()
        .create_invoice(Some(1_000), 600)
        .await
        .unwrap();
    let id2 = "second-ready".to_string();
    f.buyer.peer_up_for("seller", Some("model")).await.unwrap();
    f.buyer
        .channel(
            "seller",
            Message::Admission {
                terms: AdmissionTerms {
                    id: id2.clone(),
                    model: "model".into(),
                    pricing: price(),
                    deposit_msat: 1_000,
                    min_payment_msat: 1_000,
                },
                invoice: Some(second_invoice),
            },
        )
        .await
        .unwrap();
    f.buyer
        .channel("seller", Message::Ready { id: id1 })
        .await
        .unwrap();
    f.buyer
        .channel("seller", Message::Ready { id: id2 })
        .await
        .unwrap();
    // Both queued ready tickets can be claimed in order without overwriting.
    for _ in 0..2 {
        assert_eq!(
            f.buyer
                .buyer_wait("seller", "model", None, std::time::Duration::from_secs(1))
                .await
                .unwrap()
                .decision,
            Decision::Abstain
        );
    }
    let empty = f
        .buyer
        .buyer_wait(
            "seller",
            "model",
            None,
            std::time::Duration::from_millis(10),
        )
        .await
        .unwrap();
    assert_eq!(empty.status, Some(402));
}

#[tokio::test(start_paused = true)]
async fn automatic_buyer_allows_unpriced_models_and_free_peers_without_plugin() {
    let mut f = Fixture::new();
    f.buyer.buy_peers.clear();
    f.buyer
        .set_free_peer_probe(std::time::Duration::from_millis(50));

    // 1. Peer WITH pay-lightning serving an unpriced model answers Unpriced,
    //    and buyer_wait abstains immediately instead of waiting out the deadline.
    let opening = f
        .buyer
        .peer_up_for("seller", Some("free-model"))
        .await
        .unwrap();
    let mut replies = Vec::new();
    for message in opening {
        replies.extend(f.seller.channel("buyer", message).await.unwrap());
    }
    for reply in replies {
        f.buyer.channel("seller", reply).await.unwrap();
    }
    let started = tokio::time::Instant::now();
    let decision = f
        .buyer
        .buyer_wait(
            "seller",
            "free-model",
            None,
            std::time::Duration::from_secs(10),
        )
        .await
        .unwrap();
    assert_eq!(decision.decision, Decision::Abstain);
    assert_eq!(started.elapsed(), std::time::Duration::ZERO);

    // 2. Peer WITHOUT pay-lightning never replies on pay.ln.v1: after the short
    //    probe window, buyer_wait abstains and caches it as free.
    f.buyer
        .peer_up_for("free-peer", Some("free-model"))
        .await
        .unwrap();
    let started = tokio::time::Instant::now();
    let decision = f
        .buyer
        .buyer_wait(
            "free-peer",
            "free-model",
            None,
            std::time::Duration::from_secs(10),
        )
        .await
        .unwrap();
    assert_eq!(decision.decision, Decision::Abstain);
    assert!(started.elapsed() < std::time::Duration::from_secs(1));
    // Cached free peer abstains immediately on follow-up requests.
    let started = tokio::time::Instant::now();
    let second = f
        .buyer
        .buyer_wait(
            "free-peer",
            "free-model",
            None,
            std::time::Duration::from_secs(10),
        )
        .await
        .unwrap();
    assert_eq!(second.decision, Decision::Abstain);
    assert_eq!(started.elapsed(), std::time::Duration::ZERO);
}

#[tokio::test]
async fn buyer_refusal_survives_peer_down_when_open_admission_exists() {
    let f = Fixture::new();
    let id = f.prepare().await;
    f.buyer
        .channel("seller", Message::Ready { id })
        .await
        .unwrap();
    // Disconnect clears in-memory ready_ids / buyer_ready, then policy turns
    // off buying. Because the seller may still honor the paid ticket,
    // buyer_refusal must still return 402 instead of letting the route through.
    f.buyer.peer_down("seller");
    f.buyer
        .service
        .ledger
        .set_policy(&Policy {
            mode: ApprovalMode::FreeOnly,
            daily_budget_msat: None,
            ..Default::default()
        })
        .unwrap();
    let refusal = f.buyer.buyer_refusal("seller", "model").await;
    assert_eq!(refusal.and_then(|d| d.status), Some(402));
}

#[tokio::test]
async fn unpriced_cannot_bypass_ready_ticket_ceiling_and_requotes_after_ttl() {
    let mut f = Fixture::new();
    f.buyer
        .set_unpriced_ttl(std::time::Duration::from_millis(30));

    // A ready ticket above the lowered ceiling must still be refused (403)
    // even if the seller later sends Unpriced for the same model.
    ready_ticket(&f).await;
    f.buyer.buying.clear();
    set_ceiling(&f, Some(1_000), Some(1_000));
    f.buyer
        .channel(
            "seller",
            Message::Unpriced {
                model: "model".into(),
            },
        )
        .await
        .unwrap();
    let decision = f
        .buyer
        .buyer_wait(
            "seller",
            "model",
            None,
            std::time::Duration::from_millis(50),
        )
        .await
        .unwrap();
    assert_rate_refused(&decision, &f.buyer.header);

    // An Unpriced entry expires after UNPRICED_TTL so a runtime pricing change
    // triggers a fresh quote without needing a reconnect.
    let opening = f
        .buyer
        .peer_up_for("seller", Some("later-priced"))
        .await
        .unwrap();
    for msg in opening {
        for reply in f.seller.channel("buyer", msg).await.unwrap() {
            if matches!(reply, Message::Unpriced { .. }) {
                f.buyer.channel("seller", reply).await.unwrap();
            }
        }
    }
    assert!(f.buyer.is_buyer_unpriced("seller", "later-priced"));
    tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    assert!(!f.buyer.is_buyer_unpriced("seller", "later-priced"));
    let requote = f
        .buyer
        .peer_up_for("seller", Some("later-priced"))
        .await
        .unwrap();
    assert!(
        requote.iter().any(|m| matches!(m, Message::Quote)),
        "expired Unpriced entry must trigger a fresh Quote"
    );
}

#[tokio::test]
async fn short_deadline_does_not_cache_unknown_peer_as_free() {
    let mut f = Fixture::new();
    f.buyer.buy_peers.clear();
    f.buyer
        .set_free_peer_probe(std::time::Duration::from_secs(5));
    let decision = f
        .buyer
        .buyer_wait(
            "slow-unknown",
            "model",
            None,
            std::time::Duration::from_millis(10),
        )
        .await
        .unwrap();
    assert_eq!(decision.status, Some(402));
    assert!(!f.buyer.is_free_peer_cached("slow-unknown"));
}

#[tokio::test]
async fn receipt_sweep_readies_paid_deposit_and_notifies_buyer_when_paid_dropped() {
    let f = Fixture::new();
    let admission = f
        .seller
        .channel("buyer", Message::Quote)
        .await
        .unwrap()
        .remove(0);
    let Message::Admission { terms, .. } = &admission else {
        panic!("expected admission");
    };
    let id = terms.id.clone();
    // Buyer pays the cold deposit, but its `Paid` message is dropped in transit.
    let _dropped_paid = f.buyer.channel("seller", admission).await.unwrap();
    assert_eq!(
        f.seller.gate(&gate("req-1", "buyer")).unwrap().status,
        Some(402)
    );

    // Background receipt sweep observes the deposit, claims dispatch, readies
    // the ticket, and returns `Message::Ready` to notify the buyer.
    let replies = f.seller.refresh_receipts().await.unwrap();
    assert!(matches!(
        &replies[..],
        [(peer, Message::Ready { id: ready_id })] if peer == "buyer" && ready_id == &id
    ));
    assert!(
        f.seller.service.ledger.metered_past_admission(&id).unwrap(),
        "sweep must claim dispatch so a late Paid does not re-run serve_deposit_confirmed"
    );
    for (_, reply) in replies {
        f.buyer.channel("seller", reply).await.unwrap();
    }
    assert_eq!(
        f.buyer
            .buyer_wait("seller", "model", None, std::time::Duration::from_secs(1))
            .await
            .unwrap()
            .decision,
        Decision::Abstain
    );
    assert_eq!(
        f.seller.gate(&gate("req-1", "buyer")).unwrap().decision,
        Decision::Allow
    );
}

#[tokio::test]
async fn ticketless_paid_deposit_does_not_drop_other_buyers_ready_in_sweep() {
    let f = Fixture::new();
    // Buyer A quotes, reports DepositFailed (removing its ticket row), yet its
    // deposit invoice later settles in the wallet.
    let abandoned_admission = f
        .seller
        .channel("buyer-a", Message::Quote)
        .await
        .unwrap()
        .remove(0);
    let Message::Admission {
        terms: abandoned_terms,
        invoice: Some(abandoned_inv),
    } = abandoned_admission
    else {
        panic!("expected cold admission");
    };
    f.seller
        .channel(
            "buyer-a",
            Message::DepositFailed {
                id: abandoned_terms.id.clone(),
            },
        )
        .await
        .unwrap();
    f.buyer
        .service
        .wallet()
        .await
        .unwrap()
        .pay(&abandoned_inv, 1_000, 1_100)
        .await
        .unwrap();

    // Buyer B quotes and pays its deposit normally (with Paid dropped).
    let good_admission = f
        .seller
        .channel("buyer", Message::Quote)
        .await
        .unwrap()
        .remove(0);
    let Message::Admission {
        terms: good_terms, ..
    } = &good_admission
    else {
        panic!("expected cold admission");
    };
    let good_id = good_terms.id.clone();
    let _dropped_paid = f.buyer.channel("seller", good_admission).await.unwrap();

    // One sweep sees both paid deposits: the ticketless one must NOT abort the
    // loop or drop buyer B's Ready reply.
    let replies = f.seller.refresh_receipts().await.unwrap();
    assert!(matches!(
        &replies[..],
        [(peer, Message::Ready { id })] if peer == "buyer" && id == &good_id
    ));
}

#[tokio::test]
async fn blocked_peer_quote_does_not_stall_honest_buyer_and_deposit_failed_is_rate_limited() {
    let f = Fixture::new();
    seed_warm_standing(&f).await;
    let _withheld = issue_unpaid_finals(&f).await;
    // Price multiple models so a blocked peer would otherwise sleep once per model.
    for extra in ["m2", "m3", "m4"] {
        f.seller
            .service
            .ledger
            .set_pricing(extra, Some(&price()))
            .unwrap();
    }
    f.seller
        .channel(
            "honest",
            Message::Hello {
                version: 1,
                models: vec!["model".into()],
            },
        )
        .await
        .unwrap();
    // "buyer" is now strike-blocked. Start quoting "buyer" (which sleeps for
    // STRIKE_SETTLEMENT_WAIT = 300ms in tests) concurrently with an honest peer.
    let blocked_done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let blocked_done_task = blocked_done.clone();
    let seller = f.seller.clone();
    let blocked_quote = tokio::spawn(async move {
        let res = seller.channel("buyer", Message::Quote).await;
        blocked_done_task.store(true, Ordering::SeqCst);
        res
    });
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    let honest = f.seller.channel("honest", Message::Quote).await.unwrap();
    assert!(!honest.is_empty());
    assert!(
        !blocked_done.load(Ordering::SeqCst),
        "honest buyer must complete while blocked peer's quote is still waiting"
    );
    let blocked_replies = blocked_quote.await.unwrap().unwrap();
    // No ticket, only the reason.
    assert!(
        blocked_replies.iter().all(|reply| matches!(
            reply,
            Message::Refused {
                reason: Refusal::DebtBlocked,
                ..
            }
        )),
        "{blocked_replies:?}"
    );

    // Alternating Quote + DepositFailed beyond the window cap is rejected.
    let mut rejected = false;
    for _ in 0..15 {
        let admission = f
            .seller
            .channel("spammer", Message::Quote)
            .await
            .unwrap()
            .remove(0);
        let Message::Admission { terms, .. } = admission else {
            panic!("expected admission");
        };
        if f.seller
            .channel("spammer", Message::DepositFailed { id: terms.id })
            .await
            .is_err()
        {
            rejected = true;
            break;
        }
    }
    assert!(rejected, "DepositFailed flood must be rate-limited");
}

#[tokio::test(start_paused = true)]
async fn duplicate_inflight_paid_and_recover_floods_do_not_multiply_wallet_calls() {
    let f = Fixture::new();
    let admission = f
        .seller
        .channel("buyer", Message::Quote)
        .await
        .unwrap()
        .remove(0);
    let Message::Admission { terms, invoice } = admission else {
        panic!("expected admission");
    };
    let hash = invoice.unwrap().payment_hash;
    // Block wallet lookup on this unpaid deposit so the first `Paid` parks in flight.
    *f.network.slow_lookup.lock().unwrap() = Some(hash.clone());
    let seller = f.seller.clone();
    let id = terms.id.clone();
    let first_paid =
        tokio::spawn(async move { seller.channel("buyer", Message::Paid { id }).await });
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    // A duplicate `Paid` for the same id while the first is in flight returns
    // immediately without spawning another wallet wait.
    let started = tokio::time::Instant::now();
    let dup = f
        .seller
        .channel(
            "buyer",
            Message::Paid {
                id: terms.id.clone(),
            },
        )
        .await
        .unwrap();
    assert!(dup.is_empty());
    assert_eq!(started.elapsed(), std::time::Duration::ZERO);
    first_paid.abort();

    // Repeated `Recover` within cooldown skips wallet lookup on subsequent calls.
    *f.network.slow_lookup.lock().unwrap() = None;
    let first = f
        .seller
        .channel(
            "buyer",
            Message::Recover {
                id: terms.id.clone(),
            },
        )
        .await
        .unwrap();
    assert!(first.is_empty());
    // Now mark the hash slow again: a rapid second `Recover` must hit the
    // cached ledger path instead of touching the slow wallet lookup.
    *f.network.slow_lookup.lock().unwrap() = Some(hash);
    let started = tokio::time::Instant::now();
    let second = f
        .seller
        .channel("buyer", Message::Recover { id: terms.id })
        .await
        .unwrap();
    assert!(second.is_empty());
    assert_eq!(started.elapsed(), std::time::Duration::ZERO);
}

#[tokio::test(start_paused = true)]
async fn gate_wait_bounds_parked_waiters_and_rejects_blocked_peer_without_ticket() {
    let f = Fixture::new();
    f.seller
        .channel(
            "flooder",
            Message::Hello {
                version: 1,
                models: vec!["model".into()],
            },
        )
        .await
        .unwrap();
    // Ticketless peers get only MAX_TICKETLESS_GATE_WAITERS_PER_PEER parked slots.
    let mut parked = Vec::new();
    for i in 0..super::MAX_TICKETLESS_GATE_WAITERS_PER_PEER {
        let seller = f.seller.clone();
        parked.push(tokio::spawn(async move {
            seller
                .gate_wait(
                    &gate(&format!("park-{i}"), "flooder"),
                    std::time::Duration::from_secs(5),
                )
                .await
        }));
    }
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    // The next ticketless request beyond the tighter cap returns 402 immediately.
    let started = tokio::time::Instant::now();
    let overflow = f
        .seller
        .gate_wait(
            &gate("park-overflow", "flooder"),
            std::time::Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(overflow.status, Some(402));
    assert_eq!(started.elapsed(), std::time::Duration::ZERO);
    for task in parked {
        task.abort();
    }

    // Disconnecting clears `known` so further unpaid requests don't park either.
    f.seller.peer_down("flooder");
    let started = tokio::time::Instant::now();
    let after_down = f
        .seller
        .gate_wait(
            &gate("after-down", "flooder"),
            std::time::Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(after_down.status, Some(402));
    assert_eq!(started.elapsed(), std::time::Duration::ZERO);
}

#[tokio::test]
async fn inflight_unsettled_exchanges_cap_new_warm_tickets_without_stranding_ready_tickets() {
    let f = Fixture::new();
    seed_warm_standing(&f).await;
    // Start MAX_CONCURRENT_UNPAID_PER_PEER concurrent requests without finishing any.
    for index in 0..super::MAX_CONCURRENT_UNPAID_PER_PEER {
        let event = gate(&format!("concurrent-{index}"), "buyer");
        assert_eq!(
            f.buyer
                .buyer_wait("seller", "model", None, std::time::Duration::from_secs(1))
                .await
                .unwrap()
                .decision,
            Decision::Abstain
        );
        assert_eq!(f.seller.gate(&event).unwrap().decision, Decision::Allow);
        let (_, mut replies) = f.seller.replenish(&event).await.unwrap().unwrap();
        if index + 1 < super::MAX_CONCURRENT_UNPAID_PER_PEER {
            let paid = f
                .buyer
                .channel("seller", replies.remove(0))
                .await
                .unwrap()
                .remove(0);
            let ready = f.seller.channel("buyer", paid).await.unwrap().remove(0);
            f.buyer.channel("seller", ready).await.unwrap();
        } else {
            // Once at the concurrency cap, replenish must NOT issue an
            // unusable ticket that would desync the buyer at `gate`.
            assert!(
                replies.is_empty(),
                "replenish must pause once concurrent unpaid exposure hits cap"
            );
        }
    }
    assert!(
        f.seller
            .channel("buyer", Message::Quote)
            .await
            .unwrap()
            .is_empty(),
        "quote must also pause while at concurrent unpaid exposure cap"
    );

    // Finish and settle one in-flight request: confirming its Paid refills a
    // warm ticket so the buyer can dispatch the next request cleanly.
    let (_, bill) = f
        .seller
        .terminal(&terminal(
            "concurrent-0",
            json!({"prompt_tokens":2000,"completion_tokens":1000}),
        ))
        .await
        .unwrap()
        .unwrap();
    let paid = f.buyer.channel("seller", bill).await.unwrap().remove(0);
    let mut refill = f.seller.channel("buyer", paid).await.unwrap();
    assert_eq!(refill.len(), 1);
    let paid_refill = f
        .buyer
        .channel("seller", refill.remove(0))
        .await
        .unwrap()
        .remove(0);
    let ready = f
        .seller
        .channel("buyer", paid_refill)
        .await
        .unwrap()
        .remove(0);
    f.buyer.channel("seller", ready).await.unwrap();
    assert_eq!(
        f.buyer
            .buyer_wait("seller", "model", None, std::time::Duration::from_secs(1))
            .await
            .unwrap()
            .decision,
        Decision::Abstain
    );
    assert_eq!(
        f.seller
            .gate(&gate("concurrent-after", "buyer"))
            .unwrap()
            .decision,
        Decision::Allow
    );
}

#[tokio::test]
async fn inflight_exchange_is_released_even_when_terminal_errors() {
    let f = Fixture::new();
    let id = f.prepare().await;
    let event = gate("err-ex", "buyer");
    assert_eq!(f.seller.gate(&event).unwrap().decision, Decision::Allow);
    assert_eq!(f.seller.inflight_exchange_count("buyer"), 1);
    // Abandon the request directly so `terminal`'s `serve_settle` returns an
    // error, verifying the drop guard still releases `inflight_exchanges`.
    f.seller.service.serve_abandon(&id).unwrap();
    assert!(
        f.seller
            .terminal(&terminal(
                "err-ex",
                json!({"prompt_tokens": 2000, "completion_tokens": 1000}),
            ))
            .await
            .is_err()
    );
    assert_eq!(f.seller.inflight_exchange_count("buyer"), 0);
}

#[tokio::test(start_paused = true)]
async fn paid_for_discarded_ticket_does_not_wait_and_paid_refresh_is_paced() {
    let f = Fixture::new();
    let admission = f
        .seller
        .channel("buyer", Message::Quote)
        .await
        .unwrap()
        .remove(0);
    let Message::Admission {
        terms,
        invoice: Some(inv),
    } = admission
    else {
        panic!("expected cold admission");
    };
    f.seller
        .channel(
            "buyer",
            Message::DepositFailed {
                id: terms.id.clone(),
            },
        )
        .await
        .unwrap();
    // Even if lookup would hang forever, Paid for a discarded ticket returns
    // immediately instead of parking a worker for 60 s.
    *f.network.slow_lookup.lock().unwrap() = Some(inv.payment_hash);
    let started = tokio::time::Instant::now();
    let replies = f
        .seller
        .channel("buyer", Message::Paid { id: terms.id })
        .await
        .unwrap();
    assert!(replies.is_empty());
    assert_eq!(started.elapsed(), std::time::Duration::ZERO);
}

#[tokio::test]
async fn periodic_buyer_reconcile_recovers_dropped_settlement_while_connected() {
    let f = Fixture::new();
    // Connect buyer to seller so `connected` tracks seller as live.
    f.buyer.peer_up_for("seller", Some("model")).await.unwrap();
    let id = f.prepare().await;
    f.buyer
        .channel("seller", Message::Ready { id: id.clone() })
        .await
        .unwrap();
    // Idle (undispatched) prepaid tickets must NOT generate periodic Recover chatter.
    assert!(
        f.buyer.reconcile_buyer_tick().await.unwrap().is_empty(),
        "idle undispatched ticket must not be periodically recovered"
    );

    // Dispatch the ticket, then simulate a dropped Settlement from the seller.
    assert_eq!(
        f.buyer
            .buyer_wait("seller", "model", None, std::time::Duration::from_secs(1))
            .await
            .unwrap()
            .decision,
        Decision::Abstain
    );
    f.seller.gate(&gate("dropped-bill", "buyer")).unwrap();
    let _dropped = f
        .seller
        .terminal(&terminal(
            "dropped-bill",
            json!({"prompt_tokens":2000,"completion_tokens":1000}),
        ))
        .await
        .unwrap()
        .unwrap();

    // If a settlement for `id` is already in flight, periodic reconciliation
    // must skip it instead of piling up duplicate waiters.
    f.buyer
        .settlement_inflight
        .lock_unpoisoned()
        .insert(id.clone());
    assert!(f.buyer.reconcile_buyer_tick().await.unwrap().is_empty());
    f.buyer.settlement_inflight.lock_unpoisoned().remove(&id);

    // Periodic buyer reconciliation asks the connected seller to recover `id`.
    let requests = f.buyer.reconcile_buyer_tick().await.unwrap();
    assert!(matches!(
        &requests[..],
        [(peer, Message::Recover { id: rec_id })] if peer == "seller" && rec_id == &id
    ));
    // An immediate repeat tick backs off instead of spamming Recover.
    assert!(f.buyer.reconcile_buyer_tick().await.unwrap().is_empty());

    let (_, recover) = requests.into_iter().next().unwrap();
    let settlement = f.seller.channel("buyer", recover).await.unwrap().remove(0);
    let paid = f
        .buyer
        .channel("seller", settlement)
        .await
        .unwrap()
        .remove(0);
    f.seller.channel("buyer", paid).await.unwrap();
    assert_eq!(
        f.seller
            .service
            .ledger
            .metered_unpaid_finals("buyer")
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn overlong_or_empty_admission_id_is_rejected() {
    let f = Fixture::new();
    f.buyer.peer_up_for("seller", Some("model")).await.unwrap();
    for bad_id in [
        "".to_string(),
        "x".repeat(super::MAX_ADMISSION_ID_BYTES + 1),
    ] {
        let msg = Message::Admission {
            terms: AdmissionTerms {
                id: bad_id,
                model: "model".into(),
                pricing: price(),
                deposit_msat: 0,
                min_payment_msat: 1_000,
            },
            invoice: None,
        };
        let err = f.buyer.channel("seller", msg).await.unwrap_err();
        assert!(
            err.to_string().contains("invalid admission id"),
            "expected invalid admission id error, got: {err:#}"
        );
    }
    // Positive control: an admission ID of exactly MAX_ADMISSION_ID_BYTES is accepted.
    let exact_id = "a".repeat(super::MAX_ADMISSION_ID_BYTES);
    let ok_msg = Message::Admission {
        terms: AdmissionTerms {
            id: exact_id.clone(),
            model: "model".into(),
            pricing: price(),
            deposit_msat: 0,
            min_payment_msat: 1_000,
        },
        invoice: None,
    };
    let replies = f.buyer.channel("seller", ok_msg).await.unwrap();
    assert!(matches!(&replies[..], [Message::Paid { id }] if id == &exact_id));
}

#[tokio::test]
async fn ready_seen_eviction_cannot_resurrect_consumed_or_completed_ticket() {
    let f = Fixture::new();
    let id = f.prepare().await;
    f.buyer
        .channel("seller", Message::Ready { id: id.clone() })
        .await
        .unwrap();
    // Dispatch the ticket so it is durably marked dispatched.
    assert_eq!(
        f.buyer
            .buyer_wait("seller", "model", None, std::time::Duration::from_secs(1))
            .await
            .unwrap()
            .decision,
        Decision::Abstain
    );
    // Evict `id` from `ready_seen` by inserting more than TICKET_HISTORY_CAP other IDs.
    {
        let mut seen = f.buyer.ready_seen.lock_unpoisoned();
        for i in 0..=super::TICKET_HISTORY_CAP {
            seen.insert(&format!("evict-{i}"));
        }
        assert!(!seen.contains(&id));
    }
    // A late trailing `Ready { id }` after eviction must still be ignored
    // without creating a phantom ready ticket.
    assert!(
        f.buyer
            .channel("seller", Message::Ready { id })
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        f.buyer
            .buyer_wait(
                "seller",
                "model",
                None,
                std::time::Duration::from_millis(10),
            )
            .await
            .unwrap()
            .status,
        Some(402)
    );
}

#[tokio::test]
async fn buyer_reclaims_ticket_when_host_denies_or_cuts_off_route() {
    let f = Fixture::new();
    let mut events = f.buyer.lifecycle.capture();
    let id = f.prepare().await;
    f.buyer
        .channel("seller", Message::Ready { id: id.clone() })
        .await
        .unwrap();

    // Claim the ready ticket for exchange-1, then simulate the host cutting off
    // backend_selected on a shared deadline (503 required_admission_failure).
    assert_eq!(
        f.buyer
            .buyer_wait_attempt(
                "seller",
                "model",
                Some("exchange-1"),
                Some(1),
                std::time::Duration::from_secs(1),
            )
            .await
            .unwrap()
            .decision,
        Decision::Abstain
    );
    assert!(f.buyer.service.ledger.is_metered_dispatched(&id).unwrap());
    while events.try_recv().is_ok() {}

    assert!(
        f.buyer
            .terminal(&json!({
                "phase": "exchange_finished",
                "ingress_observation_point": "gateway_ingress",
                "exchange_id": "exchange-1",
                "required_admission_failure": true,
                "admission_denied": false,
                "status": 503,
                "attempt_history": [{"exchange_id": "exchange-1", "attempt": 1}],
            }))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        !f.buyer.service.ledger.is_metered_dispatched(&id).unwrap(),
        "unsent ticket must be unmarked so reconnects and future requests can reuse it"
    );

    // Next request uses the reclaimed ticket immediately, including when another
    // plugin denies attempt 1 and attempt 2 serves elsewhere.
    assert_eq!(
        f.buyer
            .buyer_wait_attempt(
                "seller",
                "model",
                Some("exchange-2"),
                Some(1),
                std::time::Duration::from_secs(1),
            )
            .await
            .unwrap()
            .decision,
        Decision::Abstain
    );
    let reclaimed_events: Vec<_> = std::iter::from_fn(|| events.try_recv().ok()).collect();
    assert!(
        reclaimed_events
            .iter()
            .any(|event| event.exchange_id == "exchange-2" && event.phase == "terms_accepted"),
        "reclaimed ticket must emit fresh payer lifecycle events on the real exchange"
    );
    assert!(
        f.buyer
            .terminal(&json!({
                "phase": "exchange_finished",
                "ingress_observation_point": "gateway_ingress",
                "exchange_id": "exchange-2",
                "required_admission_failure": false,
                "admission_denied": false,
                "served_attempt": 2,
                "served_target_peer_id": "other-seller",
                "attempt_history": [
                    {"exchange_id": "exchange-2", "attempt": 1, "admission_denied": true},
                    {"exchange_id": "exchange-2", "attempt": 2}
                ],
            }))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        !f.buyer.service.ledger.is_metered_dispatched(&id).unwrap(),
        "ticket denied in attempt_history while another peer served must be reclaimed"
    );

    // If the seller disconnects before the host delivers exchange_finished,
    // reclamation clears the durable dispatch marker so a future reconnect can
    // accept Ready again, but does NOT push the ticket back into ready_ids for
    // the dead connection epoch.
    assert_eq!(
        f.buyer
            .buyer_wait_attempt(
                "seller",
                "model",
                Some("exchange-down"),
                Some(1),
                std::time::Duration::from_secs(1),
            )
            .await
            .unwrap()
            .decision,
        Decision::Abstain
    );
    f.buyer.peer_down("seller");
    assert!(
        f.buyer
            .terminal(&json!({
                "phase": "exchange_finished",
                "ingress_observation_point": "gateway_ingress",
                "exchange_id": "exchange-down",
                "required_admission_failure": true,
                "admission_denied": false,
                "status": 503,
                "attempt_history": [{"exchange_id": "exchange-down", "attempt": 1}],
            }))
            .await
            .unwrap()
            .is_none()
    );
    assert!(!f.buyer.service.ledger.is_metered_dispatched(&id).unwrap());
    assert_eq!(
        f.buyer
            .buyer_wait_attempt(
                "seller",
                "model",
                Some("exchange-after-down"),
                Some(1),
                std::time::Duration::from_millis(10),
            )
            .await
            .unwrap()
            .status,
        Some(402),
        "reclamation after peer_down must not resurrect a ticket in ready_ids"
    );

    // After reconnecting and receiving Ready again, the unmarked ticket works,
    // and an earlier attempt that actually ran must NOT be reclaimed when a
    // later attempt fails required admission.
    f.buyer
        .channel("seller", Message::Ready { id: id.clone() })
        .await
        .unwrap();
    assert_eq!(
        f.buyer
            .buyer_wait_attempt(
                "seller",
                "model",
                Some("exchange-3"),
                Some(1),
                std::time::Duration::from_secs(1),
            )
            .await
            .unwrap()
            .decision,
        Decision::Abstain
    );
    assert!(
        f.buyer
            .terminal(&json!({
                "phase": "exchange_finished",
                "ingress_observation_point": "gateway_ingress",
                "exchange_id": "exchange-3",
                "required_admission_failure": true,
                "admission_denied": false,
                "attempt_history": [
                    {"exchange_id": "exchange-3", "attempt": 1},
                    {"exchange_id": "exchange-3", "attempt": 2}
                ],
            }))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        f.buyer.service.ledger.is_metered_dispatched(&id).unwrap(),
        "an earlier attempt that already ran must stay dispatched"
    );
}

#[tokio::test]
async fn admission_denied_on_later_attempt_does_not_reclaim_earlier_sent_ticket() {
    // Attempt 1 is sent to seller (not denied), fails mid-flight, and attempt 2
    // (last candidate) is denied by another plugin, setting exchange-level
    // `admission_denied: true`. Attempt 1's ticket must NOT be reclaimed.
    let f = Fixture::new();
    let id_sent = f.prepare().await;
    f.buyer
        .channel(
            "seller",
            Message::Ready {
                id: id_sent.clone(),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        f.buyer
            .buyer_wait_attempt(
                "seller",
                "model",
                Some("exchange-4"),
                Some(1),
                std::time::Duration::from_secs(1),
            )
            .await
            .unwrap()
            .decision,
        Decision::Abstain
    );
    assert!(
        f.buyer
            .terminal(&json!({
                "phase": "exchange_finished",
                "ingress_observation_point": "gateway_ingress",
                "exchange_id": "exchange-4",
                "required_admission_failure": false,
                "admission_denied": true,
                "attempt_history": [
                    {"exchange_id": "exchange-4", "attempt": 1},
                    {"exchange_id": "exchange-4", "attempt": 2, "admission_denied": true}
                ],
            }))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        f.buyer
            .service
            .ledger
            .is_metered_dispatched(&id_sent)
            .unwrap(),
        "exchange-level admission_denied from attempt 2 must not reclaim attempt 1's sent ticket"
    );

    // Same guard when attempt_history is capped at 16 entries and a 17th
    // candidate is denied at admission (carrying top-level `attempt: 17`):
    // attempt 16 was already sent and must NOT be treated as the last attempt.
    let f17 = Fixture::new();
    let id16 = f17.prepare().await;
    f17.buyer
        .channel("seller", Message::Ready { id: id16.clone() })
        .await
        .unwrap();
    assert_eq!(
        f17.buyer
            .buyer_wait_attempt(
                "seller",
                "model",
                Some("exchange-17"),
                Some(16),
                std::time::Duration::from_secs(1),
            )
            .await
            .unwrap()
            .decision,
        Decision::Abstain
    );
    assert!(
        f17.buyer
            .terminal(&json!({
                "phase": "exchange_finished",
                "ingress_observation_point": "gateway_ingress",
                "exchange_id": "exchange-17",
                "attempt": 17,
                "required_admission_failure": false,
                "admission_denied": true,
                "attempt_history": [
                    {"exchange_id": "exchange-17", "attempt": 16}
                ],
            }))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        f17.buyer
            .service
            .ledger
            .is_metered_dispatched(&id16)
            .unwrap(),
        "top-level attempt 17 must keep attempt 16 dispatched when attempt_history was capped at 16"
    );
}

#[tokio::test]
async fn model_repick_attempt_one_denial_does_not_reclaim_initial_model_sent_ticket() {
    let f = Fixture::new();
    f.seller
        .service
        .ledger
        .set_pricing("model-b", Some(&price()))
        .unwrap();
    f.buyer.ask("seller", "model-b");

    // Prepare tickets for both "model" (model A) and "model-b" (model B) on the
    // same seller so peer alone cannot distinguish the two dispatches.
    let id_a = f.prepare().await;
    f.buyer
        .channel("seller", Message::Ready { id: id_a.clone() })
        .await
        .unwrap();
    let quote_b = f
        .seller
        .channel(
            "buyer",
            Message::Hello {
                version: 1,
                models: vec!["model-b".into()],
            },
        )
        .await
        .unwrap();
    assert!(quote_b.is_empty());
    let adm_b = f
        .seller
        .channel("buyer", Message::Quote)
        .await
        .unwrap()
        .into_iter()
        .find(|m| matches!(m, Message::Admission { terms, .. } if terms.model == "model-b"))
        .expect("expected admission for model-b");
    let Message::Admission {
        terms: ref terms_b, ..
    } = adm_b
    else {
        unreachable!();
    };
    let id_b = terms_b.id.clone();
    let paid_b = f.buyer.channel("seller", adm_b).await.unwrap().remove(0);
    f.seller.channel("buyer", paid_b).await.unwrap();
    f.buyer
        .channel("seller", Message::Ready { id: id_b.clone() })
        .await
        .unwrap();

    // Model A attempt 1 is claimed and sent under the session's initial exchange ID.
    assert_eq!(
        f.buyer
            .buyer_wait_attempt(
                "seller",
                "model",
                Some("exchange-repick-1"),
                Some(1),
                std::time::Duration::from_secs(1),
            )
            .await
            .unwrap()
            .decision,
        Decision::Abstain
    );
    // Model A returns a retryable error; host re-picks model B with a fresh
    // per-dispatch exchange ID and attempt restarted at 1, then another plugin
    // denies model B at admission.
    assert_eq!(
        f.buyer
            .buyer_wait_attempt(
                "seller",
                "model-b",
                Some("exchange-repick-2"),
                Some(1),
                std::time::Duration::from_secs(1),
            )
            .await
            .unwrap()
            .decision,
        Decision::Abstain
    );
    assert!(
        f.buyer
            .terminal(&json!({
                "phase": "exchange_finished",
                "ingress_observation_point": "gateway_ingress",
                "exchange_id": "exchange-repick-1",
                "model": "model-b",
                "target_peer_id": "seller",
                "attempt": 1,
                "required_admission_failure": false,
                "admission_denied": true,
                "attempt_history": [
                    {"exchange_id": "exchange-repick-1", "model": "model", "attempt": 1},
                    {
                        "exchange_id": "exchange-repick-2",
                        "model": "model-b",
                        "attempt": 1,
                        "admission_denied": true
                    }
                ],
            }))
            .await
            .unwrap()
            .is_none()
    );

    assert!(
        f.buyer.service.ledger.is_metered_dispatched(&id_a).unwrap(),
        "initial model's sent ticket (attempt 1) must stay dispatched across a model re-pick denial"
    );
    assert!(
        !f.buyer.service.ledger.is_metered_dispatched(&id_b).unwrap(),
        "re-picked model's denied ticket (attempt 1) must be reclaimed"
    );
    // The reclaimed model-b ticket is immediately reusable for the next request.
    assert_eq!(
        f.buyer
            .buyer_wait_attempt(
                "seller",
                "model-b",
                Some("exchange-repick-next"),
                Some(1),
                std::time::Duration::from_secs(1),
            )
            .await
            .unwrap()
            .decision,
        Decision::Abstain
    );
}

#[tokio::test]
async fn lingering_buyer_wait_exits_without_spending_ticket_after_exchange_finishes() {
    let f = Fixture::new();
    for (exchange, event) in [
        (
            "exchange-cutoff",
            json!({
                "phase": "exchange_finished",
                "ingress_observation_point": "gateway_ingress",
                "exchange_id": "exchange-cutoff",
                "required_admission_failure": true,
                "admission_denied": false,
                "status": 503,
            }),
        ),
        (
            "exchange-client-cancel",
            json!({
                "phase": "exchange_finished",
                "ingress_observation_point": "gateway_ingress",
                "exchange_id": "exchange-client-cancel",
                "required_admission_failure": false,
                "admission_denied": false,
                "status": 499,
            }),
        ),
    ] {
        let waiter = f.buyer.buyer_wait_attempt(
            "seller",
            "model",
            Some(exchange),
            Some(1),
            std::time::Duration::from_secs(28),
        );
        let finish = async {
            tokio::task::yield_now().await;
            assert!(f.buyer.terminal(&event).await.unwrap().is_none());
        };
        let (decision, ()) = tokio::time::timeout(std::time::Duration::from_secs(1), async {
            tokio::join!(waiter, finish)
        })
        .await
        .expect("buyer_wait must wake immediately when exchange_finished arrives");
        assert_eq!(decision.unwrap().status, Some(402));
    }

    // When the deposit finishes and Ready arrives afterward, the ticket stays
    // unused and serves the next request cleanly.
    let id = f.prepare().await;
    f.buyer
        .channel("seller", Message::Ready { id: id.clone() })
        .await
        .unwrap();
    assert!(!f.buyer.service.ledger.is_metered_dispatched(&id).unwrap());
    assert_eq!(
        f.buyer
            .buyer_wait_attempt(
                "seller",
                "model",
                Some("exchange-next"),
                Some(1),
                std::time::Duration::from_secs(1),
            )
            .await
            .unwrap()
            .decision,
        Decision::Abstain
    );
    assert!(f.buyer.service.ledger.is_metered_dispatched(&id).unwrap());
}

#[tokio::test]
async fn cold_deposit_covered_by_deposit_and_confirmed_by_sweep_is_billed() {
    let f = Fixture::new();
    f.buyer.peer_up_for("seller", Some("model")).await.unwrap();
    f.seller
        .channel(
            "buyer",
            Message::Hello {
                version: 1,
                models: vec!["model".into()],
            },
        )
        .await
        .unwrap();
    let admission = f
        .seller
        .channel("buyer", Message::Quote)
        .await
        .unwrap()
        .remove(0);
    let Message::Admission { ref terms, .. } = admission else {
        panic!("expected cold admission");
    };
    let id = terms.id.clone();
    let deposit_msat = terms.deposit_msat;
    assert!(deposit_msat > 0);
    // Buyer pays deposit, but seller confirms via background sweep instead of Paid.
    let _paid = f.buyer.channel("seller", admission).await.unwrap();
    let sweep = f.seller.refresh_receipts().await.unwrap();
    assert!(
        matches!(&sweep[..], [(peer, Message::Ready { id: ready })] if peer == "buyer" && ready == &id)
    );
    for (_, msg) in sweep {
        f.buyer.channel("seller", msg).await.unwrap();
    }
    assert_eq!(
        f.buyer
            .buyer_wait(
                "seller",
                "model",
                Some("x-cold"),
                std::time::Duration::from_secs(1)
            )
            .await
            .unwrap()
            .decision,
        Decision::Abstain
    );
    let ingress = gate("x-cold", "buyer");
    assert_eq!(f.seller.gate(&ingress).unwrap().decision, Decision::Allow);
    // Replenish quotes the next warm ticket while the cold request is in flight.
    let (_, warm_replies) = f.seller.replenish(&ingress).await.unwrap().unwrap();
    assert!(warm_replies.iter().any(
        |m| matches!(m, Message::Admission { terms, invoice: None } if terms.deposit_msat == 0)
    ));
    // Small usage whose bill is completely covered by the 1,000 msat deposit.
    let (peer, settlement) = f
        .seller
        .terminal(&terminal(
            "x-cold",
            json!({"prompt_tokens": 10, "completion_tokens": 10}),
        ))
        .await
        .unwrap()
        .expect("cold deposit-bearing request must emit a settlement");
    assert_eq!(peer, "buyer");
    let Message::Settlement {
        id: settled_id,
        bill,
    } = &settlement
    else {
        panic!("expected settlement");
    };
    assert_eq!(settled_id, &id);
    assert!(bill.bill_msat < deposit_msat);
    assert_eq!(bill.remaining_msat, 0);
    assert!(bill.settled);
    assert!(bill.invoice.is_none());
    assert_eq!(
        f.seller
            .service
            .ledger
            .metered_settlement(&id)
            .unwrap()
            .status,
        mesh_llm_payments::ledger::metered::MeteredStatus::Settled
    );
    f.buyer.channel("seller", settlement).await.unwrap();
    assert_eq!(
        f.buyer
            .service
            .ledger
            .request_state(&id)
            .unwrap()
            .as_deref(),
        Some("completed")
    );
}

#[tokio::test]
async fn payer_events_survive_dispatch_before_deposit_payment_returns() {
    let f = Fixture::new();
    let mut events = f.buyer.lifecycle.capture();
    let admission = f
        .seller
        .channel("buyer", Message::Quote)
        .await
        .unwrap()
        .remove(0);
    let Message::Admission { ref terms, .. } = admission else {
        panic!("expected cold admission");
    };
    let id = terms.id.clone();

    let (credited_tx, credited_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    *f.network.pay_credited.lock().unwrap() = Some(credited_tx);
    *f.network.hold_next_pay.lock().unwrap() = Some(release_rx);

    let pay_task = f.buyer.channel("seller", admission);
    let race_task = async {
        // Wait until the seller's wallet has received the deposit while the
        // buyer's pay_deposit call is still suspended.
        credited_rx.await.unwrap();
        let sweep = f.seller.refresh_receipts().await.unwrap();
        assert!(matches!(
            &sweep[..],
            [(peer, Message::Ready { id: ready })] if peer == "buyer" && ready == &id
        ));
        for (_, msg) in sweep {
            f.buyer.channel("seller", msg).await.unwrap();
        }
        // Buyer dispatches before pay_deposit returns and calls payer_admitted.
        assert_eq!(
            f.buyer
                .buyer_wait(
                    "seller",
                    "model",
                    Some("exchange-race"),
                    std::time::Duration::from_secs(1),
                )
                .await
                .unwrap()
                .decision,
            Decision::Abstain
        );
        // Now allow pay_deposit to return.
        release_tx.send(()).unwrap();
    };
    let (paid, ()) = tokio::join!(pay_task, race_task);
    paid.unwrap();

    // Serve and settle the exchange so all six payer lifecycle events emit.
    assert_eq!(
        f.seller.gate(&gate("seller-ex", "buyer")).unwrap().decision,
        Decision::Allow
    );
    let (_, settlement) = f
        .seller
        .terminal(&terminal(
            "seller-ex",
            json!({"prompt_tokens": 2000, "completion_tokens": 1000}),
        ))
        .await
        .unwrap()
        .unwrap();
    f.buyer.channel("seller", settlement).await.unwrap();

    let emitted: Vec<_> = std::iter::from_fn(|| events.try_recv().ok()).collect();
    assert_eq!(
        emitted.iter().map(|e| e.phase).collect::<Vec<_>>(),
        vec![
            "terms_accepted",
            "input_invoice_issued",
            "input_settlement_observed",
            "output_invoice_issued",
            "output_settlement_observed",
            "final_accounted",
            "billed_usage",
        ]
    );
    assert!(emitted.iter().all(|e| e.exchange_id == "exchange-race"));
}

#[tokio::test]
async fn seller_keeps_active_deposit_admission_across_price_change() {
    let mut f = Fixture::new();
    let high = Pricing {
        input_msat_per_million: 50_000_000,
        output_msat_per_million: 50_000_000,
        cache_discount_percent: 0,
    };
    let low = Pricing {
        input_msat_per_million: 400_000,
        output_msat_per_million: 400_000,
        cache_discount_percent: 0,
    };
    f.buyer.buying.insert(
        "model".into(),
        Pricing {
            input_msat_per_million: 500_000,
            output_msat_per_million: 500_000,
            cache_discount_percent: 0,
        },
    );

    // Cold deposit invoice still within expiry+grace: even after the seller
    // lowers its price, the old admission stays until expiry+grace confirms no
    // deposit is in flight.
    f.seller
        .service
        .ledger
        .set_pricing("model", Some(&high))
        .unwrap();
    let active_quote = f
        .seller
        .channel("buyer", Message::Quote)
        .await
        .unwrap()
        .remove(0);
    let Message::Admission {
        terms: active_terms,
        ..
    } = &active_quote
    else {
        panic!("expected cold admission");
    };
    let active_id = active_terms.id.clone();
    assert_eq!(active_terms.pricing, high);
    assert!(f.buyer.channel("seller", active_quote).await.is_err());

    f.seller
        .service
        .ledger
        .set_pricing("model", Some(&low))
        .unwrap();
    let while_active = f
        .seller
        .channel("buyer", Message::Quote)
        .await
        .unwrap()
        .remove(0);
    let Message::Admission {
        terms: still_active,
        ..
    } = while_active
    else {
        panic!("expected admission");
    };
    assert_eq!(
        still_active.id, active_id,
        "unexpired deposit admission must not be replaced while deposit may be in flight"
    );

    // Even after a deposit invoice is marked `forgiven`, if a late payment
    // receipt is recorded before abandonment, `abandon_unpayable_metered`
    // refuses to abandon the request.
    let deposit_invoice = f
        .seller
        .service
        .ledger
        .metered_invoice(
            &active_id,
            mesh_llm_payments::ledger::metered_invoices::MeteredInvoiceKind::Deposit,
        )
        .unwrap()
        .unwrap();
    assert!(
        f.seller
            .service
            .ledger
            .retire_expired_metered_deposit(&deposit_invoice.invoice.payment_hash)
            .unwrap()
    );
    f.seller
        .service
        .ledger
        .mark_metered_received(&deposit_invoice.invoice.payment_hash)
        .unwrap();
    assert!(
        !f.seller
            .service
            .ledger
            .abandon_unpayable_metered(&active_id)
            .unwrap(),
        "late deposit receipt must prevent abandoning the admission"
    );
    assert!(
        f.seller
            .service
            .ledger
            .metered_is_admitted(&active_id)
            .unwrap()
    );
}

#[tokio::test]
async fn seller_replaces_stale_unpaid_admission_after_price_change_when_safe() {
    let high = Pricing {
        input_msat_per_million: 50_000_000,
        output_msat_per_million: 50_000_000,
        cache_discount_percent: 0,
    };
    let low = Pricing {
        input_msat_per_million: 400_000,
        output_msat_per_million: 400_000,
        cache_discount_percent: 0,
    };

    // 1. Cold deposit invoice past expiry+grace: if wallet lookup fails, fail
    //    closed and keep the old admission; once wallet confirms unpaid, retire
    //    the stale quote and return a fresh admission at `low`.
    let mut f2 = Fixture::new();
    f2.buyer.buying.insert(
        "model".into(),
        Pricing {
            input_msat_per_million: 500_000,
            output_msat_per_million: 500_000,
            cache_discount_percent: 0,
        },
    );
    f2.seller
        .service
        .ledger
        .set_pricing("model", Some(&high))
        .unwrap();
    f2.network.expire_next_invoice.store(true, Ordering::SeqCst);
    let stale_quote = f2
        .seller
        .channel("buyer", Message::Quote)
        .await
        .unwrap()
        .remove(0);
    let Message::Admission {
        terms: stale_terms, ..
    } = &stale_quote
    else {
        panic!("expected cold admission");
    };
    let stale_id = stale_terms.id.clone();
    assert_eq!(stale_terms.pricing, high);
    assert!(f2.buyer.channel("seller", stale_quote).await.is_err());

    f2.seller
        .service
        .ledger
        .set_pricing("model", Some(&low))
        .unwrap();
    f2.network.fail_next_lookup.store(true, Ordering::SeqCst);
    let fail_closed = f2
        .seller
        .channel("buyer", Message::Quote)
        .await
        .unwrap()
        .remove(0);
    let Message::Admission {
        terms: kept_on_err, ..
    } = fail_closed
    else {
        panic!("expected kept admission when wallet lookup fails");
    };
    assert_eq!(
        kept_on_err.id, stale_id,
        "wallet lookup error must fail closed and keep the existing admission"
    );
    // An immediate repeat Quote within the recover cooldown must not trigger a
    // second wallet lookup (prevents Quote-flood wallet DoS).
    let lookups_before_spam: usize = f2.network.lookups.lock().unwrap().values().sum();
    let paced = f2
        .seller
        .channel("buyer", Message::Quote)
        .await
        .unwrap()
        .remove(0);
    assert!(matches!(&paced, Message::Admission { terms, .. } if terms.id == stale_id));
    let lookups_after_spam: usize = f2.network.lookups.lock().unwrap().values().sum();
    assert_eq!(
        lookups_after_spam, lookups_before_spam,
        "repeated Quote during cooldown must not flood seller wallet lookups"
    );
    // Clear the cooldown tracker to simulate cooldown expiry, then verify the
    // next Quote confirms unpaid and replaces the stale admission at `low`.
    f2.seller.recover_last.lock_unpoisoned().remove(&stale_id);

    let refreshed = f2
        .seller
        .channel("buyer", Message::Quote)
        .await
        .unwrap()
        .remove(0);
    let Message::Admission {
        terms: ref fresh_terms,
        ..
    } = refreshed
    else {
        panic!("expected fresh admission");
    };
    let fresh_id = fresh_terms.id.clone();
    assert_ne!(fresh_id, stale_id);
    assert_eq!(fresh_terms.pricing, low);
    // Buyer reconnect clears refusal cache and accepts the new lower-priced admission.
    f2.buyer.peer_down("seller");
    f2.buyer.peer_up_for("seller", Some("model")).await.unwrap();
    let paid = f2.buyer.channel("seller", refreshed).await.unwrap();
    assert!(matches!(&paid[..], [Message::Paid { id }] if id == &fresh_id));

    // 3. A paid (ready) ticket is NEVER replaced when pricing changes.
    let ready = f2
        .seller
        .channel("buyer", paid.into_iter().next().unwrap())
        .await
        .unwrap();
    assert!(matches!(&ready[..], [Message::Ready { id }] if id == &fresh_id));
    let paid_id = fresh_id;
    f2.seller
        .service
        .ledger
        .set_pricing("model", Some(&high))
        .unwrap();
    let kept = f2
        .seller
        .channel("buyer", Message::Quote)
        .await
        .unwrap()
        .remove(0);
    let Message::Admission {
        terms: kept_terms, ..
    } = kept
    else {
        panic!("expected kept admission");
    };
    assert_eq!(kept_terms.id, paid_id);
    assert_eq!(kept_terms.pricing, low);

    // 4. Warm (zero-deposit) unpaid admission: no deposit can be in flight, so
    //    lowering the price replaces it immediately on the next Quote.
    assert_eq!(
        f2.seller
            .gate(&gate("warm-prep", "buyer"))
            .unwrap()
            .decision,
        Decision::Allow
    );
    // Seller is now trusted for "buyer" and has no outstanding ticket.
    let warm_high = f2
        .seller
        .channel("buyer", Message::Quote)
        .await
        .unwrap()
        .remove(0);
    let Message::Admission {
        terms: warm_high_terms,
        invoice: warm_inv,
    } = &warm_high
    else {
        panic!("expected warm admission");
    };
    assert_eq!(warm_high_terms.deposit_msat, 0);
    assert!(warm_inv.is_none());
    let warm_high_id = warm_high_terms.id.clone();
    assert!(f2.buyer.channel("seller", warm_high).await.is_err());

    f2.seller
        .service
        .ledger
        .set_pricing("model", Some(&low))
        .unwrap();
    let warm_low = f2
        .seller
        .channel("buyer", Message::Quote)
        .await
        .unwrap()
        .remove(0);
    let Message::Admission {
        terms: ref warm_low_terms,
        invoice: None,
    } = warm_low
    else {
        panic!("expected warm fresh admission");
    };
    let warm_low_id = warm_low_terms.id.clone();
    assert_ne!(warm_low_id, warm_high_id);
    assert_eq!(warm_low_terms.pricing, low);
    f2.buyer.peer_down("seller");
    f2.buyer.peer_up_for("seller", Some("model")).await.unwrap();
    let warm_paid = f2.buyer.channel("seller", warm_low).await.unwrap();
    assert!(matches!(&warm_paid[..], [Message::Paid { id }] if id == &warm_low_id));
}

#[tokio::test]
async fn payer_lifecycle_events_distinguish_same_model_failover_attempts() {
    let mut f = Fixture::new();
    let seller_b_dir = tempfile::tempdir().unwrap();
    let seller_b_service = Arc::new(
        PaymentService::with_provider(
            seller_b_dir.path(),
            Arc::new(Wallet(f.network.clone(), true)),
        )
        .unwrap(),
    );
    seller_b_service
        .ledger
        .set_pricing("model", Some(&price()))
        .unwrap();
    let seller_b = Engine::new(seller_b_service, "706179", 0, seller_b_dir.path()).unwrap();
    f.buyer.buy_peers.insert("seller-b".into());
    f.buyer.ask("seller-b", "model");

    let mut events = f.buyer.lifecycle.capture();

    // Prepare tickets on both seller (attempt 1) and seller-b (attempt 2).
    let id_a = f.prepare().await;
    f.buyer
        .channel("seller", Message::Ready { id: id_a.clone() })
        .await
        .unwrap();

    let adm_b = seller_b
        .channel("buyer", Message::Quote)
        .await
        .unwrap()
        .remove(0);
    let Message::Admission {
        terms: ref terms_b, ..
    } = adm_b
    else {
        panic!("expected admission from seller-b");
    };
    let id_b = terms_b.id.clone();
    let paid_b = f.buyer.channel("seller-b", adm_b).await.unwrap().remove(0);
    seller_b.channel("buyer", paid_b).await.unwrap();
    f.buyer
        .channel("seller-b", Message::Ready { id: id_b.clone() })
        .await
        .unwrap();

    // Both failover attempts share one exchange_id from the host.
    assert_eq!(
        f.buyer
            .buyer_wait_attempt(
                "seller",
                "model",
                Some("failover-exchange"),
                Some(1),
                std::time::Duration::from_secs(1),
            )
            .await
            .unwrap()
            .decision,
        Decision::Abstain
    );
    // Attempt 1 fails on seller (no usage -> abandoned), host fails over to attempt 2 on seller-b.
    assert_eq!(
        f.seller
            .gate(&gate("seller-a-ex", "buyer"))
            .unwrap()
            .decision,
        Decision::Allow
    );
    let (_, abandoned_a) = f
        .seller
        .terminal(&terminal("seller-a-ex", Value::Null))
        .await
        .unwrap()
        .unwrap();
    f.buyer.channel("seller", abandoned_a).await.unwrap();

    assert_eq!(
        f.buyer
            .buyer_wait_attempt(
                "seller-b",
                "model",
                Some("failover-exchange"),
                Some(2),
                std::time::Duration::from_secs(1),
            )
            .await
            .unwrap()
            .decision,
        Decision::Abstain
    );
    assert_eq!(
        seller_b
            .gate(&gate("seller-b-ex", "buyer"))
            .unwrap()
            .decision,
        Decision::Allow
    );
    let (_, settlement_b) = seller_b
        .terminal(&terminal(
            "seller-b-ex",
            json!({"prompt_tokens": 2000, "completion_tokens": 1000}),
        ))
        .await
        .unwrap()
        .unwrap();
    f.buyer.channel("seller-b", settlement_b).await.unwrap();

    let emitted: Vec<_> = std::iter::from_fn(|| events.try_recv().ok()).collect();
    assert!(emitted.iter().all(|e| e.exchange_id == "failover-exchange"));
    let leg_a: Vec<_> = emitted
        .iter()
        .filter(|e| e.target_peer_id.as_deref() == Some("seller"))
        .collect();
    let leg_b: Vec<_> = emitted
        .iter()
        .filter(|e| e.target_peer_id.as_deref() == Some("seller-b"))
        .collect();
    assert_eq!(
        leg_a.len(),
        3,
        "attempt 1 emitted terms + deposit invoice/settlement"
    );
    assert!(leg_a.iter().all(|e| e.attempt == Some(1)));
    assert_eq!(
        leg_b.len(),
        7,
        "attempt 2 emitted full deposit + final settlement + billed_usage"
    );
    assert!(leg_b.iter().all(|e| e.attempt == Some(2)));
}

/// A bill the deposit covers has no final invoice and still states its usage.
#[tokio::test]
async fn a_deposit_covered_bill_publishes_its_billed_usage() {
    let f = Fixture::new();
    let mut events = f.buyer.lifecycle.capture();
    let id = f.prepare().await;
    f.buyer
        .channel("seller", Message::Ready { id })
        .await
        .unwrap();
    f.buyer
        .buyer_wait(
            "seller",
            "model",
            Some("buyer-exchange"),
            std::time::Duration::from_secs(1),
        )
        .await
        .unwrap();
    f.seller.gate(&gate("x", "buyer")).unwrap();
    let (_, settlement) = f
        .seller
        .terminal(&terminal(
            "x",
            json!({"prompt_tokens": 1, "completion_tokens": 0}),
        ))
        .await
        .unwrap()
        .unwrap();
    let Message::Settlement { bill, .. } = &settlement else {
        panic!("expected a settlement: {settlement:?}");
    };
    assert!(bill.invoice.is_none(), "covered by the deposit");
    f.buyer.channel("seller", settlement).await.unwrap();
    let published: Vec<_> = std::iter::from_fn(|| events.try_recv().ok()).collect();
    let billed: Vec<_> = published
        .iter()
        .filter(|e| e.phase == "billed_usage")
        .collect();
    assert_eq!(billed.len(), 1);
    assert_eq!(
        (
            billed[0].prompt_tokens,
            billed[0].completion_tokens,
            billed[0].cached_tokens
        ),
        (Some(1), Some(0), None)
    );
    assert!(published.iter().all(|e| e.phase != "output_invoice_issued"));
}

fn audited_selected(exchange: &str, peer: &str, attempt: u64, attempt_id: Option<&str>) -> Value {
    let mut event = json!({
        "phase": "backend_selected",
        "exchange_id": exchange,
        "target_peer_id": peer,
        "model": "model",
        "attempt": attempt,
        "receipt_audit": "pending",
    });
    if let Some(id) = attempt_id {
        event["receipt_audit_attempt_id"] = json!(id);
    }
    event
}

fn audited_finished(
    exchange: &str,
    peer: &str,
    attempt_id: Option<&str>,
    verdict: Option<&str>,
) -> Value {
    let mut event = json!({
        "phase": "exchange_finished",
        "ingress_observation_point": "gateway_ingress",
        "exchange_id": exchange,
        "target_peer_id": peer,
    });
    if let Some(id) = attempt_id {
        event["receipt_audit_attempt_id"] = json!(id);
    }
    if let Some(status) = verdict {
        event["receipt_audit"] = json!(status);
    }
    event
}

async fn run_audited_turn(
    f: &Fixture,
    exchange: &str,
    attempt_id: &str,
    verdict: Option<&str>,
    settlement_first: bool,
) -> (String, bool) {
    let id = f.prepare().await;
    f.buyer
        .channel("seller", Message::Ready { id: id.clone() })
        .await
        .unwrap();
    let selected = audited_selected(exchange, "seller", 1, Some(attempt_id));
    assert_eq!(
        f.buyer
            .buyer_wait_for_event(
                "seller",
                "model",
                &selected,
                std::time::Duration::from_secs(1)
            )
            .await
            .unwrap()
            .decision,
        Decision::Abstain
    );
    assert_eq!(
        f.seller.gate(&gate(exchange, "buyer")).unwrap().decision,
        Decision::Allow
    );
    let unpaid_before = f
        .seller
        .service
        .ledger
        .metered_unpaid_finals("buyer")
        .unwrap();
    let (_, settlement) = f
        .seller
        .terminal(&terminal(
            exchange,
            json!({"prompt_tokens": 2000, "completion_tokens": 1000}),
        ))
        .await
        .unwrap()
        .unwrap();
    let finished = audited_finished(exchange, "seller", Some(attempt_id), verdict);

    let paid_msg = if settlement_first {
        // Seller settles before the host's audit verdict arrives: buyer must
        // park the bill without paying yet.
        let replies = f.buyer.channel("seller", settlement).await.unwrap();
        assert!(replies.is_empty(), "must not pay while audit is pending");
        assert_eq!(
            f.seller
                .service
                .ledger
                .metered_unpaid_finals("buyer")
                .unwrap(),
            unpaid_before + 1
        );
        f.buyer
            .terminal(&finished)
            .await
            .unwrap()
            .map(|(_, msg)| msg)
    } else {
        assert!(f.buyer.terminal(&finished).await.unwrap().is_none());
        f.buyer
            .channel("seller", settlement)
            .await
            .unwrap()
            .into_iter()
            .next()
    };

    let paid = if let Some(msg) = paid_msg {
        assert!(matches!(&msg, Message::Paid { id: paid_id } if paid_id == &id));
        f.seller.channel("buyer", msg).await.unwrap();
        true
    } else {
        false
    };
    (id, paid)
}

#[tokio::test]
async fn receipt_audit_verdicts_gate_final_payment_for_both_event_orderings() {
    let f = Fixture::new();
    let cases = [
        (Some("passed"), true),
        (Some("not_drawn"), true),
        (Some("not_audited"), false),
        (Some("unverified"), false),
        (Some("failed"), false),
        (None, false),
        (Some("future_unknown_status"), false),
    ];
    for settlement_first in [true, false] {
        for (idx, (verdict, expect_paid)) in cases.iter().enumerate() {
            let exchange = format!("ex-{settlement_first}-{idx}");
            let attempt_id = format!("aid-{settlement_first}-{idx}");
            let (id, paid) =
                run_audited_turn(&f, &exchange, &attempt_id, *verdict, settlement_first).await;
            assert_eq!(
                paid, *expect_paid,
                "verdict={verdict:?} settlement_first={settlement_first}"
            );
            let unpaid_finals = f
                .seller
                .service
                .ledger
                .metered_unpaid_finals("buyer")
                .unwrap();
            assert_eq!(unpaid_finals, u64::from(!*expect_paid));
            assert_eq!(
                f.buyer.service.ledger.metered_audit_gate(&id).unwrap(),
                Some(if *expect_paid {
                    mesh_llm_payments::ledger::AuditGate::Allowed
                } else {
                    mesh_llm_payments::ledger::AuditGate::Withheld
                })
            );
            // Withheld turns close locally and stop generating Recover traffic.
            assert!(f.buyer.reconcile_buyer_tick().await.unwrap().is_empty());
            if !*expect_paid {
                f.seller.service.ledger.unblock_peer("buyer").unwrap();
            }
        }
    }

    // Turns without `receipt_audit: "pending"` remain completely unchanged.
    let id = f.prepare().await;
    f.buyer
        .channel("seller", Message::Ready { id: id.clone() })
        .await
        .unwrap();
    let plain = json!({
        "phase": "backend_selected",
        "exchange_id": "ex-plain",
        "target_peer_id": "seller",
        "model": "model",
        "attempt": 1,
    });
    assert_eq!(
        f.buyer
            .buyer_wait_for_event("seller", "model", &plain, std::time::Duration::from_secs(1))
            .await
            .unwrap()
            .decision,
        Decision::Abstain
    );
    assert_eq!(
        f.buyer.service.ledger.metered_audit_gate(&id).unwrap(),
        None
    );
    assert_eq!(
        f.seller.gate(&gate("ex-plain", "buyer")).unwrap().decision,
        Decision::Allow
    );
    let (_, settlement) = f
        .seller
        .terminal(&terminal(
            "ex-plain",
            json!({"prompt_tokens": 2000, "completion_tokens": 1000}),
        ))
        .await
        .unwrap()
        .unwrap();
    let paid = f.buyer.channel("seller", settlement).await.unwrap();
    assert!(matches!(&paid[..], [Message::Paid { id: paid_id }] if paid_id == &id));
}

#[tokio::test]
async fn receipt_audit_mismatch_and_failover_withhold_unmatched_attempts() {
    let f = Fixture::new();
    // 1. Wrong peer or wrong attempt_id on exchange_finished withholds payment.
    for (idx, (bad_peer, bad_attempt)) in [
        ("other-seller", Some("aid-1")),
        ("seller", Some("aid-wrong")),
        ("seller", None),
    ]
    .iter()
    .enumerate()
    {
        let ex = format!("ex-mm-{idx}");
        let id = f.prepare().await;
        f.buyer
            .channel("seller", Message::Ready { id: id.clone() })
            .await
            .unwrap();
        let selected = audited_selected(&ex, "seller", 1, Some("aid-1"));
        f.buyer
            .buyer_wait_for_event(
                "seller",
                "model",
                &selected,
                std::time::Duration::from_secs(1),
            )
            .await
            .unwrap();
        f.seller.gate(&gate(&ex, "buyer")).unwrap();
        let (_, settlement) = f
            .seller
            .terminal(&terminal(
                &ex,
                json!({"prompt_tokens": 2000, "completion_tokens": 1000}),
            ))
            .await
            .unwrap()
            .unwrap();
        assert!(
            f.buyer
                .channel("seller", settlement)
                .await
                .unwrap()
                .is_empty()
        );
        let finished = audited_finished(&ex, bad_peer, *bad_attempt, Some("passed"));
        assert!(f.buyer.terminal(&finished).await.unwrap().is_none());
        assert_eq!(
            f.buyer.service.ledger.metered_audit_gate(&id).unwrap(),
            Some(mesh_llm_payments::ledger::AuditGate::Withheld)
        );
        assert_eq!(
            f.seller
                .service
                .ledger
                .metered_unpaid_finals("buyer")
                .unwrap(),
            1
        );
        f.seller.service.ledger.unblock_peer("buyer").unwrap();
    }

    // 2. Omitting receipt_audit_attempt_id when receipt_audit == "pending" fails closed.
    let id = f.prepare().await;
    f.buyer
        .channel("seller", Message::Ready { id: id.clone() })
        .await
        .unwrap();
    let missing_id_sel = audited_selected("ex-no-aid", "seller", 1, None);
    f.buyer
        .buyer_wait_for_event(
            "seller",
            "model",
            &missing_id_sel,
            std::time::Duration::from_secs(1),
        )
        .await
        .unwrap();
    f.seller.gate(&gate("ex-no-aid", "buyer")).unwrap();
    let (_, settlement) = f
        .seller
        .terminal(&terminal(
            "ex-no-aid",
            json!({"prompt_tokens": 2000, "completion_tokens": 1000}),
        ))
        .await
        .unwrap()
        .unwrap();
    assert!(
        f.buyer
            .channel("seller", settlement)
            .await
            .unwrap()
            .is_empty()
    );
    let finished = audited_finished("ex-no-aid", "seller", None, Some("passed"));
    assert!(f.buyer.terminal(&finished).await.unwrap().is_none());
    assert_eq!(
        f.buyer.service.ledger.metered_audit_gate(&id).unwrap(),
        Some(mesh_llm_payments::ledger::AuditGate::Withheld)
    );
    f.seller.service.ledger.unblock_peer("buyer").unwrap();

    // 3. Failover sharing one exchange_id: attempt 1 ("aid-1") is withheld while
    //    attempt 2 ("aid-2") matching exchange_finished is paid.
    let id1 = f.prepare().await;
    f.buyer
        .channel("seller", Message::Ready { id: id1.clone() })
        .await
        .unwrap();
    let sel1 = audited_selected("ex-failover", "seller", 1, Some("aid-1"));
    f.buyer
        .buyer_wait_for_event("seller", "model", &sel1, std::time::Duration::from_secs(1))
        .await
        .unwrap();
    f.seller.gate(&gate("seller-leg-1", "buyer")).unwrap();
    let (_, settle1) = f
        .seller
        .terminal(&terminal(
            "seller-leg-1",
            json!({"prompt_tokens": 2000, "completion_tokens": 1000}),
        ))
        .await
        .unwrap()
        .unwrap();
    assert!(f.buyer.channel("seller", settle1).await.unwrap().is_empty());

    let id2 = f.prepare().await;
    f.buyer
        .channel("seller", Message::Ready { id: id2.clone() })
        .await
        .unwrap();
    let sel2 = audited_selected("ex-failover", "seller", 2, Some("aid-2"));
    f.buyer
        .buyer_wait_for_event("seller", "model", &sel2, std::time::Duration::from_secs(1))
        .await
        .unwrap();
    f.seller.gate(&gate("seller-leg-2", "buyer")).unwrap();
    let (_, settle2) = f
        .seller
        .terminal(&terminal(
            "seller-leg-2",
            json!({"prompt_tokens": 2000, "completion_tokens": 1000}),
        ))
        .await
        .unwrap()
        .unwrap();
    assert!(f.buyer.channel("seller", settle2).await.unwrap().is_empty());

    let finished = audited_finished("ex-failover", "seller", Some("aid-2"), Some("passed"));
    let (peer, paid) = f.buyer.terminal(&finished).await.unwrap().unwrap();
    assert_eq!(peer, "seller");
    assert!(matches!(&paid, Message::Paid { id } if id == &id2));
    assert_eq!(
        f.buyer.service.ledger.metered_audit_gate(&id1).unwrap(),
        Some(mesh_llm_payments::ledger::AuditGate::Withheld)
    );
    assert_eq!(
        f.buyer.service.ledger.metered_audit_gate(&id2).unwrap(),
        Some(mesh_llm_payments::ledger::AuditGate::Allowed)
    );
}

#[tokio::test(start_paused = true)]
async fn receipt_audit_withholds_after_expiry_or_restart_and_clears_on_reclaim() {
    // 1. Verdict arriving after audit_gate_ttl expiry is withheld even if "passed".
    let f = Fixture::new();
    let id = f.prepare().await;
    f.buyer
        .channel("seller", Message::Ready { id: id.clone() })
        .await
        .unwrap();
    let sel = audited_selected("ex-exp", "seller", 1, Some("aid-exp"));
    f.buyer
        .buyer_wait_for_event("seller", "model", &sel, std::time::Duration::from_secs(1))
        .await
        .unwrap();
    f.seller.gate(&gate("ex-exp", "buyer")).unwrap();
    let (_, settlement) = f
        .seller
        .terminal(&terminal(
            "ex-exp",
            json!({"prompt_tokens": 2000, "completion_tokens": 1000}),
        ))
        .await
        .unwrap()
        .unwrap();
    assert!(
        f.buyer
            .channel("seller", settlement)
            .await
            .unwrap()
            .is_empty()
    );
    tokio::time::advance(super::AUDIT_GATE_TTL + std::time::Duration::from_secs(1)).await;
    let late = audited_finished("ex-exp", "seller", Some("aid-exp"), Some("passed"));
    assert!(f.buyer.terminal(&late).await.unwrap().is_none());
    assert_eq!(
        f.buyer.service.ledger.metered_audit_gate(&id).unwrap(),
        Some(mesh_llm_payments::ledger::AuditGate::Withheld)
    );

    // 2. Restart while audit is pending fails closed when seller sends Settlement.
    let f2 = Fixture::new();
    let id_restart = f2.prepare().await;
    f2.buyer
        .channel(
            "seller",
            Message::Ready {
                id: id_restart.clone(),
            },
        )
        .await
        .unwrap();
    let sel_restart = audited_selected("ex-restart", "seller", 1, Some("aid-restart"));
    f2.buyer
        .buyer_wait_for_event(
            "seller",
            "model",
            &sel_restart,
            std::time::Duration::from_secs(1),
        )
        .await
        .unwrap();
    f2.seller.gate(&gate("ex-restart", "buyer")).unwrap();
    let (_, settle_restart) = f2
        .seller
        .terminal(&terminal(
            "ex-restart",
            json!({"prompt_tokens": 2000, "completion_tokens": 1000}),
        ))
        .await
        .unwrap()
        .unwrap();
    // Simulate plugin restart: drop the old buyer Engine to release the SQLite
    // directory lock, then open a fresh Engine over the same state directory.
    let Fixture {
        buyer: old_buyer,
        network: net2,
        _buyer_dir: buyer_dir2,
        ..
    } = f2;
    drop(old_buyer);
    let restarted_service = Arc::new(
        PaymentService::with_provider(buyer_dir2.path(), Arc::new(Wallet(net2, false))).unwrap(),
    );
    let restarted_buyer = Engine::new(restarted_service, "706179", 0, buyer_dir2.path()).unwrap();
    assert!(
        restarted_buyer
            .channel("seller", settle_restart)
            .await
            .unwrap()
            .is_empty(),
        "restart with pending audit must fail closed and withhold final payment"
    );
    assert_eq!(
        restarted_buyer
            .service
            .ledger
            .metered_audit_gate(&id_restart)
            .unwrap(),
        Some(mesh_llm_payments::ledger::AuditGate::Withheld)
    );

    // 3. Reclaiming an unsent audited ticket clears the pending audit gate so a
    //    subsequent non-audited request can use the ticket normally.
    let f3 = Fixture::new();
    let id_reclaim = f3.prepare().await;
    f3.buyer
        .channel(
            "seller",
            Message::Ready {
                id: id_reclaim.clone(),
            },
        )
        .await
        .unwrap();
    let sel_cutoff = audited_selected("ex-cutoff", "seller", 1, Some("aid-cutoff"));
    f3.buyer
        .buyer_wait_for_event(
            "seller",
            "model",
            &sel_cutoff,
            std::time::Duration::from_secs(1),
        )
        .await
        .unwrap();
    assert_eq!(
        f3.buyer
            .service
            .ledger
            .metered_audit_gate(&id_reclaim)
            .unwrap(),
        Some(mesh_llm_payments::ledger::AuditGate::Pending)
    );
    assert!(
        f3.buyer
            .terminal(&json!({
                "phase": "exchange_finished",
                "ingress_observation_point": "gateway_ingress",
                "exchange_id": "ex-cutoff",
                "required_admission_failure": true,
                "admission_denied": false,
                "status": 503,
                "attempt_history": [{"exchange_id": "ex-cutoff", "attempt": 1}],
            }))
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        f3.buyer
            .service
            .ledger
            .metered_audit_gate(&id_reclaim)
            .unwrap(),
        None,
        "reclaimed ticket must clear its pending audit gate"
    );
    // Reuse the reclaimed ticket on a plain non-audited request and settle normally.
    assert_eq!(
        f3.buyer
            .buyer_wait(
                "seller",
                "model",
                Some("ex-reused"),
                std::time::Duration::from_secs(1),
            )
            .await
            .unwrap()
            .decision,
        Decision::Abstain
    );
    f3.seller.gate(&gate("ex-reused", "buyer")).unwrap();
    let (_, settle_reused) = f3
        .seller
        .terminal(&terminal(
            "ex-reused",
            json!({"prompt_tokens": 2000, "completion_tokens": 1000}),
        ))
        .await
        .unwrap()
        .unwrap();
    let paid = f3.buyer.channel("seller", settle_reused).await.unwrap();
    assert!(matches!(&paid[..], [Message::Paid { id }] if id == &id_reclaim));
}

#[tokio::test]
async fn seller_blocks_buyer_after_three_audit_withheld_final_invoices() {
    let f = Fixture::new();
    for (idx, verdict) in ["failed", "not_audited", "unverified"].iter().enumerate() {
        let exchange = format!("ex-strike-{idx}");
        let attempt_id = format!("aid-strike-{idx}");
        let (_, paid) = run_audited_turn(&f, &exchange, &attempt_id, Some(verdict), true).await;
        assert!(!paid);
    }
    assert_eq!(
        f.seller
            .service
            .ledger
            .metered_unpaid_finals("buyer")
            .unwrap(),
        mesh_llm_payments::ledger::metered::STRIKE_LIMIT
    );
    // Seller refuses the 4th quote once 3 audit-withheld finals accumulate.
    let fourth = f.seller.channel("buyer", Message::Quote).await.unwrap();
    assert!(
        !fourth.is_empty()
            && fourth.iter().all(|reply| matches!(
                reply,
                Message::Refused {
                    reason: Refusal::DebtBlocked,
                    ..
                }
            )),
        "seller must block admission after STRIKE_LIMIT audit-withheld finals: {fourth:?}"
    );
    assert_eq!(
        f.seller.gate(&gate("ex-fourth", "buyer")).unwrap().status,
        Some(402)
    );
}

fn phases(events: &mut tokio::sync::mpsc::Receiver<crate::lifecycle::Event>) -> Vec<&'static str> {
    std::iter::from_fn(|| events.try_recv().ok())
        .map(|event| event.phase)
        .collect()
}

#[tokio::test]
async fn an_uncertain_deposit_is_reported_once_its_exchange_exists() {
    let f = Fixture::new();
    let mut events = f.buyer.lifecycle.capture();
    f.network.lose_next_pay.store(true, Ordering::SeqCst);
    let admission = f
        .seller
        .channel("buyer", Message::Quote)
        .await
        .unwrap()
        .remove(0);
    let Message::Admission { terms, invoice } = &admission else {
        panic!("expected an admission");
    };
    let (terms, invoice) = (terms.clone(), invoice.clone());
    assert!(f.buyer.channel("seller", admission).await.is_err());
    assert!(phases(&mut events).is_empty(), "no exchange yet");
    // The seller's wallet received it after all, and the buyer dispatches.
    let invoice = invoice.unwrap();
    let payment = Wallet(f.network.clone(), false)
        .pay(&invoice, invoice.amount_msat.unwrap(), 100_000)
        .await
        .unwrap();
    assert_eq!(payment.status, PaymentStatus::Succeeded);
    f.buyer
        .channel("seller", Message::Ready { id: terms.id })
        .await
        .unwrap();
    f.buyer
        .buyer_wait(
            "seller",
            "model",
            Some("exchange"),
            std::time::Duration::from_secs(1),
        )
        .await
        .unwrap();
    assert_eq!(
        phases(&mut events),
        [
            "terms_accepted",
            "input_invoice_issued",
            "input_settlement_unresolved"
        ]
    );
}

/// A final whose pay call ends with no answer is reported with its invoice;
/// the exchange stays open, so a retried settlement that then pays is observed
/// once, without the invoice published again.
#[tokio::test]
async fn an_unresolved_final_is_reported_and_a_later_payment_is_observed() {
    let f = Fixture::new();
    let mut events = f.buyer.lifecycle.capture();
    let id = f.prepare().await;
    f.buyer
        .channel("seller", Message::Ready { id: id.clone() })
        .await
        .unwrap();
    f.buyer
        .buyer_wait(
            "seller",
            "model",
            Some("exchange"),
            std::time::Duration::from_secs(1),
        )
        .await
        .unwrap();
    assert_eq!(
        f.seller.gate(&gate("served", "buyer")).unwrap().decision,
        Decision::Allow
    );
    let (_, settlement) = f
        .seller
        .terminal(&terminal(
            "served",
            json!({"prompt_tokens":2000,"completion_tokens":1000}),
        ))
        .await
        .unwrap()
        .unwrap();
    phases(&mut events);
    let Message::Settlement { id: bill_id, bill } = &settlement else {
        panic!("expected a settlement");
    };
    let again = Message::Settlement {
        id: bill_id.clone(),
        bill: serde_json::from_value(serde_json::to_value(bill).unwrap()).unwrap(),
    };
    f.network.lose_next_pay.store(true, Ordering::SeqCst);
    assert!(f.buyer.channel("seller", settlement).await.is_err());
    let unresolved: Vec<_> = std::iter::from_fn(|| events.try_recv().ok()).collect();
    assert_eq!(
        unresolved.iter().map(|e| e.phase).collect::<Vec<_>>(),
        ["output_invoice_issued", "output_settlement_unresolved"]
    );
    assert_eq!(
        unresolved[1].outcome,
        Some(crate::lifecycle::Outcome::Uncertain)
    );
    // The wallet's record of the payment turns up; the retry observes it
    // once, with no second invoice.
    let final_invoice = unresolved[0].payment_hash.clone().unwrap();
    let pending = f
        .buyer
        .service
        .ledger
        .request_charge_state(&id, 1, &final_invoice);
    assert_eq!(pending.unwrap().as_deref(), Some("pending"));
    let bill_invoice = match &again {
        Message::Settlement { bill, .. } => bill.invoice.clone().unwrap(),
        _ => unreachable!(),
    };
    Wallet(f.network.clone(), false)
        .pay(&bill_invoice, bill_invoice.amount_msat.unwrap(), 100_000)
        .await
        .unwrap();
    f.buyer.channel("seller", again).await.unwrap();
    assert_eq!(
        phases(&mut events),
        [
            "output_settlement_observed",
            "final_accounted",
            "billed_usage"
        ]
    );
}

/// A pay call cancelled while its payment is submitted (a timed-out tick) is
/// reported `abandoned`, for the deposit once its exchange exists and for the
/// final at once; a payment that was never submitted reports nothing.
#[tokio::test]
async fn a_cancelled_pay_call_is_reported_abandoned() {
    // Deposit.
    let f = Fixture::new();
    let mut events = f.buyer.lifecycle.capture();
    let admission = f
        .seller
        .channel("buyer", Message::Quote)
        .await
        .unwrap()
        .remove(0);
    let Message::Admission { terms, .. } = &admission else {
        panic!("expected an admission");
    };
    let terms = terms.clone();
    let (_hold, release) = tokio::sync::oneshot::channel::<()>();
    *f.network.hold_next_pay.lock().unwrap() = Some(release);
    let cancelled = tokio::time::timeout(
        std::time::Duration::from_millis(100),
        f.buyer.channel("seller", admission),
    )
    .await;
    assert!(cancelled.is_err(), "the pay call was cancelled");
    f.buyer
        .lifecycle
        .payer_dispatched(&terms.id, "exchange", Some("seller"), None);
    let published: Vec<_> = std::iter::from_fn(|| events.try_recv().ok()).collect();
    assert_eq!(
        published.iter().map(|e| e.phase).collect::<Vec<_>>(),
        [
            "terms_accepted",
            "input_invoice_issued",
            "input_settlement_unresolved"
        ]
    );
    assert_eq!(
        published[2].outcome,
        Some(crate::lifecycle::Outcome::Abandoned)
    );

    // Final.
    let f = Fixture::new();
    let mut events = f.buyer.lifecycle.capture();
    let id = f.prepare().await;
    f.buyer
        .channel("seller", Message::Ready { id: id.clone() })
        .await
        .unwrap();
    f.buyer
        .buyer_wait(
            "seller",
            "model",
            Some("exchange"),
            std::time::Duration::from_secs(1),
        )
        .await
        .unwrap();
    assert_eq!(
        f.seller.gate(&gate("served", "buyer")).unwrap().decision,
        Decision::Allow
    );
    let (_, settlement) = f
        .seller
        .terminal(&terminal(
            "served",
            json!({"prompt_tokens":2000,"completion_tokens":1000}),
        ))
        .await
        .unwrap()
        .unwrap();
    phases(&mut events);
    let (_hold, release) = tokio::sync::oneshot::channel::<()>();
    *f.network.hold_next_pay.lock().unwrap() = Some(release);
    let cancelled = tokio::time::timeout(
        std::time::Duration::from_millis(100),
        f.buyer.channel("seller", settlement),
    )
    .await;
    assert!(cancelled.is_err(), "the pay call was cancelled");
    let published: Vec<_> = std::iter::from_fn(|| events.try_recv().ok()).collect();
    assert_eq!(
        published.iter().map(|e| e.phase).collect::<Vec<_>>(),
        ["output_invoice_issued", "output_settlement_unresolved"]
    );
    assert_eq!(
        published[1].outcome,
        Some(crate::lifecycle::Outcome::Abandoned)
    );
}

/// The state read is the request's own charge: another request's charge for
/// the same hash, or an invoice the ledger did not pin, reports nothing.
#[tokio::test]
async fn an_unresolved_report_reads_only_the_requests_own_charge() {
    let f = Fixture::new();
    let mut events = f.buyer.lifecycle.capture();
    f.network.lose_next_pay.store(true, Ordering::SeqCst);
    let admission = f
        .seller
        .channel("buyer", Message::Quote)
        .await
        .unwrap()
        .remove(0);
    let Message::Admission { terms, invoice } = &admission else {
        panic!("expected an admission");
    };
    let (terms, invoice) = (terms.clone(), invoice.clone());
    let invoice = invoice.unwrap();
    assert!(f.buyer.channel("seller", admission).await.is_err());
    let ledger = &f.buyer.service.ledger;
    assert_eq!(
        ledger
            .request_charge_state(&terms.id, 0, &invoice.payment_hash)
            .unwrap()
            .as_deref(),
        Some("pending")
    );
    for (request, segment) in [("other", 0), (terms.id.as_str(), 1)] {
        assert_eq!(
            ledger
                .request_charge_state(request, segment, &invoice.payment_hash)
                .unwrap(),
            None
        );
    }
    // No settlement is pinned for this request, so no final is reported.
    f.buyer
        .lifecycle
        .payer_dispatched(&terms.id, "exchange", Some("seller"), None);
    phases(&mut events);
    f.buyer
        .report_final_unresolved(&terms.id, Some(&invoice), false);
    assert!(phases(&mut events).is_empty());
}

/// The buyer hook's channel, wired straight to the fixture's seller: every
/// message and reply is delivered, with the correlation ID the runtime gives
/// it, before `send_quote` returns.
struct Loopback<'a> {
    fixture: &'a Fixture,
    fail: bool,
}
impl crate::runtime::QuoteChannel for Loopback<'_> {
    async fn send_quote(&mut self, _: &str, message: &Message, quote: &str) -> Result<()> {
        ensure!(!self.fail, "fixture channel is down");
        let message: Message = serde_json::from_value(serde_json::to_value(message)?)?;
        let mut to_seller = vec![message];
        while !to_seller.is_empty() {
            let mut back = vec![];
            for message in to_seller {
                for reply in self
                    .fixture
                    .seller
                    .channel_correlated("buyer", message_copy(&message), quote)
                    .await?
                {
                    back.extend(
                        self.fixture
                            .buyer
                            .channel_correlated("seller", reply, quote)
                            .await?,
                    );
                }
            }
            to_seller = back;
        }
        Ok(())
    }
}
fn message_copy(message: &Message) -> Message {
    serde_json::from_value(serde_json::to_value(message).unwrap()).unwrap()
}

/// The host's `backend_selected` for `seller`, attempt 2.
fn selected_attempt(model: &str) -> Value {
    json!({"phase":"backend_selected","observation_point":"backend_dispatch","model":model,"target_peer_id":"seller","exchange_id":"exchange","attempt":2})
}

/// Run the buyer's hook through its real handshake path for a seller that has
/// refused `replies`' worth of quotes, and return its decision and events.
async fn hook_after(
    f: &Fixture,
    seller_replies: impl FnOnce() -> Vec<(Message, String)>,
) -> (OpenAiExchangeDecision, Vec<crate::lifecycle::Event>) {
    let mut events = f.buyer.lifecycle.capture();
    for (reply, quote) in seller_replies() {
        f.buyer
            .channel_correlated("seller", reply, &quote)
            .await
            .unwrap();
    }
    let mut channel = Loopback {
        fixture: f,
        fail: false,
    };
    let decision = crate::runtime::buyer_dispatch(
        &f.buyer,
        "seller",
        &selected_attempt("model"),
        &mut channel,
    )
    .await
    .unwrap();
    (
        decision,
        std::iter::from_fn(|| events.try_recv().ok()).collect(),
    )
}

fn assert_refused(
    (decision, events): (OpenAiExchangeDecision, Vec<crate::lifecycle::Event>),
    reason: Refusal,
) {
    assert_eq!(decision.status, Some(402), "{decision:?} {events:?}");
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].phase, "refused");
    assert_eq!(events[0].reason, Some(reason));
    assert_eq!(events[0].exchange_id, "exchange");
    assert_eq!(events[0].attempt, Some(2));
    assert_eq!(events[0].target_peer_id.as_deref(), Some("seller"));
}

/// A seller at the strike limit refuses the buyer's own quote through the
/// real hook handshake: the request gets its 402 at once, with the reason and
/// no payment, even though the buyer held a ticket it could have claimed.
#[tokio::test]
async fn a_debt_block_reaches_the_buyer_with_its_reason_and_pays_nothing() {
    let f = Fixture::new();
    seed_warm_standing(&f).await;
    let _withheld = issue_unpaid_finals(&f).await;
    let sends = f.network.sends.load(Ordering::SeqCst);
    let mut events = f.buyer.lifecycle.capture();
    // The buyer's quote for this request, answered as the seller's debt block.
    let replies = f.seller.channel("buyer", Message::Quote).await.unwrap();
    for reply in replies {
        f.buyer
            .channel_correlated("seller", reply, "quote")
            .await
            .unwrap();
    }
    let started = tokio::time::Instant::now();
    let decision = f
        .buyer
        .buyer_wait_for_quote(
            "seller",
            "model",
            &selected_attempt("model"),
            Some("quote"),
            std::time::Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert!(
        started.elapsed() < std::time::Duration::from_secs(1),
        "no wait"
    );
    assert_refused(
        (
            decision,
            std::iter::from_fn(|| events.try_recv().ok()).collect(),
        ),
        Refusal::DebtBlocked,
    );
    assert_eq!(f.network.sends.load(Ordering::SeqCst), sends);
}

/// The seller's refusal of this request's quote comes before any ticket is
/// claimed: a ready ticket stays ready, no dispatch is recorded, and nothing
/// is paid or published but the refusal.
#[tokio::test]
async fn a_known_refusal_is_answered_before_a_ready_ticket_is_claimed() {
    let f = Fixture::new();
    let id = f.prepare().await;
    f.buyer
        .channel("seller", Message::Ready { id: id.clone() })
        .await
        .unwrap();
    let mut events = f.buyer.lifecycle.capture();
    let sends = f.network.sends.load(Ordering::SeqCst);
    f.buyer
        .channel_correlated(
            "seller",
            Message::Refused {
                model: Some("model".into()),
                reason: Refusal::DebtBlocked,
            },
            "quote",
        )
        .await
        .unwrap();
    let decision = f
        .buyer
        .buyer_wait_for_quote(
            "seller",
            "model",
            &json!({"exchange_id":"exchange","attempt":2}),
            Some("quote"),
            std::time::Duration::from_millis(100),
        )
        .await
        .unwrap();
    assert_eq!(decision.status, Some(402));
    assert_eq!(phases(&mut events), ["refused"]);
    assert!(!f.buyer.service.ledger.is_metered_dispatched(&id).unwrap());
    assert_eq!(f.buyer.ready_ticket_count("seller", "model"), 1);
    assert_eq!(f.network.sends.load(Ordering::SeqCst), sends);
}

#[tokio::test]
async fn an_admission_error_and_an_unknown_protocol_have_their_own_reasons() {
    let f = Fixture::new();
    f.network.refuse_invoices.store(true, Ordering::SeqCst);
    assert_refused(hook_after(&f, Vec::new).await, Refusal::AdmissionRefused);

    let f = Fixture::new();
    let replies = f
        .seller
        .channel_correlated(
            "buyer",
            Message::Hello {
                version: 2,
                models: vec!["model".into()],
            },
            "quote",
        )
        .await
        .unwrap();
    assert!(matches!(
        &replies[..],
        [Message::Refused {
            model: None,
            reason: Refusal::ProtocolVersion
        }]
    ));
    // Delivered as the seller's reply to a request that quoted `quote`.
    let mut events = f.buyer.lifecycle.capture();
    for reply in replies {
        f.buyer
            .channel_correlated("seller", reply, "quote")
            .await
            .unwrap();
    }
    let decision = f
        .buyer
        .buyer_wait_for_quote(
            "seller",
            "model",
            &selected_attempt("model"),
            Some("quote"),
            std::time::Duration::from_millis(100),
        )
        .await
        .unwrap();
    assert_refused(
        (
            decision,
            std::iter::from_fn(|| events.try_recv().ok()).collect(),
        ),
        Refusal::ProtocolVersion,
    );
    // The quote that follows that Hello issues nothing either; another
    // request's quote, or one with no Hello before it, is not tied to it.
    let replies = f
        .seller
        .channel_correlated("buyer", Message::Quote, "quote")
        .await
        .unwrap();
    assert!(matches!(&replies[..], [Message::Refused { .. }]));
    // An id too long to echo ties nothing.
    let long = "q".repeat(MAX_ADMISSION_ID_BYTES + 1);
    f.seller
        .channel_correlated(
            "buyer",
            Message::Hello {
                version: 2,
                models: vec!["model".into()],
            },
            &long,
        )
        .await
        .unwrap();
    let replies = f
        .seller
        .channel_correlated("buyer", Message::Quote, &long)
        .await
        .unwrap();
    assert!(matches!(&replies[..], [Message::Admission { .. }]));
    let replies = f
        .seller
        .channel_correlated("buyer", Message::Quote, "next")
        .await
        .unwrap();
    assert!(matches!(&replies[..], [Message::Admission { .. }]));
}

/// Only the quote a refusal answers takes it: another request's quote, a
/// refusal with no correlation, and a request that never asked all publish
/// nothing and keep the wait they had.
#[tokio::test]
async fn a_refusal_of_another_quote_publishes_no_refusal() {
    let f = Fixture::new();
    let mut events = f.buyer.lifecycle.capture();
    for quote in ["", "earlier"] {
        f.buyer
            .channel_correlated(
                "seller",
                Message::Refused {
                    model: None,
                    reason: Refusal::DebtBlocked,
                },
                quote,
            )
            .await
            .unwrap();
    }
    let decision = f
        .buyer
        .buyer_wait_for_quote(
            "seller",
            "model",
            &json!({"exchange_id":"exchange"}),
            Some("quote"),
            std::time::Duration::from_millis(100),
        )
        .await
        .unwrap();
    assert_eq!(decision.status, Some(402));
    assert!(phases(&mut events).is_empty());
    // A request that asked for no quote takes no refusal either.
    f.buyer
        .channel_correlated(
            "seller",
            Message::Refused {
                model: Some("model".into()),
                reason: Refusal::DebtBlocked,
            },
            "quote",
        )
        .await
        .unwrap();
    f.buyer
        .buyer_wait_for_event(
            "seller",
            "model",
            &json!({"exchange_id":"exchange"}),
            std::time::Duration::from_millis(100),
        )
        .await
        .unwrap();
    assert!(phases(&mut events).is_empty());
}

/// A refusal is answered for its own seller and model, once.
#[tokio::test]
async fn a_refusal_names_its_seller_and_model_and_publishes_once() {
    let f = Fixture::new();
    let mut events = f.buyer.lifecycle.capture();
    f.buyer
        .channel_correlated(
            "seller",
            Message::Refused {
                model: Some("model".into()),
                reason: Refusal::DebtBlocked,
            },
            "quote",
        )
        .await
        .unwrap();
    let event = json!({"exchange_id":"exchange","attempt":2});
    let wait = |peer: &'static str, model: &'static str| {
        f.buyer.buyer_wait_for_quote(
            peer,
            model,
            &event,
            Some("quote"),
            std::time::Duration::from_millis(100),
        )
    };
    // Another seller or another model is not refused.
    for (peer, model) in [("other", "model"), ("seller", "elsewhere")] {
        let _ = wait(peer, model).await;
        assert!(phases(&mut events).is_empty(), "{peer} {model}");
    }
    assert_eq!(wait("seller", "model").await.unwrap().status, Some(402));
    assert_eq!(phases(&mut events), ["refused"]);
    // A repeated refusal message adds no second event until a request waits.
    f.buyer
        .channel_correlated(
            "seller",
            Message::Refused {
                model: Some("model".into()),
                reason: Refusal::DebtBlocked,
            },
            "quote",
        )
        .await
        .unwrap();
    assert!(phases(&mut events).is_empty());
}

/// A refused candidate is never served: the host's retry reaches the next one,
/// which is quoted and dispatched as usual. A channel failure is an error, not
/// a refusal.
#[tokio::test]
async fn a_refused_candidate_does_not_stop_the_next_one_and_a_send_failure_is_no_refusal() {
    let f = Fixture::new();
    let mut events = f.buyer.lifecycle.capture();
    let mut down = Loopback {
        fixture: &f,
        fail: true,
    };
    assert!(
        crate::runtime::buyer_dispatch(&f.buyer, "seller", &selected_attempt("model"), &mut down)
            .await
            .is_err()
    );
    assert!(
        phases(&mut events).is_empty(),
        "a send failure is no refusal"
    );

    // A first candidate refuses; the host's retry (the next attempt) reaches a
    // working one on the same fixture: it quotes and dispatches.
    f.network.refuse_invoices.store(true, Ordering::SeqCst);
    let mut up = Loopback {
        fixture: &f,
        fail: false,
    };
    let refused =
        crate::runtime::buyer_dispatch(&f.buyer, "seller", &selected_attempt("model"), &mut up)
            .await
            .unwrap();
    assert_eq!(refused.status, Some(402));
    let refusals: Vec<_> = std::iter::from_fn(|| events.try_recv().ok()).collect();
    assert_eq!(refusals.len(), 1);
    assert_eq!(refusals[0].phase, "refused");
    assert_eq!(refusals[0].attempt, Some(2));
    f.network.refuse_invoices.store(false, Ordering::SeqCst);
    let mut next = selected_attempt("model");
    next["attempt"] = json!(3);
    f.seller
        .service
        .ledger
        .set_pricing("model", Some(&price()))
        .unwrap();
    let mut up = Loopback {
        fixture: &f,
        fail: false,
    };
    let decision = crate::runtime::buyer_dispatch(&f.buyer, "seller", &next, &mut up)
        .await
        .unwrap();
    assert_eq!(decision.decision, Decision::Abstain);
    assert_eq!(f.network.sends.load(Ordering::SeqCst), 1);
    let dispatched: Vec<_> = std::iter::from_fn(|| events.try_recv().ok()).collect();
    assert_eq!(dispatched[0].phase, "terms_accepted");
    assert_eq!(dispatched[0].attempt, Some(3));
}
