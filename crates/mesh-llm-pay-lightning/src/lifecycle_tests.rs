//! Parity with the event contract mesh-llm's host emitted
//! (`network/payments/lifecycle.rs` before payments moved to this plugin) and
//! with the independent checker in Mesh-LLM/capsules-plugin.
use super::*;
use serde_json::json;

fn terms() -> AdmissionTerms {
    AdmissionTerms {
        id: "private-recovery".into(),
        model: "model".into(),
        pricing: mesh_llm_payments_types::pricing::Pricing {
            input_msat_per_million: 1000,
            output_msat_per_million: 2000,
            cache_discount_percent: 0,
        },
        deposit_msat: 3,
        min_payment_msat: mesh_llm_payments_types::metering::PAYMENT_FLOOR_MSAT,
    }
}

fn usage() -> MeteredUsage {
    MeteredUsage {
        prompt_tokens: 12,
        completion_tokens: 5,
        cached_tokens: 0,
    }
}

fn invoice(amount_msat: u64) -> Invoice {
    Invoice {
        bolt11: "lnbc-private".into(),
        payment_hash: "public-hash".into(),
        payee: "payee".into(),
        amount_msat: Some(amount_msat),
        expires_at_ms: 1000,
    }
}

fn payment(status: PaymentStatus) -> Transaction {
    Transaction {
        id: "wallet-private".into(),
        payment_hash: Some("public-hash".into()),
        inbound: false,
        amount_msat: 1000,
        fee_msat: 3,
        status,
        claiming: false,
        status_msg: None,
        created_at_ms: 0,
        settled_at_ms: Some(1),
        preimage: None,
    }
}

/// A preimage and the payment hash it proves.
const PREIMAGE: &str = "0101010101010101010101010101010101010101010101010101010101010101";

fn preimage_hash() -> String {
    hex::encode(Sha256::digest([1u8; 32]))
}

#[test]
fn a_settlement_carries_only_a_preimage_that_proves_its_payment() {
    let exchange = Exchange::new(Role::Payer, "exchange-proof", &terms()).unwrap();
    let mut paid = payment(PaymentStatus::Succeeded);
    paid.payment_hash = Some(preimage_hash());
    paid.preimage = Some(PREIMAGE.to_ascii_uppercase());
    let event = exchange.settled(0, &paid).unwrap();
    assert_eq!(event.preimage.as_deref(), Some(PREIMAGE), "lowercased");
    let json = serde_json::to_value(&event).unwrap();
    assert_eq!(json["preimage"], PREIMAGE);
    let mut blank = json.clone();
    blank["event_ref"] = json!("");
    assert_eq!(
        digest(&blank).unwrap(),
        event.event_ref,
        "event_ref covers it"
    );
    assert!(!format!("{event:?}").contains(PREIMAGE), "Debug redacts it");

    for wrong in ["02".repeat(32), "01".repeat(31), "not hex".into()] {
        paid.preimage = Some(wrong);
        let event = exchange.settled(0, &paid).unwrap();
        assert_eq!(event.preimage, None);
        assert!(!serde_json::to_string(&event).unwrap().contains("preimage"));
    }
    paid.preimage = Some(PREIMAGE.into());
    paid.payment_hash = None;
    assert_eq!(exchange.settled(0, &paid).unwrap().preimage, None);
    paid.payment_hash = Some(preimage_hash());
    paid.status = PaymentStatus::Failed;
    assert!(exchange.settled(0, &paid).is_none());

    let provider = Exchange::new(Role::Provider, "provider-proof", &terms()).unwrap();
    let mut proven = invoice(1000);
    proven.payment_hash = preimage_hash();
    let settled = SettledReceived {
        preimage: Some(PREIMAGE.into()),
        ..SettledReceived::default()
    };
    let event = provider.received(0, &proven, &settled).unwrap();
    assert_eq!(event.preimage.as_deref(), Some(PREIMAGE));
    // The invoice's hash is what it must prove, not the settlement's.
    let event = provider.received(0, &invoice(1000), &settled).unwrap();
    assert_eq!(event.preimage, None);
}

/// capsules-plugin's `event_ref_matches_an_independent_digest` vector: an
/// event body digested outside both codebases.
#[test]
fn digest_matches_the_independent_capsules_vector() {
    let body: Value = serde_json::from_str(r#"{"exchange_id":"exchange-one","event_ref":"f7c6847a6fbfcb6bc6ccc26bdb748b333e22946c70a4aa5684a60ba1c882b634","terms_digest":"7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d","phase":"terms_accepted","source":"payer_asserted","settlement":null,"segment":null,"payment_hash":null,"amount_msat":100}"#).unwrap();
    let mut blank = body.clone();
    blank["event_ref"] = json!("");
    assert_eq!(digest(&blank).unwrap(), body["event_ref"].as_str().unwrap());
}

#[test]
fn digest_refuses_what_the_host_refused() {
    assert!(digest(&json!({"amount_msat": MAX_SAFE_INTEGER})).is_some());
    assert!(digest(&json!({"amount_msat": MAX_SAFE_INTEGER + 1})).is_none());
    assert!(digest(&json!({"rate": 0.5})).is_none());
}

#[test]
fn terms_digest_excludes_the_private_recovery_id() {
    let mut request = terms();
    let exchange = Exchange::new(Role::Payer, "exchange-one", &request).unwrap();
    request.id = "different-secret".into();
    let again = Exchange::new(Role::Payer, "exchange-one", &request).unwrap();
    assert_eq!(exchange.terms_digest, again.terms_digest);
    request.deposit_msat = u64::MAX;
    assert!(Exchange::new(Role::Payer, "exchange-one", &request).is_none());
}

#[test]
fn event_contract_is_private_stable_and_self_checking() {
    let exchange = Exchange::new(Role::Payer, "exchange-one", &terms()).unwrap();
    let first = exchange.accepted(100).unwrap();
    assert_eq!(first.event_ref, exchange.accepted(100).unwrap().event_ref);
    assert_eq!(
        (first.phase, first.source, first.role),
        ("terms_accepted", "payer_asserted", Role::Payer)
    );
    let json = serde_json::to_value(&first).unwrap();
    let text = json.to_string();
    assert!(text.contains(r#""role":"payer""#));
    // Only a settlement event may carry a preimage (see
    // `a_settlement_carries_only_a_preimage_that_proves_its_payment`).
    for secret in ["private-recovery", "preimage", "bolt11", "lnbc", "prompt"] {
        assert!(!text.contains(secret), "{secret} leaked");
    }
    assert!(text.contains(r#""input_msat_per_million":1000"#));
    let mut blank = json.clone();
    blank["event_ref"] = json!("");
    assert_eq!(digest(&blank).unwrap(), first.event_ref);
}

#[test]
fn pending_and_failed_payments_never_emit_settlement() {
    let exchange = Exchange::new(Role::Payer, "exchange-two", &terms()).unwrap();
    assert!(
        exchange
            .settled(0, &payment(PaymentStatus::Pending))
            .is_none()
    );
    assert!(
        exchange
            .settled(0, &payment(PaymentStatus::Failed))
            .is_none()
    );
    let event = exchange
        .settled(0, &payment(PaymentStatus::Succeeded))
        .unwrap();
    assert_eq!(event.phase, "input_settlement_observed");
    assert_eq!(event.settlement, Some("terminal"));
    assert_eq!(event.payment_hash.as_deref(), Some("public-hash"));
    assert_eq!(
        (event.amount_msat, event.fee_msat, event.credited_msat),
        (1000, Some(3), None)
    );
}

#[test]
fn a_settlement_the_wallet_did_not_describe_has_exactly_the_original_members() {
    let exchange = Exchange::new(Role::Provider, "provider-plain", &terms()).unwrap();
    let event = exchange
        .received(1, &invoice(1000), &SettledReceived::default())
        .unwrap();
    let json = serde_json::to_value(&event).unwrap();
    let mut keys: Vec<&str> = json
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    let mut expected = vec![
        "exchange_id",
        "event_ref",
        "terms_digest",
        "role",
        "phase",
        "source",
        "settlement",
        "segment",
        "payment_hash",
        "amount_msat",
        "tokens",
    ];
    expected.sort_unstable();
    assert_eq!(keys, expected);
    let described = exchange
        .received(
            0,
            &invoice(1000),
            &SettledReceived {
                credited_msat: Some(995),
                fee_msat: Some(5),
                preimage: None,
            },
        )
        .unwrap();
    assert_eq!(
        described.amount_msat, 1000,
        "amount stays the invoice amount"
    );
    assert_eq!(
        (described.credited_msat, described.fee_msat),
        (Some(995), Some(5))
    );
}

#[test]
fn provider_asserts_delivered_watermark_and_issues_every_invoice() {
    let exchange = Exchange::new(Role::Provider, "provider-exchange", &terms()).unwrap();
    let delivered = exchange.delivered(42).unwrap();
    assert_eq!(
        (
            delivered.phase,
            delivered.tokens,
            delivered.amount_msat,
            delivered.settlement
        ),
        ("delivered", Some(42), 0, None)
    );
    let payer = Exchange::new(Role::Payer, "exchange", &terms()).unwrap();
    let issued = payer.invoice(1, &invoice(7)).unwrap();
    assert_eq!(
        (issued.phase, issued.source, issued.segment),
        ("output_invoice_issued", "provider_asserted", Some(1))
    );
}

#[tokio::test]
async fn nothing_is_emitted_before_dispatch_or_without_a_publisher() {
    let lifecycle = Lifecycle::default();
    lifecycle.payer_admitted(&terms(), 100, None);
    lifecycle.payer_dispatched("private-recovery", "exchange", Dispatch::default());
    let lifecycle = Lifecycle::default();
    let mut events = lifecycle.capture();
    lifecycle.payer_admitted(&terms(), 100, None);
    assert!(events.try_recv().is_err(), "no exchange yet");
    lifecycle.payer_dispatched("unknown", "exchange", Dispatch::default());
    assert!(events.try_recv().is_err());
    lifecycle.payer_dispatched("private-recovery", "exchange", Dispatch::default());
    assert_eq!(events.try_recv().unwrap().phase, "terms_accepted");
    lifecycle.payer_abandoned("private-recovery");
    lifecycle.payer_settled("private-recovery", None, None, 1, usage());
    assert!(events.try_recv().is_err(), "abandoned closes observation");
}
/// The accepted terms' rates ride on `terms_accepted` and on no other phase;
/// the event still digests over them. Only the payer emits `terms_accepted`
/// in production; the provider role is checked here at unit level.
#[test]
fn terms_accepted_carries_the_rates_and_no_other_phase_does() {
    for role in [Role::Payer, Role::Provider] {
        let exchange = Exchange::new(role, "priced", &terms()).unwrap();
        let accepted = serde_json::to_value(exchange.accepted(100).unwrap()).unwrap();
        assert_eq!(accepted["model"], "model");
        assert_eq!(accepted["input_msat_per_million"], 1000);
        assert_eq!(accepted["output_msat_per_million"], 2000);
        assert!(accepted.get("cache_discount_percent").is_none());
        let mut blank = accepted.clone();
        blank["event_ref"] = json!("");
        assert_eq!(digest(&blank).unwrap(), accepted["event_ref"]);

        for other in [
            exchange.invoice(0, &invoice(3)).unwrap(),
            exchange.final_amount(7).unwrap(),
            exchange.delivered(5).unwrap(),
        ] {
            let other = serde_json::to_value(other).unwrap();
            for key in [
                "model",
                "input_msat_per_million",
                "output_msat_per_million",
                "cache_discount_percent",
            ] {
                assert!(other.get(key).is_none(), "{key} on {}", other["phase"]);
            }
        }
    }
}

#[test]
fn a_cache_discount_is_stated_only_when_the_seller_gives_one() {
    let mut discounted = terms();
    discounted.pricing.cache_discount_percent = 25;
    let exchange = Exchange::new(Role::Payer, "discounted", &discounted).unwrap();
    let accepted = serde_json::to_value(exchange.accepted(100).unwrap()).unwrap();
    assert_eq!(accepted["cache_discount_percent"], 25);
}

/// A full queue drops the newest events and counts them. The drop log write
/// goes to stderr here (the error log path is a process-global, unset in
/// tests), so this checks the count, not the log text.
#[tokio::test]
async fn a_full_queue_drops_the_newest_events_and_counts_them() {
    let lifecycle = Lifecycle::default();
    let mut events = lifecycle.capture();
    for index in 0..70 {
        let id = format!("admission-{index}");
        let mut terms = terms();
        terms.id = id.clone();
        lifecycle.payer_admitted(&terms, 100, None);
        lifecycle.payer_dispatched(&id, &format!("exchange-{index}"), Dispatch::default());
    }
    let delivered = std::iter::from_fn(|| events.try_recv().ok()).count();
    assert_eq!(delivered, 64);
    // 70 payer exchanges emit one event each; 6 did not fit.
    assert_eq!(
        lifecycle.dropped.load(std::sync::atomic::Ordering::Relaxed),
        6
    );
}

#[test]
fn drops_are_reported_once_per_batch() {
    let dropped = std::sync::atomic::AtomicU64::new(3);
    let mut reported = 0;
    super::report_drops(&dropped, &mut reported);
    assert_eq!(reported, 3);
    super::report_drops(&dropped, &mut reported);
    assert_eq!(reported, 3, "nothing new, nothing written");
    dropped.store(5, std::sync::atomic::Ordering::Relaxed);
    super::report_drops(&dropped, &mut reported);
    assert_eq!(reported, 5);
}

#[test]
fn bounded_map_evicts_oldest_entry_instead_of_clearing_live_entries() {
    let mut map = super::BoundedMap::default();
    for index in 0..super::OPEN_LIMIT {
        map.insert(&format!("k{index}"), index);
    }
    map.insert("newest", super::OPEN_LIMIT);
    assert!(!map.contains_key("k0"), "oldest key must be evicted");
    assert!(map.contains_key("k1"), "live entries must survive eviction");
    assert_eq!(map.get("newest"), Some(&super::OPEN_LIMIT));
}

fn drain(events: &mut mpsc::Receiver<Event>) -> Vec<Event> {
    std::iter::from_fn(|| events.try_recv().ok()).collect()
}

fn deposit() -> Option<(Invoice, Option<Transaction>)> {
    Some((invoice(3), Some(payment(PaymentStatus::Succeeded))))
}

/// The seller may ready a paid deposit, and the buyer dispatch it, before the
/// buyer's wallet call returns and `payer_admitted` runs. The events wait for
/// the admission and are published then, in phase order, on the first
/// exchange (evidence-network/loop#567).
#[tokio::test]
async fn a_dispatch_before_the_admission_is_published_when_it_is_recorded() {
    let lifecycle = Lifecycle::default();
    let mut events = lifecycle.capture();
    lifecycle.payer_dispatched("private-recovery", "exchange", Dispatch::default());
    lifecycle.payer_dispatched("private-recovery", "another-exchange", Dispatch::default());
    assert!(
        drain(&mut events).is_empty(),
        "nothing before the admission"
    );
    lifecycle.payer_admitted(&terms(), 100, deposit());
    let early = drain(&mut events);
    assert_eq!(
        early.iter().map(|e| e.phase).collect::<Vec<_>>(),
        [
            "terms_accepted",
            "input_invoice_issued",
            "input_settlement_observed"
        ]
    );
    // A replayed admission or dispatch adds nothing once the exchange is bound.
    lifecycle.payer_admitted(&terms(), 100, deposit());
    lifecycle.payer_dispatched("private-recovery", "another-exchange", Dispatch::default());
    assert!(drain(&mut events).is_empty());
    lifecycle.payer_settled("private-recovery", Some(&invoice(7)), None, 9, usage());
    let settled = drain(&mut events);
    assert_eq!(
        settled.iter().map(|e| e.phase).collect::<Vec<_>>(),
        ["output_invoice_issued", "final_accounted", "billed_usage"]
    );
    assert!(
        early
            .iter()
            .chain(&settled)
            .all(|e| e.exchange_id == "exchange" && e.role == Role::Payer)
    );
}

/// A settlement that also arrives before the admission is held and published
/// after the deposit events, all six phases in order.
#[tokio::test]
async fn a_settlement_before_the_admission_follows_its_deposit_events() {
    let lifecycle = Lifecycle::default();
    let mut events = lifecycle.capture();
    lifecycle.payer_dispatched("private-recovery", "exchange", Dispatch::default());
    let final_payment = payment(PaymentStatus::Succeeded);
    lifecycle.payer_settled(
        "private-recovery",
        Some(&invoice(7)),
        Some(&final_payment),
        9,
        usage(),
    );
    assert!(drain(&mut events).is_empty());
    lifecycle.payer_admitted(&terms(), 100, deposit());
    let published = drain(&mut events);
    assert_eq!(
        published.iter().map(|e| e.phase).collect::<Vec<_>>(),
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
    assert!(published.iter().all(|e| e.exchange_id == "exchange"));
    // Settled: a replayed settlement, dispatch or admission publishes nothing.
    lifecycle.payer_settled("private-recovery", Some(&invoice(7)), None, 9, usage());
    lifecycle.payer_dispatched("private-recovery", "another-exchange", Dispatch::default());
    lifecycle.payer_admitted(&terms(), 100, deposit());
    assert!(drain(&mut events).is_empty());
}

/// A zero-deposit admission dispatched early publishes its terms, then its
/// held settlement.
#[tokio::test]
async fn a_zero_deposit_admission_dispatched_early_publishes_terms_then_final() {
    let lifecycle = Lifecycle::default();
    let mut events = lifecycle.capture();
    lifecycle.payer_dispatched("private-recovery", "exchange", Dispatch::default());
    lifecycle.payer_settled("private-recovery", Some(&invoice(7)), None, 9, usage());
    lifecycle.payer_admitted(&terms(), 100, None);
    assert_eq!(
        drain(&mut events)
            .iter()
            .map(|e| e.phase)
            .collect::<Vec<_>>(),
        [
            "terms_accepted",
            "output_invoice_issued",
            "final_accounted",
            "billed_usage"
        ]
    );
}

/// After the usual order completes, replayed callbacks publish nothing more.
#[tokio::test]
async fn a_settled_exchange_ignores_replayed_callbacks() {
    let lifecycle = Lifecycle::default();
    let mut events = lifecycle.capture();
    lifecycle.payer_admitted(&terms(), 100, deposit());
    lifecycle.payer_dispatched("private-recovery", "exchange", Dispatch::default());
    lifecycle.payer_settled("private-recovery", None, None, 9, usage());
    assert_eq!(drain(&mut events).len(), 5);
    lifecycle.payer_dispatched("private-recovery", "another-exchange", Dispatch::default());
    lifecycle.payer_admitted(&terms(), 100, deposit());
    lifecycle.payer_dispatched("private-recovery", "another-exchange", Dispatch::default());
    lifecycle.payer_settled("private-recovery", None, None, 9, usage());
    assert!(drain(&mut events).is_empty());
}

/// A node that both buys and sells keeps the two sides apart: the provider's
/// exchange or abandonment under an ID never hides the payer's events for an
/// admission with the same ID, which comes from another seller's ledger.
#[tokio::test]
async fn provider_state_never_hides_payer_events_under_the_same_id() {
    let lifecycle = Lifecycle::default();
    let mut events = lifecycle.capture();
    lifecycle.provider_dispatched("private-recovery", "served-exchange", &terms());
    lifecycle.provider_abandoned("private-recovery");
    lifecycle.provider_dispatched("private-recovery", "served-exchange", &terms());
    lifecycle.payer_dispatched("private-recovery", "exchange", Dispatch::default());
    lifecycle.payer_admitted(&terms(), 100, deposit());
    let payer: Vec<_> = drain(&mut events)
        .into_iter()
        .filter(|e| e.role == Role::Payer)
        .map(|e| (e.phase, e.exchange_id))
        .collect();
    assert_eq!(
        payer,
        [
            ("terms_accepted", "exchange".to_string()),
            ("input_invoice_issued", "exchange".to_string()),
            ("input_settlement_observed", "exchange".to_string())
        ]
    );
    // And the provider's final still finds its own exchange.
    assert!(lifecycle.provider_final_open("private-recovery"));
}

/// An admission closed without usage publishes nothing, whichever of its
/// callbacks arrives after the abandonment.
#[tokio::test]
async fn an_abandoned_admission_stays_closed() {
    let lifecycle = Lifecycle::default();
    let mut events = lifecycle.capture();
    lifecycle.payer_dispatched("private-recovery", "exchange", Dispatch::default());
    lifecycle.payer_abandoned("private-recovery");
    lifecycle.payer_admitted(&terms(), 100, deposit());
    lifecycle.payer_dispatched("private-recovery", "exchange", Dispatch::default());
    lifecycle.payer_settled("private-recovery", None, None, 1, usage());
    assert!(drain(&mut events).is_empty());
}

/// Two attempts of one exchange differ only by dispatch, and each admission's
/// events carry its own; the digest covers the new fields.
#[tokio::test]
async fn each_attempt_of_one_exchange_names_its_peer_and_attempt() {
    let lifecycle = Lifecycle::default();
    let mut events = lifecycle.capture();
    let dispatch = |peer: &str, attempt| Dispatch {
        target_peer_id: Some(peer.into()),
        attempt: Some(attempt),
    };
    for (id, peer, attempt) in [("first", "a", 1), ("second", "b", 2)] {
        let mut terms = terms();
        terms.id = id.into();
        lifecycle.payer_dispatched(id, "exchange", dispatch(peer, attempt));
        lifecycle.payer_admitted(&terms, 100, None);
        lifecycle.payer_settled(id, None, None, 1, usage());
    }
    let published = drain(&mut events);
    let seen: Vec<_> = published
        .iter()
        .map(|e| (e.phase, e.target_peer_id.as_deref(), e.attempt))
        .collect();
    assert_eq!(
        seen,
        [
            ("terms_accepted", Some("a"), Some(1)),
            ("final_accounted", Some("a"), Some(1)),
            ("billed_usage", Some("a"), Some(1)),
            ("terms_accepted", Some("b"), Some(2)),
            ("final_accounted", Some("b"), Some(2)),
            ("billed_usage", Some("b"), Some(2)),
        ]
    );
    for event in &published {
        let mut value = serde_json::to_value(event).unwrap();
        value["event_ref"] = json!("");
        assert_eq!(digest(&value).as_deref(), Some(event.event_ref.as_str()));
    }
}

#[tokio::test]
async fn a_failed_deposit_is_reported_with_the_invoice_amount_only() {
    let lifecycle = Lifecycle::default();
    let mut events = lifecycle.capture();
    lifecycle.payer_dispatched("private-recovery", "exchange", Dispatch::default());
    lifecycle.payer_deposit_unresolved(&terms(), 100, invoice(3), Outcome::Failed);
    let published = drain(&mut events);
    let last = published.last().unwrap();
    assert_eq!(last.phase, "input_settlement_unresolved");
    assert_eq!(last.outcome, Some(Outcome::Failed));
    assert_eq!(last.amount_msat, 3);
    assert_eq!(last.fee_msat, None);
    assert_eq!(last.preimage, None);
}

#[tokio::test]
async fn a_repeated_unresolved_final_publishes_once_and_a_later_settlement_follows() {
    let lifecycle = Lifecycle::default();
    let mut events = lifecycle.capture();
    lifecycle.payer_admitted(&terms(), 100, None);
    lifecycle.payer_dispatched("private-recovery", "exchange", Dispatch::default());
    drain(&mut events);
    lifecycle.payer_final_unresolved("private-recovery", &invoice(7), Outcome::Uncertain);
    lifecycle.payer_final_unresolved("private-recovery", &invoice(7), Outcome::Uncertain);
    assert_eq!(drain(&mut events).len(), 2);
    lifecycle.payer_settled(
        "private-recovery",
        Some(&invoice(7)),
        Some(&payment(PaymentStatus::Succeeded)),
        9,
        usage(),
    );
    assert_eq!(
        drain(&mut events)
            .iter()
            .map(|e| e.phase)
            .collect::<Vec<_>>(),
        [
            "output_settlement_observed",
            "final_accounted",
            "billed_usage"
        ]
    );
}

#[tokio::test]
async fn a_final_invoice_is_published_once_across_changing_outcomes() {
    let lifecycle = Lifecycle::default();
    let mut events = lifecycle.capture();
    lifecycle.payer_admitted(&terms(), 100, None);
    lifecycle.payer_dispatched("private-recovery", "exchange", Dispatch::default());
    drain(&mut events);
    lifecycle.payer_final_unresolved("private-recovery", &invoice(7), Outcome::Uncertain);
    lifecycle.payer_final_unresolved("private-recovery", &invoice(7), Outcome::Failed);
    assert_eq!(
        drain(&mut events)
            .iter()
            .map(|e| e.phase)
            .collect::<Vec<_>>(),
        [
            "output_invoice_issued",
            "output_settlement_unresolved",
            "output_settlement_unresolved"
        ]
    );
}

/// Everything about the final arrives before the admission is recorded.
#[tokio::test]
async fn an_early_unresolved_then_settled_final_publishes_its_invoice_once() {
    let lifecycle = Lifecycle::default();
    let mut events = lifecycle.capture();
    lifecycle.payer_dispatched("private-recovery", "exchange", Dispatch::default());
    lifecycle.payer_final_unresolved("private-recovery", &invoice(7), Outcome::Uncertain);
    lifecycle.payer_settled(
        "private-recovery",
        Some(&invoice(7)),
        Some(&payment(PaymentStatus::Succeeded)),
        9,
        usage(),
    );
    lifecycle.payer_admitted(&terms(), 100, None);
    assert_eq!(
        drain(&mut events)
            .iter()
            .map(|e| e.phase)
            .collect::<Vec<_>>(),
        [
            "terms_accepted",
            "output_invoice_issued",
            "output_settlement_unresolved",
            "output_settlement_observed",
            "final_accounted",
            "billed_usage"
        ]
    );
}

/// The payer states the bill's counts, zero completion included, as the
/// fixture consumers test against; no total, and cached only when nonzero.
#[tokio::test]
async fn billed_usage_states_the_bills_counts() {
    let lifecycle = Lifecycle::default();
    let mut events = lifecycle.capture();
    let dispatch = Dispatch {
        target_peer_id: Some("seller".into()),
        attempt: Some(1),
    };
    lifecycle.payer_admitted(&terms(), 100, None);
    lifecycle.payer_dispatched("private-recovery", "exchange", dispatch);
    let zero_completion = MeteredUsage {
        completion_tokens: 0,
        ..usage()
    };
    lifecycle.payer_settled("private-recovery", None, None, 1, zero_completion);
    let published = drain(&mut events);
    let billed = serde_json::to_value(published.last().unwrap()).unwrap();
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../tests/fixtures/billed_usage.json")).unwrap();
    assert_eq!(billed, fixture);
    let mut blank = fixture.clone();
    blank["event_ref"] = json!("");
    assert_eq!(
        digest(&blank).as_deref(),
        fixture["event_ref"].as_str(),
        "the fixture recomputes"
    );

    let exchange = Exchange::new(Role::Payer, "exchange", &terms()).unwrap();
    let cached = exchange
        .billed_usage(MeteredUsage {
            cached_tokens: 4,
            ..usage()
        })
        .unwrap();
    assert_eq!(
        (cached.prompt_tokens, cached.completion_tokens),
        (Some(12), Some(5))
    );
    assert_eq!((cached.cached_tokens, cached.tokens), (Some(4), None));
}

/// The new members do not reach other phases: this `event_ref` was taken
/// before they existed.
#[test]
fn billed_usage_leaves_other_event_refs_unchanged() {
    let exchange = Exchange::new(Role::Payer, "exchange", &terms()).unwrap();
    assert_eq!(
        exchange.final_amount(9).unwrap().event_ref,
        "a1560b37f0995b25d4881e5da50470f9d8c7bc7f65d6caf63bb3c91f6325cf50"
    );
}

/// A count the digest cannot carry drops only `billed_usage`.
#[tokio::test]
async fn a_count_past_the_safe_integer_range_drops_only_billed_usage() {
    let lifecycle = Lifecycle::default();
    let mut events = lifecycle.capture();
    lifecycle.payer_admitted(&terms(), 100, None);
    lifecycle.payer_dispatched("private-recovery", "exchange", Dispatch::default());
    let huge = MeteredUsage {
        prompt_tokens: 1 << 53,
        ..usage()
    };
    lifecycle.payer_settled("private-recovery", None, None, 1, huge);
    assert_eq!(
        drain(&mut events)
            .iter()
            .map(|e| e.phase)
            .collect::<Vec<_>>(),
        ["terms_accepted", "final_accounted"]
    );
}

/// A settlement held for its admission keeps the dispatch it was spent on and
/// states its usage once.
#[tokio::test]
async fn an_early_settlement_states_its_usage_once() {
    let lifecycle = Lifecycle::default();
    let mut events = lifecycle.capture();
    let dispatch = Dispatch {
        target_peer_id: Some("seller".into()),
        attempt: Some(2),
    };
    lifecycle.payer_dispatched("private-recovery", "exchange", dispatch);
    lifecycle.payer_settled("private-recovery", None, None, 1, usage());
    lifecycle.payer_admitted(&terms(), 100, None);
    lifecycle.payer_settled("private-recovery", None, None, 1, usage());
    let billed: Vec<_> = drain(&mut events)
        .into_iter()
        .filter(|e| e.phase == "billed_usage")
        .collect();
    assert_eq!(billed.len(), 1);
    assert_eq!(
        (billed[0].target_peer_id.as_deref(), billed[0].attempt),
        (Some("seller"), Some(2))
    );
}

/// With room for one more event, the amount is kept and the usage dropped.
#[tokio::test]
async fn a_nearly_full_queue_keeps_final_accounted() {
    let lifecycle = Lifecycle::default();
    let mut events = lifecycle.capture();
    lifecycle.payer_admitted(&terms(), 100, None);
    lifecycle.payer_dispatched("private-recovery", "exchange", Dispatch::default());
    drain(&mut events);
    for _ in 0..63 {
        lifecycle.payer_refused("other", Dispatch::default(), Refusal::DebtBlocked);
    }
    lifecycle.payer_settled("private-recovery", None, None, 1, usage());
    let published = drain(&mut events);
    assert_eq!(published.len(), 64);
    assert_eq!(published[63].phase, "final_accounted");
}
