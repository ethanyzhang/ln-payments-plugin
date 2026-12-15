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
    lifecycle.payer_dispatched("private-recovery", "exchange", Some("seller"), Some(1));
    let lifecycle = Lifecycle::default();
    let mut events = lifecycle.capture();
    lifecycle.payer_admitted(&terms(), 100, None);
    assert!(events.try_recv().is_err(), "no exchange yet");
    lifecycle.payer_dispatched("unknown", "exchange", Some("seller"), Some(1));
    assert!(events.try_recv().is_err());
    lifecycle.payer_dispatched("private-recovery", "exchange", Some("seller"), Some(1));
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
        lifecycle.payer_dispatched(&id, &format!("exchange-{index}"), Some("seller"), Some(1));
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

#[tokio::test]
async fn payer_dispatch_before_admission_replays_deposit_and_settlement_in_order() {
    let lifecycle = Lifecycle::default();
    let mut events = lifecycle.capture();

    // Case 1: dispatched -> admitted -> settled
    let mut t1 = terms();
    t1.id = "early-dispatch".into();
    let dep_inv = invoice(1000);
    let dep_pay = payment(PaymentStatus::Succeeded);
    let fin_inv = invoice(500);
    let fin_pay = payment(PaymentStatus::Succeeded);

    lifecycle.payer_dispatched("early-dispatch", "ex-1", Some("seller-a"), Some(1));
    assert!(
        events.try_recv().is_err(),
        "nothing emitted until admission arrives"
    );
    lifecycle.payer_admitted(&t1, 10_000, Some((dep_inv.clone(), Some(dep_pay.clone()))));
    let dispatch_phases: Vec<_> = std::iter::from_fn(|| events.try_recv().ok())
        .map(|e| (e.exchange_id, e.phase))
        .collect();
    assert_eq!(
        dispatch_phases,
        vec![
            ("ex-1".into(), "terms_accepted"),
            ("ex-1".into(), "input_invoice_issued"),
            ("ex-1".into(), "input_settlement_observed"),
        ]
    );
    lifecycle.payer_settled(
        "early-dispatch",
        Some(&fin_inv),
        Some(&fin_pay),
        1500,
        usage(),
    );
    let settle_phases: Vec<_> = std::iter::from_fn(|| events.try_recv().ok())
        .map(|e| (e.exchange_id, e.phase, e.amount_msat))
        .collect();
    assert_eq!(
        settle_phases,
        vec![
            ("ex-1".into(), "output_invoice_issued", 500),
            ("ex-1".into(), "output_settlement_observed", 1000),
            ("ex-1".into(), "final_accounted", 1500),
            ("ex-1".into(), "billed_usage", 0),
        ]
    );

    // Case 2: dispatched -> settled -> admitted (all buffered, flushed in order)
    let mut t2 = terms();
    t2.id = "early-settled".into();
    lifecycle.payer_dispatched("early-settled", "ex-2", Some("seller-a"), Some(1));
    lifecycle.payer_settled(
        "early-settled",
        Some(&fin_inv),
        Some(&fin_pay),
        1200,
        usage(),
    );
    assert!(events.try_recv().is_err());
    lifecycle.payer_admitted(&t2, 10_000, Some((dep_inv.clone(), Some(dep_pay.clone()))));
    let all_phases: Vec<_> = std::iter::from_fn(|| events.try_recv().ok())
        .map(|e| (e.exchange_id, e.phase))
        .collect();
    assert_eq!(
        all_phases,
        vec![
            ("ex-2".into(), "terms_accepted"),
            ("ex-2".into(), "input_invoice_issued"),
            ("ex-2".into(), "input_settlement_observed"),
            ("ex-2".into(), "output_invoice_issued"),
            ("ex-2".into(), "output_settlement_observed"),
            ("ex-2".into(), "final_accounted"),
            ("ex-2".into(), "billed_usage"),
        ]
    );
    // Replays after close must emit nothing.
    lifecycle.payer_dispatched("early-settled", "ex-2-dup", Some("seller-a"), Some(1));
    lifecycle.payer_admitted(&t2, 10_000, None);
    lifecycle.payer_settled("early-settled", None, None, 1200, usage());
    assert!(events.try_recv().is_err());

    // Case 3: dispatched -> reclaimed -> admitted -> dispatched on real exchange
    let mut t3 = terms();
    t3.id = "early-reclaimed".into();
    lifecycle.payer_dispatched("early-reclaimed", "ex-cut-off", Some("seller-a"), Some(1));
    lifecycle.payer_reclaimed("early-reclaimed");
    lifecycle.payer_admitted(&t3, 10_000, None);
    assert!(events.try_recv().is_err());
    lifecycle.payer_dispatched("early-reclaimed", "ex-real", Some("seller-a"), Some(2));
    let event = events.try_recv().unwrap();
    assert_eq!(
        (
            event.exchange_id.as_str(),
            event.phase,
            event.target_peer_id.as_deref(),
            event.attempt,
        ),
        ("ex-real", "terms_accepted", Some("seller-a"), Some(2))
    );

    // Case 4: admitted with deposit -> dispatched -> reclaimed -> replayed
    // `payer_admitted` with the deposit -> dispatched again emits the deposit's
    // payment hash at most once across both exchanges.
    let mut t4 = terms();
    t4.id = "reclaim-no-double-deposit".into();
    lifecycle.payer_admitted(&t4, 10_000, Some((dep_inv.clone(), Some(dep_pay.clone()))));
    lifecycle.payer_dispatched(
        "reclaim-no-double-deposit",
        "ex-reclaim-1",
        Some("seller-a"),
        Some(1),
    );
    lifecycle.payer_reclaimed("reclaim-no-double-deposit");
    // Seller replaying the saved admission re-runs pay_deposit -> payer_admitted:
    // must not restore the already-published deposit events.
    lifecycle.payer_admitted(&t4, 10_000, Some((dep_inv.clone(), Some(dep_pay.clone()))));
    lifecycle.payer_dispatched(
        "reclaim-no-double-deposit",
        "ex-reclaim-2",
        Some("seller-a"),
        Some(1),
    );
    let reclaim_events: Vec<_> = std::iter::from_fn(|| events.try_recv().ok()).collect();
    let deposit_settled: Vec<_> = reclaim_events
        .iter()
        .filter(|e| {
            e.phase == "input_settlement_observed"
                && e.payment_hash.as_deref() == Some("public-hash")
        })
        .collect();
    assert_eq!(
        deposit_settled.len(),
        1,
        "a deposit payment hash must never be emitted twice across reclaimed exchanges"
    );
    assert!(
        reclaim_events
            .iter()
            .any(|e| e.exchange_id == "ex-reclaim-2" && e.phase == "terms_accepted"),
        "the second exchange still emits terms_accepted"
    );

    // Case 5: dispatched -> abandoned -> admitted emits nothing
    let mut t5 = terms();
    t5.id = "early-abandoned".into();
    lifecycle.payer_dispatched("early-abandoned", "ex-abandoned", Some("seller-a"), Some(1));
    lifecycle.payer_abandoned("early-abandoned");
    lifecycle.payer_admitted(&t5, 10_000, None);
    assert!(events.try_recv().is_err());
}

#[tokio::test]
async fn payer_and_provider_state_are_isolated_and_recovery_settle_does_not_leak() {
    let lifecycle = Lifecycle::default();
    let mut events = lifecycle.capture();
    let mut shared = terms();
    shared.id = "same-id".into();

    // Both sides sharing an admission ID (e.g. local self-test) must not collide.
    lifecycle.provider_dispatched("same-id", "prov-ex", &shared);
    lifecycle.payer_admitted(&shared, 100, None);
    lifecycle.payer_dispatched("same-id", "payer-ex", Some("seller-a"), Some(1));
    assert_eq!(events.try_recv().unwrap().role, Role::Payer);

    lifecycle.payer_abandoned("same-id");
    assert!(
        lifecycle.provider_final_open("same-id"),
        "payer abandonment must not close provider observation"
    );
    lifecycle.provider_billed("same-id", 7, None);
    let delivered = events.try_recv().unwrap();
    assert_eq!(
        (delivered.role, delivered.phase),
        (Role::Provider, "delivered")
    );

    // Recovery after restart calling payer_settled on an unknown ID must not
    // emit anything or allocate an entry in the payer map.
    lifecycle.payer_settled("post-restart-id", None, None, 42, usage());
    assert!(events.try_recv().is_err());
    let payer = lock_unpoisoned(&lifecycle.payer);
    assert!(!payer.active.contains_key("post-restart-id"));
    assert!(!payer.closed.contains_key("post-restart-id"));
    drop(payer);

    // Completing more than OPEN_LIMIT short exchanges must never evict a live
    // long-running payer exchange from active tracking.
    let mut long = terms();
    long.id = "long-running".into();
    lifecycle.payer_admitted(&long, 100, None);
    lifecycle.payer_dispatched("long-running", "ex-long", Some("seller"), Some(1));
    while events.try_recv().is_ok() {}
    for index in 0..=super::OPEN_LIMIT {
        let mut short = terms();
        short.id = format!("short-{index}");
        lifecycle.payer_admitted(&short, 100, None);
        lifecycle.payer_dispatched(&short.id, &format!("ex-short-{index}"), None, None);
        lifecycle.payer_settled(&short.id, None, None, 1, usage());
        while events.try_recv().is_ok() {}
    }
    lifecycle.payer_settled("long-running", None, None, 99, usage());
    let long_events: Vec<_> = std::iter::from_fn(|| events.try_recv().ok()).collect();
    assert!(
        long_events.iter().any(|e| e.exchange_id == "ex-long"
            && e.phase == "final_accounted"
            && e.amount_msat == 99),
        "closed tombstones must not evict live in-flight payer exchanges"
    );
}

#[tokio::test]
async fn payer_events_carry_target_peer_and_optional_attempt_in_event_ref() {
    let lifecycle = Lifecycle::default();
    let mut events = lifecycle.capture();
    let deposit_inv = invoice(1000);
    let deposit_pay = payment(PaymentStatus::Succeeded);
    let final_inv = invoice(2000);
    let final_pay = payment(PaymentStatus::Succeeded);

    let mut leg1 = terms();
    leg1.id = "leg-1".into();
    let mut leg2 = terms();
    leg2.id = "leg-2".into();

    lifecycle.payer_admitted(
        &leg1,
        100,
        Some((deposit_inv.clone(), Some(deposit_pay.clone()))),
    );
    lifecycle.payer_dispatched("leg-1", "shared-exchange", Some("peer-a"), Some(1));
    lifecycle.payer_settled("leg-1", Some(&final_inv), Some(&final_pay), 3000, usage());

    // Older host omitting `attempt`: `target_peer_id` is still carried, `attempt` is omitted.
    lifecycle.payer_admitted(&leg2, 100, None);
    lifecycle.payer_dispatched("leg-2", "shared-exchange", Some("peer-b"), None);
    lifecycle.payer_settled("leg-2", None, None, 0, usage());

    let emitted: Vec<_> = std::iter::from_fn(|| events.try_recv().ok()).collect();
    let leg1_events: Vec<_> = emitted
        .iter()
        .filter(|e| e.target_peer_id.as_deref() == Some("peer-a"))
        .collect();
    assert_eq!(leg1_events.len(), 7);
    for event in &leg1_events {
        assert_eq!(event.attempt, Some(1));
        let json = serde_json::to_value(event).unwrap();
        assert_eq!(json["target_peer_id"], "peer-a");
        assert_eq!(json["attempt"], 1);
        let mut blank = json.clone();
        blank["event_ref"] = json!("");
        assert_eq!(digest(&blank).unwrap(), event.event_ref);
    }

    let leg2_events: Vec<_> = emitted
        .iter()
        .filter(|e| e.target_peer_id.as_deref() == Some("peer-b"))
        .collect();
    assert_eq!(leg2_events.len(), 3);
    for event in &leg2_events {
        assert_eq!(event.attempt, None);
        let json = serde_json::to_value(event).unwrap();
        assert_eq!(json["target_peer_id"], "peer-b");
        assert!(json.get("attempt").is_none());
    }
    // terms_digest does not depend on peer or attempt.
    assert_eq!(leg1_events[0].terms_digest, leg2_events[0].terms_digest);
}

/// The payer states the bill's counts, zero completion included, matching the
/// fixture consumers test against; no total, and cached only when nonzero.
#[tokio::test]
async fn billed_usage_states_the_bills_counts_and_matches_fixture() {
    let lifecycle = Lifecycle::default();
    let mut events = lifecycle.capture();
    lifecycle.payer_admitted(&terms(), 100, None);
    lifecycle.payer_dispatched("private-recovery", "exchange", Some("seller"), Some(1));
    let zero_completion = MeteredUsage {
        completion_tokens: 0,
        ..usage()
    };
    lifecycle.payer_settled("private-recovery", None, None, 1, zero_completion);
    let published: Vec<_> = std::iter::from_fn(|| events.try_recv().ok()).collect();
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
    lifecycle.payer_dispatched("private-recovery", "exchange", None, None);
    let huge = MeteredUsage {
        prompt_tokens: 1 << 53,
        ..usage()
    };
    lifecycle.payer_settled("private-recovery", None, None, 1, huge);
    let phases: Vec<_> = std::iter::from_fn(|| events.try_recv().ok())
        .map(|e| e.phase)
        .collect();
    assert_eq!(phases, ["terms_accepted", "final_accounted"]);
}

/// With room for one more event, `final_accounted` is kept and `billed_usage` dropped.
#[tokio::test]
async fn a_nearly_full_queue_keeps_final_accounted() {
    let lifecycle = Lifecycle::default();
    let mut events = lifecycle.capture();
    lifecycle.payer_admitted(&terms(), 100, None);
    lifecycle.payer_dispatched("private-recovery", "exchange", None, None);
    while events.try_recv().is_ok() {}
    for index in 0..63 {
        let mut filler = terms();
        filler.id = format!("filler-{index}");
        lifecycle.payer_admitted(&filler, 100, None);
        lifecycle.payer_dispatched(&filler.id, &format!("ex-{index}"), None, None);
    }
    lifecycle.payer_settled("private-recovery", None, None, 1, usage());
    let published: Vec<_> = std::iter::from_fn(|| events.try_recv().ok()).collect();
    assert_eq!(published.len(), 64);
    assert_eq!(published[63].phase, "final_accounted");
}

/// Payloads captured from `main` (74d0611) before `outcome` and `reason`
/// existed: the new members must not appear on, or move the `event_ref` of,
/// any event that does not carry them.
#[test]
fn events_that_state_no_outcome_or_reason_keep_their_bytes() {
    let paid = {
        let mut paid = payment(PaymentStatus::Succeeded);
        paid.payment_hash = Some(preimage_hash());
        paid.preimage = Some(PREIMAGE.into());
        paid
    };
    let with_attempt = Exchange::with_target(
        Role::Payer,
        "exchange",
        &terms(),
        Some("seller".into()),
        Some(2),
    )
    .unwrap();
    let without_attempt = Exchange::with_target(
        Role::Payer,
        "exchange",
        &terms(),
        Some("seller".into()),
        None,
    )
    .unwrap();
    let provider = Exchange::new(Role::Provider, "exchange", &terms()).unwrap();
    let mut events = vec![];
    for exchange in [&with_attempt, &without_attempt] {
        events.push(exchange.accepted(100));
        events.push(exchange.invoice(0, &invoice(7)));
        events.push(exchange.settled(1, &paid));
        events.push(exchange.final_amount(9));
        events.push(exchange.billed_usage(usage()));
    }
    events.push(provider.delivered(5));
    events.push(provider.received(1, &invoice(7), &SettledReceived::default()));
    let baseline: [&str; 12] = [
        r#"{"exchange_id":"exchange","event_ref":"7b6de09eeac90b08f1a646f04ca39457dff7f23dffad8d5a64c15602d02adce0","terms_digest":"472f08990db5fd981e4e75f4f218b0c4c9d0a0786ec20c226dd7faf161d67ed6","role":"payer","phase":"terms_accepted","source":"payer_asserted","settlement":null,"segment":null,"payment_hash":null,"amount_msat":100,"tokens":null,"model":"model","input_msat_per_million":1000,"output_msat_per_million":2000,"target_peer_id":"seller","attempt":2}"#,
        r#"{"exchange_id":"exchange","event_ref":"057628f865da4b141adafe98a5ad6d0d391e25f46dc57bc9025abe4c4ab17496","terms_digest":"472f08990db5fd981e4e75f4f218b0c4c9d0a0786ec20c226dd7faf161d67ed6","role":"payer","phase":"input_invoice_issued","source":"provider_asserted","settlement":null,"segment":0,"payment_hash":"public-hash","amount_msat":7,"tokens":null,"target_peer_id":"seller","attempt":2}"#,
        r#"{"exchange_id":"exchange","event_ref":"026b129693bc11c63881094767396d175f3fcbc7e93f8370c50a40c84baeb776","terms_digest":"472f08990db5fd981e4e75f4f218b0c4c9d0a0786ec20c226dd7faf161d67ed6","role":"payer","phase":"output_settlement_observed","source":"wallet_reported","settlement":"terminal","segment":1,"payment_hash":"72cd6e8422c407fb6d098690f1130b7ded7ec2f7f5e1d30bd9d521f015363793","amount_msat":1000,"tokens":null,"fee_msat":3,"preimage":"0101010101010101010101010101010101010101010101010101010101010101","target_peer_id":"seller","attempt":2}"#,
        r#"{"exchange_id":"exchange","event_ref":"e493a3ae0abe93984e3feb95bdb389abe8245ddb271e3a283126a8e7c4b90904","terms_digest":"472f08990db5fd981e4e75f4f218b0c4c9d0a0786ec20c226dd7faf161d67ed6","role":"payer","phase":"final_accounted","source":"payer_asserted","settlement":null,"segment":null,"payment_hash":null,"amount_msat":9,"tokens":null,"target_peer_id":"seller","attempt":2}"#,
        r#"{"exchange_id":"exchange","event_ref":"c008743bc5c9708b530bd7c8171babb74214c193b1463179d073f896484bb4ed","terms_digest":"472f08990db5fd981e4e75f4f218b0c4c9d0a0786ec20c226dd7faf161d67ed6","role":"payer","phase":"billed_usage","source":"provider_asserted","settlement":null,"segment":null,"payment_hash":null,"amount_msat":0,"tokens":null,"prompt_tokens":12,"completion_tokens":5,"target_peer_id":"seller","attempt":2}"#,
        r#"{"exchange_id":"exchange","event_ref":"0ce8bb5d2b593e574fd8d718b633756f49e6d2edb15e642d13e600bf686cf1b0","terms_digest":"472f08990db5fd981e4e75f4f218b0c4c9d0a0786ec20c226dd7faf161d67ed6","role":"payer","phase":"terms_accepted","source":"payer_asserted","settlement":null,"segment":null,"payment_hash":null,"amount_msat":100,"tokens":null,"model":"model","input_msat_per_million":1000,"output_msat_per_million":2000,"target_peer_id":"seller"}"#,
        r#"{"exchange_id":"exchange","event_ref":"21f3b8c9d33d2d7cd8f309edd4a719e9d9e571887ac5eb9b5f60a1c3ca36ffe8","terms_digest":"472f08990db5fd981e4e75f4f218b0c4c9d0a0786ec20c226dd7faf161d67ed6","role":"payer","phase":"input_invoice_issued","source":"provider_asserted","settlement":null,"segment":0,"payment_hash":"public-hash","amount_msat":7,"tokens":null,"target_peer_id":"seller"}"#,
        r#"{"exchange_id":"exchange","event_ref":"b23c4a70530715770bbc2b803f0bcd9700493e0ade0cbc217d8f0d765e7ce211","terms_digest":"472f08990db5fd981e4e75f4f218b0c4c9d0a0786ec20c226dd7faf161d67ed6","role":"payer","phase":"output_settlement_observed","source":"wallet_reported","settlement":"terminal","segment":1,"payment_hash":"72cd6e8422c407fb6d098690f1130b7ded7ec2f7f5e1d30bd9d521f015363793","amount_msat":1000,"tokens":null,"fee_msat":3,"preimage":"0101010101010101010101010101010101010101010101010101010101010101","target_peer_id":"seller"}"#,
        r#"{"exchange_id":"exchange","event_ref":"d840c5071da67dba21c403108bbac61309dbcf5ec7bc6106bf57ad09ad22316c","terms_digest":"472f08990db5fd981e4e75f4f218b0c4c9d0a0786ec20c226dd7faf161d67ed6","role":"payer","phase":"final_accounted","source":"payer_asserted","settlement":null,"segment":null,"payment_hash":null,"amount_msat":9,"tokens":null,"target_peer_id":"seller"}"#,
        r#"{"exchange_id":"exchange","event_ref":"9357a3ee594ff47a9559890ae10fa60d89f2cad0403da9189b623730efb6deeb","terms_digest":"472f08990db5fd981e4e75f4f218b0c4c9d0a0786ec20c226dd7faf161d67ed6","role":"payer","phase":"billed_usage","source":"provider_asserted","settlement":null,"segment":null,"payment_hash":null,"amount_msat":0,"tokens":null,"prompt_tokens":12,"completion_tokens":5,"target_peer_id":"seller"}"#,
        r#"{"exchange_id":"exchange","event_ref":"243c33344bdd84500dff89f5cc56636204cee0da2e1b343afc2ff1962bb3f9da","terms_digest":"472f08990db5fd981e4e75f4f218b0c4c9d0a0786ec20c226dd7faf161d67ed6","role":"provider","phase":"delivered","source":"provider_asserted","settlement":null,"segment":null,"payment_hash":null,"amount_msat":0,"tokens":5}"#,
        r#"{"exchange_id":"exchange","event_ref":"53eeedf6da20e09f8f9086e7e859c45ae94ee4044c2e503ddf36b82a8897b2b3","terms_digest":"472f08990db5fd981e4e75f4f218b0c4c9d0a0786ec20c226dd7faf161d67ed6","role":"provider","phase":"output_settlement_observed","source":"wallet_reported","settlement":"terminal","segment":1,"payment_hash":"public-hash","amount_msat":7,"tokens":null}"#,
    ];
    for (event, baseline) in events.iter().zip(baseline) {
        assert_eq!(
            serde_json::to_string(event.as_ref().unwrap()).unwrap(),
            baseline
        );
    }
}

fn drain(events: &mut mpsc::Receiver<Event>) -> Vec<Event> {
    std::iter::from_fn(|| events.try_recv().ok()).collect()
}

/// A deposit invoice and its succeeded payment.
fn deposit() -> Option<(Invoice, Option<Transaction>)> {
    Some((invoice(3), Some(payment(PaymentStatus::Succeeded))))
}

fn phases(events: &mut mpsc::Receiver<Event>) -> Vec<&'static str> {
    drain(events).iter().map(|event| event.phase).collect()
}

/// A deposit whose pay call ended unresolved is reported once its exchange
/// exists, after its invoice, with its outcome; before that, and for a deposit
/// no exchange ever spends, nothing is published.
#[tokio::test]
async fn an_unresolved_deposit_is_reported_with_its_exchange_or_not_at_all() {
    let lifecycle = Lifecycle::default();
    let mut events = lifecycle.capture();
    lifecycle.payer_deposit_unresolved(&terms(), 100, invoice(3), Outcome::Uncertain);
    assert!(drain(&mut events).is_empty(), "no exchange yet");
    lifecycle.payer_dispatched("private-recovery", "exchange", Some("seller"), Some(1));
    let published = drain(&mut events);
    assert_eq!(
        published.iter().map(|e| e.phase).collect::<Vec<_>>(),
        [
            "terms_accepted",
            "input_invoice_issued",
            "input_settlement_unresolved"
        ]
    );
    let unresolved = &published[2];
    assert_eq!(unresolved.outcome, Some(Outcome::Uncertain));
    assert_eq!(unresolved.segment, Some(0));
    assert_eq!(unresolved.payment_hash.as_deref(), Some("public-hash"));
    assert_eq!((unresolved.amount_msat, unresolved.tokens), (3, None));
    assert_eq!(unresolved.source, "payer_asserted");
    assert_eq!(unresolved.attempt, Some(1));

    // A deposit nothing ever spent emits nothing, whatever its outcome.
    let lifecycle = Lifecycle::default();
    let mut events = lifecycle.capture();
    let mut other = terms();
    other.id = "never-spent".into();
    lifecycle.payer_deposit_unresolved(&other, 100, invoice(3), Outcome::Failed);
    lifecycle.payer_abandoned("never-spent");
    assert!(drain(&mut events).is_empty());
}

/// A reclaimed ticket's next exchange does not publish the first deposit's
/// unresolved outcome again.
#[tokio::test]
async fn a_reclaimed_ticket_does_not_repeat_an_unresolved_deposit() {
    let lifecycle = Lifecycle::default();
    let mut events = lifecycle.capture();
    lifecycle.payer_deposit_unresolved(&terms(), 100, invoice(3), Outcome::Failed);
    lifecycle.payer_dispatched("private-recovery", "first", None, None);
    assert_eq!(drain(&mut events).len(), 3);
    lifecycle.payer_reclaimed("private-recovery");
    lifecycle.payer_admitted(&terms(), 100, deposit());
    lifecycle.payer_dispatched("private-recovery", "second", None, None);
    assert_eq!(phases(&mut events), ["terms_accepted"]);
}

/// A final that ended unresolved is reported once with its invoice; the
/// exchange stays open, a changed outcome is reported, a repeat is not, and a
/// later settlement adds its observation without a second invoice.
#[tokio::test]
async fn an_unresolved_final_keeps_the_exchange_open_and_a_later_settlement_follows() {
    let lifecycle = Lifecycle::default();
    let mut events = lifecycle.capture();
    lifecycle.payer_admitted(&terms(), 100, None);
    lifecycle.payer_dispatched("private-recovery", "exchange", None, None);
    drain(&mut events);
    lifecycle.payer_final_unresolved("private-recovery", &invoice(7), Outcome::Uncertain);
    assert_eq!(
        phases(&mut events),
        ["output_invoice_issued", "output_settlement_unresolved"]
    );
    lifecycle.payer_final_unresolved("private-recovery", &invoice(7), Outcome::Uncertain);
    assert!(drain(&mut events).is_empty(), "a repeat adds nothing");
    lifecycle.payer_final_unresolved("private-recovery", &invoice(7), Outcome::Failed);
    let changed = drain(&mut events);
    assert_eq!(
        changed.iter().map(|e| e.phase).collect::<Vec<_>>(),
        ["output_settlement_unresolved"]
    );
    assert_eq!(changed[0].outcome, Some(Outcome::Failed));
    let final_payment = payment(PaymentStatus::Succeeded);
    lifecycle.payer_settled(
        "private-recovery",
        Some(&invoice(7)),
        Some(&final_payment),
        9,
        usage(),
    );
    assert_eq!(
        phases(&mut events),
        [
            "output_settlement_observed",
            "final_accounted",
            "billed_usage"
        ]
    );
}

/// Outcomes reported before the exchange exists are all published with it, in
/// order and without repeats, whether or not a settlement was also held.
#[tokio::test]
async fn unresolved_finals_held_before_the_exchange_are_all_published() {
    for settled in [false, true] {
        let lifecycle = Lifecycle::default();
        let mut events = lifecycle.capture();
        lifecycle.payer_dispatched("private-recovery", "exchange", None, None);
        for outcome in [Outcome::Uncertain, Outcome::Uncertain, Outcome::Failed] {
            lifecycle.payer_final_unresolved("private-recovery", &invoice(7), outcome);
        }
        if settled {
            let final_payment = payment(PaymentStatus::Succeeded);
            lifecycle.payer_settled(
                "private-recovery",
                Some(&invoice(7)),
                Some(&final_payment),
                9,
                usage(),
            );
        }
        assert!(drain(&mut events).is_empty());
        lifecycle.payer_admitted(&terms(), 100, None);
        let published = drain(&mut events);
        let mut expected = vec![
            "terms_accepted",
            "output_invoice_issued",
            "output_settlement_unresolved",
            "output_settlement_unresolved",
        ];
        if settled {
            expected.extend([
                "output_settlement_observed",
                "final_accounted",
                "billed_usage",
            ]);
        }
        assert_eq!(
            published.iter().map(|e| e.phase).collect::<Vec<_>>(),
            expected
        );
        assert_eq!(
            [published[2].outcome, published[3].outcome],
            [Some(Outcome::Uncertain), Some(Outcome::Failed)]
        );
    }
}

/// A rejected replay of the bill is no new pay result: `uncertain` does not
/// replace `abandoned`.
#[tokio::test]
async fn an_abandoned_final_is_not_downgraded_by_a_later_uncertain_report() {
    let lifecycle = Lifecycle::default();
    let mut events = lifecycle.capture();
    lifecycle.payer_admitted(&terms(), 100, None);
    lifecycle.payer_dispatched("private-recovery", "exchange", None, None);
    drain(&mut events);
    lifecycle.payer_final_unresolved("private-recovery", &invoice(7), Outcome::Abandoned);
    lifecycle.payer_final_unresolved("private-recovery", &invoice(7), Outcome::Uncertain);
    assert_eq!(
        phases(&mut events),
        ["output_invoice_issued", "output_settlement_unresolved"]
    );
}

#[tokio::test]
async fn an_abandoned_final_held_before_the_exchange_is_not_downgraded_either() {
    let lifecycle = Lifecycle::default();
    let mut events = lifecycle.capture();
    lifecycle.payer_dispatched("private-recovery", "exchange", None, None);
    lifecycle.payer_final_unresolved("private-recovery", &invoice(7), Outcome::Abandoned);
    lifecycle.payer_final_unresolved("private-recovery", &invoice(7), Outcome::Uncertain);
    lifecycle.payer_admitted(&terms(), 100, None);
    let published = drain(&mut events);
    let outcomes: Vec<_> = published.iter().filter_map(|e| e.outcome).collect();
    assert_eq!(outcomes, [Outcome::Abandoned]);
}

/// A cancelled pay call is its own outcome.
#[test]
fn an_abandoned_outcome_is_named_on_the_wire() {
    let exchange = Exchange::new(Role::Payer, "exchange", &terms()).unwrap();
    let event = exchange
        .unresolved(1, &invoice(7), Outcome::Abandoned)
        .unwrap();
    let body = serde_json::to_value(&event).unwrap();
    assert_eq!(body["outcome"], "abandoned");
    assert_eq!(body["phase"], "output_settlement_unresolved");
    let mut blank = body.clone();
    blank["event_ref"] = json!("");
    assert_eq!(digest(&blank).unwrap(), event.event_ref);
}

/// A refusal carries the reason and the dispatch, and no terms, amounts,
/// invoices or payment data.
#[tokio::test]
async fn a_refusal_carries_only_its_reason_and_the_dispatch() {
    let lifecycle = Lifecycle::default();
    let mut events = lifecycle.capture();
    lifecycle.payer_refused("exchange", Some("seller"), Some(2), Refusal::DebtBlocked);
    let published = drain(&mut events);
    assert_eq!(published.len(), 1);
    let body = serde_json::to_value(&published[0]).unwrap();
    assert_eq!(
        body,
        json!({
            "exchange_id": "exchange",
            "event_ref": published[0].event_ref,
            "role": "payer",
            "phase": "refused",
            "source": "payer_asserted",
            "settlement": null,
            "segment": null,
            "payment_hash": null,
            "amount_msat": 0,
            "tokens": null,
            "target_peer_id": "seller",
            "attempt": 2,
            "reason": "debt_blocked"
        })
    );
    let mut blank = body.clone();
    blank["event_ref"] = json!("");
    assert_eq!(digest(&blank).unwrap(), published[0].event_ref);
    // The same refusal repeated for one exchange and attempt has one `event_ref`.
    lifecycle.payer_refused("exchange", Some("seller"), Some(2), Refusal::DebtBlocked);
    assert_eq!(drain(&mut events)[0].event_ref, published[0].event_ref);
}

/// A replay of the admission that finds the deposit paid does not replace the
/// unresolved outcome held before dispatch.
#[tokio::test]
async fn a_replayed_admission_keeps_the_held_unresolved_deposit() {
    let lifecycle = Lifecycle::default();
    let mut events = lifecycle.capture();
    lifecycle.payer_deposit_unresolved(&terms(), 100, invoice(3), Outcome::Uncertain);
    lifecycle.payer_admitted(&terms(), 100, deposit());
    lifecycle.payer_dispatched("private-recovery", "exchange", None, None);
    assert_eq!(
        phases(&mut events),
        [
            "terms_accepted",
            "input_invoice_issued",
            "input_settlement_unresolved"
        ]
    );
}
