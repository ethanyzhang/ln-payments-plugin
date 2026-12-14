//! Best-effort `payment.lifecycle.v1` observations, payer and provider side,
//! published on a local channel to the other plugins on this node. The same
//! event contract mesh-llm's host emitted before payments moved into this
//! plugin; never a ledger, replay service or payment authority.
use mesh_llm_payments_types::{
    contract::SettledReceived, metered_wire::AdmissionTerms, metering::MeteredUsage,
    pricing::Pricing,
};
use mesh_llm_plugin::PluginContext;
use mesh_llm_wallet::{
    invoice::Invoice,
    provider::{PaymentStatus, Transaction},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
};
use tokio::sync::mpsc;

/// Write one line for the events dropped since the last report, if any.
fn report_drops(dropped: &AtomicU64, reported: &mut u64) {
    let total = dropped.load(Ordering::Relaxed);
    if total > *reported {
        crate::diagnostics::record_error(&anyhow::anyhow!(
            "lifecycle events dropped, queue full or closed: {} more, {total} in total",
            total - *reported
        ));
        *reported = total;
    }
}

pub const CHANNEL: &str = "payment.lifecycle.v1";
/// Exchanges awaiting or under observation; beyond this the oldest evidence
/// is dropped (incomplete evidence, never failed inference).
const OPEN_LIMIT: usize = 1024;
/// The largest integer the canonical digest accepts (JavaScript's safe range).
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

/// Which side of a paid exchange observed an event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Payer,
    Provider,
}

impl Role {
    fn asserted(self) -> &'static str {
        match self {
            Self::Payer => "payer_asserted",
            Self::Provider => "provider_asserted",
        }
    }
}

/// How a segment's pay call ended when it did not succeed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Submitted, with no final answer from the wallet.
    Uncertain,
    /// The payment record was closed unpaid.
    Failed,
}

/// Why a seller refused to quote, as a bounded token.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Refusal {
    ProtocolVersion,
    DebtBlocked,
    AdmissionRefused,
}

/// The host's dispatch of an exchange that a payer's admission is spent on.
/// Retries of one exchange differ only here.
#[derive(Clone, Debug, Default)]
pub struct Dispatch {
    pub target_peer_id: Option<String>,
    pub attempt: Option<u32>,
}

#[derive(Clone, Serialize)]
pub struct Event {
    pub exchange_id: String,
    pub event_ref: String,
    /// Absent on `refused`, which has no accepted terms.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub terms_digest: String,
    pub role: Role,
    pub phase: &'static str,
    pub source: &'static str,
    pub settlement: Option<&'static str>,
    pub segment: Option<u32>,
    pub payment_hash: Option<String>,
    pub amount_msat: u64,
    pub tokens: Option<u64>,
    /// The seller's billed token counts, on `billed_usage` only: the bill's
    /// inclusive counters, so there is no total to add up here.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prompt_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub completion_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cached_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credited_msat: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fee_msat: Option<u64>,
    /// A settled payment's preimage, only when it hashes to `payment_hash`.
    /// Bearer evidence: `Debug` redacts it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preimage: Option<String>,
    /// The accepted terms' model and rates, on `terms_accepted` only: what
    /// the selected seller charges, as the terms the payer accepted state it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input_msat_per_million: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_msat_per_million: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_discount_percent: Option<u8>,
    /// Payer side: the host's dispatch the admission was spent on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_peer_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attempt: Option<u32>,
    /// On `*_settlement_unresolved` only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<Outcome>,
    /// On `refused` only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<Refusal>,
}

/// Like a derived `Debug`, but `preimage` prints as `<redacted>`: it is bearer
/// proof of payment and must not reach logs.
impl std::fmt::Debug for Event {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            exchange_id,
            event_ref,
            terms_digest,
            role,
            phase,
            source,
            settlement,
            segment,
            payment_hash,
            amount_msat,
            tokens,
            prompt_tokens,
            completion_tokens,
            cached_tokens,
            credited_msat,
            fee_msat,
            preimage,
            model,
            input_msat_per_million,
            output_msat_per_million,
            cache_discount_percent,
            target_peer_id,
            attempt,
            outcome,
            reason,
        } = self;
        f.debug_struct("Event")
            .field("exchange_id", exchange_id)
            .field("event_ref", event_ref)
            .field("terms_digest", terms_digest)
            .field("role", role)
            .field("phase", phase)
            .field("source", source)
            .field("settlement", settlement)
            .field("segment", segment)
            .field("payment_hash", payment_hash)
            .field("amount_msat", amount_msat)
            .field("tokens", tokens)
            .field("prompt_tokens", prompt_tokens)
            .field("completion_tokens", completion_tokens)
            .field("cached_tokens", cached_tokens)
            .field("credited_msat", credited_msat)
            .field("fee_msat", fee_msat)
            .field("preimage", &preimage.as_ref().map(|_| "<redacted>"))
            .field("model", model)
            .field("input_msat_per_million", input_msat_per_million)
            .field("output_msat_per_million", output_msat_per_million)
            .field("cache_discount_percent", cache_discount_percent)
            .field("target_peer_id", target_peer_id)
            .field("attempt", attempt)
            .field("outcome", outcome)
            .field("reason", reason)
            .finish()
    }
}

/// One observed paid exchange, named by the host's OpenAI exchange ID so its
/// events join that exchange's `openai.exchange.v1` events.
#[derive(Clone, Debug)]
pub struct Exchange {
    exchange_id: String,
    terms_digest: String,
    role: Role,
    model: String,
    pricing: Pricing,
    dispatch: Dispatch,
    /// The final's unresolved outcome already published, so a repeated
    /// settlement does not publish it again.
    final_unresolved: Option<Outcome>,
}

impl Exchange {
    pub fn new(role: Role, exchange_id: &str, terms: &AdmissionTerms) -> Option<Self> {
        Some(Self {
            exchange_id: exchange_id.into(),
            terms_digest: terms_digest(exchange_id, terms)?,
            role,
            model: terms.model.clone(),
            pricing: terms.pricing.clone(),
            dispatch: Dispatch::default(),
            final_unresolved: None,
        })
    }

    pub fn dispatched_to(mut self, dispatch: Dispatch) -> Self {
        self.dispatch = dispatch;
        self
    }

    /// Payer side: `segment`'s pay call ended without succeeding. Carries no
    /// amount beyond the invoice's.
    pub fn unresolved(&self, segment: u32, invoice: &Invoice, outcome: Outcome) -> Option<Event> {
        self.event(
            if segment == 0 {
                "input_settlement_unresolved"
            } else {
                "output_settlement_unresolved"
            },
            "payer_asserted",
            Some(segment),
            Some(invoice.payment_hash.clone()),
            invoice.amount_msat.unwrap_or(0),
            Extra {
                outcome: Some(outcome),
                ..Extra::default()
            },
        )
    }

    /// Terms accepted by this side; `cap` is the payer's local spending cap.
    pub fn accepted(&self, cap: u64) -> Option<Event> {
        self.event(
            "terms_accepted",
            self.role.asserted(),
            None,
            None,
            cap,
            Extra {
                terms: true,
                ..Extra::default()
            },
        )
    }

    /// An invoice for `segment` (0 = deposit, 1 = final). The provider issues
    /// every invoice, so this is `provider_asserted` on both sides.
    pub fn invoice(&self, segment: u32, invoice: &Invoice) -> Option<Event> {
        self.event(
            if segment == 0 {
                "input_invoice_issued"
            } else {
                "output_invoice_issued"
            },
            "provider_asserted",
            Some(segment),
            Some(invoice.payment_hash.clone()),
            invoice.amount_msat.unwrap_or(0),
            Extra::default(),
        )
    }

    /// Payer side: the wallet's own record of an outgoing payment. Only a
    /// succeeded payment is a settlement.
    pub fn settled(&self, segment: u32, payment: &Transaction) -> Option<Event> {
        if payment.status != PaymentStatus::Succeeded {
            return None;
        }
        self.settlement(
            segment,
            payment.payment_hash.clone(),
            payment.amount_msat,
            Extra {
                fee_msat: Some(payment.fee_msat),
                preimage: payment.preimage.clone(),
                ..Extra::default()
            },
        )
    }

    /// Provider side: the receiving wallet reported `invoice` settled.
    /// `amount_msat` stays the invoice amount; what the wallet credited and
    /// deducted ride alongside when it said.
    pub fn received(
        &self,
        segment: u32,
        invoice: &Invoice,
        settled: &SettledReceived,
    ) -> Option<Event> {
        self.settlement(
            segment,
            Some(invoice.payment_hash.clone()),
            invoice.amount_msat.unwrap_or(0),
            Extra {
                terms: false,
                tokens: None,
                usage: None,
                credited_msat: settled.credited_msat,
                fee_msat: settled.fee_msat,
                preimage: settled.preimage.clone(),
                outcome: None,
            },
        )
    }

    /// Provider side: the completion tokens the backend reported at settlement.
    pub fn delivered(&self, tokens: u64) -> Option<Event> {
        self.event(
            "delivered",
            "provider_asserted",
            None,
            None,
            0,
            Extra {
                tokens: Some(tokens),
                ..Extra::default()
            },
        )
    }

    /// Payer side: the token usage the seller's bill states.
    pub fn billed_usage(&self, usage: MeteredUsage) -> Option<Event> {
        self.event(
            "billed_usage",
            "provider_asserted",
            None,
            None,
            0,
            Extra {
                usage: Some(usage),
                ..Extra::default()
            },
        )
    }

    pub fn final_amount(&self, amount: u64) -> Option<Event> {
        self.event(
            "final_accounted",
            "payer_asserted",
            None,
            None,
            amount,
            Extra::default(),
        )
    }

    fn settlement(
        &self,
        segment: u32,
        payment_hash: Option<String>,
        amount_msat: u64,
        extra: Extra,
    ) -> Option<Event> {
        self.event(
            if segment == 0 {
                "input_settlement_observed"
            } else {
                "output_settlement_observed"
            },
            "wallet_reported",
            Some(segment),
            payment_hash,
            amount_msat,
            extra,
        )
    }

    fn event(
        &self,
        phase: &'static str,
        source: &'static str,
        segment: Option<u32>,
        payment_hash: Option<String>,
        amount_msat: u64,
        extra: Extra,
    ) -> Option<Event> {
        let preimage = settled_preimage(extra.preimage.as_deref(), payment_hash.as_deref());
        let mut event = Event {
            exchange_id: self.exchange_id.clone(),
            event_ref: String::new(),
            terms_digest: self.terms_digest.clone(),
            role: self.role,
            phase,
            source,
            settlement: (source == "wallet_reported").then_some("terminal"),
            segment,
            payment_hash,
            amount_msat,
            tokens: extra.tokens,
            prompt_tokens: extra.usage.map(|usage| usage.prompt_tokens),
            completion_tokens: extra.usage.map(|usage| usage.completion_tokens),
            cached_tokens: extra
                .usage
                .map(|usage| usage.cached_tokens)
                .filter(|&cached| cached != 0),
            credited_msat: extra.credited_msat,
            fee_msat: extra.fee_msat,
            preimage,
            model: extra.terms.then(|| self.model.clone()),
            input_msat_per_million: extra.terms.then_some(self.pricing.input_msat_per_million),
            output_msat_per_million: extra.terms.then_some(self.pricing.output_msat_per_million),
            cache_discount_percent: (extra.terms && self.pricing.cache_discount_percent != 0)
                .then_some(self.pricing.cache_discount_percent),
            target_peer_id: self.dispatch.target_peer_id.clone(),
            attempt: self.dispatch.attempt,
            outcome: extra.outcome,
            reason: None,
        };
        event.event_ref = digest(&serde_json::to_value(&event).ok()?)?;
        Some(event)
    }
}

#[derive(Clone, Default)]
struct Extra {
    /// Carry the accepted terms' model and rates (`terms_accepted`).
    terms: bool,
    tokens: Option<u64>,
    usage: Option<MeteredUsage>,
    credited_msat: Option<u64>,
    fee_msat: Option<u64>,
    preimage: Option<String>,
    outcome: Option<Outcome>,
}

/// A paid attempt refused before any terms were accepted.
fn refused(exchange_id: &str, dispatch: Dispatch, reason: Refusal) -> Option<Event> {
    let mut event = Event {
        exchange_id: exchange_id.into(),
        event_ref: String::new(),
        terms_digest: String::new(),
        role: Role::Payer,
        phase: "refused",
        source: "payer_asserted",
        settlement: None,
        segment: None,
        payment_hash: None,
        amount_msat: 0,
        tokens: None,
        prompt_tokens: None,
        completion_tokens: None,
        cached_tokens: None,
        credited_msat: None,
        fee_msat: None,
        preimage: None,
        model: None,
        input_msat_per_million: None,
        output_msat_per_million: None,
        cache_discount_percent: None,
        target_peer_id: dispatch.target_peer_id,
        attempt: dispatch.attempt,
        outcome: None,
        reason: Some(reason),
    };
    event.event_ref = digest(&serde_json::to_value(&event).ok()?)?;
    Some(event)
}

/// The wallet's preimage for a settled payment, as lowercase hex, only when it
/// is 32 bytes that hash to `payment_hash`. Anything else is dropped, so an
/// event never carries a value that does not prove this payment.
fn settled_preimage(preimage: Option<&str>, payment_hash: Option<&str>) -> Option<String> {
    let preimage = preimage?.to_ascii_lowercase();
    let bytes: [u8; 32] = hex::decode(&preimage).ok()?.try_into().ok()?;
    let hash = hex::encode(Sha256::digest(bytes));
    payment_hash?
        .eq_ignore_ascii_case(&hash)
        .then_some(preimage)
}

fn terms_digest(exchange_id: &str, terms: &AdmissionTerms) -> Option<String> {
    // Public terms only: never hash the bearer recovery ID.
    digest(&serde_json::json!({
        "exchange_id": exchange_id, "model": terms.model, "pricing": terms.pricing,
        "deposit_msat": terms.deposit_msat,
    }))
}

/// `HEX(SHA-256(JCS(value)))`, as the host computed `event_ref` and
/// `terms_digest`. Lifecycle values hold only strings, booleans, nulls and
/// integers, so RFC 8785 here is sorted keys and minimal form; a float or an
/// integer outside the safe range refuses the digest, as the host did.
pub fn digest(value: &Value) -> Option<String> {
    use sha2::{Digest, Sha256};
    let mut canonical = String::new();
    canonicalize(value, &mut canonical)?;
    Some(hex::encode(Sha256::digest(canonical.as_bytes())))
}

fn canonicalize(value: &Value, out: &mut String) -> Option<()> {
    match value {
        Value::Null | Value::Bool(_) | Value::String(_) => out.push_str(&value.to_string()),
        Value::Number(number) => {
            let magnitude = number
                .as_u64()
                .or_else(|| number.as_i64().map(i64::unsigned_abs))?;
            if magnitude > MAX_SAFE_INTEGER {
                return None;
            }
            out.push_str(&number.to_string());
        }
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                canonicalize(item, out)?;
            }
            out.push(']');
        }
        Value::Object(members) => {
            // RFC 8785 orders keys by UTF-16 code units; lifecycle keys are ASCII.
            let mut keys: Vec<&String> = members.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (index, key) in keys.into_iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String(key.clone()).to_string());
                out.push(':');
                canonicalize(&members[key], out)?;
            }
            out.push('}');
        }
    }
    Some(())
}

/// A buyer admission whose events wait for the exchange it is spent on.
#[derive(Clone)]
struct PayerAdmission {
    terms: AdmissionTerms,
    cap: u64,
    deposit: Option<(Invoice, Option<Transaction>)>,
    /// Set when the deposit's pay call did not succeed.
    unresolved: Option<Outcome>,
}

/// The seller's final settlement as the payer checked it, held when it
/// arrives before the payer's admission is recorded.
#[derive(Clone)]
struct PayerSettlement {
    invoice: Option<Invoice>,
    payment: Option<Transaction>,
    bill_msat: u64,
    usage: MeteredUsage,
}

/// A buyer admission dispatched before `payer_admitted` recorded it: the
/// seller readies a paid deposit from its receipt sweep as soon as its wallet
/// sees the payment, so the buyer can dispatch while its own wallet call has
/// not returned. Holds the exchange it was spent on, and the settlement if
/// that also came first.
struct EarlyDispatch {
    exchange_id: String,
    dispatch: Dispatch,
    settled: Option<PayerSettlement>,
    final_unresolved: Option<(Invoice, Outcome)>,
}

/// The payer side's evidence, under one lock so admission, dispatch,
/// settlement and abandonment hand over atomically whatever order they
/// arrive in, and each exchange's events are queued in phase order. Kept
/// apart from the provider side's, whose admission IDs are another ledger's.
#[derive(Default)]
struct PayerState {
    /// Admissions recorded and waiting for the exchange they are spent on.
    admitted: BoundedMap<PayerAdmission>,
    /// Dispatched admissions, kept in case the dispatch is withdrawn.
    spent: BoundedMap<PayerAdmission>,
    /// Admissions dispatched before they were recorded.
    early: BoundedMap<EarlyDispatch>,
    /// Admission ID to its observed exchange, until its final settlement.
    bound: BoundedMap<Exchange>,
    /// Admissions settled or abandoned; a late or replayed callback for one
    /// is ignored.
    finished: BoundedMap<()>,
}

/// A seller deposit received before the exchange that spends it.
#[derive(Clone)]
struct ProviderDeposit {
    invoice: Invoice,
    settled: SettledReceived,
}

struct BoundedMap<V> {
    map: HashMap<String, V>,
    order: std::collections::VecDeque<String>,
}

impl<V> Default for BoundedMap<V> {
    fn default() -> Self {
        Self {
            map: HashMap::new(),
            order: std::collections::VecDeque::new(),
        }
    }
}

impl<V> BoundedMap<V> {
    fn insert(&mut self, key: &str, value: V) {
        if let Some(pos) = self.order.iter().position(|k| k == key) {
            self.order.remove(pos);
        } else if self.map.len() >= OPEN_LIMIT
            && let Some(oldest) = self.order.pop_front()
        {
            self.map.remove(&oldest);
        }
        self.map.insert(key.into(), value);
        self.order.push_back(key.into());
    }

    fn get(&self, key: &str) -> Option<&V> {
        self.map.get(key)
    }

    fn get_mut(&mut self, key: &str) -> Option<&mut V> {
        self.map.get_mut(key)
    }

    fn contains_key(&self, key: &str) -> bool {
        self.map.contains_key(key)
    }

    fn remove(&mut self, key: &str) -> Option<V> {
        let removed = self.map.remove(key);
        if removed.is_some() {
            self.order.retain(|k| k != key);
        }
        removed
    }
}

/// The node's lifecycle publisher and the evidence held until an admission
/// is bound to an exchange. Nothing is queued before the plugin initializes.
#[derive(Default)]
pub struct Lifecycle {
    sender: OnceLock<mpsc::Sender<Event>>,
    payer: Mutex<PayerState>,
    provider: Mutex<BoundedMap<ProviderDeposit>>,
    /// Provider: admission ID to its serving exchange, until its final
    /// settlement.
    open: Mutex<BoundedMap<Exchange>>,
    /// Events dropped because the queue was full or closed.
    dropped: Arc<AtomicU64>,
}

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn bounded_insert<V>(map: &Mutex<BoundedMap<V>>, key: &str, value: V) {
    lock_unpoisoned(map).insert(key, value);
}

/// The payer's events when its admission is spent on `exchange`: the terms,
/// then any deposit invoice and its settlement or how it went unresolved.
fn dispatched_events(exchange: &Exchange, admission: &PayerAdmission) -> Vec<Option<Event>> {
    let mut events = vec![exchange.accepted(admission.cap)];
    if let Some((invoice, payment)) = &admission.deposit {
        events.push(exchange.invoice(0, invoice));
        events.extend(payment.iter().map(|payment| exchange.settled(0, payment)));
        events.extend(
            admission
                .unresolved
                .map(|outcome| exchange.unresolved(0, invoice, outcome)),
        );
    }
    events
}

/// The payer's events for the seller's checked settlement.
fn settled_events(exchange: &Exchange, settled: &PayerSettlement) -> [Option<Event>; 4] {
    [
        settled
            .invoice
            .as_ref()
            .and_then(|invoice| exchange.invoice(1, invoice)),
        settled
            .payment
            .as_ref()
            .and_then(|payment| exchange.settled(1, payment)),
        exchange.final_amount(settled.bill_msat),
        // Last, so a queue short of room drops this and not an event above.
        exchange.billed_usage(settled.usage),
    ]
}

impl Lifecycle {
    /// Start publishing through the initialized plugin's context. One bounded
    /// queue; a full queue drops events rather than delay payment work.
    pub fn attach(&self, mut context: PluginContext<'static>) {
        let (sender, mut receiver) = mpsc::channel::<Event>(64);
        if self.sender.set(sender).is_err() {
            return;
        }
        let dropped = self.dropped.clone();
        tokio::spawn(async move {
            // Drops are counted on the payment path and written here, off it.
            let mut reported = 0;
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                let event = tokio::select! {
                    event = receiver.recv() => event,
                    _ = tick.tick() => {
                        report_drops(&dropped, &mut reported);
                        continue;
                    }
                };
                let Some(event) = event else {
                    report_drops(&dropped, &mut reported);
                    break;
                };
                report_drops(&dropped, &mut reported);
                let Ok(body) = serde_json::to_vec(&event) else {
                    crate::diagnostics::record_error(&anyhow::anyhow!(
                        "lifecycle event not serialized: phase={} exchange={}",
                        event.phase,
                        event.exchange_id
                    ));
                    continue;
                };
                let message = mesh_llm_plugin::proto::ChannelMessage {
                    channel: CHANNEL.into(),
                    content_type: "application/json".into(),
                    body,
                    correlation_id: event.exchange_id.clone(),
                    message_kind: "lifecycle".into(),
                    ..Default::default()
                };
                // Delivery stays best-effort, but a loss is recorded (payload-free)
                // so a missing lifecycle event can be told from one never sent.
                match tokio::time::timeout(
                    std::time::Duration::from_secs(1),
                    context.send_channel_message(message),
                )
                .await
                {
                    Ok(Ok(())) => {}
                    // `{error:#}`: the error log keeps only the top message.
                    Ok(Err(error)) => crate::diagnostics::record_error(&anyhow::anyhow!(
                        "lifecycle event not sent: phase={} exchange={}: {error:#}",
                        event.phase,
                        event.exchange_id
                    )),
                    Err(_) => crate::diagnostics::record_error(&anyhow::anyhow!(
                        "lifecycle event send timed out after 1s: phase={} exchange={}",
                        event.phase,
                        event.exchange_id
                    )),
                }
            }
        });
    }

    fn emit(&self, events: impl IntoIterator<Item = Option<Event>>) {
        let Some(sender) = self.sender.get() else {
            return;
        };
        for event in events.into_iter().flatten() {
            if sender.try_send(event).is_err() {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Payer: an admission was accepted and its deposit (if any) submitted.
    /// If it was already dispatched, its events are published now.
    pub fn payer_admitted(
        &self,
        terms: &AdmissionTerms,
        cap: u64,
        deposit: Option<(Invoice, Option<Transaction>)>,
    ) {
        self.record_admission(PayerAdmission {
            terms: terms.clone(),
            cap,
            deposit,
            unresolved: None,
        });
    }

    /// Payer: the deposit's pay call ended without succeeding.
    pub fn payer_deposit_unresolved(
        &self,
        terms: &AdmissionTerms,
        cap: u64,
        invoice: Invoice,
        outcome: Outcome,
    ) {
        self.record_admission(PayerAdmission {
            terms: terms.clone(),
            cap,
            deposit: Some((invoice, None)),
            unresolved: Some(outcome),
        });
    }

    fn record_admission(&self, admission: PayerAdmission) {
        let id = admission.terms.id.clone();
        let mut payer = lock_unpoisoned(&self.payer);
        // A replayed admission whose exchange is already observed adds nothing.
        if payer.finished.contains_key(&id) || payer.bound.contains_key(&id) {
            return;
        }
        if let Some(early) = payer.early.remove(&id) {
            let Some(exchange) = Exchange::new(Role::Payer, &early.exchange_id, &admission.terms)
            else {
                return;
            };
            let mut exchange = exchange.dispatched_to(early.dispatch);
            let mut events = dispatched_events(&exchange, &admission);
            if let Some((invoice, outcome)) = &early.final_unresolved {
                events.push(exchange.invoice(1, invoice));
                events.push(exchange.unresolved(1, invoice, *outcome));
                exchange.final_unresolved = Some(*outcome);
            }
            match &early.settled {
                Some(settled) => {
                    let mut settled = settled_events(&exchange, settled);
                    // An unresolved final already published its invoice.
                    if exchange.final_unresolved.is_some() {
                        settled[0] = None;
                    }
                    events.extend(settled);
                    payer.finished.insert(&id, ());
                }
                None => {
                    payer.bound.insert(&id, exchange);
                    payer.spent.insert(&id, admission);
                }
            }
            self.emit(events);
            return;
        }
        payer.admitted.insert(&id, admission);
    }

    /// Payer: admission `id` is spent on `exchange_id`, the buyer's own
    /// OpenAI exchange, by `dispatch`. Emits what was observed before the
    /// exchange existed; an admission not yet recorded is published when
    /// `payer_admitted` runs. The first exchange an admission is spent on is
    /// the one it keeps.
    pub fn payer_dispatched(&self, id: &str, exchange_id: &str, dispatch: Dispatch) {
        let mut payer = lock_unpoisoned(&self.payer);
        if payer.finished.contains_key(id)
            || payer.bound.contains_key(id)
            || payer.early.contains_key(id)
        {
            return;
        }
        if let Some(admission) = payer.admitted.remove(id) {
            let Some(exchange) = Exchange::new(Role::Payer, exchange_id, &admission.terms) else {
                return;
            };
            let exchange = exchange.dispatched_to(dispatch);
            // Queued under the payer lock, so a settlement's events can only
            // follow these.
            self.emit(dispatched_events(&exchange, &admission));
            payer.bound.insert(id, exchange);
            payer.spent.insert(id, admission);
            return;
        }
        payer.early.insert(
            id,
            EarlyDispatch {
                exchange_id: exchange_id.into(),
                dispatch,
                settled: None,
                final_unresolved: None,
            },
        );
    }

    /// Payer: the exchange `id` was dispatched on never reached the seller.
    /// The next dispatch publishes its events under its own exchange.
    pub fn payer_undispatched(&self, id: &str) {
        let mut payer = lock_unpoisoned(&self.payer);
        payer.early.remove(id);
        payer.bound.remove(id);
        if let Some(admission) = payer.spent.remove(id) {
            payer.admitted.insert(id, admission);
        }
    }

    /// Payer: the final's pay call for `id` ended without succeeding. The
    /// exchange stays open, so a later settlement is still observed.
    pub fn payer_final_unresolved(&self, id: &str, invoice: &Invoice, outcome: Outcome) {
        let mut payer = lock_unpoisoned(&self.payer);
        if let Some(exchange) = payer.bound.get_mut(id) {
            let previous = exchange.final_unresolved.replace(outcome);
            if previous == Some(outcome) {
                return;
            }
            let events = [
                previous
                    .is_none()
                    .then(|| exchange.invoice(1, invoice))
                    .flatten(),
                exchange.unresolved(1, invoice, outcome),
            ];
            self.emit(events);
        } else if let Some(early) = payer.early.get_mut(id) {
            early.final_unresolved = Some((invoice.clone(), outcome));
        }
    }

    /// Payer: a paid attempt on `exchange_id` was refused before any terms.
    pub fn payer_refused(&self, exchange_id: &str, dispatch: Dispatch, reason: Refusal) {
        self.emit([refused(exchange_id, dispatch, reason)]);
    }

    /// Payer: the seller's settlement for `id` was checked and any final paid.
    /// Held until `payer_admitted` when the admission is not yet recorded.
    pub fn payer_settled(
        &self,
        id: &str,
        invoice: Option<&Invoice>,
        payment: Option<&Transaction>,
        bill_msat: u64,
        usage: MeteredUsage,
    ) {
        let settled = PayerSettlement {
            invoice: invoice.cloned(),
            payment: payment.cloned(),
            bill_msat,
            usage,
        };
        let mut payer = lock_unpoisoned(&self.payer);
        if let Some(exchange) = payer.bound.remove(id) {
            let mut events = settled_events(&exchange, &settled);
            // An unresolved final already published its invoice.
            if exchange.final_unresolved.is_some() {
                events[0] = None;
            }
            self.emit(events);
            payer.finished.insert(id, ());
            return;
        }
        if let Some(early) = payer.early.get_mut(id)
            && early.settled.is_none()
        {
            early.settled = Some(settled);
        }
    }

    /// Provider: the deposit for `id` settled in the receiving wallet.
    pub fn provider_deposit(&self, id: &str, invoice: &Invoice, settled: SettledReceived) {
        bounded_insert(
            &self.provider,
            id,
            ProviderDeposit {
                invoice: invoice.clone(),
                settled,
            },
        );
    }

    /// Provider: admission `id` is spent on the serving exchange `exchange_id`.
    pub fn provider_dispatched(&self, id: &str, exchange_id: &str, terms: &AdmissionTerms) {
        let Some(exchange) = Exchange::new(Role::Provider, exchange_id, terms) else {
            return;
        };
        if let Some(deposit) = lock_unpoisoned(&self.provider).remove(id) {
            self.emit([
                exchange.invoice(0, &deposit.invoice),
                exchange.received(0, &deposit.invoice, &deposit.settled),
            ]);
        }
        bounded_insert(&self.open, id, exchange);
    }

    /// Provider: the backend's usage was billed; `invoice` is any final owed.
    /// Without a final invoice nothing more is observed for `id`.
    pub fn provider_billed(&self, id: &str, completion_tokens: u64, invoice: Option<&Invoice>) {
        let mut open = lock_unpoisoned(&self.open);
        let Some(exchange) = open.get(id).cloned() else {
            return;
        };
        if invoice.is_none() {
            open.remove(id);
        }
        drop(open);
        self.emit([
            exchange.delivered(completion_tokens),
            invoice.and_then(|invoice| exchange.invoice(1, invoice)),
        ]);
    }

    /// Provider: whether the final settlement for `id` is still to be observed.
    pub fn provider_final_open(&self, id: &str) -> bool {
        lock_unpoisoned(&self.open).contains_key(id)
    }

    /// Provider: the final invoice for `id` was received; `settled` is what
    /// the receiving wallet reported for it, empty when it said nothing.
    pub fn provider_final_received(&self, id: &str, invoice: &Invoice, settled: SettledReceived) {
        let Some(exchange) = lock_unpoisoned(&self.open).remove(id) else {
            return;
        };
        self.emit([exchange.received(1, invoice, &settled)]);
    }

    /// Payer: `id` closed without usage; nothing more is observed for it.
    pub fn payer_abandoned(&self, id: &str) {
        let mut payer = lock_unpoisoned(&self.payer);
        payer.admitted.remove(id);
        payer.early.remove(id);
        payer.bound.remove(id);
        payer.finished.insert(id, ());
    }

    /// Provider: `id` closed without usage; nothing more is observed for it.
    pub fn provider_abandoned(&self, id: &str) {
        lock_unpoisoned(&self.open).remove(id);
        lock_unpoisoned(&self.provider).remove(id);
    }

    #[cfg(test)]
    pub(crate) fn capture(&self) -> mpsc::Receiver<Event> {
        let (sender, receiver) = mpsc::channel(64);
        let _ = self.sender.set(sender);
        receiver
    }
}

#[cfg(test)]
#[path = "lifecycle_tests.rs"]
mod tests;
