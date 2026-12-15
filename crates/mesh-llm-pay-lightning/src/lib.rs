#![forbid(unsafe_code)]
//! Credit-first plugin protocol. A prepared admission is single-use and owner-bound.
mod connections;
pub mod diagnostics;
pub mod lifecycle;
mod receipt_schedule;
mod runtime;
mod tickets;
pub mod wallet_binding;
/// Subprocess `wallet.v1` adapter kept for the offline two-wallet fixture only;
/// the installed utility reaches wallets through the host binding.
#[cfg(all(unix, feature = "offline-mock"))]
pub mod wallet_child;
#[cfg(all(unix, feature = "offline-mock"))]
mod wallet_transport;
/// Side-effect-free permission declaration for packaging.
pub fn manifest_json(name: &str) -> anyhow::Result<String> {
    let namespace: String = name.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
    mesh_llm_plugin::package_manifest_json(&runtime::manifest(&format!(
        "x-plugin-{namespace}-pay-terms"
    )))
}
mod config;
use anyhow::{Context, Result, bail, ensure};
pub use config::Config;
use lifecycle::{Outcome, Refusal};
use mesh_llm_payments::{ledger::AuditGate, service::PaymentService};
use mesh_llm_payments_types::{
    contract::*, intent::PaymentIntent, metered_wire::AdmissionTerms, pricing::Pricing,
    terms::RequestTerms,
};
use mesh_llm_plugin::openai_exchange::{
    OpenAiAdmissionDecision as Decision, OpenAiExchangeDecision,
};
use mesh_llm_wallet::invoice::Invoice;
pub use runtime::{BoundSettings, run, run_bound};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::Arc,
};

pub(crate) trait MutexExt<T> {
    fn lock_unpoisoned(&self) -> std::sync::MutexGuard<'_, T>;
}

impl<T> MutexExt<T> for std::sync::Mutex<T> {
    fn lock_unpoisoned(&self) -> std::sync::MutexGuard<'_, T> {
        self.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// A bounded map that drops its least recently touched key when full, never the
/// whole map: clearing would widen every other peer's scope at once, and dropping
/// the smallest key would let a peer pick an id that is never evicted (or always is).
struct Recent<V> {
    map: BTreeMap<String, V>,
    /// Keys from least to most recently touched.
    order: VecDeque<String>,
    cap: usize,
}

impl<V> Recent<V> {
    fn new(cap: usize) -> Self {
        Self {
            map: BTreeMap::new(),
            order: VecDeque::new(),
            cap,
        }
    }
    /// The value for `key`, inserted (evicting the least recently touched key when
    /// full) when absent, and marked as most recently touched.
    fn touch(&mut self, key: &str, new: impl FnOnce() -> V) -> &mut V {
        if let Some(at) = self.order.iter().position(|k| k == key) {
            self.order.remove(at);
        } else {
            if self.map.len() >= self.cap
                && let Some(oldest) = self.order.pop_front()
            {
                self.map.remove(&oldest);
            }
            self.map.insert(key.into(), new());
        }
        self.order.push_back(key.into());
        self.map.get_mut(key).expect("just touched")
    }
    fn set(&mut self, key: &str, value: V) {
        if let Some(at) = self.order.iter().position(|k| k == key) {
            self.order.remove(at);
        } else if self.map.len() >= self.cap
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
    fn contains(&self, key: &str) -> bool {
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

impl Recent<()> {
    fn insert(&mut self, key: &str) -> bool {
        let existed = self.contains(key);
        self.touch(key, || ());
        !existed
    }
}

pub const CHANNEL: &str = "pay.ln.v1";
/// Bound on peers whose wanted-model sets are remembered in memory.
const WANTED_PEERS: usize = 1024;
/// Bound on the models remembered per peer, and on the models one `Hello` may name.
const WANTED_MODELS: usize = 64;
/// Longest model name a peer's `Hello` may carry; longer names are dropped.
const MODEL_NAME_BYTES: usize = 256;
/// Longest admission ID accepted from a seller.
const MAX_ADMISSION_ID_BYTES: usize = 128;
/// Bound on remembered ticket IDs in `vouched` and `ready_seen`.
const TICKET_HISTORY_CAP: usize = 4096;

/// How long the provider waits for the wallet's record of a settled final
/// invoice before emitting its settlement event without the wallet's numbers.
const FINAL_SETTLEMENT_LOOKUP: std::time::Duration = std::time::Duration::from_secs(1);

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Message {
    Hello {
        version: u32,
        models: Vec<String>,
    },
    Quote,
    Admission {
        terms: AdmissionTerms,
        invoice: Option<Invoice>,
    },
    Paid {
        id: String,
    },
    Ready {
        id: String,
    },
    Settlement {
        id: String,
        bill: FinalBill,
    },
    Recover {
        id: String,
    },
    Abandoned {
        id: String,
    },
    /// Buyer to seller: the deposit for this admission definitively failed
    /// in the buyer's wallet (for example no route yet to a brand-new seller
    /// wallet). The seller drops the unpaid ticket so the next quote carries
    /// a fresh invoice instead of the dead one.
    DepositFailed {
        id: String,
    },
    /// Seller to buyer: a model named in `Hello` is not priced (free), so
    /// automatic-mode buyers can dispatch immediately instead of waiting for
    /// a `Ready` that will never arrive.
    Unpriced {
        model: String,
    },
    /// Seller to buyer: no admission was quoted, and why. `model` is absent
    /// when the reason applies to every model. A buyer from an earlier release
    /// cannot parse it, logs an error and behaves as before.
    Refused {
        model: Option<String>,
        reason: Refusal,
    },
}

impl Message {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Hello { .. } => "hello",
            Self::Quote => "quote",
            Self::Admission { .. } => "admission",
            Self::Paid { .. } => "paid",
            Self::Ready { .. } => "ready",
            Self::Settlement { .. } => "settlement",
            Self::Recover { .. } => "recover",
            Self::Abandoned { .. } => "abandoned",
            Self::DepositFailed { .. } => "deposit_failed",
            Self::Unpriced { .. } => "unpriced",
            Self::Refused { .. } => "refused",
        }
    }
}

/// How long an automatic-mode buyer waits for any `pay.ln.v1` reply from an
/// unknown peer before treating it as a free peer without this plugin.
const FREE_PEER_PROBE: std::time::Duration = std::time::Duration::from_secs(2);
/// How long an explicit `Unpriced` answer is cached before re-quoting the
/// seller so runtime pricing changes take effect without a reconnect.
const UNPRICED_TTL: std::time::Duration = std::time::Duration::from_secs(30);
/// Maximum queued ready tickets retained per `(seller, model)`.
const MAX_READY_PER_MODEL: usize = 32;

/// How long a refused seller rate is answered from the local record before the
/// seller is asked for a fresh quote.
const REFUSAL_TTL: std::time::Duration = std::time::Duration::from_secs(60);
/// Most refused (seller, model) pairs remembered at once.
const MAX_REFUSED: usize = 1024;
/// Most of those one seller may hold, so one seller cannot fill the record
/// for every other seller.
const MAX_REFUSED_PER_SELLER: usize = 64;
/// Maximum `DepositFailed` discards accepted from one peer within `DEPOSIT_FAILED_WINDOW`.
const MAX_DEPOSIT_FAILED_PER_WINDOW: usize = 10;
const DEPOSIT_FAILED_WINDOW: std::time::Duration = std::time::Duration::from_secs(60);
/// Minimum interval between wallet-refreshing `Recover` or `Paid` lookup calls
/// for the same request ID.
const RECOVER_COOLDOWN: std::time::Duration = std::time::Duration::from_secs(2);
/// Maximum wallet-refreshing `Recover`/`Paid` lookups per peer per `RECOVER_COOLDOWN`.
const MAX_PEER_RECOVER_REFRESHES: usize = 16;
/// Maximum time `receive_paid` waits inline for a cold deposit before handing
/// off confirmation to the background receipt sweep.
const PAID_DEPOSIT_WAIT: std::time::Duration = std::time::Duration::from_secs(5);
/// Maximum parked HTTP admission gate waiters per peer and globally.
const MAX_GATE_WAITERS_PER_PEER: usize = 4;
const MAX_GATE_WAITERS_TOTAL: usize = 64;
/// Tighter caps for `known` peers that do not hold an outstanding ticket for
/// the requested model, so ticketless peers cannot starve ticketed buyers.
const MAX_TICKETLESS_GATE_WAITERS_PER_PEER: usize = 1;
const MAX_TICKETLESS_GATE_WAITERS_TOTAL: usize = 16;
/// Maximum combined unpaid finals, in-flight exchanges, and outstanding tickets
/// one peer may hold concurrently before `quote`/`replenish` pauses issuing new
/// admissions. Enforced at ticket issuance so an already-readied ticket is
/// never stranded at `gate`.
const MAX_CONCURRENT_UNPAID_PER_PEER: u64 = 6;
/// Upper bound on how long an in-flight exchange record lives in memory if the
/// host never delivers `exchange_finished`.
const INFLIGHT_EXCHANGE_TTL: std::time::Duration = std::time::Duration::from_secs(30 * 60);

#[derive(Default)]
struct GateWaiters {
    total: usize,
    ticketless_total: usize,
    per_peer: std::collections::HashMap<String, usize>,
    ticketless_per_peer: std::collections::HashMap<String, usize>,
}

struct GateWaiterGuard<'a> {
    waiters: &'a std::sync::Mutex<GateWaiters>,
    peer: String,
    ticketless: bool,
}

impl Drop for GateWaiterGuard<'_> {
    fn drop(&mut self) {
        let mut waiters = self.waiters.lock_unpoisoned();
        waiters.total = waiters.total.saturating_sub(1);
        if let Some(count) = waiters.per_peer.get_mut(&self.peer) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                waiters.per_peer.remove(&self.peer);
            }
        }
        if self.ticketless {
            waiters.ticketless_total = waiters.ticketless_total.saturating_sub(1);
            if let Some(count) = waiters.ticketless_per_peer.get_mut(&self.peer) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    waiters.ticketless_per_peer.remove(&self.peer);
                }
            }
        }
    }
}

struct InflightExchangeGuard<'a> {
    engine: &'a Engine,
    peer: String,
    exchange: String,
}

impl Drop for InflightExchangeGuard<'_> {
    fn drop(&mut self) {
        self.engine
            .finish_inflight_exchange(&self.peer, &self.exchange);
        self.engine.changed.notify_waiters();
    }
}

/// Reports a pay call that was cancelled mid-flight (a timed-out tick, a
/// dropped task): runs its closure on drop unless the call returned first.
struct CancelReport<'a>(Option<Box<dyn FnOnce() + Send + 'a>>);

impl<'a> CancelReport<'a> {
    fn new(report: impl FnOnce() + Send + 'a) -> Self {
        Self(Some(Box::new(report)))
    }

    /// The call returned, so the caller reports what it returned.
    fn disarm(mut self) {
        self.0 = None;
    }
}

impl Drop for CancelReport<'_> {
    fn drop(&mut self) {
        if let Some(report) = self.0.take() {
            report();
        }
    }
}

/// How a pay call that did not succeed left its charge, from the ledger's
/// state: nothing to report when it was never submitted. A call cancelled
/// before any answer is `abandoned`, one that returned an error `uncertain`.
fn unresolved_outcome(state: Option<&str>, cancelled: bool) -> Option<Outcome> {
    match state {
        Some("failed") => Some(Outcome::Failed),
        Some("pending") if cancelled => Some(Outcome::Abandoned),
        Some("pending") => Some(Outcome::Uncertain),
        _ => None,
    }
}

fn refusal_key(peer: &str, quote: &str, model: &str) -> String {
    format!("{peer}\0{quote}\0{model}")
}

struct PaidInflightGuard<'a> {
    set: &'a std::sync::Mutex<BTreeSet<String>>,
    id: String,
}

impl Drop for PaidInflightGuard<'_> {
    fn drop(&mut self) {
        self.set.lock_unpoisoned().remove(&self.id);
    }
}

type InflightExchanges = std::collections::HashMap<
    String,
    std::collections::HashMap<String, (String, std::time::Instant)>,
>;

#[derive(Clone, Debug)]
struct DispatchedBuyerTicket {
    exchange: String,
    epoch: u64,
    attempt: Option<u64>,
    peer: String,
    model: String,
    id: String,
}

/// Host CommitLLM receipt-audit verdict carried on buyer `exchange_finished`.
/// Absent or unknown statuses fail closed as `Unverified`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReceiptAuditVerdict {
    Passed,
    NotDrawn,
    NotAudited,
    Unverified,
    Failed,
}

impl ReceiptAuditVerdict {
    fn parse(value: Option<&str>) -> Self {
        match value {
            Some("passed") => Self::Passed,
            Some("not_drawn") => Self::NotDrawn,
            Some("not_audited") => Self::NotAudited,
            Some("failed") => Self::Failed,
            _ => Self::Unverified,
        }
    }

    fn allows_payment(self) -> bool {
        matches!(self, Self::Passed | Self::NotDrawn)
    }

    fn withhold_reason(self) -> &'static str {
        match self {
            Self::NotAudited => "verdict_not_audited",
            Self::Unverified => "verdict_unverified",
            Self::Failed => "verdict_failed",
            Self::Passed | Self::NotDrawn => "audit_gate_rejected",
        }
    }
}

/// Pending receipt-audit gate recorded at `backend_selected` when the host
/// reports `receipt_audit: "pending"`.
struct PendingAuditGate {
    peer: String,
    /// Host-minted `receipt_audit_attempt_id`. `None` when omitted despite
    /// `receipt_audit: "pending"`, which fails closed.
    attempt_id: Option<String>,
    /// Seller's `FinalBill` parked if settlement arrived before the audit
    /// verdict on `exchange_finished`.
    deferred_bill: Option<FinalBill>,
    created_at: tokio::time::Instant,
}

enum AuditGateEntry {
    Pending(Box<PendingAuditGate>),
    Allowed,
    Withheld,
}

fn bill_invoice_expired(bill: &FinalBill) -> bool {
    bill.invoice
        .as_ref()
        .is_some_and(|invoice| invoice.expires_at_ms <= mesh_llm_wallet::now_ms())
}

struct BuyerDispatchState {
    /// Buyer exchanges whose `exchange_finished` has already arrived, so any
    /// lingering `buyer_wait` exits immediately without spending a ticket.
    finished: Recent<()>,
    /// Tickets claimed by `buyer_wait` for each buyer `exchange_id`, so a
    /// subsequent `exchange_finished` proving the route was never sent can
    /// reclaim them.
    dispatched: Recent<Vec<DispatchedBuyerTicket>>,
    /// Audit-gated buyer admissions keyed by admission ID.
    audit_by_ticket: Recent<AuditGateEntry>,
    /// Buyer `exchange_id` -> audit-gated admission IDs claimed for that exchange.
    audit_by_exchange: Recent<Vec<String>>,
}

impl BuyerDispatchState {
    fn new(cap: usize) -> Self {
        Self {
            finished: Recent::new(cap),
            dispatched: Recent::new(cap),
            audit_by_ticket: Recent::new(AUDIT_GATE_CAP),
            audit_by_exchange: Recent::new(AUDIT_GATE_CAP),
        }
    }
}

/// Bounded capacity for in-memory receipt-audit gates (4x the host's
/// `MAX_DEFERRED_AUDIT_TERMINALS = 256`). Evicted pending gates still fail
/// closed because `metered-audit/{id}` remains `pending` in SQLite.
const AUDIT_GATE_CAP: usize = 1024;
/// Maximum lifetime for a pending receipt-audit gate before settlement state
/// expires and withholds payment; matches `FINAL_INVOICE_EXPIRY_SECS` (1 hour),
/// well above the host's ~11-minute deferred-audit window.
const AUDIT_GATE_TTL: std::time::Duration = std::time::Duration::from_secs(
    mesh_llm_payments_types::lifetimes::FINAL_INVOICE_EXPIRY_SECS as u64,
);

/// Base backoff between periodic `Recover` probes for one dispatched admission.
const PERIODIC_RECOVER_BASE: std::time::Duration = std::time::Duration::from_secs(30);
/// Upper bound on backoff between periodic `Recover` probes for one admission.
const PERIODIC_RECOVER_CAP: std::time::Duration = std::time::Duration::from_secs(60 * 60);
/// Maximum periodic `Recover` probes for one admission while connected before
/// stopping until a reconnect (avoids spamming sellers that never admitted it).
const MAX_PERIODIC_RECOVER_ATTEMPTS: u32 = 8;

pub struct Engine {
    known: std::sync::Mutex<Recent<()>>,
    /// Per-peer quote lock so one strike-blocked peer never stalls honest buyers.
    quote_locks: std::sync::Mutex<
        std::collections::HashMap<String, std::sync::Weak<tokio::sync::Mutex<()>>>,
    >,
    /// Per-peer sliding window of recent `DepositFailed` messages to prevent
    /// quote/discard wallet invoice spam.
    deposit_failed_times: std::sync::Mutex<Recent<VecDeque<std::time::Instant>>>,
    /// Seller: request IDs with an active `Paid` wait already in flight, so
    /// duplicate `Paid` messages never spawn concurrent wallet long-polls.
    paid_inflight: std::sync::Mutex<BTreeSet<String>>,
    /// Seller: last wallet-refreshing `Recover` timestamp per request ID so
    /// repeated `Recover` messages cannot flood wallet lookups.
    recover_last: std::sync::Mutex<Recent<std::time::Instant>>,
    /// Seller: last wallet-refreshing `Paid` lookup timestamp per request ID so
    /// repeated `Paid` messages cannot bypass recovery pacing.
    paid_refresh_last: std::sync::Mutex<Recent<std::time::Instant>>,
    /// Seller: per-peer sliding window of wallet-refreshing `Recover`/`Paid`
    /// lookups across distinct IDs.
    peer_refresh_times: std::sync::Mutex<Recent<VecDeque<std::time::Instant>>>,
    /// Seller: active parked `gate_wait` requests, bounded per peer and globally.
    gate_waiters: std::sync::Mutex<GateWaiters>,
    /// Seller: in-flight exchanges admitted by `gate` and not yet finalized by
    /// `terminal`, mapping `peer -> exchange -> (admission_id, started_at)`.
    inflight_exchanges: std::sync::Mutex<InflightExchanges>,
    connected: connections::Connections,
    vouched: std::sync::Mutex<Recent<()>>,
    ready_seen: std::sync::Mutex<Recent<()>>,
    /// Sellers whose last deposit failed; the next selected request quotes again.
    requote: std::sync::Mutex<BTreeSet<String>>,
    /// Buyer: each seller's reason for not quoting a request, by the quote it
    /// answered, so only that request takes it.
    quote_refused: std::sync::Mutex<Recent<Refusal>>,
    /// Seller: peers whose `Hello` named a protocol version this node cannot quote.
    incompatible: std::sync::Mutex<Recent<()>>,
    /// Seller: the models each buyer named in its Hello. A buyer that named
    /// none gets a ticket for every priced model, as older buyers expect.
    wanted: std::sync::Mutex<Recent<Recent<()>>>,
    /// Buyer: the models this node asked each seller to quote.
    asked: std::sync::Mutex<Recent<Recent<()>>>,
    /// Buyer: request IDs with an active `Settlement` payment in flight, so
    /// periodic recovery and duplicate `Settlement` frames never stack waiters.
    settlement_inflight: std::sync::Mutex<BTreeSet<String>>,
    /// Buyer: per-request periodic `Recover` backoff `(attempts, next_allowed_at)`
    /// so unknown IDs back off and stop spamming sellers.
    buyer_recover_backoff: std::sync::Mutex<Recent<(u32, std::time::Instant)>>,
    /// Buyer: the one unconsumed admission currently in flight or awaiting
    /// dispatch for each `(seller, model)`. Prevents a seller from flooding
    /// concurrent unsolicited admissions before the current ticket is used.
    buyer_inflight: std::sync::Mutex<BTreeMap<(String, String), String>>,
    /// Buyer: models each seller explicitly reported as unpriced (free), with
    /// the timestamp recorded so runtime pricing changes are re-queried after
    /// `UNPRICED_TTL`.
    buyer_unpriced: std::sync::Mutex<Recent<Recent<std::time::Instant>>>,
    /// Buyer: peers that never answered `pay.ln.v1` within the probe window
    /// (free peers without this plugin), cached until disconnect or any
    /// incoming `pay.ln.v1` message from that peer.
    free_peers: std::sync::Mutex<Recent<()>>,
    free_peer_probe: std::time::Duration,
    unpriced_ttl: std::time::Duration,
    audit_gate_ttl: std::time::Duration,
    buyer_ready: std::sync::Mutex<BTreeSet<(String, String)>>,
    /// The ready admissions each `buyer_ready` entry stands for, in arrival order.
    ready_ids: std::sync::Mutex<BTreeMap<(String, String), VecDeque<String>>>,
    /// Buyer: coordinates `buyer_wait` dispatch claims with buyer-side
    /// `exchange_finished` reclamation when a route is cut off or denied.
    buyer_dispatch: std::sync::Mutex<BuyerDispatchState>,
    /// Seller rates refused as above this payer's rate ceiling, by seller and
    /// model. A request for the pair is refused at once while the current
    /// ceiling still refuses them; a raised ceiling drops the entry and quotes
    /// the seller again, and a fresh connection to the seller clears its entries.
    /// An entry also expires after `REFUSAL_TTL`, so a seller's price cut is
    /// seen without a reconnect, and the map holds at most `MAX_REFUSED` entries
    /// (`MAX_REFUSED_PER_SELLER` each) so a seller cannot grow it with invented
    /// model names or crowd out other sellers.
    refused: std::sync::Mutex<BTreeMap<(String, String), (Pricing, std::time::Instant)>>,
    /// `payment.lifecycle.v1` publisher for the other plugins on this node.
    pub lifecycle: lifecycle::Lifecycle,
    changed: tokio::sync::Notify,
    receipt_schedule: std::sync::Mutex<receipt_schedule::ReceiptSchedule>,
    pub service: Arc<PaymentService>,
    tickets: tickets::Tickets,
    pub header: String,
    pub cap_msat: u64,
    pub buying: BTreeMap<String, Pricing>,
    pub buy_peers: BTreeSet<String>,
}
impl Engine {
    pub fn new(
        service: Arc<PaymentService>,
        namespace: &str,
        cap_msat: u64,
        directory: &std::path::Path,
    ) -> Result<Self> {
        Ok(Self {
            known: std::sync::Mutex::new(Recent::new(WANTED_PEERS)),
            quote_locks: Default::default(),
            deposit_failed_times: std::sync::Mutex::new(Recent::new(WANTED_PEERS)),
            paid_inflight: Default::default(),
            recover_last: std::sync::Mutex::new(Recent::new(WANTED_PEERS)),
            paid_refresh_last: std::sync::Mutex::new(Recent::new(WANTED_PEERS)),
            peer_refresh_times: std::sync::Mutex::new(Recent::new(WANTED_PEERS)),
            gate_waiters: Default::default(),
            inflight_exchanges: Default::default(),
            connected: Default::default(),
            vouched: std::sync::Mutex::new(Recent::new(TICKET_HISTORY_CAP)),
            ready_seen: std::sync::Mutex::new(Recent::new(TICKET_HISTORY_CAP)),
            requote: Default::default(),
            quote_refused: std::sync::Mutex::new(Recent::new(WANTED_PEERS)),
            incompatible: std::sync::Mutex::new(Recent::new(WANTED_PEERS)),
            wanted: std::sync::Mutex::new(Recent::new(WANTED_PEERS)),
            asked: std::sync::Mutex::new(Recent::new(WANTED_PEERS)),
            settlement_inflight: Default::default(),
            buyer_recover_backoff: std::sync::Mutex::new(Recent::new(WANTED_PEERS)),
            buyer_inflight: Default::default(),
            buyer_unpriced: std::sync::Mutex::new(Recent::new(WANTED_PEERS)),
            free_peers: std::sync::Mutex::new(Recent::new(WANTED_PEERS)),
            free_peer_probe: FREE_PEER_PROBE,
            unpriced_ttl: UNPRICED_TTL,
            audit_gate_ttl: AUDIT_GATE_TTL,
            buyer_ready: Default::default(),
            ready_ids: Default::default(),
            buyer_dispatch: std::sync::Mutex::new(BuyerDispatchState::new(WANTED_PEERS)),
            refused: Default::default(),
            lifecycle: Default::default(),
            changed: Default::default(),
            receipt_schedule: Default::default(),
            service,
            tickets: tickets::Tickets::open(directory)?,
            header: format!("x-plugin-{namespace}-pay-terms"),
            cap_msat,
            buying: BTreeMap::new(),
            buy_peers: BTreeSet::new(),
        })
    }
    /// Open the configured wallet during plugin startup, for either role. The
    /// service caches the provider, so concurrent admission uses the same open.
    pub async fn start(&self) -> Result<()> {
        self.service
            .wallet()
            .await
            .context("opening payment wallet at startup")?
            .balance()
            .await
            .context("warming payment wallet at startup")?;
        Ok(())
    }
    /// Observe seller wallet receipts independently of buyer notifications.
    /// When a cold deposit settles without a buyer `Paid`, ready its ticket and
    /// return `Message::Ready` for the buyer so neither side stays stuck.
    pub(crate) async fn refresh_receipts(&self) -> Result<Vec<(String, Message)>> {
        let receipts = self.service.ledger.unpaid_metered_invoices()?;
        let due = self.receipt_schedule.lock_unpoisoned().reserve(
            receipts
                .iter()
                .map(|receipt| receipt.invoice.payment_hash.clone()),
            std::time::Instant::now(),
        );
        let mut observations = tokio::task::JoinSet::new();
        for hash in due {
            let receipt = receipts
                .iter()
                .find(|receipt| receipt.invoice.payment_hash == hash)
                .expect("scheduled invoice came from ledger")
                .clone();
            let service = self.service.clone();
            observations.spawn(async move {
                let outcome = tokio::time::timeout(
                    std::time::Duration::from_secs(1),
                    service.refresh_invoice(&receipt),
                )
                .await
                .map_err(anyhow::Error::new)
                .and_then(|result| result);
                (receipt, outcome)
            });
        }
        let mut replies = Vec::new();
        let mut first_error = None;
        while let Some(joined) = observations.join_next().await {
            match joined {
                Ok((receipt, Ok(Some(settled)))) => {
                    match receipt.kind {
                        mesh_llm_payments::ledger::metered_invoices::MeteredInvoiceKind::Deposit => {
                            match self.tickets.consumed(&receipt.request_id, &receipt.peer) {
                                Ok(false) => {
                                    match self
                                        .service
                                        .ledger
                                        .metered_claim_dispatch(&receipt.request_id, &receipt.peer)
                                    {
                                        Ok(true) => {
                                            if self
                                                .tickets
                                                .ready(&receipt.request_id, &receipt.peer)
                                                .is_ok()
                                            {
                                                self.lifecycle.provider_deposit(
                                                    &receipt.request_id,
                                                    &receipt.invoice,
                                                    settled,
                                                );
                                                replies.push((
                                                    receipt.peer.clone(),
                                                    Message::Ready {
                                                        id: receipt.request_id.clone(),
                                                    },
                                                ));
                                            }
                                        }
                                        Ok(false) => {}
                                        Err(error) => {
                                            first_error.get_or_insert(error);
                                        }
                                    }
                                }
                                Ok(true) => {}
                                Err(error) => {
                                    first_error.get_or_insert(error);
                                }
                            }
                        }
                        mesh_llm_payments::ledger::metered_invoices::MeteredInvoiceKind::Final => {
                            self.observe_final_received(&receipt.request_id, &receipt.invoice)
                                .await;
                        }
                    }
                    self.changed.notify_waiters();
                }
                Ok((_, Ok(None))) => {}
                Ok((_, Err(error))) => {
                    if error.is::<tokio::time::error::Elapsed>() {
                        self.changed.notify_waiters();
                    }
                    first_error.get_or_insert(error);
                }
                Err(error) => {
                    first_error.get_or_insert(anyhow::Error::new(error));
                }
            }
        }
        if let Some(error) = first_error {
            if replies.is_empty() {
                return Err(error);
            }
            crate::diagnostics::record_error(&error);
        }
        Ok(replies)
    }

    /// Emit the provider's final settlement for `id`, only while it is still
    /// open. Uses the wallet numbers cached during `refresh_invoice` when
    /// available, or falls back to a bounded lookup so a slow wallet never
    /// delays the reply; without them the event goes out as before.
    async fn observe_final_received(&self, id: &str, invoice: &Invoice) {
        if !self.lifecycle.provider_final_open(id) {
            return;
        }
        let settled = self
            .service
            .received_settlement(invoice, FINAL_SETTLEMENT_LOOKUP)
            .await
            .unwrap_or_default();
        self.lifecycle.provider_final_received(id, invoice, settled);
    }

    pub async fn channel(&self, peer: &str, message: Message) -> Result<Vec<Message>> {
        self.channel_correlated(peer, message, "").await
    }

    /// [`Self::channel`] for a message whose envelope carries `quote`, the
    /// correlation ID of the quote it answers.
    pub async fn channel_correlated(
        &self,
        peer: &str,
        message: Message,
        quote: &str,
    ) -> Result<Vec<Message>> {
        self.known.lock_unpoisoned().insert(peer);
        self.free_peers.lock_unpoisoned().remove(peer);
        match message {
            Message::Hello { version, models } => self.receive_hello(peer, quote, version, models),
            Message::Quote if self.incompatible_quote(peer, quote) => Ok(vec![Message::Refused {
                model: None,
                reason: Refusal::ProtocolVersion,
            }]),
            Message::Quote => self.quote(peer, None).await,
            Message::Admission { terms, invoice } => {
                self.accept_admission(peer, terms, invoice).await
            }
            Message::Paid { id } => self.receive_paid(peer, id).await,
            Message::Settlement { id, bill } => self.receive_settlement(peer, id, bill).await,
            Message::Recover { id } => {
                self.owner(peer, &id)?;
                let response = if self.allow_recover_refresh(peer, &id) {
                    self.service.serve_recover(&id).await?
                } else {
                    self.service.serve_recover_cached(&id).await?
                };
                if let ServeRecoverResponse::Billed { bill } = &response
                    && bill.settled
                {
                    if let Some(invoice) = &bill.invoice {
                        self.observe_final_received(&id, invoice).await;
                    }
                    self.changed.notify_waiters();
                }
                Ok(match response {
                    ServeRecoverResponse::Billed { bill } => vec![Message::Settlement { id, bill }],
                    ServeRecoverResponse::Abandoned => vec![Message::Abandoned { id }],
                    ServeRecoverResponse::Pending => vec![],
                })
            }
            Message::Abandoned { id } => {
                let terms = self
                    .service
                    .ledger
                    .request_terms(&id)?
                    .context("unknown buyer admission")?;
                ensure!(terms.peer == peer, "abandonment from wrong seller");
                self.service
                    .settle_final(SettleFinalRequest {
                        request_id: id.clone(),
                        usage: None,
                        bill_msat: None,
                        deposit_applied_msat: 0,
                        invoice: None,
                    })
                    .await?;
                self.service.finish_metered(&id).await?;
                self.buyer_dispatch
                    .lock_unpoisoned()
                    .audit_by_ticket
                    .remove(&id);
                self.release_buyer_admission(peer, &terms.model, &id);
                self.lifecycle.payer_abandoned(&id);
                Ok(self.scoped_quote(peer))
            }
            Message::Ready { id } => self.receive_ready(peer, id),
            Message::DepositFailed { id } => {
                self.owner(peer, &id)?;
                ensure!(
                    self.allow_deposit_failed(peer),
                    "deposit failure rate limit exceeded"
                );
                self.tickets.discard_unpaid(&id, peer)?;
                Ok(vec![])
            }
            Message::Unpriced { model } => self.receive_unpriced(peer, model),
            Message::Refused { model, reason } => {
                Ok(self.receive_refused(peer, model, reason, quote))
            }
        }
    }
    /// Buyer: remember that `peer` explicitly serves `model` without pricing.
    /// Buyer: remember why `peer` just refused to quote, for the request that
    /// is waiting on it, and ask again on the next one.
    fn receive_refused(
        &self,
        peer: &str,
        model: Option<String>,
        reason: Refusal,
        quote: &str,
    ) -> Vec<Message> {
        let model = model.unwrap_or_default();
        let seller = self.buy_peers.contains(peer) || self.connected.is_connected(peer);
        if seller && model.len() <= MODEL_NAME_BYTES && quote.len() <= MAX_ADMISSION_ID_BYTES {
            self.requote.lock_unpoisoned().insert(peer.into());
            // Only the quote it answers takes the reason.
            if !quote.is_empty() {
                self.quote_refused
                    .lock_unpoisoned()
                    .set(&refusal_key(peer, quote, &model), reason);
                self.changed.notify_waiters();
            }
        }
        vec![]
    }

    /// Why `peer` refused the quote `quote` for `model`, if it did.
    fn refused_quote(&self, peer: &str, quote: &str, model: &str) -> Option<Refusal> {
        let refused = self.quote_refused.lock_unpoisoned();
        [model, ""]
            .iter()
            .find_map(|model| refused.get(&refusal_key(peer, quote, model)).copied())
    }

    fn receive_unpriced(&self, peer: &str, model: String) -> Result<Vec<Message>> {
        if model.len() <= MODEL_NAME_BYTES {
            let now = std::time::Instant::now();
            let mut unpriced = self.buyer_unpriced.lock_unpoisoned();
            let models = unpriced.touch(peer, || Recent::new(WANTED_MODELS));
            *models.touch(&model, || now) = now;
            drop(unpriced);
            self.changed.notify_waiters();
        }
        Ok(vec![])
    }
    fn is_buyer_unpriced(&self, peer: &str, model: &str) -> bool {
        self.buyer_unpriced
            .lock_unpoisoned()
            .get(peer)
            .and_then(|models| models.get(model))
            .is_some_and(|at| at.elapsed() < self.unpriced_ttl)
    }
    /// Remove an expired `Unpriced` entry for `(peer, model)` and report
    /// whether one expired, so `peer_up_for` re-quotes the seller.
    fn clear_expired_unpriced(&self, peer: &str, model: &str) -> bool {
        let mut unpriced = self.buyer_unpriced.lock_unpoisoned();
        let Some(models) = unpriced.map.get_mut(peer) else {
            return false;
        };
        if models
            .get(model)
            .is_some_and(|at| at.elapsed() >= self.unpriced_ttl)
        {
            models.remove(model);
            true
        } else {
            false
        }
    }
    fn is_free_peer_cached(&self, peer: &str) -> bool {
        self.free_peers.lock_unpoisoned().get(peer).is_some()
    }
    #[cfg(test)]
    pub(crate) fn set_free_peer_probe(&mut self, probe: std::time::Duration) {
        self.free_peer_probe = probe;
    }
    #[cfg(test)]
    pub(crate) fn set_unpriced_ttl(&mut self, ttl: std::time::Duration) {
        self.unpriced_ttl = ttl;
    }
    /// Seller: confirm a buyer's payment notification, deduplicating
    /// concurrent waits for the same admission id.
    async fn receive_paid(&self, peer: &str, id: String) -> Result<Vec<Message>> {
        self.owner(peer, &id)?;
        if !self.paid_inflight.lock_unpoisoned().insert(id.clone()) {
            return Ok(vec![]);
        }
        let _inflight = PaidInflightGuard {
            set: &self.paid_inflight,
            id: id.clone(),
        };
        if self
            .service
            .ledger
            .metered_invoice(
                &id,
                mesh_llm_payments::ledger::metered_invoices::MeteredInvoiceKind::Deposit,
            )?
            .is_some()
            && !self.service.ledger.metered_past_admission(&id)?
        {
            // Never wait for a deposit whose ticket was already discarded by
            // `DepositFailed` or restart.
            if !self.tickets.exists(&id, peer)? {
                return Ok(vec![]);
            }
            // Bound inline deposit waiting so a malicious peer cannot park a
            // worker for the full 60 s invoice lifetime; any delayed receipt is
            // confirmed and readied by the background receipt sweep.
            let settled = match tokio::time::timeout(
                PAID_DEPOSIT_WAIT,
                self.service.serve_deposit_confirmed(&id),
            )
            .await
            {
                Ok(result) => result?,
                Err(_) => return Ok(vec![]),
            };
            if let Some(receipt) = self.service.ledger.metered_invoice(
                &id,
                mesh_llm_payments::ledger::metered_invoices::MeteredInvoiceKind::Deposit,
            )? {
                self.lifecycle
                    .provider_deposit(&id, &receipt.invoice, settled);
            }
        }
        let settlement = if self.service.ledger.metered_is_admitted(&id)? {
            self.service.serve_recover_cached(&id).await?
        } else if self.allow_paid_recover_refresh(peer, &id) {
            self.service.serve_recover(&id).await?
        } else {
            self.service.serve_recover_cached(&id).await?
        };
        if let ServeRecoverResponse::Billed { bill } = &settlement
            && bill.settled
            && let Some(invoice) = &bill.invoice
        {
            self.observe_final_received(&id, invoice).await;
        }
        // A paid final may clear the strike limit while a prepared
        // ticket is waiting at ingress, not only when a ticket readies.
        self.changed.notify_waiters();
        let mut replies = Vec::new();
        if matches!(settlement, ServeRecoverResponse::Pending)
            && !self.tickets.consumed(&id, peer)?
        {
            self.tickets.ready(&id, peer)?;
            self.changed.notify_waiters();
            replies.push(Message::Ready { id });
        } else if matches!(settlement, ServeRecoverResponse::Billed { .. }) {
            let model = self.tickets.model(&id)?;
            replies.extend(self.quote(peer, model.as_deref()).await?);
        }
        Ok(replies)
    }
    /// Seller: remember the models `peer` named, for `quote`.
    fn receive_hello(
        &self,
        peer: &str,
        quote: &str,
        version: u32,
        models: Vec<String>,
    ) -> Result<Vec<Message>> {
        if version != 1 {
            // Bound to the quote that follows this Hello, so a Quote of another
            // request, or one that arrives first, never reads this verdict.
            // A Quote carries its Hello's verdict only by this id, so an id
            // too long to echo is ignored, and the Quote is served as before
            // (a Quote that arrives before its Hello is served the same way).
            if !quote.is_empty() && quote.len() <= MAX_ADMISSION_ID_BYTES {
                self.incompatible
                    .lock_unpoisoned()
                    .insert(&format!("{peer}\0{quote}"));
            }
            return Ok(vec![Message::Refused {
                model: None,
                reason: Refusal::ProtocolVersion,
            }]);
        }
        // Hellos from one buyer can be delivered out of order, so they
        // only add: a late, smaller Hello must not shrink the scope.
        // Unpriced names stay, so pricing a model later applies.
        // A scope lasts until this seller restarts.
        // `models` comes from the peer: bound how many names one Hello can make
        // this node process and how long each may be.
        // An empty Hello (an older buyer) leaves no scope, so every priced model is
        // quoted; a non-empty one always leaves a scope, even when every name was
        // dropped, so it can only narrow the quote and never widen it.
        if models.is_empty() {
            return Ok(vec![]);
        }
        // Take the first names before checking their length, so the work done per
        // Hello is bounded whatever the peer sends, and do it before taking the lock.
        let models: Vec<String> = models
            .into_iter()
            .take(WANTED_MODELS)
            .filter(|model| model.len() <= MODEL_NAME_BYTES)
            .collect();
        let mut wanted = self.wanted.lock_unpoisoned();
        let scope = wanted.touch(peer, || Recent::new(WANTED_MODELS));
        for model in models {
            // A full scope makes room for the newest name, so a newly
            // requested model is never the one dropped.
            scope.touch(&model, || ());
        }
        Ok(vec![])
    }
    /// Buyer: close a buyer admission whose final usage payment was withheld
    /// by the receipt-audit gate. Records a diagnostic error line (using the
    /// public peer and exchange ID, never the private bearer recovery ID) when
    /// `reason` is supplied.
    async fn finish_withheld_audit(
        &self,
        id: &str,
        peer: &str,
        exchange: Option<&str>,
        reason: Option<&str>,
    ) {
        if let Some(reason) = reason {
            crate::diagnostics::record_error(&anyhow::anyhow!(
                "receipt audit withheld final payment: peer={peer} exchange={} reason={reason}",
                exchange.unwrap_or("-")
            ));
        }
        self.lifecycle.payer_abandoned(id);
        self.buyer_recover_backoff.lock_unpoisoned().remove(id);
        // Close the buyer request once any deposit charge is terminal so
        // recovery stops polling `Recover`. If the deposit is still uncertain,
        // the durable `Withheld` marker keeps `receive_settlement` and recovery
        // from paying until the deposit settles and a later tick closes it.
        let _ = self.service.finish_metered(id).await;
    }

    /// Publish how the final's pay call for `id` ended unresolved. Only the
    /// invoice the ledger validated and pinned for this request counts: a
    /// rejected one is the seller's claim, not a payment. A failing read
    /// reports nothing and never replaces the pay call's own error.
    fn report_final_unresolved(&self, id: &str, invoice: Option<&Invoice>, cancelled: bool) {
        let Some(invoice) = invoice else {
            return;
        };
        let ledger = &self.service.ledger;
        if ledger.pinned_final_invoice(id).ok().flatten().as_ref() != Some(invoice) {
            return;
        }
        let state = ledger
            .request_charge_state(id, 1, &invoice.payment_hash)
            .ok()
            .flatten();
        if let Some(outcome) = unresolved_outcome(state.as_deref(), cancelled) {
            self.lifecycle.payer_final_unresolved(id, invoice, outcome);
        }
    }

    /// Publish how the deposit's pay call ended unresolved, under the
    /// admission's own charge for this invoice. A failing read reports nothing.
    fn report_deposit_unresolved(
        &self,
        terms: &AdmissionTerms,
        cap: u64,
        invoice: &Invoice,
        cancelled: bool,
    ) {
        let state = self
            .service
            .ledger
            .request_charge_state(&terms.id, 0, &invoice.payment_hash)
            .ok()
            .flatten();
        if let Some(outcome) = unresolved_outcome(state.as_deref(), cancelled) {
            self.lifecycle
                .payer_deposit_unresolved(terms, cap, invoice.clone(), outcome);
        }
    }

    async fn settle_buyer_bill(&self, id: String, bill: FinalBill) -> Result<Option<Message>> {
        if !self
            .settlement_inflight
            .lock_unpoisoned()
            .insert(id.clone())
        {
            return Ok(None);
        }
        let _inflight = PaidInflightGuard {
            set: &self.settlement_inflight,
            id: id.clone(),
        };
        let final_invoice = bill.invoice.clone();
        let cancel = CancelReport::new(|| {
            self.report_final_unresolved(&id, final_invoice.as_ref(), true);
        });
        let settled = self
            .service
            .settle_final(SettleFinalRequest {
                request_id: id.clone(),
                usage: Some(bill.usage),
                bill_msat: Some(bill.bill_msat),
                deposit_applied_msat: bill.deposit_msat.min(bill.bill_msat),
                invoice: bill.invoice,
            })
            .await;
        cancel.disarm();
        let settled = match settled {
            Ok(settled) => settled,
            Err(error) => {
                self.report_final_unresolved(&id, final_invoice.as_ref(), false);
                return Err(error);
            }
        };
        self.lifecycle.payer_settled(
            &id,
            final_invoice.as_ref(),
            settled.payment.as_ref(),
            settled.bill_msat,
            bill.usage,
        );
        self.service.finish_metered(&id).await?;
        self.buyer_recover_backoff.lock_unpoisoned().remove(&id);
        Ok(Some(Message::Paid { id }))
    }

    async fn receive_settlement(
        &self,
        peer: &str,
        id: String,
        bill: FinalBill,
    ) -> Result<Vec<Message>> {
        let terms = self
            .service
            .ledger
            .request_terms(&id)?
            .context("unknown buyer admission")?;
        ensure!(terms.peer == peer, "settlement from wrong seller");
        ensure!(
            self.service.ledger.is_metered_dispatched(&id)?,
            "settlement for undispatched admission"
        );
        match self.service.ledger.metered_audit_gate(&id)? {
            None | Some(AuditGate::Allowed) => {}
            Some(AuditGate::Withheld) => {
                self.finish_withheld_audit(&id, peer, None, None).await;
                return Ok(vec![]);
            }
            Some(AuditGate::Pending) => {
                enum PendingAction {
                    Parked,
                    PayNow(FinalBill),
                    Withhold(&'static str),
                }
                let action = {
                    let mut dispatch = self.buyer_dispatch.lock_unpoisoned();
                    match dispatch.audit_by_ticket.get_mut(&id) {
                        Some(AuditGateEntry::Pending(pending)) => {
                            if pending.created_at.elapsed() >= self.audit_gate_ttl {
                                dispatch.audit_by_ticket.set(&id, AuditGateEntry::Withheld);
                                PendingAction::Withhold("audit_gate_expired")
                            } else if bill_invoice_expired(&bill) {
                                dispatch.audit_by_ticket.set(&id, AuditGateEntry::Withheld);
                                PendingAction::Withhold("invoice_expired")
                            } else {
                                if pending.deferred_bill.is_none() {
                                    pending.deferred_bill = Some(bill);
                                }
                                PendingAction::Parked
                            }
                        }
                        Some(AuditGateEntry::Allowed) => PendingAction::PayNow(bill),
                        Some(AuditGateEntry::Withheld) => {
                            PendingAction::Withhold("already_withheld")
                        }
                        None => {
                            // Missing in-memory pending state (e.g. plugin
                            // restart or cap eviction): fail closed.
                            PendingAction::Withhold("restart_or_evicted")
                        }
                    }
                };
                match action {
                    PendingAction::Parked => return Ok(vec![]),
                    PendingAction::Withhold(reason) => {
                        let _ = self
                            .service
                            .ledger
                            .resolve_metered_audit_gate(&id, AuditGate::Withheld)?;
                        self.finish_withheld_audit(&id, peer, None, Some(reason))
                            .await;
                        return Ok(vec![]);
                    }
                    PendingAction::PayNow(bill) => {
                        return Ok(self
                            .settle_buyer_bill(id, bill)
                            .await?
                            .into_iter()
                            .collect());
                    }
                }
            }
        }
        Ok(self
            .settle_buyer_bill(id, bill)
            .await?
            .into_iter()
            .collect())
    }
    /// Reserve the one unconsumed admission slot for `(peer, model)`. Replays
    /// of the same admission `id` are allowed; a different `id` is rejected
    /// while an earlier open admission is still in flight or waiting for
    /// dispatch. Returns `true` when this call newly claimed the slot and
    /// `false` for a replay of the already-claimed `id`.
    ///
    /// Lock order: `buyer_inflight` -> `ready_ids`. Callers must never hold
    /// `ready_ids` when acquiring `buyer_inflight`.
    fn claim_buyer_admission(&self, peer: &str, model: &str, id: &str) -> Result<bool> {
        let key = (peer.to_owned(), model.to_owned());
        let mut inflight = self.buyer_inflight.lock_unpoisoned();
        if let Some(existing) = inflight.get(&key) {
            if existing == id {
                return Ok(false);
            }
            if matches!(
                self.service.ledger.request_state(existing)?.as_deref(),
                Some("pending" | "approved") | None
            ) {
                bail!("admission already pending for this model");
            }
        }
        if let Some(queue) = self.ready_ids.lock_unpoisoned().get(&key) {
            for ready in queue {
                if ready != id
                    && matches!(
                        self.service.ledger.request_state(ready)?.as_deref(),
                        Some("pending" | "approved")
                    )
                {
                    bail!("ready ticket already pending for this model");
                }
            }
        }
        inflight.insert(key, id.to_owned());
        Ok(true)
    }

    fn release_buyer_admission(&self, peer: &str, model: &str, id: &str) {
        let key = (peer.to_owned(), model.to_owned());
        let mut inflight = self.buyer_inflight.lock_unpoisoned();
        if inflight.get(&key).map(String::as_str) == Some(id) {
            inflight.remove(&key);
        }
    }

    fn release_buyer_admission_if_unapproved(
        &self,
        peer: &str,
        model: &str,
        id: &str,
        created: bool,
    ) {
        if !created {
            return;
        }
        if self
            .service
            .ledger
            .request_state(id)
            .ok()
            .flatten()
            .as_deref()
            != Some("approved")
        {
            self.release_buyer_admission(peer, model, id);
        }
    }

    /// Buyer side of a quoted admission: authorize against policy, pin the
    /// terms, pay any deposit, and tell the seller it is paid.
    async fn accept_admission(
        &self,
        peer: &str,
        terms: AdmissionTerms,
        invoice: Option<Invoice>,
    ) -> Result<Vec<Message>> {
        // Only a seller this node quoted may be admitted: an unsolicited
        // admission from any other peer never reaches the wallet.
        ensure!(
            self.buy_peers.contains(peer) || self.connected.is_connected(peer),
            "seller not authorized"
        );
        ensure!(
            !terms.id.is_empty() && terms.id.len() <= MAX_ADMISSION_ID_BYTES,
            "invalid admission id length"
        );
        // The seller may quote a model this node never asked it for (a Quote
        // that overtook its Hello, or an older seller). Pay only for the
        // models asked; with none asked, an unsolicited admission is not paid.
        if let Some(models) = self.buyer_unpriced.lock_unpoisoned().map.get_mut(peer) {
            models.remove(&terms.model);
        }
        if let Message::Hello { models, .. } = self.hello(peer)
            && !models.contains(&terms.model)
        {
            return Ok(vec![]);
        }
        ensure!(
            terms.deposit_msat == 0 || invoice.is_some(),
            "deposit admission missing invoice"
        );
        ensure!(
            terms.deposit_msat > 0 || invoice.is_none(),
            "unexpected invoice for zero-deposit admission"
        );
        if let Some(invoice) = invoice.as_ref() {
            ensure!(
                invoice.amount_msat == Some(terms.deposit_msat),
                "invoice amount does not match the admission"
            );
            ensure!(
                *invoice == Invoice::parse(&invoice.bolt11)?,
                "invoice metadata mismatch"
            );
        }
        let claimed = self.claim_buyer_admission(peer, &terms.model, &terms.id)?;
        let cap = match self.buyer_cap(peer, &terms.model, &terms.pricing).await {
            Ok(cap) => cap,
            Err(error) => {
                self.release_buyer_admission_if_unapproved(peer, &terms.model, &terms.id, claimed);
                return Err(error);
            }
        };
        let stored = match self.service.ledger.request_terms(&terms.id) {
            Ok(stored) => stored,
            Err(error) => {
                self.release_buyer_admission_if_unapproved(peer, &terms.model, &terms.id, claimed);
                return Err(error);
            }
        };
        let proposed = RequestTerms {
            exchange_id: None,
            id: terms.id.clone(),
            peer: peer.into(),
            payee: None,
            model: terms.model.clone(),
            pricing: terms.pricing.clone(),
            max_output_tokens: 1,
            max_total_msat: cap,
            expires_at_ms: mesh_llm_wallet::now_ms() + 60_000,
        };
        let proposed = if let Some(stored) = stored {
            if !(stored.peer == peer
                && stored.model == terms.model
                && stored.pricing == terms.pricing)
            {
                self.release_buyer_admission_if_unapproved(peer, &terms.model, &terms.id, claimed);
                bail!("admission owner or terms changed");
            }
            stored
        } else {
            proposed
        };

        if let Err(error) = self
            .service
            .accept_admission(AcceptAdmissionRequest {
                billing_revision: BillingRevision::V3,
                terms: proposed,
                admission: terms.clone(),
            })
            .await
        {
            self.release_buyer_admission_if_unapproved(peer, &terms.model, &terms.id, claimed);
            return Err(error);
        }
        let Some(invoice) = invoice else {
            self.lifecycle.payer_admitted(&terms, cap, None);
            return Ok(vec![Message::Paid { id: terms.id }]);
        };
        {
            let hash = invoice.payment_hash.clone();
            let cancel = CancelReport::new(|| {
                self.report_deposit_unresolved(&terms, cap, &invoice, true);
            });
            let paid = self
                .service
                .pay_deposit(PayDepositRequest {
                    request_id: terms.id.clone(),
                    invoice: invoice.clone(),
                })
                .await;
            cancel.disarm();
            match paid {
                Ok(payment) => {
                    self.lifecycle
                        .payer_admitted(&terms, cap, Some((invoice, Some(payment))))
                }
                Err(error) => {
                    self.report_deposit_unresolved(&terms, cap, &invoice, false);
                    // Only a charge the ledger closed as failed is retried with a
                    // fresh invoice; an unresolved one may still settle and must
                    // never be paid twice.
                    if self.service.ledger.charge_state(&hash)?.as_deref() != Some("failed") {
                        self.release_buyer_admission_if_unapproved(
                            peer,
                            &terms.model,
                            &terms.id,
                            claimed,
                        );
                        return Err(error);
                    }
                    self.release_buyer_admission(peer, &terms.model, &terms.id);
                    crate::diagnostics::record_error(
                        &error.context("deposit failed; quoting again"),
                    );
                    // The ledger already closed the request as failed with its charge.
                    self.requote.lock_unpoisoned().insert(peer.into());
                    return Ok(vec![Message::DepositFailed { id: terms.id }]);
                }
            }
        }
        Ok(vec![Message::Paid { id: terms.id }])
    }
    fn receive_ready(&self, peer: &str, id: String) -> Result<Vec<Message>> {
        let terms = self
            .service
            .ledger
            .request_terms(&id)?
            .context("unknown ready ticket")?;
        ensure!(terms.peer == peer, "ready from wrong seller");
        // Older sellers still emit `Ready` in response to a post-settlement
        // `Paid`. Ignore closed or already-dispatched tickets silently so
        // mixed-version peers do not log errors or create phantom tickets, even
        // if `ready_seen` has evicted the ID.
        if self.service.ledger.request_state(&id)?.as_deref() != Some("approved")
            || self.service.ledger.is_metered_dispatched(&id)?
        {
            return Ok(vec![]);
        }
        if self.ready_seen.lock_unpoisoned().insert(&id) {
            let key = (peer.to_owned(), terms.model);
            let mut ready_ids = self.ready_ids.lock_unpoisoned();
            let queue = ready_ids.entry(key.clone()).or_default();
            if queue.len() < MAX_READY_PER_MODEL {
                queue.push_back(id);
                drop(ready_ids);
                self.buyer_ready.lock_unpoisoned().insert(key);
                self.changed.notify_waiters();
            }
        }
        Ok(vec![])
    }
    /// Record that `model` is wanted from `peer`; true when it was not before.
    fn ask(&self, peer: &str, model: &str) -> bool {
        let mut asked = self.asked.lock_unpoisoned();
        let models = asked.touch(peer, || Recent::new(WANTED_MODELS));
        let new = models.get(model).is_none();
        models.touch(model, || ());
        new
    }
    /// Forget that `model` was asked of `peer`.
    fn unask(&self, peer: &str, model: &str) {
        if let Some(models) = self.asked.lock_unpoisoned().map.get_mut(peer) {
            models.remove(model);
        }
    }
    /// A scoped Quote request: the Hello that names the wanted models, then the
    /// Quote. Nothing when no model is named: an empty Hello would read as every
    /// priced model, and if delivered late it could not undo a named one. Every Quote carries its Hello so a
    /// seller that lost this peer's scope (restart, eviction) cannot widen it.
    fn scoped_quote(&self, peer: &str) -> Vec<Message> {
        match self.hello(peer) {
            Message::Hello { models, .. } if models.is_empty() => vec![],
            hello => vec![hello, Message::Quote],
        }
    }
    /// The Hello for `peer`: only the models this node asked it for. The configured
    /// `buy_prices` are ceilings, not a list of models to pre-warm.
    fn hello(&self, peer: &str) -> Message {
        let models = self
            .asked
            .lock_unpoisoned()
            .get(peer)
            .map(|models| models.map.keys().cloned().collect())
            .unwrap_or_default();
        Message::Hello { version: 1, models }
    }
    /// Whether this node may buy from `peer` right now: the ledger's spending
    /// policy is automatic with budget left today (as built-in payments
    /// decided it), narrowed to `buy_peers` when the operator listed any.
    pub async fn buyer_enabled(&self, peer: &str) -> bool {
        if !self.buy_peers.is_empty() && !self.buy_peers.contains(peer) {
            return false;
        }
        let budget = self
            .service
            .routing_budget(RoutingBudgetRequest {
                request_intent: None,
            })
            .await;
        matches!(budget.intent, PaymentIntent::AllowPaid { .. }) && budget.available_msat > 0
    }
    /// The most one admission with `peer` may cost, or why it is refused. The
    /// seller's rates are bounded by the model's configured ceiling when there
    /// is one, else by the spending policy's rate ceiling. Rates above it are
    /// recorded so the waiting request, and later ones, are refused at once.
    async fn buyer_cap(&self, peer: &str, model: &str, pricing: &Pricing) -> Result<u64> {
        ensure!(self.buyer_enabled(peer).await, "seller not authorized");
        let budget = self
            .service
            .routing_budget(RoutingBudgetRequest {
                request_intent: None,
            })
            .await;
        let PaymentIntent::AllowPaid { max_total_msat, .. } = budget.intent else {
            bail!("paid inference is disabled by free-only policy");
        };
        pricing.validate().context("invalid seller pricing")?;
        let key = (peer.to_owned(), model.to_owned());
        if let Some(ceiling) = self.exceeded_ceiling(model, pricing)? {
            self.record_refusal(key, pricing);
            anyhow::bail!(
                "{}",
                refusal_sentence(peer, model, pricing, &ceiling, false)
            );
        }
        self.refused.lock_unpoisoned().remove(&key);
        if let Some(ceiling) = self.buying.get(model) {
            ensure!(
                pricing.cache_discount_percent >= ceiling.cache_discount_percent,
                "seller rates exceed authorized ceiling"
            );
        }
        Ok(if self.cap_msat > 0 {
            self.cap_msat.min(max_total_msat)
        } else {
            max_total_msat
        })
    }
    fn allow_periodic_recover(&self, id: &str) -> bool {
        let now = std::time::Instant::now();
        let mut tracker = self.buyer_recover_backoff.lock_unpoisoned();
        if let Some((attempts, next_at)) = tracker.get(id)
            && (*attempts >= MAX_PERIODIC_RECOVER_ATTEMPTS || now < *next_at)
        {
            return false;
        }
        let entry = tracker.touch(id, || (0, now));
        let delay = PERIODIC_RECOVER_BASE
            .saturating_mul(1u32 << entry.0.min(7))
            .min(PERIODIC_RECOVER_CAP);
        entry.0 = entry.0.saturating_add(1);
        entry.1 = now + delay;
        true
    }
    /// Periodically reconcile pending buyer charges (including manual sends)
    /// and request recovery for dispatched, still-open admissions on connected
    /// sellers so dropped settlements resolve without waiting for a reconnect.
    pub(crate) async fn reconcile_buyer_tick(&self) -> Result<Vec<(String, Message)>> {
        let approved = self.service.reconcile_buyer().await?.approved;
        let mut replies = Vec::new();
        for terms in approved {
            if !self.connected.is_connected(&terms.peer) {
                continue;
            }
            if !self.service.ledger.is_metered_dispatched(&terms.id)? {
                continue;
            }
            match self.service.ledger.metered_audit_gate(&terms.id)? {
                Some(AuditGate::Withheld) => {
                    let _ = self.service.finish_metered(&terms.id).await;
                    continue;
                }
                Some(AuditGate::Pending) => {
                    let in_memory = {
                        let dispatch = self.buyer_dispatch.lock_unpoisoned();
                        match dispatch.audit_by_ticket.get(&terms.id) {
                            Some(AuditGateEntry::Pending(pending)) => {
                                Some(pending.deferred_bill.is_some())
                            }
                            Some(AuditGateEntry::Allowed) => Some(false),
                            Some(AuditGateEntry::Withheld) | None => None,
                        }
                    };
                    match in_memory {
                        // Verdict is permanently unreachable after restart or
                        // cap eviction: fail closed now without spamming Recover.
                        None => {
                            let _ = self
                                .service
                                .ledger
                                .resolve_metered_audit_gate(&terms.id, AuditGate::Withheld)?;
                            self.finish_withheld_audit(
                                &terms.id,
                                &terms.peer,
                                None,
                                Some("restart_or_evicted"),
                            )
                            .await;
                            continue;
                        }
                        Some(true) => continue,
                        Some(false) => {}
                    }
                }
                None | Some(AuditGate::Allowed) => {}
            }
            if self
                .settlement_inflight
                .lock_unpoisoned()
                .contains(&terms.id)
            {
                continue;
            }
            if !self.allow_periodic_recover(&terms.id) {
                continue;
            }
            replies.push((terms.peer, Message::Recover { id: terms.id }));
        }
        Ok(replies)
    }

    pub async fn peer_up(&self, peer: &str) -> Result<Vec<Message>> {
        self.peer_up_for(peer, None).await
    }
    /// `peer_up` for a request that selected `model` on `peer`: the Hello names
    /// the model so the seller quotes (and this node pays) only for it. Without
    /// a model, a seller is asked to quote only models already asked for.
    pub async fn peer_up_for(&self, peer: &str, model: Option<&str>) -> Result<Vec<Message>> {
        // A name no seller would accept in a Hello is never asked for.
        let model = model.filter(|model| model.len() <= MODEL_NAME_BYTES);
        if !self.buyer_enabled(peer).await {
            return Ok(vec![]);
        }
        // Only discovery/reconnect reconciles uncertain submissions. Holding this
        // async lock makes a concurrent first request wait for startup recovery,
        // not start a duplicate payment or send another hello/recover sequence.
        let _handshake = self.connected.handshake.lock().await;
        let Some(epoch) = self.connected.begin(peer) else {
            // Connected already: quote again after a failed deposit, when a
            // cached `Unpriced` entry expired, or when this is the first
            // request for a model the seller was not asked for.
            let new_model = model.is_some_and(|model| self.ask(peer, model));
            let expired_unpriced =
                model.is_some_and(|model| self.clear_expired_unpriced(peer, model));
            let requote = self.requote.lock_unpoisoned().remove(peer);
            if new_model || expired_unpriced || requote {
                return Ok(self.scoped_quote(peer));
            }
            return Ok(vec![]);
        };
        let added = model.filter(|model| self.ask(peer, model));
        self.requote.lock_unpoisoned().remove(peer);
        // The seller quotes every model again on a fresh connection.
        self.refused
            .lock_unpoisoned()
            .retain(|(seller, _), _| seller != peer);
        let mut messages = Vec::new();
        // Observe uncertain payments before asking the authenticated seller for stored outcomes.
        for terms in self.service.reconcile_buyer().await?.approved {
            // Recovery does not ask for the request's model: a request the
            // seller never admits stays approved, and asking for its model on
            // every restart would pay a fresh deposit for it each time.
            if terms.peer == peer {
                match self.service.ledger.metered_audit_gate(&terms.id)? {
                    Some(AuditGate::Withheld) => {
                        let _ = self.service.finish_metered(&terms.id).await;
                        continue;
                    }
                    Some(AuditGate::Pending)
                        if matches!(
                            self.buyer_dispatch
                                .lock_unpoisoned()
                                .audit_by_ticket
                                .get(&terms.id),
                            None | Some(AuditGateEntry::Withheld)
                        ) =>
                    {
                        let _ = self
                            .service
                            .ledger
                            .resolve_metered_audit_gate(&terms.id, AuditGate::Withheld)?;
                        self.finish_withheld_audit(
                            &terms.id,
                            peer,
                            None,
                            Some("restart_or_evicted"),
                        )
                        .await;
                        continue;
                    }
                    _ => {}
                }
                messages.push(Message::Recover { id: terms.id });
            }
        }
        // A Hello naming no model would ask for every priced model, so
        // `scoped_quote` stays silent until a request names one.
        let mut scoped = self.scoped_quote(peer).into_iter();
        if let Some(hello) = scoped.next() {
            messages.insert(0, hello);
            messages.extend(scoped);
        }
        if !self.connected.complete(peer, epoch) {
            // `peer_down` cleared the scope while this handshake ran: do not leave
            // this handshake's model in it for the next connection.
            if let Some(model) = added {
                self.unask(peer, model);
            }
            bail!("peer disconnected during recovery");
        }
        Ok(messages)
    }
    pub fn peer_down(&self, peer: &str) {
        // A reconnect asks again for what its requests need, and a seller that
        // restarted has lost its scope anyway: do not carry old models over.
        // Clear before `disconnect`: a new handshake cannot begin until the old one
        // is disconnected, so it never has its scope cleared, and an old handshake
        // that still writes after this is undone by `unask`.
        self.asked.lock_unpoisoned().remove(peer);
        self.wanted.lock_unpoisoned().remove(peer);
        self.buyer_inflight
            .lock_unpoisoned()
            .retain(|(seller, _), _| seller != peer);
        self.buyer_unpriced.lock_unpoisoned().remove(peer);
        self.free_peers.lock_unpoisoned().remove(peer);
        let cleared: Vec<String> = {
            let mut ready_ids = self.ready_ids.lock_unpoisoned();
            let mut removed = Vec::new();
            ready_ids.retain(|(seller, _), ids| {
                if seller == peer {
                    removed.extend(ids.drain(..));
                    false
                } else {
                    true
                }
            });
            removed
        };
        self.buyer_ready
            .lock_unpoisoned()
            .retain(|(seller, _)| seller != peer);
        if !cleared.is_empty() {
            let mut seen = self.ready_seen.lock_unpoisoned();
            for id in cleared {
                seen.remove(&id);
            }
        }
        self.known.lock_unpoisoned().remove(peer);
        self.connected.disconnect(peer);
        // A later connection quotes again; until then requests reach `peer_up`.
        self.refused
            .lock_unpoisoned()
            .retain(|(seller, _), _| seller != peer);
    }
    fn owner(&self, peer: &str, id: &str) -> Result<()> {
        ensure!(
            self.service.ledger.metered_owner(id)?.as_deref() == Some(peer),
            "wrong admission owner"
        );
        Ok(())
    }
    fn allow_peer_refresh(&self, peer: &str, now: std::time::Instant) -> bool {
        let mut tracker = self.peer_refresh_times.lock_unpoisoned();
        let times = tracker.touch(peer, VecDeque::new);
        while times
            .front()
            .is_some_and(|at| now.saturating_duration_since(*at) >= RECOVER_COOLDOWN)
        {
            times.pop_front();
        }
        if times.len() >= MAX_PEER_RECOVER_REFRESHES {
            return false;
        }
        times.push_back(now);
        true
    }
    fn allow_recover_refresh(&self, peer: &str, id: &str) -> bool {
        let now = std::time::Instant::now();
        {
            let mut tracker = self.recover_last.lock_unpoisoned();
            if let Some(last) = tracker.get(id)
                && now.saturating_duration_since(*last) < RECOVER_COOLDOWN
            {
                return false;
            }
            if !self.allow_peer_refresh(peer, now) {
                return false;
            }
            *tracker.touch(id, || now) = now;
        }
        true
    }
    fn allow_paid_recover_refresh(&self, peer: &str, id: &str) -> bool {
        let now = std::time::Instant::now();
        {
            let mut tracker = self.paid_refresh_last.lock_unpoisoned();
            if let Some(last) = tracker.get(id)
                && now.saturating_duration_since(*last) < RECOVER_COOLDOWN
            {
                return false;
            }
            if !self.allow_peer_refresh(peer, now) {
                return false;
            }
            *tracker.touch(id, || now) = now;
        }
        true
    }
    fn allow_deposit_failed(&self, peer: &str) -> bool {
        let now = std::time::Instant::now();
        let mut tracker = self.deposit_failed_times.lock_unpoisoned();
        let times = tracker.touch(peer, VecDeque::new);
        while times
            .front()
            .is_some_and(|at| now.saturating_duration_since(*at) >= DEPOSIT_FAILED_WINDOW)
        {
            times.pop_front();
        }
        if times.len() >= MAX_DEPOSIT_FAILED_PER_WINDOW {
            return false;
        }
        times.push_back(now);
        true
    }
    async fn quote_lock(&self, peer: &str) -> tokio::sync::OwnedMutexGuard<()> {
        let lock = {
            let mut locks = self.quote_locks.lock_unpoisoned();
            locks.retain(|_, weak| weak.strong_count() > 0);
            if let Some(existing) = locks.get(peer).and_then(std::sync::Weak::upgrade) {
                existing
            } else {
                let fresh = Arc::new(tokio::sync::Mutex::new(()));
                locks.insert(peer.to_owned(), Arc::downgrade(&fresh));
                fresh
            }
        };
        lock.lock_owned().await
    }
    /// Quote `peer` a deposit-bearing ticket per model. `only` names the one
    /// model to refill (the one just consumed); otherwise the models the buyer
    /// named in its Hello, or every priced model when it named none.
    /// Check whether `(peer, model)` already has an outstanding admission that
    /// should be kept (and replayed) rather than replaced.
    ///
    /// Keeps any ticket that is already ready, matches `current` pricing, or
    /// still carries an active/unconfirmed deposit invoice. Only retires and
    /// discards an unpaid stale-rate ticket once its deposit (if any) is safely
    /// retired.
    async fn reusable_outstanding_admission(
        &self,
        peer: &str,
        model: &str,
        current: &Pricing,
    ) -> Result<Option<Option<Message>>> {
        let Some((old_id, ready, saved)) = self.tickets.outstanding_ticket(peer, model)? else {
            return Ok(None);
        };
        let parsed: Option<Message> = saved.as_deref().map(serde_json::from_str).transpose()?;
        let stale_deposit = match &parsed {
            Some(Message::Admission { terms, .. }) if &terms.pricing != current => {
                Some(terms.deposit_msat)
            }
            _ => None,
        };
        if !ready && let Some(deposit_msat) = stale_deposit {
            if deposit_msat == 0 {
                // Warm zero-deposit quote: guard ticket deletion on `ready=0`
                // first so a concurrent `receive_paid` readying the ticket wins.
                if self.tickets.discard_unpaid_if_present(&old_id, peer)? {
                    self.service.serve_abandon(&old_id)?;
                    return Ok(None);
                }
            } else if self
                .service
                .deposit_safely_retired(&old_id, || self.allow_recover_refresh(peer, &old_id))
                .await?
                && self.service.ledger.abandon_unpayable_metered(&old_id)?
            {
                // Cold deposit quote: ledger atomically refused abandonment if
                // a late deposit receipt landed first; safe to discard ticket.
                let _ = self.tickets.discard_unpaid_if_present(&old_id, peer)?;
                return Ok(None);
            }
        }
        Ok(Some(parsed))
    }
    /// Whether the Hello sent with `quote` named a protocol this seller does
    /// not speak.
    fn incompatible_quote(&self, peer: &str, quote: &str) -> bool {
        !quote.is_empty()
            && quote.len() <= MAX_ADMISSION_ID_BYTES
            && self
                .incompatible
                .lock_unpoisoned()
                .contains(&format!("{peer}\0{quote}"))
    }
    async fn quote(&self, peer: &str, only: Option<&str>) -> Result<Vec<Message>> {
        let _quote = self.quote_lock(peer).await;
        let mut replies = vec![];
        let wanted: Option<BTreeSet<String>> = self
            .wanted
            .lock_unpoisoned()
            .get(peer)
            .map(|models| models.map.keys().cloned().collect());
        let pricing = self.service.ledger.pricing()?;
        let in_scope = |model: &String| match only {
            Some(only) => only == model,
            None => wanted.as_ref().is_none_or(|w| w.contains(model)),
        };
        // A buyer at the strike limit gets the reason and no ticket, not even
        // an outstanding one: the gate would refuse it, so paying it is a
        // loss. The check waits out settlement grace, so it is skipped when
        // only free models were asked.
        let blocked = pricing.keys().any(&in_scope)
            && self.service.settled_strikes(peer).await?
                >= mesh_llm_payments::ledger::metered::STRIKE_LIMIT;
        for (model, pricing) in &pricing {
            if !in_scope(model) {
                continue;
            }
            if blocked {
                replies.push(Message::Refused {
                    model: Some(model.clone()),
                    reason: Refusal::DebtBlocked,
                });
                continue;
            }
            if let Some(replayed) = self
                .reusable_outstanding_admission(peer, model, pricing)
                .await?
            {
                if let Some(admission) = replayed {
                    replies.push(admission);
                }
                continue;
            }
            if self.peer_unpaid_exposure(peer)? >= MAX_CONCURRENT_UNPAID_PER_PEER {
                break;
            }

            let id = uuid::Uuid::new_v4().to_string();
            let admission = match self
                .service
                .serve_admit(ServeAdmitRequest {
                    billing_revision: BillingRevision::V3,
                    request_id: id.clone(),
                    buyer: peer.into(),
                    model: model.clone(),
                    pricing: pricing.clone(),
                })
                .await
            {
                Ok(admission) => admission,
                Err(error) => {
                    crate::diagnostics::record_error(&error);
                    replies.push(Message::Refused {
                        model: Some(model.clone()),
                        reason: Refusal::AdmissionRefused,
                    });
                    continue;
                }
            };
            let (deposit_msat, min_payment_msat, invoice) = match admission {
                ServeAdmitResponse::Deposit {
                    invoice,
                    min_payment_msat,
                    ..
                } => (
                    invoice.amount_msat.context("amountless deposit")?,
                    min_payment_msat,
                    Some(invoice),
                ),
                ServeAdmitResponse::Admitted {
                    min_payment_msat, ..
                } => (0, min_payment_msat, None),
                ServeAdmitResponse::Blocked { .. } => {
                    replies.push(Message::Refused {
                        model: Some(model.clone()),
                        reason: Refusal::DebtBlocked,
                    });
                    continue;
                }
                _ => continue,
            };
            self.tickets.insert(&id, peer, model)?;
            let message = Message::Admission {
                terms: AdmissionTerms {
                    id: id.clone(),
                    model: model.clone(),
                    pricing: pricing.clone(),
                    deposit_msat,
                    min_payment_msat,
                },
                invoice,
            };
            self.tickets
                .save_admission(&id, &serde_json::to_string(&message)?)?;
            replies.push(message);
        }
        if only.is_none()
            && let Some(wanted) = &wanted
        {
            for model in wanted {
                if !pricing.contains_key(model) {
                    replies.push(Message::Unpriced {
                        model: model.clone(),
                    });
                }
            }
        }
        Ok(replies)
    }
    /// Replenish a consumed ticket without waiting for its final payment. Cold
    /// peers still establish standing through settlement before receiving credit.
    pub async fn replenish(&self, event: &Value) -> Result<Option<(String, Vec<Message>)>> {
        if event["observation_point"] != "serving_host_ingress"
            || event["phase"] != "request_received"
        {
            return Ok(None);
        }
        let exchange = event["exchange_id"]
            .as_str()
            .context("exchange id missing")?;
        let Some((peer, id)) = self.tickets.exchange(exchange)? else {
            return Ok(None);
        };
        if !self.service.metered_trusted(&peer).await? {
            return Ok(None);
        }
        let model = self.tickets.model(&id)?;
        let replies = self.quote(&peer, model.as_deref()).await?;
        Ok(Some((peer, replies)))
    }

    pub fn vouch_once(&self, peer: &str, id: &str) -> Result<bool> {
        let terms = self
            .service
            .ledger
            .request_terms(id)?
            .context("unknown ready ticket")?;
        ensure!(terms.peer == peer, "ready from wrong seller");
        Ok(self.vouched.lock_unpoisoned().insert(id))
    }
    /// Buyer: the decision for a selected backend this node may not buy from
    /// right now, or `None` when it may and should dispatch. A ready ticket
    /// with `peer` would let the seller serve and bill a request the policy no
    /// longer permits, so that route is refused; without one the seller's own
    /// ingress gate decides, which keeps free routes working.
    pub async fn buyer_refusal(&self, peer: &str, model: &str) -> Option<OpenAiExchangeDecision> {
        if self.buyer_enabled(peer).await {
            return None;
        }
        let key = (peer.to_owned(), model.to_owned());
        if self.buyer_ready.lock_unpoisoned().contains(&key)
            || self
                .service
                .ledger
                .has_open_metered_admission(peer, model)
                .unwrap_or(true)
        {
            return Some(payment_required());
        }
        Some(OpenAiExchangeDecision::default())
    }
    /// Remember that `key`'s seller rates were refused, unless the record is
    /// full or the model name is implausibly long (a seller can send any name).
    /// An existing entry is always refreshed.
    fn record_refusal(&self, key: (String, String), pricing: &Pricing) {
        let mut refused = self.refused.lock_unpoisoned();
        // Expired entries free their room first, so invented names cannot hold
        // the record full for the life of a connection.
        refused.retain(|_, (_, at)| at.elapsed() < REFUSAL_TTL);
        let seller_held = refused
            .keys()
            .filter(|(seller, _)| *seller == key.0)
            .count();
        if !refused.contains_key(&key)
            && (refused.len() >= MAX_REFUSED
                || seller_held >= MAX_REFUSED_PER_SELLER
                || key.1.len() > 256)
        {
            return;
        }
        refused.insert(key, (pricing.clone(), std::time::Instant::now()));
        drop(refused);
        self.changed.notify_waiters();
    }
    /// Rates are checked here against the policy directly, not through
    /// `PaymentIntent::permits`: a per-model `buy_prices` entry may sit above
    /// the policy ceiling, so a later per-request intent (#27) must not
    /// replace this check without carrying that override.
    /// The rate ceiling `pricing` exceeds for `model`, or `None` within it:
    /// the operator's per-model `buy_prices` entry when there is one, else the
    /// spending policy's ceiling (its own, or the shipped default).
    fn exceeded_ceiling(&self, model: &str, pricing: &Pricing) -> Result<Option<Ceiling>> {
        let ceiling = match self.buying.get(model) {
            Some(price) => Ceiling {
                input: price.input_msat_per_million,
                output: price.output_msat_per_million,
                source: CeilingSource::Model,
            },
            None => {
                let policy = self.service.ledger.policy()?;
                let (input, output) = policy.rate_ceiling();
                // "Default" only when every limit the rates exceed is one the
                // payer never set.
                let unset_or_within =
                    |set: Option<u64>, rate: u64, limit: u64| set.is_none() || rate <= limit;
                let default = unset_or_within(
                    policy.max_input_msat_per_million,
                    pricing.input_msat_per_million,
                    input,
                ) && unset_or_within(
                    policy.max_output_msat_per_million,
                    pricing.output_msat_per_million,
                    output,
                );
                Ceiling {
                    input,
                    output,
                    source: if default {
                        CeilingSource::Default
                    } else {
                        CeilingSource::Policy
                    },
                }
            }
        };
        Ok((pricing.input_msat_per_million > ceiling.input
            || pricing.output_msat_per_million > ceiling.output)
            .then_some(ceiling))
    }
    /// Buyer: refuse a request at once when `peer`'s rates for `model` were
    /// refused and the current ceiling still refuses them. When the ceiling
    /// now allows them, forget the refusal and quote the seller again.
    pub fn rate_refusal(&self, peer: &str, model: &str) -> Result<Option<OpenAiExchangeDecision>> {
        let key = (peer.to_owned(), model.to_owned());
        let entry = self.refused.lock_unpoisoned().get(&key).cloned();
        let Some((pricing, at)) = entry else {
            return Ok(None);
        };
        if at.elapsed() < REFUSAL_TTL
            && let Some(ceiling) = self.exceeded_ceiling(model, &pricing)?
        {
            return Ok(Some(
                self.rate_refused(peer, model, &pricing, ceiling, false),
            ));
        }
        self.refused.lock_unpoisoned().remove(&key);
        self.requote.lock_unpoisoned().insert(peer.into());
        Ok(None)
    }
    /// The refusal for a claimed ready ticket whose terms exceed the current
    /// ceiling (it was readied under an earlier, higher one), or `None`.
    fn ready_refusal(
        &self,
        peer: &str,
        model: &str,
        id: &str,
    ) -> Result<Option<OpenAiExchangeDecision>> {
        let Some(terms) = self.service.ledger.request_terms(id)? else {
            return Ok(None);
        };
        Ok(self
            .exceeded_ceiling(model, &terms.pricing)?
            .map(|ceiling| self.rate_refused(peer, model, &terms.pricing, ceiling, true)))
    }
    /// The caller's answer for rates above the ceiling: 403, since paying
    /// again cannot pass it, with the terms in this plugin's response header.
    fn rate_refused(
        &self,
        peer: &str,
        model: &str,
        pricing: &Pricing,
        ceiling: Ceiling,
        prepared: bool,
    ) -> OpenAiExchangeDecision {
        let message = refusal_sentence(peer, model, pricing, &ceiling, prepared);
        let full = json!({
            "channel": CHANNEL,
            "refused": "rate_above_ceiling",
            "message": message,
            "model": model,
            "pricing": pricing,
            "ceiling": {
                "input_msat_per_million": ceiling.input,
                "output_msat_per_million": ceiling.output,
                "source": ceiling.source,
            },
        });
        // The host accepts a header value of at most 1024 printable ASCII
        // bytes: escape non-ASCII, and past the limit keep the sentence
        // before the structured terms it repeats.
        let brief =
            json!({"channel": CHANNEL, "refused": "rate_above_ceiling", "message": message});
        let bare = json!({"channel": CHANNEL, "refused": "rate_above_ceiling"});
        let header = [full, brief, bare]
            .iter()
            .map(ascii_json)
            .find(|value| value.len() <= 1024)
            .expect("the bare terms fit");
        OpenAiExchangeDecision {
            decision: Decision::Deny,
            status: Some(403),
            reason: (message.len() <= 1024).then_some(message),
            response_headers: vec![(self.header.clone(), header)],
            ..Default::default()
        }
    }
    #[cfg(test)]
    fn ready_ticket_count(&self, peer: &str, model: &str) -> usize {
        self.ready_ids
            .lock_unpoisoned()
            .get(&(peer.to_owned(), model.to_owned()))
            .map_or(0, VecDeque::len)
    }

    fn pop_ready_ticket(&self, key: &(String, String)) -> Option<String> {
        loop {
            let id = {
                let mut ready_ids = self.ready_ids.lock_unpoisoned();
                let queue = ready_ids.get_mut(key)?;
                let id = queue.pop_front()?;
                if queue.is_empty() {
                    ready_ids.remove(key);
                    self.buyer_ready.lock_unpoisoned().remove(key);
                }
                id
            };
            let still_open = self
                .service
                .ledger
                .request_state(&id)
                .ok()
                .flatten()
                .as_deref()
                == Some("approved")
                && !self
                    .service
                    .ledger
                    .is_metered_dispatched(&id)
                    .unwrap_or(false);
            if still_open {
                return Some(id);
            }
        }
    }
    fn push_ready_ticket_front(&self, key: (String, String), id: String) {
        self.ready_ids
            .lock_unpoisoned()
            .entry(key.clone())
            .or_default()
            .push_front(id);
        self.buyer_ready.lock_unpoisoned().insert(key);
        // Wake a concurrent request that missed the ticket while this one held
        // it, so it is not left to the 28 s wait.
        self.changed.notify_waiters();
    }
    /// Return a previously popped ready ticket if its connection epoch is still
    /// current; otherwise clear it from `ready_seen` so a future reconnect's
    /// `Ready` can accept the unmarked ticket again.
    fn return_ready_ticket(&self, key: (String, String), id: String, epoch: u64) {
        if self.connected.epoch(&key.0) == epoch {
            self.push_ready_ticket_front(key, id);
        } else {
            self.ready_seen.lock_unpoisoned().remove(&id);
        }
    }
    /// Only an authenticated seller's Ready permits dispatch, never Hello timing.
    pub async fn buyer_wait(
        &self,
        peer: &str,
        model: &str,
        exchange: Option<&str>,
        deadline: std::time::Duration,
    ) -> Result<OpenAiExchangeDecision> {
        self.buyer_wait_attempt(peer, model, exchange, None, deadline)
            .await
    }
    /// [`Self::buyer_wait`] with the host's routing attempt number from
    /// `backend_selected`, so an undispatched or denied attempt can be matched
    /// and its ticket reclaimed on `exchange_finished`.
    pub async fn buyer_wait_attempt(
        &self,
        peer: &str,
        model: &str,
        exchange: Option<&str>,
        attempt: Option<u64>,
        deadline: std::time::Duration,
    ) -> Result<OpenAiExchangeDecision> {
        self.buyer_wait_inner(peer, model, exchange, attempt, None, None, deadline)
            .await
    }
    /// [`Self::buyer_wait`] driven directly by a `backend_selected` host event,
    /// preserving routing `attempt` and any `receipt_audit: "pending"` gate
    /// requirement.
    pub async fn buyer_wait_for_event(
        &self,
        peer: &str,
        model: &str,
        event: &Value,
        deadline: std::time::Duration,
    ) -> Result<OpenAiExchangeDecision> {
        self.buyer_wait_for_quote(peer, model, event, None, deadline)
            .await
    }

    /// [`Self::buyer_wait_for_event`] for a request that asked the seller for
    /// a quote named `quote`: a refusal of that quote ends the wait.
    pub async fn buyer_wait_for_quote(
        &self,
        peer: &str,
        model: &str,
        event: &Value,
        quote: Option<&str>,
        deadline: std::time::Duration,
    ) -> Result<OpenAiExchangeDecision> {
        let exchange = event["exchange_id"].as_str();
        let attempt = event["attempt"].as_u64();
        let audit = (event["receipt_audit"].as_str() == Some("pending")).then(|| {
            event["receipt_audit_attempt_id"]
                .as_str()
                .filter(|id| !id.is_empty())
                .map(str::to_owned)
        });
        self.buyer_wait_inner(peer, model, exchange, attempt, audit, quote, deadline)
            .await
    }
    // One wait loop shared by the hook, the tests and the quote-aware wait;
    // each argument is a distinct input of the request being waited for.
    #[allow(clippy::too_many_arguments)]
    async fn buyer_wait_inner(
        &self,
        peer: &str,
        model: &str,
        exchange: Option<&str>,
        attempt: Option<u64>,
        audit_attempt_id: Option<Option<String>>,
        quote: Option<&str>,
        deadline: std::time::Duration,
    ) -> Result<OpenAiExchangeDecision> {
        ensure!(self.buyer_enabled(peer).await, "seller not authorized");
        let key = (peer.to_owned(), model.to_owned());
        let start = tokio::time::Instant::now();
        let until = start + deadline;
        loop {
            let notified = self.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(exchange) = exchange
                && self
                    .buyer_dispatch
                    .lock_unpoisoned()
                    .finished
                    .contains(exchange)
            {
                return Ok(payment_required());
            }
            if let Some(refusal) = self.rate_refusal(peer, model)? {
                return Ok(refusal);
            }
            // A seller's refusal of this request's own quote ends it before any
            // ticket is claimed or dispatch marker written.
            if let Some(reason) = quote.and_then(|quote| self.refused_quote(peer, quote, model)) {
                if let Some(exchange) = exchange {
                    self.lifecycle
                        .payer_refused(exchange, Some(peer), attempt, reason);
                }
                return Ok(payment_required());
            }
            let epoch = self.connected.epoch(peer);
            if let Some(id) = self.pop_ready_ticket(&key) {
                // The policy may have changed while this request waited for
                // Ready: claim the ticket only if buying is still permitted.
                if !self.buyer_enabled(peer).await {
                    self.return_ready_ticket(key, id, epoch);
                    return Ok(payment_required());
                }
                // A ticket readied under a higher ceiling stays ready, unsent,
                // for a later raise. Checked after the claim, so a Ready that
                // arrives meanwhile cannot slip past it.
                let refusal = self.ready_refusal(peer, model, &id);
                if !matches!(refusal, Ok(None)) {
                    self.return_ready_ticket(key, id, epoch);
                    return refusal.map(|refusal| refusal.unwrap_or_else(payment_required));
                }
                // Persist the dispatch marker (and any receipt-audit pending
                // gate) atomically outside the in-memory lock so disk fsync
                // never stalls concurrent waits or terminal hooks.
                if let Err(error) = self
                    .service
                    .ledger
                    .mark_metered_dispatched_with_audit(&id, audit_attempt_id.is_some())
                {
                    self.return_ready_ticket(key, id, epoch);
                    return Err(error);
                }
                let already_finished = {
                    let mut dispatch = self.buyer_dispatch.lock_unpoisoned();
                    if let Some(exchange) = exchange
                        && dispatch.finished.contains(exchange)
                    {
                        true
                    } else {
                        if let Some(exchange) = exchange {
                            dispatch.dispatched.touch(exchange, Vec::new).push(
                                DispatchedBuyerTicket {
                                    exchange: exchange.to_owned(),
                                    epoch,
                                    attempt,
                                    peer: peer.to_owned(),
                                    model: model.to_owned(),
                                    id: id.clone(),
                                },
                            );
                            if let Some(attempt_id) = &audit_attempt_id {
                                dispatch.audit_by_ticket.set(
                                    &id,
                                    AuditGateEntry::Pending(Box::new(PendingAuditGate {
                                        peer: peer.to_owned(),
                                        attempt_id: attempt_id.clone(),
                                        deferred_bill: None,
                                        created_at: tokio::time::Instant::now(),
                                    })),
                                );
                                dispatch
                                    .audit_by_exchange
                                    .touch(exchange, Vec::new)
                                    .push(id.clone());
                            }
                            self.lifecycle
                                .payer_dispatched(&id, exchange, Some(peer), attempt);
                        }
                        false
                    }
                };
                if already_finished {
                    if self.service.ledger.unmark_metered_dispatched(&id)? {
                        self.return_ready_ticket(key, id, epoch);
                    }
                    return Ok(payment_required());
                }
                self.release_buyer_admission(peer, model, &id);
                return Ok(OpenAiExchangeDecision::default());
            }
            if self.is_buyer_unpriced(peer, model) {
                return Ok(OpenAiExchangeDecision::default());
            }
            if !self.buy_peers.contains(peer)
                && !self.known.lock_unpoisoned().contains(peer)
                && self.is_free_peer_cached(peer)
            {
                return Ok(OpenAiExchangeDecision::default());
            }
            let probing_unknown =
                !self.buy_peers.contains(peer) && !self.known.lock_unpoisoned().contains(peer);
            let wait_until = if probing_unknown {
                (start + self.free_peer_probe).min(until)
            } else {
                until
            };
            if tokio::time::timeout_at(wait_until, notified).await.is_err() {
                if probing_unknown
                    && !self.known.lock_unpoisoned().contains(peer)
                    && start.elapsed() >= self.free_peer_probe
                {
                    self.free_peers.lock_unpoisoned().touch(peer, || ());
                    return Ok(OpenAiExchangeDecision::default());
                }
                if tokio::time::Instant::now() >= until {
                    return Ok(payment_required());
                }
            }
        }
    }
    fn try_enter_gate_wait(&self, peer: &str, ticketless: bool) -> Option<GateWaiterGuard<'_>> {
        let mut waiters = self.gate_waiters.lock_unpoisoned();
        let peer_count = waiters.per_peer.get(peer).copied().unwrap_or(0);
        if waiters.total >= MAX_GATE_WAITERS_TOTAL || peer_count >= MAX_GATE_WAITERS_PER_PEER {
            return None;
        }
        if ticketless {
            let ticketless_peer = waiters.ticketless_per_peer.get(peer).copied().unwrap_or(0);
            if waiters.ticketless_total >= MAX_TICKETLESS_GATE_WAITERS_TOTAL
                || ticketless_peer >= MAX_TICKETLESS_GATE_WAITERS_PER_PEER
            {
                return None;
            }
            waiters.ticketless_total += 1;
            *waiters
                .ticketless_per_peer
                .entry(peer.to_owned())
                .or_insert(0) += 1;
        }
        waiters.total += 1;
        *waiters.per_peer.entry(peer.to_owned()).or_insert(0) += 1;
        Some(GateWaiterGuard {
            waiters: &self.gate_waiters,
            peer: peer.to_owned(),
            ticketless,
        })
    }
    pub async fn gate_wait(
        &self,
        event: &Value,
        deadline: std::time::Duration,
    ) -> Result<OpenAiExchangeDecision> {
        let until = tokio::time::Instant::now() + deadline;
        let mut _waiter_guard = None;
        loop {
            let notified = self.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let decision = self.gate(event)?;
            if decision.status != Some(402) {
                return Ok(decision);
            }
            let Some(peer) = event["requested_by_node_id"].as_str() else {
                return Ok(decision);
            };
            if !self.known.lock_unpoisoned().contains(peer) {
                return Ok(decision);
            }
            // Don't park a strike-blocked peer for 28 s unless it already has a
            // ready ticket waiting for an unpaid final to settle.
            let model = event["model"].as_str().unwrap_or_default();
            if self.service.ledger.metered_unpaid_finals(peer)?
                >= mesh_llm_payments::ledger::metered::STRIKE_LIMIT
                && !self.tickets.has_ready(peer, model)?
            {
                return Ok(decision);
            }
            if _waiter_guard.is_none() {
                let ticketless = !self.tickets.outstanding(peer, model)?;
                let Some(guard) = self.try_enter_gate_wait(peer, ticketless) else {
                    return Ok(decision);
                };
                _waiter_guard = Some(guard);
            }
            if tokio::time::timeout_at(until, notified).await.is_err() {
                return Ok(decision);
            }
        }
    }
    fn inflight_exchange_count(&self, peer: &str) -> u64 {
        let snapshot: Vec<(String, String, std::time::Instant)> = {
            let inflight = self.inflight_exchanges.lock_unpoisoned();
            inflight
                .get(peer)
                .map(|entries| {
                    entries
                        .iter()
                        .map(|(ex, (id, at))| (ex.clone(), id.clone(), *at))
                        .collect()
                })
                .unwrap_or_default()
        };
        let mut stale = Vec::new();
        let mut active = 0u64;
        for (exchange, id, started) in snapshot {
            let still_open = started.elapsed() < INFLIGHT_EXCHANGE_TTL
                && self.service.ledger.metered_is_admitted(&id).unwrap_or(true);
            if still_open {
                active += 1;
            } else {
                stale.push(exchange);
            }
        }
        if !stale.is_empty() {
            let mut inflight = self.inflight_exchanges.lock_unpoisoned();
            if let Some(entries) = inflight.get_mut(peer) {
                for exchange in stale {
                    entries.remove(&exchange);
                }
                if entries.is_empty() {
                    inflight.remove(peer);
                }
            }
        }
        active
    }
    fn peer_unpaid_exposure(&self, peer: &str) -> Result<u64> {
        let unpaid = self.service.ledger.metered_unpaid_finals(peer)?;
        let inflight = self.inflight_exchange_count(peer);
        let outstanding = self.tickets.outstanding_count(peer)?;
        Ok(unpaid.saturating_add(inflight).saturating_add(outstanding))
    }
    fn note_inflight_exchange(&self, peer: &str, exchange: &str, id: String) {
        self.inflight_exchanges
            .lock_unpoisoned()
            .entry(peer.to_owned())
            .or_default()
            .insert(exchange.to_owned(), (id, std::time::Instant::now()));
    }
    fn finish_inflight_exchange(&self, peer: &str, exchange: &str) {
        let mut inflight = self.inflight_exchanges.lock_unpoisoned();
        if let Some(exchanges) = inflight.get_mut(peer) {
            exchanges.remove(exchange);
            if exchanges.is_empty() {
                inflight.remove(peer);
            }
        }
    }
    pub fn gate(&self, event: &Value) -> Result<OpenAiExchangeDecision> {
        if event["observation_point"] != "serving_host_ingress"
            || event["phase"] != "request_received"
        {
            return Ok(OpenAiExchangeDecision::default());
        }
        let model = event["model"].as_str().context("model missing")?;
        let Some(pricing) = self.service.ledger.pricing()?.remove(model) else {
            return Ok(OpenAiExchangeDecision::default());
        };
        let peer = event["requested_by_node_id"].as_str();
        let exchange = event["exchange_id"]
            .as_str()
            .context("exchange id missing")?;
        if let Some(peer) = peer
            && self.service.ledger.metered_unpaid_finals(peer)?
                < mesh_llm_payments::ledger::metered::STRIKE_LIMIT
            && self.tickets.consume(peer, model, exchange)?
        {
            self.provider_dispatched(exchange)?;
            if let Some((_, id)) = self.tickets.exchange(exchange)? {
                self.note_inflight_exchange(peer, exchange, id);
            }
            return Ok(OpenAiExchangeDecision {
                decision: Decision::Allow,
                ..Default::default()
            });
        }

        Ok(OpenAiExchangeDecision {
            decision: Decision::Deny,
            status: Some(402),
            response_headers: vec![(
                self.header.clone(),
                json!({"channel": CHANNEL, "model": model, "pricing": pricing}).to_string(),
            )],
            ..Default::default()
        })
    }
    /// Seller: name the admission just consumed by `exchange` for lifecycle
    /// observers, with the public terms it was quoted under.
    fn provider_dispatched(&self, exchange: &str) -> Result<()> {
        let Some((_, id)) = self.tickets.exchange(exchange)? else {
            return Ok(());
        };
        let Some(admission) = self.tickets.saved_admission(&id)? else {
            return Ok(());
        };
        if let Ok(Message::Admission { terms, .. }) = serde_json::from_str(&admission) {
            self.lifecycle.provider_dispatched(&id, exchange, &terms);
        }
        Ok(())
    }
    /// Buyer: record that `exchange_id` has ended (waking any lingering
    /// `buyer_wait`), return any ticket already claimed for an attempt the
    /// host proved was never sent to the seller, and resolve any receipt-audit
    /// gate for dispatched attempts on this exchange.
    async fn buyer_terminal(&self, event: &Value) -> Result<Option<(String, Message)>> {
        let Some(exchange) = event["exchange_id"].as_str() else {
            return Ok(None);
        };
        let history = event["attempt_history"].as_array();
        // A model re-pick within one session uses a fresh per-dispatch
        // `exchange_id` on `backend_selected` and `attempt_history`, while
        // `exchange_finished` keeps the session's initial `exchange_id`.
        let mut exchanges = vec![exchange];
        for ex in history
            .into_iter()
            .flatten()
            .filter_map(|entry| entry["exchange_id"].as_str())
            .chain(event["served_exchange_id"].as_str())
        {
            if !exchanges.contains(&ex) {
                exchanges.push(ex);
            }
        }
        let (claimed, gated_ids) = {
            let mut dispatch = self.buyer_dispatch.lock_unpoisoned();
            let mut claimed = Vec::new();
            let mut gated_ids = Vec::new();
            for ex in &exchanges {
                dispatch.finished.insert(ex);
                if let Some(tickets) = dispatch.dispatched.remove(ex) {
                    claimed.extend(tickets);
                }
                if let Some(ids) = dispatch.audit_by_exchange.remove(ex) {
                    gated_ids.extend(ids);
                }
            }
            (claimed, gated_ids)
        };
        self.changed.notify_waiters();

        let mut reclaimed = BTreeSet::new();
        if !claimed.is_empty() {
            let admission_denied = event["admission_denied"].as_bool().unwrap_or(false);
            let required_failure = event["required_admission_failure"]
                .as_bool()
                .unwrap_or(false);
            let served_exchange = event["served_exchange_id"].as_str();
            let served_attempt = event["served_attempt"].as_u64();
            let served_peer = event["served_target_peer_id"].as_str();
            let selected_model = event["model"].as_str();
            let selected_peer = event["target_peer_id"].as_str();
            let selected_attempt = event["attempt"].as_u64();
            let last_history_exchange = history
                .and_then(|entries| entries.last())
                .and_then(|entry| entry["exchange_id"].as_str());

            for ticket in claimed {
                let was_served = served_exchange.is_none_or(|se| se == ticket.exchange)
                    && served_peer == Some(ticket.peer.as_str())
                    && (ticket.attempt.is_none() || served_attempt == ticket.attempt);
                if was_served {
                    continue;
                }
                let attempt_denied = ticket.attempt.is_some_and(|attempt| {
                    history.into_iter().flatten().any(|entry| {
                        entry["admission_denied"].as_bool().unwrap_or(false)
                            && entry["exchange_id"]
                                .as_str()
                                .is_none_or(|id| id == ticket.exchange)
                            && entry["model"]
                                .as_str()
                                .is_none_or(|model| model == ticket.model)
                            && entry["attempt"].as_u64() == Some(attempt)
                    })
                });
                // Exchange-level `admission_denied` and `required_admission_failure`
                // belong to the final selected candidate across failover and
                // model re-picks; match dispatch exchange, model, peer, and
                // attempt so an earlier sent attempt is never reclaimed.
                let history_max_for_dispatch = history
                    .into_iter()
                    .flatten()
                    .filter(|entry| {
                        entry["exchange_id"]
                            .as_str()
                            .is_none_or(|id| id == ticket.exchange)
                            && entry["model"]
                                .as_str()
                                .is_none_or(|model| model == ticket.model)
                    })
                    .filter_map(|entry| entry["attempt"].as_u64())
                    .max();
                let is_last_selection = last_history_exchange
                    .is_none_or(|last_ex| last_ex == ticket.exchange)
                    && selected_model.is_none_or(|model| model == ticket.model)
                    && selected_peer.is_none_or(|peer| peer == ticket.peer)
                    && selected_attempt
                        .is_none_or(|attempt| ticket.attempt.is_none_or(|ta| ta == attempt))
                    && ticket
                        .attempt
                        .is_none_or(|ta| history_max_for_dispatch.is_none_or(|last| ta >= last));
                let failed_at_admission =
                    (admission_denied || required_failure) && is_last_selection;
                if !(attempt_denied || failed_at_admission) {
                    continue;
                }
                if self.service.ledger.unmark_metered_dispatched(&ticket.id)? {
                    reclaimed.insert(ticket.id.clone());
                    self.buyer_dispatch
                        .lock_unpoisoned()
                        .audit_by_ticket
                        .remove(&ticket.id);
                    self.lifecycle.payer_reclaimed(&ticket.id);
                    self.return_ready_ticket((ticket.peer, ticket.model), ticket.id, ticket.epoch);
                }
            }
        }

        self.resolve_buyer_audit_gates(event, gated_ids, &reclaimed)
            .await
    }

    async fn resolve_buyer_audit_gates(
        &self,
        event: &Value,
        gated_ids: Vec<String>,
        reclaimed: &BTreeSet<String>,
    ) -> Result<Option<(String, Message)>> {
        let exchange = event["exchange_id"].as_str();
        let event_peer = event["target_peer_id"].as_str();
        let event_attempt_id = event["receipt_audit_attempt_id"].as_str();
        let verdict = ReceiptAuditVerdict::parse(event["receipt_audit"].as_str());
        let mut reply = None;

        for id in gated_ids {
            if reclaimed.contains(&id) {
                continue;
            }
            // Inspect while keeping the Pending entry in place so a concurrent
            // `receive_settlement` never mistakes this window for a restart.
            let candidate = {
                let dispatch = self.buyer_dispatch.lock_unpoisoned();
                match dispatch.audit_by_ticket.get(&id) {
                    Some(AuditGateEntry::Pending(pending)) => {
                        let matched = event_peer == Some(pending.peer.as_str())
                            && pending
                                .attempt_id
                                .as_deref()
                                .is_some_and(|expected| event_attempt_id == Some(expected));
                        let reason = if !matched {
                            Some("verdict_mismatch")
                        } else if pending.created_at.elapsed() >= self.audit_gate_ttl {
                            Some("audit_gate_expired")
                        } else if pending
                            .deferred_bill
                            .as_ref()
                            .is_some_and(bill_invoice_expired)
                        {
                            Some("invoice_expired")
                        } else if !verdict.allows_payment() {
                            Some(verdict.withhold_reason())
                        } else {
                            None
                        };
                        Some((pending.peer.clone(), reason))
                    }
                    _ => None,
                }
            };
            let Some((peer, deny_reason)) = candidate else {
                continue;
            };
            let target = if deny_reason.is_none() {
                AuditGate::Allowed
            } else {
                AuditGate::Withheld
            };
            let persisted_allowed = self
                .service
                .ledger
                .resolve_metered_audit_gate(&id, target)?
                && target == AuditGate::Allowed;
            let final_gate = if persisted_allowed {
                AuditGate::Allowed
            } else {
                let _ = self
                    .service
                    .ledger
                    .resolve_metered_audit_gate(&id, AuditGate::Withheld)?;
                AuditGate::Withheld
            };
            let resolved_entry = if final_gate == AuditGate::Allowed {
                AuditGateEntry::Allowed
            } else {
                AuditGateEntry::Withheld
            };
            let deferred_bill = {
                let mut dispatch = self.buyer_dispatch.lock_unpoisoned();
                match dispatch.audit_by_ticket.get_mut(&id) {
                    Some(entry @ AuditGateEntry::Pending(_)) => {
                        let prev = std::mem::replace(entry, resolved_entry);
                        match prev {
                            AuditGateEntry::Pending(pending) => pending.deferred_bill,
                            AuditGateEntry::Allowed | AuditGateEntry::Withheld => None,
                        }
                    }
                    _ => None,
                }
            };
            if final_gate == AuditGate::Allowed {
                if let Some(bill) = deferred_bill {
                    if bill_invoice_expired(&bill) {
                        self.finish_withheld_audit(&id, &peer, exchange, Some("invoice_expired"))
                            .await;
                    } else if let Some(paid) = self.settle_buyer_bill(id, bill).await? {
                        reply = Some((peer, paid));
                    }
                }
            } else {
                self.finish_withheld_audit(
                    &id,
                    &peer,
                    exchange,
                    Some(deny_reason.unwrap_or("already_withheld")),
                )
                .await;
            }
        }
        Ok(reply)
    }
    pub async fn terminal(&self, event: &Value) -> Result<Option<(String, Message)>> {
        if event["phase"] != "exchange_finished" {
            return Ok(None);
        }
        if event["ingress_observation_point"] != "serving_host_ingress" {
            return self.buyer_terminal(event).await;
        }
        let exchange = event["exchange_id"]
            .as_str()
            .context("exchange id missing")?;
        let active = self.tickets.exchange(exchange)?;
        let Some((peer, id)) = active else {
            return Ok(None);
        };
        let _inflight_guard = InflightExchangeGuard {
            engine: self,
            peer: peer.clone(),
            exchange: exchange.to_owned(),
        };
        let usage = reported_usage(event);
        let message = if let Some(usage) = usage {
            let bill = self
                .service
                .serve_settle(ServeSettleRequest {
                    request_id: id.clone(),
                    usage,
                })
                .await?;
            self.lifecycle
                .provider_billed(&id, usage.completion_tokens, bill.invoice.as_ref());
            Message::Settlement { id, bill }
        } else {
            self.service.serve_abandon(&id)?;
            self.lifecycle.provider_abandoned(&id);
            Message::Abandoned { id }
        };
        Ok(Some((peer, message)))
    }
}

/// The rate ceiling a seller's rates were checked against.
struct Ceiling {
    input: u64,
    output: u64,
    source: CeilingSource,
}

/// Where a rate ceiling comes from, so the refusal can say so.
#[derive(Clone, Copy, serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum CeilingSource {
    /// The operator's `buy_prices` entry for the model.
    Model,
    /// The spending policy's own ceiling.
    Policy,
    /// The shipped default: the payer set none.
    Default,
}

/// `12345678` as `12,345,678`, the way the refusal and config screen show rates.
fn grouped(n: u64) -> String {
    if n == u64::MAX {
        return "no limit".into();
    }
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// One plain sentence for a payer whose ceiling refused a seller's rates.
/// `prepared`: an admission paid under an earlier, higher ceiling is held
/// unsent rather than never paid.
fn refusal_sentence(
    peer: &str,
    model: &str,
    pricing: &Pricing,
    ceiling: &Ceiling,
    prepared: bool,
) -> String {
    let (peer, model) = (bounded(peer), bounded(model));
    let price = format!(
        "{}: seller {peer}'s price for {model} ({} msat per million input tokens, {} per million output)",
        if prepared { "Not sent" } else { "Not paid" },
        grouped(pricing.input_msat_per_million),
        grouped(pricing.output_msat_per_million),
    );
    let limits = format!(
        "{} and {} msat per million",
        grouped(ceiling.input),
        grouped(ceiling.output)
    );
    match ceiling.source {
        CeilingSource::Default => format!(
            "{price} is above the default ceiling ({limits}), which you have not set; raise it, or set a price for this model, to pay it."
        ),
        CeilingSource::Policy => format!(
            "{price} is above your ceiling ({limits}); raise it, or set a price for this model, to pay it."
        ),
        CeilingSource::Model => {
            format!("{price} is above your price for this model ({limits}); raise it to pay it.")
        }
    }
}

/// Whether `c` passes into a header value as itself.
fn printable(c: char) -> bool {
    (' '..='~').contains(&c)
}

/// An identifier cut, with "...", to at most 300 header bytes once escaped,
/// so the refusal sentence with a seller and a model always fits the
/// 1024-byte header. A 64-character hex node id is never cut.
fn bounded(id: &str) -> String {
    const BUDGET: usize = 300;
    // `"` and `\` take two bytes once JSON-escaped.
    let cost = |c: char| match c {
        '"' | '\\' => 2,
        c if printable(c) => 1,
        c => 6 * c.len_utf16(),
    };
    if id.chars().map(cost).sum::<usize>() <= BUDGET {
        return id.to_owned();
    }
    let mut used = 3;
    let mut out: String = id
        .chars()
        .take_while(|&c| {
            used += cost(c);
            used <= BUDGET
        })
        .collect();
    out.push_str("...");
    out
}

/// `value` as JSON in printable ASCII: other characters, which can only
/// occur inside strings, become `\u` escapes (UTF-16, as JSON specifies).
fn ascii_json(value: &Value) -> String {
    let mut out = String::new();
    for c in value.to_string().chars() {
        if printable(c) {
            out.push(c);
        } else {
            let mut units = [0u16; 2];
            for unit in c.encode_utf16(&mut units) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    out
}

fn payment_required() -> OpenAiExchangeDecision {
    OpenAiExchangeDecision {
        decision: Decision::Deny,
        status: Some(402),
        ..Default::default()
    }
}

/// The host may normalize cached counters; preserve both supported evidence shapes.
pub fn reported_usage(event: &Value) -> Option<mesh_llm_payments_types::metering::MeteredUsage> {
    let mut normalized = event.clone();
    if let Some(cached) = event["usage"]
        .get("cached_prompt_tokens")
        .filter(|v| !v.is_null())
    {
        normalized["usage"]["prompt_tokens_details"] = json!({"cached_tokens": cached});
    }
    mesh_llm_payments_types::metering::MeteredUsage::from_response(&normalized)
}

pub fn parse_prices(raw: &str) -> Result<BTreeMap<String, Pricing>> {
    let prices: BTreeMap<String, Pricing> = serde_json::from_str(raw)?;
    for price in prices.values() {
        price.validate()?;
    }
    Ok(prices)
}

#[cfg(test)]
mod tests;
