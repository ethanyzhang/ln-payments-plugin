//! Standalone plugin. Money-moving behavior requires explicit isolated-state config.
use crate::{CHANNEL, Config, Engine, Message};
use anyhow::{Context, Result, ensure};
use mesh_llm_payments::ledger::Policy;
use mesh_llm_payments::service::PaymentService;
use mesh_llm_plugin::{
    PluginContext, PluginMetadata, PluginRuntime, SimplePlugin, mesh_channel, mesh_event_peer_down,
    mesh_event_peer_up, plugin_manifest, plugin_server_info,
};

use std::sync::Arc;

pub(crate) fn manifest(header: &str) -> mesh_llm_plugin::proto::PluginManifest {
    let mut hook = mesh_llm_plugin::openai_exchange::openai_exchange_hook("payment_gate");
    hook.phases = vec![
        "request_received".into(),
        "backend_selected".into(),
        "exchange_finished".into(),
    ];
    hook.required = true;
    hook.admission = true;
    hook.headers = vec![header.into()];
    hook.deadline_ms = 30_000;
    use mesh_llm_plugin::{
        config_boolean, config_integer, config_path, config_schema, config_setting, config_string,
    };
    // The rate ceiling `automatic` mode pays is one setting, the stored
    // policy, changed with the `policy` command so that a restart never
    // changes it. The config screen shows the shipped default, read-only.
    let ceiling = |name: &str, default: Option<u64>| {
        let setting = config_setting(name, config_integer())
            .control_availability(
                false,
                mesh_llm_plugin::proto::PluginConfigControlAvailabilitySource::Static,
            )
            .control_availability_note(
                "The default rate ceiling. The ceiling in effect is part of the spending policy: set it with the `policy` command.",
            )
            .control_write_policy(
                mesh_llm_plugin::proto::PluginConfigDisabledWritePolicy::OmitWhenDisabled,
            );
        match default {
            Some(value) => setting.default_value(&value),
            None => setting,
        }
    };
    let default_ceiling = mesh_llm_payments_types::control::DEFAULT_RATE_CEILING;
    plugin_manifest()
        .item(
            config_schema("pay-lightning")
                .setting(config_setting("config_path", config_path()))
                .setting(config_setting("wallet_binding", config_string()).default_value(&"wallet"))
                .setting(
                    config_setting("allow_wallet_provisioning", config_boolean())
                        .default_value(&true),
                )
                .setting(ceiling(
                    "max_input_msat_per_million",
                    default_ceiling.map(|(input, _)| input),
                ))
                .setting(ceiling(
                    "max_output_msat_per_million",
                    default_ceiling.map(|(_, output)| output),
                )),
        )
        .item(hook)
        .item(mesh_channel(CHANNEL))
        .item(mesh_llm_plugin::local_channel(crate::lifecycle::CHANNEL))
        .operation_binding(mesh_llm_plugin::operation_binding(
            "wallet",
            "wallet.v1",
            "wallet_open",
            [
                "wallet_balance",
                "wallet_transactions",
                "wallet_create_invoice",
                "wallet_pay",
                "wallet_lookup",
                "wallet_wait_for_payment",
                "wallet_wait_for_arrival",
                "wallet_onchain_address",
                "wallet_pay_onchain",
            ],
            true,
        ))
        .peer_blocks()
        .item(mesh_event_peer_up())
        .item(mesh_event_peer_down())
        // Published so the host's local API (`mesh-llm wallet …`) may dispatch it;
        // the host refuses operations a manifest does not list.
        .item(mesh_llm_plugin::operation::<serde_json::Value>(
            CONTROL_OPERATION,
            CONTROL_DESCRIPTION,
        ))
        .build()
}

const CONTROL_OPERATION: &str = "control";
const CONTROL_DESCRIPTION: &str =
    "Run one local operator command (balance, fund, send, policy, pricing, …).";

/// Turns the host's handshake settings into the wallet adapter and config.
type Setup = Box<
    dyn FnOnce(
            &str,
        ) -> Result<(
            Arc<dyn mesh_llm_wallet::provisioning::WalletFactory>,
            Config,
        )> + Send,
>;
type EngineSlot = Arc<std::sync::OnceLock<Arc<Engine>>>;

/// What `run_bound` needs from the operator's settings.
pub struct BoundSettings {
    pub wallet_binding: String,
    pub allow_wallet_provisioning: bool,
    pub config: Config,
}

/// Run the payment protocol with an in-process wallet adapter and a fixed
/// config; the host's settings are ignored.
pub async fn run(
    name: String,
    version: &str,
    factory: impl mesh_llm_wallet::provisioning::WalletFactory + 'static,
    config: Config,
) -> Result<()> {
    let factory: Arc<dyn mesh_llm_wallet::provisioning::WalletFactory> = Arc::new(factory);
    run_with_setup(
        name,
        version,
        Box::new(move |_| Ok((factory, config))),
        None,
    )
    .await
}

/// Run against the host-owned wallet binding. `settings` receives the
/// operator's `[plugin.settings]` JSON from the initialize handshake.
pub async fn run_bound(
    name: String,
    version: &str,
    settings: impl FnOnce(&str) -> Result<BoundSettings> + Send + 'static,
) -> Result<()> {
    let context = Arc::new(std::sync::OnceLock::new());
    let wallet_context = context.clone();
    let setup: Setup = Box::new(move |json| {
        let settings = settings(json)?;
        let factory: Arc<dyn mesh_llm_wallet::provisioning::WalletFactory> =
            Arc::new(crate::wallet_binding::InitializedWalletFactory {
                context: wallet_context,
                binding: settings.wallet_binding,
                allow_provisioning: settings.allow_wallet_provisioning,
            });
        Ok((factory, settings.config))
    });
    run_with_setup(name, version, setup, Some(context)).await
}

fn build_engine(
    namespace: &str,
    factory: Arc<dyn mesh_llm_wallet::provisioning::WalletFactory>,
    config: Config,
) -> Result<Arc<Engine>> {
    crate::diagnostics::configure(config.timing_log.clone(), config.error_log.clone())?;
    let service = open_service(factory, &config)?;
    let mut engine = Engine::new(service, namespace, config.cap_msat, &config.data_dir)?;
    engine.buying = config.buy_prices;
    engine.buy_peers = config.buy_peers;
    Ok(Arc::new(engine))
}

/// Open the ledger and apply the config's defaults. The configured policy is the
/// first-run default; a policy stored by the operator at runtime must survive a
/// plugin restart.
fn open_service(
    factory: Arc<dyn mesh_llm_wallet::provisioning::WalletFactory>,
    config: &Config,
) -> Result<Arc<PaymentService>> {
    let service = Arc::new(PaymentService::with_factory(&config.data_dir, factory)?);
    if !service.ledger.seed_policy(&config.policy)?
        && let Some(notice) = policy_notice(&service.ledger.policy()?, &config.policy)
    {
        // One line per start: the stored policy wins, so say what is in force.
        eprintln!("pay-lightning: {notice}");
    }
    for (model, price) in &config.prices {
        service.ledger.set_pricing(model, Some(price))?;
    }
    Ok(service)
}

/// The startup notice when the stored policy (which wins) differs from the config's.
fn policy_notice(stored: &Policy, configured: &Policy) -> Option<String> {
    (stored != configured).then(|| {
        format!(
            "keeping the stored spending policy ({stored:?}); the config policy ({configured:?}) \
             is only the first-run default. Change it with the `policy` control command."
        )
    })
}

type Prepared = (
    Arc<dyn mesh_llm_wallet::provisioning::WalletFactory>,
    Config,
);

fn prepare(
    setup: &std::sync::Mutex<Option<Setup>>,
    settings_json: &str,
) -> mesh_llm_plugin::PluginResult<Prepared> {
    let result: Result<Prepared> = (|| {
        let setup = setup
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .context("pay-lightning initialized twice")?;
        let (factory, config) = setup(settings_json)?;
        config.validate()?;
        Ok((factory, config))
    })();
    result.map_err(|error| {
        mesh_llm_plugin::PluginError::invalid_request(format!("pay-lightning settings: {error:#}"))
    })
}

async fn start(
    slot: &EngineSlot,
    namespace: &str,
    (factory, config): Prepared,
    context: &mut PluginContext<'static>,
    wallet_context: Option<Arc<std::sync::OnceLock<PluginContext<'static>>>>,
) -> Result<()> {
    let engine = build_engine(namespace, factory, config)?;
    ensure!(
        slot.set(engine.clone()).is_ok(),
        "pay-lightning initialized twice"
    );
    for model in engine.service.ledger.pricing()?.keys() {
        context
            .require_channels_for_model(model, &[(CHANNEL, &[])])
            .await?;
    }
    if let Some(wallet_context) = wallet_context {
        ensure!(
            context.host_supports(mesh_llm_plugin::operation_binding::CAPABILITY),
            "host does not support operation bindings"
        );
        let _ = wallet_context.set(context.owned());
    }
    engine.lifecycle.attach(context.owned());
    engine.start().await?;
    observe_receipts(Arc::downgrade(&engine), Some(context.owned()));
    reconcile_buyer_loop(Arc::downgrade(&engine), Some(context.owned()));
    Ok(())
}

fn engine_of(slot: &EngineSlot) -> Result<Arc<Engine>> {
    slot.get()
        .cloned()
        .context("pay-lightning is not initialized")
}

async fn run_with_setup(
    name: String,
    version: &str,
    setup: Setup,
    wallet_context: Option<Arc<std::sync::OnceLock<PluginContext<'static>>>>,
) -> Result<()> {
    let namespace: String = name.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
    let header = format!("x-plugin-{namespace}-pay-terms");
    let manifest = manifest(&header);
    let slot: EngineSlot = Arc::new(std::sync::OnceLock::new());
    let setup = Arc::new(std::sync::Mutex::new(Some(setup)));
    // Settings are parsed and validated in the handshake, so a bad config is
    // refused there; state opens afterwards, off the initialize deadline.
    let prepared = Arc::new(std::sync::Mutex::new(None));

    let metadata = payment_metadata(&name, version, manifest);
    let operations = control_operations(slot.clone());
    let messages = slot.clone();
    let dispatcher = ChannelDispatcher::new(
        MAX_DETACHED_CHANNEL_TASKS,
        MAX_PEER_QUEUED_TASKS,
        MAX_DISPATCH_PEERS,
    );
    let events = slot.clone();
    let startup = slot.clone();
    let engine = slot.clone();
    let initialize = prepared.clone();
    let plugin = SimplePlugin::new(metadata)
        .with_operation_router(operations)
        .on_initialize(move |request, _context| {
            let setup = setup.clone();
            let prepared = initialize.clone();
            Box::pin(async move {
                let ready = prepare(&setup, &request.settings_json)?;
                *prepared
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(ready);
                Ok(())
            })
        })
        // After the handshake: opening a wallet must not consume the host's
        // initialize-response timeout. Manifest inspection never reaches here.
        .on_initialized(move |context| {
            let slot = startup.clone();
            let prepared = prepared.clone();
            let namespace = namespace.clone();
            let mut context = context.owned();
            let wallet_context = wallet_context.clone();
            Box::pin(async move {
                let ready = prepared
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take()
                    .context("pay-lightning settings missing")?;
                start(&slot, &namespace, ready, &mut context, wallet_context).await
            })
        })
        .on_channel_message(move |message, context| {
            let slot = messages.clone();
            let dispatcher = dispatcher.clone();
            let mut context = context.owned();
            Box::pin(async move {
                let engine = engine_of(&slot)?;
                let peer = message.source_peer_id.clone();
                let lane = serde_json::from_slice::<Message>(&message.body)
                    .map(|body| message_lane(&body))
                    .unwrap_or(DispatchLane::Inline);
                let work = async move {
                    let result: Result<()> = async {
                        ensure!(message.channel == CHANNEL, "unexpected channel");
                        let message_body: Message = serde_json::from_slice(&message.body)?;
                        let _timing = crate::diagnostics::Timing::start(
                            "channel_receive_handler",
                            message_body.kind(),
                        );
                        let ready = match &message_body {
                            Message::Ready { id } => Some(id.clone()),
                            _ => None,
                        };
                        let quote = &message.correlation_id;
                        for reply in engine
                            .channel_correlated(&message.source_peer_id, message_body, quote)
                            .await?
                        {
                            let quote = engine.correlation(&reply, quote);
                            send_correlated(&mut context, &message.source_peer_id, &reply, &quote)
                                .await?;
                        }
                        if let Some(id) = ready
                            && engine.vouch_once(&message.source_peer_id, &id)?
                        {
                            context
                                .request_peer_block(mesh_llm_plugin::proto::PeerBlockRequest {
                                    change:
                                        mesh_llm_plugin::proto::peer_block_request::Change::Unblock
                                            as i32,
                                    peer_id: message.source_peer_id.clone(),
                                    ..Default::default()
                                })
                                .await?;
                        }
                        Ok(())
                    }
                    .await;
                    if let Err(error) = &result {
                        record_error(error);
                    }
                    result
                };
                dispatch_channel_work(&dispatcher, &peer, lane, work).await
            })
        })
        .on_mesh_event(move |event, context| {
            let slot = events.clone();
            let mut context = context.owned();
            Box::pin(async move {
                let engine = engine_of(&slot)?;
                if event.kind == mesh_llm_plugin::proto::mesh_event::Kind::PeerDown as i32
                    && let Some(peer) = &event.peer
                {
                    engine.peer_down(&peer.peer_id);
                }
                if event.kind == mesh_llm_plugin::proto::mesh_event::Kind::PeerUp as i32
                    && engine.cap_msat > 0
                    && let Some(peer) = event.peer
                    && engine.buy_peers.contains(&peer.peer_id)
                {
                    tokio::spawn(async move {
                        let result: Result<()> = async {
                            for message in engine.peer_up(&peer.peer_id).await? {
                                let quote = engine.correlation(&message, "");
                                if let Err(error) =
                                    send_correlated(&mut context, &peer.peer_id, &message, &quote)
                                        .await
                                {
                                    engine.peer_down(&peer.peer_id);
                                    return Err(error);
                                }
                            }
                            Ok(())
                        }
                        .await;
                        if let Err(error) = result {
                            record_error(&error);
                        }
                    });
                }

                Ok(())
            })
        })
        .with_openai_exchange_handler(move |_name, event, context| {
            let slot = engine.clone();
            let mut context = context.owned();
            Box::pin(async move {
                let engine = engine_of(&slot)
                    .map_err(|error| hook_failed(&event, HookStage::Startup, error))?;
                // Terminal wallet work is detached; it must not consume the hook's deadline.
                if event["phase"] == "exchange_finished" {
                    tokio::spawn(async move {
                        let result: Result<()> = async {
                            if let Some((peer, message)) = engine.terminal(&event).await? {
                                send(&mut context, &peer, &message).await?;
                            }
                            Ok(())
                        }
                        .await;
                        if let Err(error) = result {
                            record_error(&error);
                        }
                    });
                    return Ok(Default::default());
                }
                // A buyer-side event never reaches the seller gate below, which
                // would allow it: an exhausted budget must refuse a paid route.
                if event["phase"] == "backend_selected"
                    && let Some(peer) = event["target_peer_id"].as_str()
                {
                    return select_backend(&engine, peer, &event, &mut context).await;
                }
                let decision = engine
                    .gate_wait(&event, std::time::Duration::from_secs(28))
                    .await
                    .map_err(|error| hook_failed(&event, HookStage::SellerGate, error))?;
                if decision.decision
                    == mesh_llm_plugin::openai_exchange::OpenAiAdmissionDecision::Allow
                {
                    // Refill in parallel with inference, never on its hook deadline.
                    tokio::spawn(async move {
                        if let Err(error) = replenish(&engine, &event, &mut context).await {
                            record_error(&error);
                        }
                    });
                }
                Ok(decision)
            })
        });
    PluginRuntime::run(plugin).await
}

/// Where the exchange hook failed: the only detail of an error its log line
/// carries, since an error's own text may quote payment data.
#[derive(Clone, Copy, Debug)]
pub(crate) enum HookStage {
    Startup,
    SellerGate,
    RateCheck,
    Model,
    Handshake,
    HandshakeDeadline,
    Send,
    Dispatch,
}

impl HookStage {
    fn reason(self) -> &'static str {
        match self {
            Self::Startup => "not_initialized",
            Self::SellerGate => "seller_gate",
            Self::RateCheck => "rate_check",
            Self::Model => "invalid_model",
            Self::Handshake => "handshake",
            Self::HandshakeDeadline => "handshake_deadline",
            Self::Send => "channel_send",
            Self::Dispatch => "dispatch",
        }
    }
}

/// The error-log line for a failed exchange hook: nothing from the peer or the
/// error itself, only the host's exchange ID, the phase and a fixed reason.
pub(crate) fn hook_error_line(
    event: &serde_json::Value,
    stage: HookStage,
    error: &anyhow::Error,
) -> String {
    let phase = match event["phase"].as_str() {
        Some("request_received") => "request_received",
        Some("backend_selected") => "backend_selected",
        Some("exchange_finished") => "exchange_finished",
        _ => "unknown",
    };
    let exchange = event["exchange_id"]
        .as_str()
        .filter(|id| uuid::Uuid::parse_str(id).is_ok())
        .unwrap_or("unknown");
    let ledger = if error.chain().any(|cause| cause.is::<rusqlite::Error>()) {
        " cause=ledger"
    } else {
        ""
    };
    format!(
        "exchange hook failed: phase={phase} exchange_id={exchange} reason={}{ledger}",
        stage.reason()
    )
}

/// Record why a hook is about to fail: the host answers its caller 503 and
/// says nothing about the cause.
fn hook_failed(
    event: &serde_json::Value,
    stage: HookStage,
    error: anyhow::Error,
) -> mesh_llm_plugin::PluginError {
    record_error(&anyhow::anyhow!(hook_error_line(event, stage, &error)));
    mesh_llm_plugin::PluginError::internal(error.to_string())
}

/// The channel a buyer's hook asks its seller on; the plugin context, or a
/// test's loopback.
pub(crate) trait QuoteChannel: Send {
    fn send_quote(
        &mut self,
        peer: &str,
        message: &Message,
        quote: &str,
    ) -> impl std::future::Future<Output = Result<()>> + Send;
}

impl QuoteChannel for PluginContext<'_> {
    async fn send_quote(&mut self, peer: &str, message: &Message, quote: &str) -> Result<()> {
        send_correlated(self, peer, message, quote).await
    }
}

/// The buyer's answer to `backend_selected` for a remote backend.
pub(crate) async fn select_backend(
    engine: &Engine,
    peer: &str,
    event: &serde_json::Value,
    channel: &mut impl QuoteChannel,
) -> std::result::Result<
    mesh_llm_plugin::openai_exchange::OpenAiExchangeDecision,
    mesh_llm_plugin::PluginError,
> {
    let model = event["model"].as_str().unwrap_or_default();
    if let Some(decision) = engine.buyer_refusal(peer, model).await {
        return Ok(decision);
    }
    // Rates already refused above the ceiling: answer at once, before any
    // quote or deposit.
    if let Some(decision) = engine
        .rate_refusal(peer, model)
        .map_err(|error| hook_failed(event, HookStage::RateCheck, error))?
    {
        return Ok(decision);
    }
    buyer_dispatch(engine, peer, event, channel)
        .await
        .map_err(|(stage, error)| hook_failed(event, stage, error))
}

/// Buyer: refresh the selected seller and wait for its authenticated Ready.
async fn buyer_dispatch(
    engine: &Engine,
    peer: &str,
    event: &serde_json::Value,
    channel: &mut impl QuoteChannel,
) -> std::result::Result<
    mesh_llm_plugin::openai_exchange::OpenAiExchangeDecision,
    (HookStage, anyhow::Error),
> {
    // A name a seller would drop from a Hello can never be quoted: fail now, not after the wait.
    let model = event["model"]
        .as_str()
        .context("selected model missing")
        .and_then(|model| {
            anyhow::ensure!(
                model.len() <= super::MODEL_NAME_BYTES,
                "selected model name is too long"
            );
            Ok(model)
        })
        .map_err(|error| (HookStage::Model, error))?;
    let deadline = std::time::Duration::from_secs(28);
    let until = tokio::time::Instant::now() + deadline;
    let quote = uuid::Uuid::new_v4().to_string();
    let quote_asked = tokio::time::timeout_at(until, async {
        let mut quote_asked = false;
        for message in engine
            .peer_up_for(peer, Some(model))
            .await
            .map_err(|error| (HookStage::Handshake, error))?
        {
            quote_asked |= matches!(message, super::Message::Quote);
            let quote = engine.correlation(&message, &quote);
            if let Err(error) = channel.send_quote(peer, &message, &quote).await {
                engine.peer_down(peer);
                return Err((HookStage::Send, error));
            }
        }
        Ok::<_, (HookStage, anyhow::Error)>(quote_asked)
    })
    .await
    .context("seller handshake deadline exceeded")
    .map_err(|error| (HookStage::HandshakeDeadline, error))??;
    let remaining = until.saturating_duration_since(tokio::time::Instant::now());
    wait_for_dispatch(
        engine,
        peer,
        model,
        event,
        quote_asked.then_some(quote.as_str()),
        remaining,
    )
    .await
    .map_err(|error| (HookStage::Dispatch, error))
}

/// Wait for the ticket, naming the host's exchange and attempt from `event`.
pub(crate) async fn wait_for_dispatch(
    engine: &Engine,
    peer: &str,
    model: &str,
    event: &serde_json::Value,
    quote: Option<&str>,
    deadline: std::time::Duration,
) -> Result<mesh_llm_plugin::openai_exchange::OpenAiExchangeDecision> {
    let exchange = event["exchange_id"].as_str();
    let attempt = super::host_attempt(event);
    engine
        .buyer_wait_for(peer, model, exchange, attempt, quote, deadline)
        .await
}

pub(crate) fn observe_receipts(
    engine: std::sync::Weak<Engine>,
    mut context: Option<PluginContext<'static>>,
) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_millis(250));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            let Some(engine) = engine.upgrade() else {
                break;
            };
            // One sweep at a time, outside admission and buyer payment locks.
            // A wedged wallet lookup must not retain the engine indefinitely.
            match tokio::time::timeout(
                std::time::Duration::from_secs(10),
                engine.refresh_receipts(),
            )
            .await
            {
                Ok(Ok(replies)) => {
                    if let Some(context) = context.as_mut() {
                        for (peer, message) in replies {
                            match tokio::time::timeout(
                                std::time::Duration::from_secs(5),
                                send(context, &peer, &message),
                            )
                            .await
                            {
                                Ok(Ok(())) => {}
                                Ok(Err(error)) => record_error(&error),
                                Err(error) => record_error(&anyhow::Error::new(error)),
                            }
                        }
                    }
                }
                Ok(Err(error)) => record_error(&error),
                Err(error) => record_error(&anyhow::Error::new(error)),
            }
        }
    });
}

pub(crate) fn reconcile_buyer_loop(
    engine: std::sync::Weak<Engine>,
    mut context: Option<PluginContext<'static>>,
) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(30));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Let startup settle before the first periodic reconciliation tick.
        interval.tick().await;
        loop {
            interval.tick().await;
            let Some(engine) = engine.upgrade() else {
                break;
            };
            match tokio::time::timeout(
                std::time::Duration::from_secs(25),
                engine.reconcile_buyer_tick(),
            )
            .await
            {
                Ok(Ok(messages)) => {
                    if let Some(context) = context.as_mut() {
                        for (peer, message) in messages {
                            match tokio::time::timeout(
                                std::time::Duration::from_secs(5),
                                send_correlated(
                                    context,
                                    &peer,
                                    &message,
                                    &engine.correlation(&message, ""),
                                ),
                            )
                            .await
                            {
                                Ok(Ok(())) => {}
                                Ok(Err(error)) => record_error(&error),
                                Err(error) => record_error(&anyhow::Error::new(error)),
                            }
                        }
                    }
                }
                Ok(Err(error)) => record_error(&error),
                Err(error) => record_error(&anyhow::Error::new(error)),
            }
        }
    });
}

async fn replenish(
    engine: &Engine,
    event: &serde_json::Value,
    context: &mut PluginContext<'_>,
) -> Result<()> {
    if let Some((peer, replies)) = engine.replenish(event).await? {
        for reply in replies {
            send(context, &peer, &reply).await?;
        }
    }
    Ok(())
}

const MAX_DETACHED_CHANNEL_TASKS: usize = 64;
const MAX_PEER_QUEUED_TASKS: usize = 32;
const MAX_DISPATCH_PEERS: usize = 1024;
const IDLE_PEER_WORKER_TTL: std::time::Duration = std::time::Duration::from_secs(30);

type BoxChannelWork = std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DispatchLane {
    Inline,
    /// Seller-side inbound work (`Quote`, `Paid`, `Recover`).
    Seller,
    /// Buyer-side / settlement inbound work (`Settlement`, `Admission`, `Abandoned`).
    Buyer,
}

fn message_lane(body: &Message) -> DispatchLane {
    match body {
        Message::Quote | Message::Paid { .. } | Message::Recover { .. } => DispatchLane::Seller,
        Message::Settlement { .. } | Message::Admission { .. } | Message::Abandoned { .. } => {
            DispatchLane::Buyer
        }
        Message::Hello { .. }
        | Message::Ready { .. }
        | Message::DepositFailed { .. }
        | Message::Unpriced { .. }
        | Message::Refused { .. } => DispatchLane::Inline,
    }
}

/// Bounded per-peer mailbox backed by a lane-level concurrency semaphore.
///
/// Each peer gets its own bounded FIFO queue so reconnect bursts (such as many
/// `Recover` messages) queue cleanly instead of dropping, while a flooding peer
/// only fills its own queue and can never starve honest peers or drop work on
/// the separate buyer/settlement lane.
#[derive(Clone)]
struct LaneDispatcher {
    global: Arc<tokio::sync::Semaphore>,
    peers: Arc<
        std::sync::Mutex<
            std::collections::HashMap<String, tokio::sync::mpsc::Sender<BoxChannelWork>>,
        >,
    >,
    peer_queue_cap: usize,
    max_peers: usize,
}

impl LaneDispatcher {
    fn new(global_concurrency: usize, peer_queue_cap: usize, max_peers: usize) -> Self {
        Self {
            global: Arc::new(tokio::sync::Semaphore::new(global_concurrency)),
            peers: Arc::new(std::sync::Mutex::default()),
            peer_queue_cap,
            max_peers,
        }
    }

    fn enqueue(&self, peer: &str, mut work: BoxChannelWork) -> bool {
        for _ in 0..2 {
            let sender = {
                let mut peers = self
                    .peers
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(existing) = peers.get(peer)
                    && !existing.is_closed()
                {
                    existing.clone()
                } else {
                    if peers.len() >= self.max_peers {
                        peers.retain(|_, tx| !tx.is_closed());
                        if peers.len() >= self.max_peers {
                            return false;
                        }
                    }
                    let (tx, rx) = tokio::sync::mpsc::channel(self.peer_queue_cap);
                    peers.insert(peer.to_owned(), tx.clone());
                    self.spawn_worker(peer.to_owned(), tx.clone(), rx);
                    tx
                }
            };
            match sender.try_send(work) {
                Ok(()) => return true,
                Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => return false,
                Err(tokio::sync::mpsc::error::TrySendError::Closed(returned)) => {
                    work = returned;
                }
            }
        }
        false
    }

    fn spawn_worker(
        &self,
        peer: String,
        tx: tokio::sync::mpsc::Sender<BoxChannelWork>,
        mut rx: tokio::sync::mpsc::Receiver<BoxChannelWork>,
    ) {
        let global = self.global.clone();
        let peers = self.peers.clone();
        tokio::spawn(async move {
            loop {
                match tokio::time::timeout(IDLE_PEER_WORKER_TTL, rx.recv()).await {
                    Ok(Some(work)) => {
                        let Ok(_permit) = global.clone().acquire_owned().await else {
                            break;
                        };
                        let _ = work.await;
                    }
                    Ok(None) | Err(_) => {
                        let mut guard = peers
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if guard.get(&peer).is_some_and(|cur| cur.same_channel(&tx)) {
                            guard.remove(&peer);
                        }
                        break;
                    }
                }
            }
        });
    }
}

#[derive(Clone)]
struct ChannelDispatcher {
    seller: LaneDispatcher,
    buyer: LaneDispatcher,
}

impl ChannelDispatcher {
    fn new(global_concurrency: usize, peer_queue_cap: usize, max_peers: usize) -> Self {
        Self {
            seller: LaneDispatcher::new(global_concurrency, peer_queue_cap, max_peers),
            buyer: LaneDispatcher::new(global_concurrency, peer_queue_cap, max_peers),
        }
    }
}

async fn dispatch_channel_work(
    dispatcher: &ChannelDispatcher,
    peer: &str,
    lane: DispatchLane,
    work: impl std::future::Future<Output = Result<()>> + Send + 'static,
) -> Result<()> {
    match lane {
        DispatchLane::Inline => work.await,
        DispatchLane::Seller | DispatchLane::Buyer => {
            let target = match lane {
                DispatchLane::Seller => &dispatcher.seller,
                DispatchLane::Buyer => &dispatcher.buyer,
                DispatchLane::Inline => unreachable!(),
            };
            if !target.enqueue(peer, Box::pin(work)) {
                record_error(&anyhow::anyhow!(
                    "dropped detached channel message from {peer}: peer queue full"
                ));
            }
            Ok(())
        }
    }
}

async fn send(context: &mut PluginContext<'_>, peer: &str, message: &Message) -> Result<()> {
    send_correlated(context, peer, message, "").await
}

/// [`send`], naming the quote in the envelope's correlation ID: a seller echoes
/// it on its replies, and one that does not know it ignores it.
async fn send_correlated(
    context: &mut PluginContext<'_>,
    peer: &str,
    message: &Message,
    quote: &str,
) -> Result<()> {
    let _timing = crate::diagnostics::Timing::start("channel_send", message.kind());
    let mut envelope = mesh_llm_plugin::json_channel_message(CHANNEL, peer, "payment", message)?;
    envelope.correlation_id = quote.to_owned();
    context.send_channel_message(envelope).await
}
fn record_error(error: &anyhow::Error) {
    crate::diagnostics::record_error(error);
}

/// The operator surface `mesh-llm wallet …` forwards to: one published
/// operation taking a `ControlCommand`. Peers never reach it; the host only
/// dispatches published operations from its local API.
fn control_operations(slot: EngineSlot) -> mesh_llm_plugin::OperationRouter {
    let mut operations = mesh_llm_plugin::OperationRouter::new();
    operations.add_raw(
        mesh_llm_plugin::operation_with_schema(
            CONTROL_OPERATION,
            CONTROL_DESCRIPTION,
            serde_json::Map::new(),
        ),
        move |request, context| {
            let slot = slot.clone();
            let mut context = context.owned();
            Box::pin(async move {
                let engine = engine_of(&slot)?;
                let command: mesh_llm_payments::control::ControlCommand = request.arguments()?;
                let pricing_model = match &command {
                    mesh_llm_payments::control::ControlCommand::SetPricing { model, .. } => {
                        Some(model.clone())
                    }
                    _ => None,
                };
                // Durable settlement continues even if the caller goes away.
                let control_engine = engine.clone();
                let result =
                    tokio::spawn(async move { control_engine.service.control(command).await })
                        .await
                        .map_err(|error| anyhow::anyhow!(error))
                        .and_then(|result| result);
                if result.is_ok()
                    && let Some(model) = pricing_model
                {
                    let priced = engine.service.ledger.pricing()?.contains_key(&model);
                    let channels: &[(&str, &[u8])] = if priced { &[(CHANNEL, &[])] } else { &[] };
                    if let Err(error) = context.require_channels_for_model(&model, channels).await {
                        return Ok(rmcp::model::CallToolResult::structured_error(
                            serde_json::json!({
                                "message": format!(
                                    "pricing updated, but host channel requirement sync failed: {error:#}"
                                )
                            }),
                        ));
                    }
                }
                Ok(match result {
                    Ok(value) => rmcp::model::CallToolResult::structured(value),
                    Err(error) => rmcp::model::CallToolResult::structured_error(
                        serde_json::json!({ "message": error.to_string() }),
                    ),
                })
            })
        },
    );
    operations
}

fn payment_metadata(
    name: &str,
    version: &str,
    manifest: mesh_llm_plugin::proto::PluginManifest,
) -> PluginMetadata {
    PluginMetadata::new(
        name,
        version,
        plugin_server_info(
            name,
            version,
            "Lightning payments",
            "Plugin-owned credit, ledger and settlement",
            None::<String>,
        ),
    )
    .with_manifest(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn settlement_does_not_hold_ordered_handler() {
        let dispatcher = ChannelDispatcher::new(4, 8, 16);
        let (release, blocked) = tokio::sync::oneshot::channel();
        let (finished, completion) = tokio::sync::oneshot::channel();
        dispatch_channel_work(&dispatcher, "peer-a", DispatchLane::Buyer, async move {
            blocked.await?;
            let _ = finished.send(());
            Ok(())
        })
        .await
        .unwrap();
        dispatch_channel_work(&dispatcher, "peer-a", DispatchLane::Inline, async {
            Ok(())
        })
        .await
        .unwrap();
        release.send(()).unwrap();
        completion.await.unwrap();
        assert!(
            dispatch_channel_work(&dispatcher, "peer-a", DispatchLane::Inline, async {
                anyhow::bail!("failure")
            })
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn detached_channel_queues_isolate_peers_lanes_and_reconnect_bursts() {
        assert_eq!(
            message_lane(&Message::Abandoned { id: "x".into() }),
            DispatchLane::Buyer
        );
        assert_eq!(
            message_lane(&Message::Recover { id: "x".into() }),
            DispatchLane::Seller
        );
        // Even with a tiny seller concurrency cap (1), a seller flooder filling
        // its own queue cannot block an honest buyer settlement or drop a
        // queued burst from an honest peer.
        let dispatcher = ChannelDispatcher::new(1, 20, 16);
        let (release, blocked) = tokio::sync::oneshot::channel::<()>();
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
        dispatch_channel_work(&dispatcher, "flooder", DispatchLane::Seller, async move {
            let _ = entered_tx.send(());
            let _ = blocked.await;
            Ok(())
        })
        .await
        .unwrap();
        entered_rx.await.unwrap();

        // Buyer lane (Settlement) is completely isolated from the saturated
        // seller lane and completes immediately.
        let (buyer_done, buyer_rx) = tokio::sync::oneshot::channel();
        dispatch_channel_work(
            &dispatcher,
            "honest-seller",
            DispatchLane::Buyer,
            async move {
                let _ = buyer_done.send(());
                Ok(())
            },
        )
        .await
        .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(1), buyer_rx)
            .await
            .expect("buyer settlement must not be blocked by seller lane")
            .unwrap();

        // An honest reconnect burst of 16 Recover messages queues without drops.
        let ran = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (burst_done, burst_rx) = tokio::sync::oneshot::channel();
        let burst_done = Arc::new(std::sync::Mutex::new(Some(burst_done)));
        for _ in 0..16 {
            let ran = ran.clone();
            let burst_done = burst_done.clone();
            dispatch_channel_work(
                &dispatcher,
                "honest-buyer",
                DispatchLane::Seller,
                async move {
                    if ran.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1 == 16
                        && let Some(tx) = burst_done.lock().unwrap().take()
                    {
                        let _ = tx.send(());
                    }
                    Ok(())
                },
            )
            .await
            .unwrap();
        }
        let _ = release.send(());
        tokio::time::timeout(std::time::Duration::from_secs(1), burst_rx)
            .await
            .expect("all 16 queued Recover messages must complete")
            .unwrap();
        assert_eq!(ran.load(std::sync::atomic::Ordering::SeqCst), 16);
    }

    #[test]
    fn manifest_requests_only_required_gate_metadata_and_channel() {
        let manifest = manifest("x-plugin-7061792d6c696768746e696e67-pay-terms");
        // Only the operator control surface is published; peers never reach it.
        assert_eq!(
            manifest
                .operations
                .iter()
                .map(|operation| operation.name.as_str())
                .collect::<Vec<_>>(),
            vec![CONTROL_OPERATION]
        );
        // The ceiling settings only display the default: the stored policy is
        // the one source, so no setting can be ignored after a restart.
        let settings = &manifest.config_schema.as_ref().unwrap().settings;
        for name in ["max_input_msat_per_million", "max_output_msat_per_million"] {
            let setting = settings
                .iter()
                .find(|setting| setting.key == name)
                .unwrap_or_else(|| panic!("{name} shown"));
            let availability = setting
                .control_behavior
                .as_ref()
                .and_then(|behavior| behavior.availability.as_ref())
                .unwrap_or_else(|| panic!("{name} carries an availability"));
            assert!(!availability.enabled, "{name} is display-only");
        }
        let hook = manifest.openai_exchange_hook.unwrap();
        assert!(hook.required && hook.admission && hook.metadata);
        // The buyer's refusal terms travel in this one granted header.
        assert_eq!(
            hook.headers,
            vec!["x-plugin-7061792d6c696768746e696e67-pay-terms"]
        );
        assert!(!hook.request_body && !hook.response_body && !hook.delegate_signing_key);
        assert_eq!(
            hook.phases,
            vec!["request_received", "backend_selected", "exchange_finished"]
        );
        // The payment protocol travels to peers; lifecycle events never leave the node.
        let channels: Vec<_> = manifest
            .mesh_channels
            .iter()
            .map(|channel| (channel.name.as_str(), channel.local))
            .collect();
        assert_eq!(
            channels,
            vec![(CHANNEL, false), (crate::lifecycle::CHANNEL, true)]
        );
    }

    struct NeverOpened;
    #[async_trait::async_trait]
    impl mesh_llm_wallet::provisioning::WalletFactory for NeverOpened {
        fn is_provisioned(&self, _: &std::path::Path) -> bool {
            false
        }
        async fn open(
            &self,
            _: &std::path::Path,
        ) -> Result<Arc<dyn mesh_llm_payments::wallet::WalletProvider>> {
            anyhow::bail!("wallet is not needed to build the engine")
        }
    }

    fn config(dir: &std::path::Path) -> Config {
        serde_json::from_value(serde_json::json!({"data_dir": dir})).unwrap()
    }

    #[test]
    fn restart_through_open_service_keeps_the_runtime_policy() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = Policy {
            mode: mesh_llm_payments_types::control::ApprovalMode::Automatic,
            daily_budget_msat: Some(20_000),
            ..Default::default()
        };
        let first = open_service(Arc::new(NeverOpened), &config(dir.path())).unwrap();
        assert_eq!(first.ledger.policy().unwrap(), Policy::default());
        first.ledger.set_policy(&runtime).unwrap();
        drop(first);
        // The config file still says free_only (the default).
        let restarted = open_service(Arc::new(NeverOpened), &config(dir.path())).unwrap();
        assert_eq!(restarted.ledger.policy().unwrap(), runtime);
        let notice = policy_notice(&runtime, &Policy::default()).unwrap();
        assert!(notice.contains("Automatic") && notice.contains("FreeOnly"));
        assert!(policy_notice(&runtime, &runtime).is_none());
    }
}
