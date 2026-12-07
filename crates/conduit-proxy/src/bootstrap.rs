use conduit_core::{ConduitConfig, PlayerSession, Result};
use conduit_crypto::{create_forwarding_engine, ForwardingEngine, ForwardingSecrets};
use conduit_protocol::packets::load_favicon_data_uri;
use conduit_protocol::{MojangAuthenticator, RsaKeyPair};
use conduit_shield::ShieldEngine;
use conduit_wasm::PluginManager;
use dashmap::DashMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::{mpsc, watch};
use tracing::info;
use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::{fmt, layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};
use uuid::Uuid;

/// Live control commands sent to a connected player's session task (from plugins or console).
#[derive(Debug, Clone)]
pub enum SessionControlCommand {
    SendMessage(String),
    Kick(String),
    TransferServer(String),
}

/// Registry entry representing a currently online player connected through Conduit.
#[derive(Debug, Clone)]
pub struct ConnectedPlayer {
    pub session: PlayerSession,
    pub control_tx: mpsc::UnboundedSender<SessionControlCommand>,
}

/// Shared, thread-safe runtime state accessible across all listeners, sessions, and commands.
pub struct ProxyState {
    pub started_at: Instant,
    pub config: Arc<ConduitConfig>,
    pub favicon: Option<String>,
    pub rsa_keypair: Arc<RsaKeyPair>,
    pub mojang: MojangAuthenticator,
    pub forwarding: Arc<dyn ForwardingEngine>,
    pub shield: Arc<ShieldEngine>,
    pub plugins: Arc<PluginManager>,
    pub players: DashMap<Uuid, ConnectedPlayer>,
    pub shutdown_tx: watch::Sender<bool>,
}

impl ProxyState {
    /// Returns the number of currently online players.
    #[inline]
    pub fn online_count(&self) -> usize {
        self.players.len()
    }

    /// Looks up a connected player by username (case-insensitive).
    pub fn find_player_by_name(&self, username: &str) -> Option<ConnectedPlayer> {
        let target = username.to_ascii_lowercase();
        self.players
            .iter()
            .find(|entry| entry.value().session.username().to_ascii_lowercase() == target)
            .map(|entry| entry.value().clone())
    }

    /// Subscribes to the global graceful-shutdown signal.
    #[inline]
    pub fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.shutdown_tx.subscribe()
    }
}

/// Bootstraps directories, configuration, logging, cryptographic secrets, shield, and Wasm plugins.
pub async fn initialize_proxy() -> Result<(Arc<ProxyState>, Option<WorkerGuard>)> {
    // 1. Ensure standard runtime directories exist
    for dir in ["data", "logs", "plugins"] {
        let path = Path::new(dir);
        if !path.exists() {
            fs::create_dir_all(path)?;
        }
    }

    // 2. Load or auto-generate config.toml
    let config = Arc::new(ConduitConfig::load_or_create("config.toml")?);

    // 3. Initialize structured console + optional daily rolling file logging
    let log_guard = init_logging(&config);

    info!(
        "Starting Conduit v{} (mode={}, forwarding={})",
        env!("CARGO_PKG_VERSION"),
        if config.proxy.online_mode {
            "online"
        } else {
            "offline"
        },
        config.forwarding.mode
    );

    // 4. Load or generate cryptographic keys/secrets ONLY for the active forwarding mode
    let secrets = ForwardingSecrets::load_or_generate(&config.forwarding)?;
    let forwarding: Arc<dyn ForwardingEngine> = Arc::from(create_forwarding_engine(&secrets));

    // 5. Generate ephemeral RSA-1024 keypair for Mojang stream encryption and HTTP client
    let rsa_keypair = Arc::new(RsaKeyPair::generate()?);
    let mojang = MojangAuthenticator::new()?;

    // 6. Load optional 64x64 server list favicon
    let favicon = load_favicon_data_uri(&config.proxy.favicon);
    if favicon.is_some() {
        info!("Loaded server list favicon from '{}'", config.proxy.favicon);
    }

    // 7. Initialize built-in Anti-Bot, DDoS Shield & Void Micro-Limbo
    let shield = Arc::new(ShieldEngine::new(Arc::new(config.shield.clone())));

    // 8. Initialize sandboxed WebAssembly plugin manager and start hot-reload watcher
    let plugins = Arc::new(PluginManager::new(config.plugins.clone()).await?);
    plugins.start_hot_reload_watcher()?;

    let (shutdown_tx, _shutdown_rx) = watch::channel(false);

    let state = Arc::new(ProxyState {
        started_at: Instant::now(),
        config,
        favicon,
        rsa_keypair,
        mojang,
        forwarding,
        shield,
        plugins,
        players: DashMap::new(),
        shutdown_tx,
    });

    Ok((state, log_guard))
}

fn init_logging(config: &ConduitConfig) -> Option<WorkerGuard> {
    let filter = EnvFilter::try_new(&config.logging.level)
        .unwrap_or_else(|_| EnvFilter::new("info"));

    if config.logging.file_logging {
        let file_appender = tracing_appender::rolling::daily("logs", "conduit.log");
        let (non_blocking, guard) = tracing_appender::non_blocking(file_appender);

        let stdout_layer = fmt::layer().with_target(false);
        let file_layer = fmt::layer()
            .with_ansi(false)
            .with_target(true)
            .with_writer(non_blocking);

        let _ = tracing_subscriber::registry()
            .with(filter)
            .with(stdout_layer)
            .with(file_layer)
            .try_init();

        Some(guard)
    } else {
        let stdout_layer = fmt::layer().with_target(false);
        let _ = tracing_subscriber::registry()
            .with(filter)
            .with(stdout_layer)
            .try_init();

        None
    }
}