use crate::error::{ConduitError, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::env;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use tracing::{info, warn};

pub const CURRENT_CONFIG_VERSION: u32 = 1;

pub const DEFAULT_CONFIG_TEMPLATE: &str = r#"# Conduit Configuration
# Documentation: https://github.com/jamburaa/Conduit

config_version = 1

[proxy]
# Address and port to bind the proxy server to.
bind = "0.0.0.0:25565"

# Server list MOTD. Supports '&' and '§' color codes, and '\n' for a second line.
motd = "&aA Proxy Server"

# Maximum player count shown in the multiplayer server list.
max_players = 500

# Authenticate premium accounts with Mojang and enable stream encryption.
# Set to false for offline/cracked networks.
online_mode = true

# Optional 64x64 PNG server icon. Leave empty to disable.
favicon = "server-icon.png"

# Enable HAProxy PROXY protocol (v1/v2) if you run behind TCPShield,
# Cloudflare Spectrum, or another upstream reverse proxy.
proxy_protocol = false

[proxy.network]
# Send packets immediately without waiting to buffer small payloads (lower ping).
tcp_nodelay = true

# Close idle or unresponsive connections after this many seconds.
timeout_seconds = 30

# Socket read/write buffer size in bytes (64 KB default).
buffer_size = 65536


[servers]
# Register your backend servers here.
# Always firewall backend ports so players cannot connect to them directly.
lobby = "127.0.0.1:25566"
survival = "127.0.0.1:25567"
practice = "127.0.0.1:25568"

[routing]
# The server players join first when connecting to the proxy.
default_server = "lobby"

# Fallback servers to try in order if the main server is down or restarts.
fallback_servers = ["lobby"]

# Optional: send players directly to a specific server based on the domain
# they connect with. Uncomment and edit if needed.
[routing.forced_hosts]
# "survival.example.com" = "survival"
# "pvp.example.com" = "practice"


[forwarding]
# How player IP addresses, UUIDs, and skin data are passed to backend servers.
# Key or secret files are only generated for the active mode below.
#
# Available modes:
#   "conduit"     - Ed25519 signed forwarding for 1.8 - Latest (requires ConduitBridge)
#   "velocity"    - Paper/Purpur modern forwarding for 1.13+ (no plugin needed)
#   "bungeeguard" - Token-based legacy forwarding (requires BungeeGuard)
#   "native"      - Plain BungeeCord IP forwarding (use only on trusted private networks)
mode = "conduit"

[forwarding.conduit]
# Generated automatically when mode = "conduit".
# Copy the public key into your backend server's ConduitBridge folder.
private_key = "data/conduit_private.key"
public_key = "data/conduit_public.key"

# Reject signed forwarding payloads older than this many seconds.
signature_ttl = 5

[forwarding.velocity]
# Generated automatically when mode = "velocity".
# Copy the contents of this file into Paper's paper-global.yml.
secret_file = "data/forwarding.secret"

[forwarding.bungeeguard]
# Generated automatically when mode = "bungeeguard".
# Copy this token into your backend BungeeGuard config.yml.
token_file = "data/bungeeguard.secret"


[compression]
# Minimum packet size in bytes before Zlib compression kicks in (-1 to disable).
threshold = 256

# Compression level from 1 (fastest) to 9 (smallest). 4 is a good balance.
level = 4


[plugins]
# Load sandboxed WebAssembly (.wasm) plugins from the plugins folder.
enabled = true
directory = "plugins"

# Automatically reload plugins when .wasm files are added or updated.
hot_reload = true

# Memory limit (in MB) per plugin instance.
max_memory_mb = 32


[messages]
# Player-facing disconnect and status messages. Supports '&' color codes.
server_full = "&cThe server is currently full. Please try again later."
server_offline = "&cThe target server is currently offline. Please try again later."
no_fallback = "&cNo available servers to connect you to right now."
already_connected = "&eYou are already connected to this server."
connecting = "&7Connecting to &f{server}&7..."
verification_failed = "&cConnection rejected by the proxy."
invalid_protocol = "&cMalformed handshake packet received."
mojang_auth_failed = "&cFailed to verify your session with Mojang. Please restart your game."


[logging]
# Log level: "error", "warn", "info", "debug", "trace"
level = "info"

# Save daily rolling logs inside the logs/ directory.
file_logging = true

# Log player joins and disconnects.
log_connections = true
"#;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ConduitConfig {
    pub config_version: u32,
    pub proxy: ProxyConfig,
    pub servers: HashMap<String, String>,
    pub routing: RoutingConfig,
    pub forwarding: ForwardingConfig,
    pub compression: CompressionConfig,
    pub plugins: PluginsConfig,
    pub messages: MessagesConfig,
    pub logging: LoggingConfig,
}

impl Default for ConduitConfig {
    fn default() -> Self {
        let mut servers = HashMap::new();
        servers.insert("lobby".to_string(), "127.0.0.1:25566".to_string());
        servers.insert("survival".to_string(), "127.0.0.1:25567".to_string());
        servers.insert("practice".to_string(), "127.0.0.1:25568".to_string());

        Self {
            config_version: CURRENT_CONFIG_VERSION,
            proxy: ProxyConfig::default(),
            servers,
            routing: RoutingConfig::default(),
            forwarding: ForwardingConfig::default(),
            compression: CompressionConfig::default(),
            plugins: PluginsConfig::default(),
            messages: MessagesConfig::default(),
            logging: LoggingConfig::default(),
        }
    }
}

impl ConduitConfig {
    /// Loads configuration from `path`, or writes the clean default template if missing.
    /// Automatically detects `SERVER_PORT` (e.g., on Pterodactyl Panel) if provided.
    pub fn load_or_create<P: AsRef<Path>>(path: P) -> Result<Self> {
        let path = path.as_ref();
        let detected_port = detect_env_port();

        if !path.exists() {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }

            let rendered = match detected_port {
                Some(port) => DEFAULT_CONFIG_TEMPLATE
                    .replacen("0.0.0.0:25565", &format!("0.0.0.0:{}", port), 1),
                None => DEFAULT_CONFIG_TEMPLATE.to_string(),
            };

            fs::write(path, &rendered)?;
            info!("Generated default configuration file at '{}'", path.display());
            let cfg: ConduitConfig = toml::from_str(&rendered)?;
            cfg.validate()?;
            return Ok(cfg);
        }

        let raw = fs::read_to_string(path)?;
        let mut cfg: ConduitConfig = toml::from_str(&raw)?;

        if cfg.config_version < CURRENT_CONFIG_VERSION {
            warn!(
                "Configuration schema is outdated (v{} < v{}). Applying automatic defaults for new fields.",
                cfg.config_version, CURRENT_CONFIG_VERSION
            );
            cfg.config_version = CURRENT_CONFIG_VERSION;
        }

        if let Some(port) = detected_port {
            if let Ok(mut addr) = cfg.proxy.bind.parse::<SocketAddr>() {
                if addr.port() != port {
                    addr.set_port(port);
                    cfg.proxy.bind = addr.to_string();
                }
            }
        }

        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates logical consistency across all configuration sections.
    pub fn validate(&self) -> Result<()> {
        self.proxy.bind.parse::<SocketAddr>().map_err(|e| {
            ConduitError::Config(format!("Invalid proxy.bind address '{}': {}", self.proxy.bind, e))
        })?;

        if self.servers.is_empty() {
            return Err(ConduitError::Config(
                "At least one backend server must be defined under [servers]".to_string(),
            ));
        }

        if !self.servers.contains_key(&self.routing.default_server) {
            return Err(ConduitError::Config(format!(
                "routing.default_server '{}' does not exist in [servers]",
                self.routing.default_server
            )));
        }

        for fallback in &self.routing.fallback_servers {
            if !self.servers.contains_key(fallback) {
                return Err(ConduitError::Config(format!(
                    "Fallback server '{}' does not exist in [servers]",
                    fallback
                )));
            }
        }

        for (host, target) in &self.routing.forced_hosts {
            if !self.servers.contains_key(target) {
                return Err(ConduitError::Config(format!(
                    "Forced host '{}' points to unknown server '{}'",
                    host, target
                )));
            }
        }

        if self.compression.level > 9 {
            return Err(ConduitError::Config(
                "compression.level must be between 0 and 9".to_string(),
            ));
        }

        Ok(())
    }

    /// Resolves a backend server address by name (case-insensitive).
    pub fn resolve_server(&self, name: &str) -> Option<&String> {
        self.servers.get(name).or_else(|| {
            let lower = name.to_lowercase();
            self.servers
                .iter()
                .find(|(k, _)| k.to_lowercase() == lower)
                .map(|(_, v)| v)
        })
    }

    /// Translates standard '&' color codes into Minecraft's '§' section sign.
    pub fn translate_colors(text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        let mut chars = text.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '&' {
                if let Some(&next) = chars.peek() {
                    if "0123456789abcdefklmnorABCDEFKLMNOR".contains(next) {
                        out.push('§');
                        out.push(chars.next().unwrap().to_ascii_lowercase());
                        continue;
                    }
                }
            }
            out.push(c);
        }
        out
    }
}

/// Reads `SERVER_PORT` from the process environment (injected by Pterodactyl and similar panels).
fn detect_env_port() -> Option<u16> {
    env::var("SERVER_PORT")
        .ok()
        .and_then(|val| val.trim().parse::<u16>().ok())
        .filter(|&p| p > 0)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyConfig {
    pub bind: String,
    pub motd: String,
    pub max_players: i32,
    pub online_mode: bool,
    pub favicon: String,
    pub proxy_protocol: bool,
    pub network: NetworkConfig,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            bind: "0.0.0.0:25565".to_string(),
            motd: "&aA Proxy Server".to_string(),
            max_players: 500,
            online_mode: true,
            favicon: "server-icon.png".to_string(),
            proxy_protocol: false,
            network: NetworkConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkConfig {
    pub tcp_nodelay: bool,
    pub timeout_seconds: u64,
    pub buffer_size: usize,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            tcp_nodelay: true,
            timeout_seconds: 30,
            buffer_size: 65536,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RoutingConfig {
    pub default_server: String,
    pub fallback_servers: Vec<String>,
    pub forced_hosts: HashMap<String, String>,
}

impl Default for RoutingConfig {
    fn default() -> Self {
        Self {
            default_server: "lobby".to_string(),
            fallback_servers: vec!["lobby".to_string()],
            forced_hosts: HashMap::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ForwardingMode {
    Conduit,
    Velocity,
    Bungeeguard,
    Native,
}

impl Default for ForwardingMode {
    fn default() -> Self {
        Self::Conduit
    }
}

impl std::fmt::Display for ForwardingMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Conduit => write!(f, "conduit"),
            Self::Velocity => write!(f, "velocity"),
            Self::Bungeeguard => write!(f, "bungeeguard"),
            Self::Native => write!(f, "native"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ForwardingConfig {
    pub mode: ForwardingMode,
    pub conduit: ConduitForwardingConfig,
    pub velocity: VelocityForwardingConfig,
    pub bungeeguard: BungeeGuardForwardingConfig,
}

impl Default for ForwardingConfig {
    fn default() -> Self {
        Self {
            mode: ForwardingMode::Conduit,
            conduit: ConduitForwardingConfig::default(),
            velocity: VelocityForwardingConfig::default(),
            bungeeguard: BungeeGuardForwardingConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ConduitForwardingConfig {
    pub private_key: String,
    pub public_key: String,
    pub signature_ttl: u64,
}

impl Default for ConduitForwardingConfig {
    fn default() -> Self {
        Self {
            private_key: "data/conduit_private.key".to_string(),
            public_key: "data/conduit_public.key".to_string(),
            signature_ttl: 5,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct VelocityForwardingConfig {
    pub secret_file: String,
}

impl Default for VelocityForwardingConfig {
    fn default() -> Self {
        Self {
            secret_file: "data/forwarding.secret".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BungeeGuardForwardingConfig {
    pub token_file: String,
}

impl Default for BungeeGuardForwardingConfig {
    fn default() -> Self {
        Self {
            token_file: "data/bungeeguard.secret".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CompressionConfig {
    pub threshold: i32,
    pub level: u32,
}

impl Default for CompressionConfig {
    fn default() -> Self {
        Self {
            threshold: 256,
            level: 4,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PluginsConfig {
    pub enabled: bool,
    pub directory: String,
    pub hot_reload: bool,
    pub max_memory_mb: u64,
}

impl Default for PluginsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            directory: "plugins".to_string(),
            hot_reload: true,
            max_memory_mb: 32,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MessagesConfig {
    pub server_full: String,
    pub server_offline: String,
    pub no_fallback: String,
    pub already_connected: String,
    pub connecting: String,
    pub verification_failed: String,
    pub invalid_protocol: String,
    pub mojang_auth_failed: String,
}

impl Default for MessagesConfig {
    fn default() -> Self {
        Self {
            server_full: "&cThe server is currently full. Please try again later.".to_string(),
            server_offline: "&cThe target server is currently offline. Please try again later.".to_string(),
            no_fallback: "&cNo available servers to connect you to right now.".to_string(),
            already_connected: "&eYou are already connected to this server.".to_string(),
            connecting: "&7Connecting to &f{server}&7...".to_string(),
            verification_failed: "&cConnection rejected by the proxy.".to_string(),
            invalid_protocol: "&cMalformed handshake packet received.".to_string(),
            mojang_auth_failed: "&cFailed to verify your session with Mojang. Please restart your game.".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LoggingConfig {
    pub level: String,
    pub file_logging: bool,
    pub log_connections: bool,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: "info".to_string(),
            file_logging: true,
            log_connections: true,
        }
    }
}