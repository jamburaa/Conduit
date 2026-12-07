use thiserror::Error;

pub type Result<T> = std::result::Result<T, ConduitError>;

#[derive(Debug, Error)]
pub enum ConduitError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Configuration parse error: {0}")]
    TomlDeserialize(#[from] toml::de::Error),

    #[error("Configuration serialization error: {0}")]
    TomlSerialize(#[from] toml::ser::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("Configuration error: {0}")]
    Config(String),

    #[error("Protocol error: {0}")]
    Protocol(String),

    #[error("Cryptography or forwarding error: {0}")]
    Crypto(String),

    #[error("Authentication error: {0}")]
    Auth(String),

    #[error("Shield security rejection: {0}")]
    Shield(String),

    #[error("Routing error: {0}")]
    Routing(String),

    #[error("Plugin runtime error: {0}")]
    Plugin(String),

    #[error("Connection closed unexpectedly")]
    ConnectionClosed,

    #[error("Operation timed out")]
    Timeout,
}